//! Multihop QUIC client tunnel (the handshake real exits actually require).
//!
//! Production exits read an HPKE-sealed [`WarrenMultihopFrame`](warren_wire::multihop::WarrenMultihopFrame) as the first
//! frame on every connection (single-hop included); an unsealed or malformed
//! first frame is rejected with `malformed setup frame`. This module
//! implements that path:
//!
//! 1. QUIC + TLS handshake against the dialed peer. In X.509 cover-domain mode
//!    (see [`MultihopClientTunnel::with_cover_domain`]), the client validates the
//!    relay's real X.509 chain via WebPKI (Mozilla roots), dialing the cover
//!    domain as the SNI, exactly like a browser. In RPK mode (the default), the
//!    relay's Ed25519 identity is pinned via the SNI (base32-encoded pubkey) and
//!    the raw-public-key TLS verifier.
//! 2. Open a reliable bidi stream and send the sealed setup frame, whose inner
//!    plaintext is a dated setup request
//!    ([`IpRequestDated`](warren_wire::WarrenControlMessage) with the account
//!    pubkey and a proof of possession over the session's `encapsulated_key`
//!    and the request's time, or `IpRequestV7Dated` with an anonymous token).
//!    The time comes from the caller's clock
//!    ([`MultihopClientTunnel::with_setup_clock`]); the exit binds the
//!    connection to the keys it announces and refuses a setup frame copied on
//!    the way. The exit replies with a sealed
//!    [`IpAssign`](warren_wire::WarrenControlMessage), or a refusal:
//!    `SetupRefused` for the clock (code 1), a replayed setup (2) or a busy
//!    exit (3), `Rejected`, `TokenRejected`, `IpExhausted`. An exit that
//!    predates the dated request answers it with the plain `Rejected`; the
//!    tunnel then sends that exit the legacy request (`IpRequest` /
//!    `IpRequestV7Detailed`) from then on. One exit refusing the clock
//!    reselects, two different exits refusing it is
//!    [`MultihopError::ClockSkew`] (see [`ClockSkewWatch`]). In X.509
//!    cover-domain mode, step 2 includes an in-band
//!    relay-identity proof exchange (see ADR-0004): after the setup frame is
//!    sent, the client reads the relay's server-initiated bi stream carrying its
//!    Ed25519 signature over the channel binding, and verifies it before reading
//!    the reply. A relay that cannot produce this proof is rejected.
//! 3. IP packets then ride per-packet sealed `WarrenMultihopFrame`s on the QUIC
//!    datagram plane, forward seq continuing from `1` (the setup frame was the
//!    first forward frame, `seq = 0`).
//!
//! Every [`MultihopSession`] rotates its HPKE key in place, on its own, on the
//! engine's default [`RekeyPolicy`] (the one the production apps run), without
//! tearing down the connection: a fresh KEM (new `encapsulated_key`), epoch
//! `+1`, announced to the exit in a `SessionRekey` sealed under the current
//! epoch. The forward sequence keeps running, data stays on the current epoch
//! until the exit acknowledges the new one, and the previous epoch stays
//! openable for an overlap so replies already in flight still open. The
//! traffic riding the session sees none of it. [`MultihopSession::rekey`]
//! rotates ahead of the policy; [`MultihopMetricsSnapshot::epoch`] and
//! [`MultihopMetricsSnapshot::rekeys`] show the rotations. The reverse
//! direction is anti-replay-protected by a per-epoch sliding window.
//!
//! The multihop wire protocol itself (HPKE seal/open, rekey/epoch, the
//! setup-over-stream exchange, and the anti-replay window) is implemented once,
//! in the shared engine crate [`warrenguard_transport::multihop::MultiHopClient`]
//! (also consumed by `warren-core`): [`MultihopSession`] and
//! [`MultihopClientTunnel`] own one and delegate to it, keeping only the pieces
//! genuinely specific to this SDK - the TLS dial (this SDK dials the exit
//! directly, verified via the signed multihop directory, rather than through the
//! engine's relay-descriptor-verified two-hop [`MultiHopClient::connect`]), the
//! per-session byte/packet metrics shape, and the drop-and-retry resilience
//! contract of [`MultihopSession::recv_packet`] (a single malformed, replayed, or
//! misdirected datagram is dropped and retried, never surfaced as a fatal error).

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use warren_multihop::{ExitId, IpAssignment, SetupError};
use warren_wire::control::{CONTROL_FIRST_BYTE, WarrenControlMessage, try_decode_control};
use warren_wire::multihop::EXIT_ID_LEN;
use warrenguard_transport::multihop::{
    MultiHopClient, MultiHopError as EngineMultihopError, TokenRequestKind,
};
// The rebind escape contract is engine-owned (the dial builds the socket, so it
// owns how a migration socket must be escaped); re-exported so a consumer names
// the policy without depending on the engine crate.
pub use warrenguard_transport::multihop::{RebindError, RebindPolicy};

use crate::client::{QuicDialError, dial_quic, dial_quic_webpki, effective_bind};
use crate::lease_refresh::{LeaseRefresh, LeaseRefreshSchedule};
use crate::session_tokens::{
    Admission, Admitted, NoSessionTokenCause, SessionAdmission, SessionTokenSource, TokenWalk,
    is_token_refusal,
};
use crate::tls;
use warren_wire::{MAX_SESSION_TOKENS, SessionToken};
use warrenguard_socket_bypass::SocketBypass;
use warrenguard_transport::{KemSuite, KxFloor, NodeIdentity, SharedClientFloors};

/// DAITA dummy first byte (padding traffic), dropped on the receive path.
const DAITA_DUMMY_FIRST_BYTE: u8 = 0xFF;

/// Errors from the multihop tunnel handshake and data plane.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum MultihopError {
    /// Binding the local UDP socket failed.
    #[error("bind local endpoint failed")]
    Bind(#[source] std::io::Error),
    /// Configuring the QUIC client (TLS provider / RPK) failed.
    #[error("tls configuration failed")]
    Tls(#[source] tls::WarrenTlsError),
    /// Starting the QUIC connection failed (bad address / config).
    #[error("connect setup failed")]
    Connect(#[source] quinn::ConnectError),
    /// A QUIC connection or stream error occurred.
    #[error("quic error during {context}")]
    Quic {
        /// Which step failed.
        context: &'static str,
        /// The underlying quinn error.
        #[source]
        source: quinn::ConnectionError,
    },
    /// This host holds no route to any address family the dialed hop
    /// publishes: the kernel refuses every candidate before a packet is built
    /// (an IPv6-only network against a v4-only relay, or the reverse).
    /// Distinct from a dial failure: retrying changes nothing until the host
    /// moves to another network. Carries no address (no-log discipline).
    #[error("no route to the dialed hop on any published address family")]
    NoRouteToHop,
    /// The authenticated peer key did not match the pinned exit identity.
    #[error("exit identity mismatch")]
    ExitIdentityMismatch,
    /// The connection closed during the setup round-trip, after a successful
    /// QUIC handshake (a drained node refuses every new session this way). The
    /// peer's close is kept whole so its code reaches diagnostics.
    #[error("connection closed during the setup round-trip")]
    SetupClosed(#[source] quinn::ConnectionError),
    /// Writing or reading the sealed setup frame on the reliable stream failed.
    #[error("setup stream i/o error during {context}")]
    SetupIo {
        /// Which step failed.
        context: &'static str,
        /// The underlying error (boxed: open/write/read types differ).
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    /// The multihop frame failed to encode or decode.
    #[error("multihop frame codec error")]
    Frame(#[source] warren_wire::multihop::MultihopError),
    /// The HPKE setup exchange failed (seal/open, policy rejection, exhaustion).
    #[error("multihop setup failed")]
    Setup(#[source] SetupError),
    /// Sending a datagram failed (too large, or the connection is closing).
    #[error("send datagram failed")]
    SendDatagram(#[source] quinn::SendDatagramError),
    /// Reading a datagram failed (the connection closed).
    #[error("read datagram failed")]
    ReadDatagram(#[source] quinn::ConnectionError),
    /// X.509 cover-domain mode only (ADR-0004): the entry relay did not prove
    /// possession of the Ed25519 identity pinned in the signed relay roster. The
    /// WebPKI handshake succeeded (the relay holds a valid cover-domain cert) but
    /// the in-band relay-auth proof was absent, malformed, or signed by the wrong
    /// key. Fail-closed: a man-in-the-middle holding only the cover-domain cert
    /// must not be dialed through.
    #[error("entry relay identity proof failed: {0}")]
    RelayIdentity(&'static str),
    /// The opt-in TLS-over-TCP carrier race ended without a connection: the UDP
    /// handshake to the entry failed or timed out and the carrier was disabled or
    /// also failed. Carries the engine's typed outcome (its `Display` has no
    /// address). Only reachable in cover-domain mode with the carrier armed.
    #[error("tcp fallback carrier failed")]
    TcpFallback(#[source] warrenguard_tcp_fallback::FallbackError),
    /// The setup reply authenticated as an `IpAssign` but the engine did not
    /// surface the decoded assignment (`MultiHopClient::assignment` was `None`).
    /// A correct engine always captures it (both the `/v1` and `/v2` setup paths
    /// do), so this is unreachable in practice; it exists so a future engine edge
    /// case returns a typed error here instead of panicking the process.
    #[error("missing IP assignment in setup reply")]
    MissingAssignment,
    /// A tokens-only tunnel had no anonymous token the exit would admit, so no
    /// session was set up and no request naming the wallet was sent (see
    /// [`SessionAdmission::TokensOnly`]). Carries no token material.
    #[error("no usable session token: {0}")]
    NoSessionToken(NoSessionTokenCause),
    /// Two different exits refused this device's time for the dated setup:
    /// the device clock is wrong, and the user sets the date and time to
    /// automatic. One exit refusing it stays a
    /// [`SetupError::SetupRefused`] that reselects, since the wrong clock may
    /// be that exit's (see [`ClockSkewWatch`]).
    #[error("two exits refused this device's time; set the date and time to automatic")]
    ClockSkew,
    /// No seal suite the dialed exit offers reaches this tunnel's floor
    /// ([`MultihopClientTunnel::with_min_suite`]): its verified descriptor
    /// carries no ML-KEM key, or this build cannot seal post-quantum at all.
    /// Refused before any packet is sent, since sealing below the floor is
    /// exactly the downgrade the floor exists to prevent. On a build without
    /// the post-quantum seal it is fatal with
    /// [`FatalCause::UpdateRequired`](warrenguard_transport::FatalCause::UpdateRequired);
    /// with it, another exit may offer a key, so it reselects.
    #[error("no seal suite shared with the exit at the required floor (downgrade refused)")]
    PostQuantumUnavailable,
    /// The TLS handshake with the dialed node settled on a classical key
    /// exchange while this tunnel requires the post-quantum hybrid
    /// ([`MultihopClientTunnel::with_min_tls_kx`]). The client closed the
    /// connection before the setup exchange. The node was built before the
    /// hybrid, so only its owner can fix it, and it is never redialed with a
    /// classical group: fatal with
    /// [`FatalCause::ExitUpdateRequired`](warrenguard_transport::FatalCause::ExitUpdateRequired).
    #[error(
        "the dialed node negotiated a classical TLS key exchange and the post-quantum one is required"
    )]
    TlsKeyExchangeBelowFloor,
}

impl From<QuicDialError> for MultihopError {
    fn from(e: QuicDialError) -> Self {
        match e {
            QuicDialError::Tls(x) => MultihopError::Tls(x),
            QuicDialError::Bind(x) => MultihopError::Bind(x),
            QuicDialError::Connect(x) => MultihopError::Connect(x),
            QuicDialError::Quic(source) => MultihopError::Quic {
                context: "connect",
                source,
            },
            // Reachable only in cover-domain mode with the carrier armed
            // (`with_tcp_fallback`), where the entry dial uses
            // `dial_quic_webpki_with_fallback`; the RPK and un-armed webpki dials
            // never produce it. Carries the engine's typed carrier outcome.
            QuicDialError::Fallback(e) => MultihopError::TcpFallback(e),
        }
    }
}

impl MultihopError {
    /// Whether the client and the exit share no seal suite at the client's
    /// floor: this client refused to seal below it
    /// ([`Self::PostQuantumUnavailable`]), or the exit refused the suite the
    /// setup was sealed with (its `SetupRefused` code 4). Whether that ends
    /// in an update or another exit is [`Self::retryability`]'s call.
    #[must_use]
    pub fn is_below_seal_floor(&self) -> bool {
        match self {
            Self::PostQuantumUnavailable => true,
            Self::Setup(SetupError::SetupRefused(code)) => matches!(
                warrenguard_multihop::SetupRefusalCode::from_code(*code),
                warrenguard_multihop::SetupRefusalCode::SealSuiteBelowFloor
            ),
            _ => false,
        }
    }

    /// The engine's reconnect verdict for this dial/setup failure, mapped (never
    /// re-decided) from the engine's own classification.
    ///
    /// The setup-policy verdict is owned by the engine's `SetupError` (a policy
    /// rejection is fatal, exhaustion reselects). A dial that closed with the
    /// exit's maintenance-drain code reselects another exit (redialing this
    /// circuit re-hits the drain), matching the engine's
    /// `MultiHopError::dial_refusal` classification. Everything else is a
    /// transient dial failure worth retrying the same target.
    #[must_use]
    pub fn retryability(&self) -> warrenguard_transport::Retryability {
        use warrenguard_transport::Retryability;
        match self {
            MultihopError::Setup(e) => e.retryability(),
            // Other devices of the wallet hold every slot: the device limit,
            // which the caller reports rather than retries in silence.
            MultihopError::NoSessionToken(NoSessionTokenCause::AllInUse) => {
                Retryability::Fatal(warrenguard_transport::FatalCause::DeviceLimit)
            }
            MultihopError::ClockSkew => {
                Retryability::Fatal(warrenguard_transport::FatalCause::ClockSkew)
            }
            // The engine's own verdict on the same refusal, so this SDK and
            // the engine supervisor never disagree on it.
            MultihopError::PostQuantumUnavailable => {
                if cfg!(feature = "pq-hpke") {
                    Retryability::RetryReselect
                } else {
                    Retryability::Fatal(warrenguard_transport::FatalCause::UpdateRequired)
                }
            }
            // The engine's verdict too: a redial of the same node meets the
            // same group.
            MultihopError::TlsKeyExchangeBelowFloor => {
                Retryability::Fatal(warrenguard_transport::FatalCause::ExitUpdateRequired)
            }
            // Whatever its code: the node that closed during setup has read the
            // exit id, and on a two-hop circuit it is the entry relay, whose
            // word must not choose which exits the client avoids.
            MultihopError::SetupClosed(_) => Retryability::RetrySameTarget,
            MultihopError::Quic { source, .. } | MultihopError::ReadDatagram(source)
                if is_exit_drain_close(source) =>
            {
                Retryability::RetryReselect
            }
            _ => Retryability::RetrySameTarget,
        }
    }

    /// Whether a node of the circuit closed the dial with the exit's
    /// maintenance-drain code, at any step: during the setup round-trip (a
    /// drained exit's admission gate closes there), or later on the session.
    /// Distinct from [`Self::retryability`], which keeps a close during setup
    /// on the same target: the node that closed then may be the entry relay,
    /// whose word must not choose an exit. A caller that holds a signed exit
    /// list may still take it as a reason to read that list again, which
    /// decides on the exit's own signed status.
    #[must_use]
    pub fn is_drain_refusal(&self) -> bool {
        match self {
            MultihopError::SetupClosed(source)
            | MultihopError::Quic { source, .. }
            | MultihopError::ReadDatagram(source) => is_exit_drain_close(source),
            _ => false,
        }
    }

    /// True when the failure refused ONE datagram over a session that is still
    /// usable, so a datapath drops and counts the packet instead of tearing the
    /// epoch down.
    ///
    /// The uplink pump reads the current send budget and then sends; a DPLPMTUD
    /// shrink in between answers `TooLarge` for that packet alone, and the next
    /// packet fits. Every other refusal is settled for the whole session:
    /// `UnsupportedByPeer` and `Disabled` are decided at the handshake and
    /// refuse every datagram until it is rebuilt, so treating them as
    /// per-packet would drop the entire uplink in silence while the pump that
    /// carries the datapath's only liveness signal never returns.
    #[must_use]
    pub fn is_per_packet(&self) -> bool {
        match self {
            Self::SendDatagram(e) => matches!(e, quinn::SendDatagramError::TooLarge),
            _ => false,
        }
    }
}

/// Reads an opened setup reply the way `ClientSession::open_setup_reply` would:
/// `Ok` for an `IpAssign` (the engine already decoded the assignment as a side
/// effect), the matching [`SetupError`] for every refusal, and
/// [`SetupError::UnexpectedReply`] for a message a client never receives. A
/// refusal opens as cleanly as an assignment, which is why this is read at all.
fn setup_reply_refusal(opened: &[u8]) -> Result<(), SetupError> {
    match try_decode_control(opened) {
        Ok(Some(WarrenControlMessage::IpAssign { .. })) => Ok(()),
        Ok(Some(WarrenControlMessage::Rejected)) => Err(SetupError::Rejected),
        // Kept distinct from `Rejected`: a suspended account must surface a
        // suspension rather than a renew prompt. The product-defined reason
        // code rides through untouched; the client maps it to a message.
        Ok(Some(WarrenControlMessage::RejectedBanned { reason_code })) => {
            Err(SetupError::Banned(reason_code))
        }
        // Kept distinct too: the account's other devices hold every slot,
        // which a renew prompt would misname.
        Ok(Some(WarrenControlMessage::RejectedDeviceLimit)) => Err(SetupError::DeviceLimit),
        // The answer to a detailed token request: whether another session
        // holds the token's serial.
        Ok(Some(WarrenControlMessage::TokenRejected { reason_code })) => {
            Err(SetupError::TokenRejected(reason_code))
        }
        Ok(Some(WarrenControlMessage::IpExhausted)) => Err(SetupError::IpExhausted),
        // A dated setup the exit refused: its clock check, a replay, or busy.
        // The engine's retryability reads the code.
        Ok(Some(WarrenControlMessage::SetupRefused { reason_code })) => {
            Err(SetupError::SetupRefused(reason_code))
        }
        // Request-type frames (v6 or v7) are client-to-exit only; a client
        // receiving one back is an unexpected reply. This client never asks for
        // a route, so a route answer is unexpected too, and a lease refresh
        // belongs to the live session's datagrams, never to its setup.
        Ok(Some(
            WarrenControlMessage::IpRequest { .. }
            | WarrenControlMessage::IpRequestV7 { .. }
            | WarrenControlMessage::IpRequestV7Detailed { .. }
            | WarrenControlMessage::ExitDraining { .. }
            | WarrenControlMessage::IpRequestRoute { .. }
            | WarrenControlMessage::RouteRejected { .. }
            | WarrenControlMessage::RouteAnchorRequest { .. }
            | WarrenControlMessage::RouteAnchorAck { .. }
            | WarrenControlMessage::RouteEnded { .. }
            | WarrenControlMessage::LeaseRefresh { .. }
            | WarrenControlMessage::LeaseRefreshAck { .. }
            | WarrenControlMessage::IpRequestDated { .. }
            | WarrenControlMessage::IpRequestV7Dated { .. }
            | WarrenControlMessage::IpRequestRouteDated { .. }
            | WarrenControlMessage::SessionRekey { .. }
            | WarrenControlMessage::IpRequestRouteV2Dated { .. }
            | WarrenControlMessage::RouteAnchorRequestPart { .. },
        ))
        | Ok(None) => Err(SetupError::UnexpectedReply),
        Err(e) => Err(SetupError::Control(e)),
    }
}

#[cfg(test)]
mod setup_reply_tests {
    use super::*;
    use warren_wire::control::encode_control;

    #[test]
    fn a_clock_refusal_is_a_dated_setup_refusal_that_reselects() {
        let reply = encode_control(&WarrenControlMessage::SetupRefused { reason_code: 1 }).unwrap();

        let refusal = setup_reply_refusal(&reply).expect_err("a refusal is not an assignment");

        assert!(matches!(refusal, SetupError::SetupRefused(1)));
        assert_eq!(
            MultihopError::Setup(refusal).retryability(),
            crate::Retryability::RetryReselect
        );
    }

    #[test]
    fn a_dated_request_echoed_back_is_an_unexpected_reply() {
        let reply = encode_control(&WarrenControlMessage::IpRequestDated {
            prefer_ipv4: None,
            client_pubkey: None,
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
            client_unix_secs: 0,
        })
        .unwrap();

        assert!(matches!(
            setup_reply_refusal(&reply),
            Err(SetupError::UnexpectedReply)
        ));
    }

    #[test]
    fn a_device_limit_refusal_is_its_own_fatal_setup_error() {
        let reply = encode_control(&WarrenControlMessage::RejectedDeviceLimit).unwrap();

        let refusal = setup_reply_refusal(&reply).expect_err("a refusal is not an assignment");

        assert!(matches!(refusal, SetupError::DeviceLimit));
        assert_eq!(
            MultihopError::Setup(refusal).retryability(),
            crate::Retryability::Fatal(crate::FatalCause::DeviceLimit),
            "the SDK stops with the device limit, not an expired subscription"
        );
    }

    #[test]
    fn an_assignment_is_no_refusal_and_a_request_echoed_back_is_unexpected() {
        let assign = encode_control(&WarrenControlMessage::IpAssign {
            ipv4: [10, 66, 0, 2],
            prefix_len: 24,
            gateway_ipv4: [10, 66, 0, 1],
            ipv6: None,
            prefix_len_v6: 0,
            gateway_ipv6: None,
            daita_spec: None,
        })
        .unwrap();
        let echoed = encode_control(&WarrenControlMessage::IpRequest {
            prefer_ipv4: None,
            client_pubkey: None,
            wants_ipv6: false,
            pop_sig: None,
            wants_daita: false,
        })
        .unwrap();

        assert!(setup_reply_refusal(&assign).is_ok());
        assert!(matches!(
            setup_reply_refusal(&echoed),
            Err(SetupError::UnexpectedReply)
        ));
    }
}

#[cfg(test)]
mod per_packet_tests {
    use super::*;

    #[test]
    fn only_an_over_budget_datagram_is_per_packet() {
        // The uplink pump reads the send budget, then sends: a DPLPMTUD shrink
        // in between refuses THIS packet over a session that is still fine, so
        // the datapath drops it and keeps serving. Every other refusal is
        // settled for the whole session and must end the epoch, otherwise the
        // pump drops every packet forever and never reports.
        assert!(
            MultihopError::SendDatagram(quinn::SendDatagramError::TooLarge).is_per_packet(),
            "an over-budget datagram is one packet's problem"
        );
        assert!(
            !MultihopError::SendDatagram(quinn::SendDatagramError::UnsupportedByPeer)
                .is_per_packet(),
            "a peer that never negotiated datagrams refuses every one of them"
        );
        assert!(
            !MultihopError::SendDatagram(quinn::SendDatagramError::Disabled).is_per_packet(),
            "datagrams disabled locally is fixed for the session"
        );
        assert!(
            !MultihopError::SendDatagram(quinn::SendDatagramError::ConnectionLost(
                quinn::ConnectionError::LocallyClosed
            ))
            .is_per_packet(),
            "a lost connection is session-level"
        );
        assert!(
            !MultihopError::ReadDatagram(quinn::ConnectionError::LocallyClosed).is_per_packet(),
            "a read failure is the session's read side, never one packet"
        );
    }
}

/// Short, stable label for why a QUIC connection closed, for diagnostics.
///
/// A tunnel death reported as a bare "it reconnected" is unattributable, and the
/// remedies differ by an order of magnitude: an idle timeout is a path that went
/// silent, a peer close is a decision the other end made and can be read in its
/// logs. The labels carry no identity material (no address, no port, no peer
/// name), only the transport verdict, so they are safe on the no-log path.
#[must_use]
pub fn close_label(err: &quinn::ConnectionError) -> &'static str {
    if is_exit_drain_close(err) {
        return DRAIN_CLOSE_LABEL;
    }
    match err {
        quinn::ConnectionError::TimedOut => "timed_out",
        quinn::ConnectionError::ApplicationClosed(_) => "app_closed",
        quinn::ConnectionError::ConnectionClosed(_) => "transport_closed",
        quinn::ConnectionError::TransportError(_) => "transport_error",
        quinn::ConnectionError::Reset => "reset",
        quinn::ConnectionError::LocallyClosed => "locally_closed",
        quinn::ConnectionError::VersionMismatch => "version_mismatch",
        quinn::ConnectionError::CidsExhausted => "cids_exhausted",
    }
}

/// The [`close_label`] of the exit's maintenance-drain close: the exit is
/// draining and the session will not come back on it.
pub const DRAIN_CLOSE_LABEL: &str = "exit_draining";

/// Whether a QUIC connection error is the exit's maintenance-drain application
/// close (`WARREN_MH_DRAINING`): a reselect signal, not a transient loss. Reads
/// the engine's wire constant, so the SDK maps the engine's decision rather than
/// re-deciding the policy.
fn is_exit_drain_close(err: &quinn::ConnectionError) -> bool {
    matches!(
        err,
        quinn::ConnectionError::ApplicationClosed(ac)
            if u64::from(ac.error_code) == u64::from(warrenguard_multihop::WARREN_MH_DRAINING)
    )
}

/// Maps a delegated engine [`warrenguard_transport::multihop::MultiHopError`] to
/// this crate's [`MultihopError`]. Precise for the variants reachable from the
/// calls this wrapper actually makes
/// ([`MultiHopClient::from_established_connection`],
/// [`MultiHopClient::setup_over_stream`],
/// [`MultiHopClient::send`]/[`send_packet`](MultiHopClient::send_packet),
/// [`MultiHopClient::rekey`]); the dial-time-only variants
/// (`RelayPki`/`Tls`/`Bind`/`Connect`/`Handshake`) are never returned by those
/// calls (this SDK dials via its own [`dial_quic`] / [`dial_quic_webpki`], never
/// the engine's own `connect()`), and `Rejected` is never constructed on this
/// path either (a policy refusal rides the sealed `IpAssign`-reply control
/// message, decoded in [`MultihopClientTunnel::connect`], not this error type).
/// Those unreachable variants map generically; the engine enum is
/// `#[non_exhaustive]`, so unknown future variants take the same generic
/// arm instead of a compile error.
fn map_engine_err(e: EngineMultihopError) -> MultihopError {
    use EngineMultihopError as E;
    match e {
        E::Session(inner) => MultihopError::Setup(SetupError::Session(inner)),
        E::Encode(p) | E::Decode(p) => {
            MultihopError::Setup(SetupError::Session(warren_multihop::MultihopError::from(p)))
        }
        E::Send(inner) => MultihopError::SendDatagram(inner),
        E::SetupStream { context, detail } => MultihopError::SetupIo {
            context,
            source: detail.into(),
        },
        E::Recv(inner) => MultihopError::ReadDatagram(inner),
        E::SetupClosed(inner) => MultihopError::SetupClosed(inner),
        E::UnexpectedExitId => MultihopError::ExitIdentityMismatch,
        E::RelayIdentity(reason) => MultihopError::RelayIdentity(reason),
        E::RelayPki(_)
        | E::Tls(_)
        | E::Bind { .. }
        | E::Connect(_)
        | E::Handshake(_)
        | E::Rejected(_)
        | E::Replay { .. } => MultihopError::Setup(SetupError::UnexpectedReply),
        _ => MultihopError::Setup(SetupError::UnexpectedReply),
    }
}

/// The wall clock, in Unix seconds, a dated setup carries: the engine's
/// [`SetupClock`]. A caller that
/// corrects its signed API calls from the server's clock hands the same source
/// here (`ServerClock::now` in `warren-api`), so an exit sees the time the API
/// accepts.
pub use warrenguard_transport::supervisor::SetupClock;

/// The clock refusals the tunnels sharing it met, across their dials: one
/// exit refusing a dated setup for its time may be that exit's clock, a
/// second, different exit refusing it means the device's is wrong (the
/// engine's [`ClockSkewTally`](warrenguard_multihop::ClockSkewTally)). An
/// admitted setup clears it.
///
/// Every tunnel shares [`Self::process`] unless given its own, because a
/// supervisor builds a fresh tunnel for every redial and the refusals must
/// outlive each one. Holds exit identifiers only, never rendered.
#[derive(Clone, Default)]
pub struct ClockSkewWatch(Arc<std::sync::Mutex<warrenguard_multihop::ClockSkewTally>>);

impl ClockSkewWatch {
    /// A watch that has recorded no refusal.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The watch every tunnel of this process shares by default.
    #[must_use]
    pub fn process() -> Self {
        static PROCESS: std::sync::LazyLock<ClockSkewWatch> =
            std::sync::LazyLock::new(ClockSkewWatch::new);
        PROCESS.clone()
    }

    /// Records that `exit` refused a setup for its time, and returns the
    /// verdict: a reselect while one exit refused it, fatal once a second,
    /// different exit did.
    fn record(&self, exit: [u8; EXIT_ID_LEN]) -> warrenguard_transport::Retryability {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .record(ExitId::from_bytes(exit))
    }

    /// A setup was admitted: the clock was good enough for that exit.
    fn admitted(&self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admitted();
    }
}

/// Builder/dialer for a multihop client tunnel.
pub struct MultihopClientTunnel {
    /// Account signing key: signs the multi-hop setup proof of possession.
    /// Since protocol v5 it is NOT a TLS identity (the relay->exit dial is
    /// anonymous at the TLS layer); the client is authenticated to the exit
    /// solely by the PoP carried in the sealed wallet request (`IpRequestDated`,
    /// or `IpRequest` at an exit that predates it).
    signing_key: SigningKey,
    bind_local_ip: Option<SocketAddr>,
    auto_local_ip: bool,
    wants_ipv6: bool,
    transport_config: Option<std::sync::Arc<quinn::TransportConfig>>,
    idle_cover: bool,
    /// X.509 cover-domain SNI (ADR-0004). When set, the client dials
    /// `cover_domain` as the SNI and validates the relay's real X.509
    /// certificate via WebPKI (Mozilla roots) instead of pinning the relay's
    /// raw public key. The relay then proves its Warren identity in-band via a
    /// server-initiated bi stream after the setup frame is sent. `None` keeps
    /// the historical RPK path.
    cover_domain: Option<String>,
    /// Arms the TLS-over-TCP anti-censorship carrier for the entry dial (roster
    /// v10). Set by the SDK caller only when the dialed entry advertises the
    /// carrier; the race fires solely in cover-domain mode (the carrier needs the
    /// SNI, and prod carrier hops are all X.509 cover-posture) and only when the
    /// UDP handshake fails, so arming it whenever available is free on an
    /// uncensored path. Off by default. Set via [`Self::with_tcp_fallback`].
    tcp_fallback: bool,
    /// When `Some`, the QUIC carrier socket is marked or bound
    /// (`SO_MARK` / `IP_BOUND_IF` / `IP_UNICAST_IF`) before its first send. A
    /// privileged TUN datapath pins it to the physical link, so its
    /// split-default capture keeps it out of the tunnel and can drop the
    /// `<exit_ip>/32` host route (Port Fail / TunnelCrack ServerIP fix). A
    /// userland datapath binds it INTO a system tunnel the host routes
    /// through, together with [`Self::with_carrier_in_tunnel`]. `None`
    /// (default) follows the routing table, and is what mobile uses
    /// (`VpnService.protect`). Set via [`Self::with_socket_bypass`].
    socket_bypass: Option<SocketBypass>,
    /// Whether the carrier travels inside another tunnel. Set via
    /// [`Self::with_carrier_in_tunnel`].
    carrier_in_tunnel: bool,
    /// Test seam, see [`Self::with_rekey_policy_for_test`].
    #[cfg(test)]
    rekey_policy_for_test: Option<RekeyPolicy>,
    /// The dialed hop's address on the OTHER family, when the directory
    /// published one. A network that hands out no IPv4 can reach the hop only
    /// here, and the choice between the two is made by
    /// [`warrenguard_multihop::dial`], the single home both this transport and
    /// the engine's own client consult. `None` keeps the historical
    /// single-address dial. Set via [`Self::with_alt_endpoint`].
    alt_endpoint: Option<SocketAddr>,
    /// Advertises DAITA support in the sealed setup request (`wants_daita`):
    /// the exit then samples a machine and returns it in
    /// `IpAssign.daita_spec` (the negotiated model shared with the app). Off
    /// by default; when unset the exit MUST NOT grant a spec, keeping its
    /// downlink unpadded so the session is never misreported as defended.
    daita_support: bool,
    /// The dialed exit's signed ML-KEM-768 recipient key from the verified
    /// directory (the X-Wing hybrid-seal half), when the exit published one.
    /// Threaded to [`MultiHopClient::from_established_connection_pq`]; whether
    /// its absence refuses the dial or seals classically is `min_suite`'s
    /// call. Set via [`Self::with_exit_mlkem768`]. Kept on a build without
    /// the `pq-hpke` feature too, which seals to no key and refuses a
    /// post-quantum floor.
    #[cfg_attr(not(feature = "pq-hpke"), allow(dead_code))]
    exit_mlkem768: Option<Vec<u8>>,
    /// The weakest suite this tunnel seals a session with. Set via
    /// [`Self::with_min_suite`].
    min_suite: KemSuite,
    /// The weakest TLS key exchange a dialed node may settle on. Set via
    /// [`Self::with_min_tls_kx`].
    min_tls_kx: KxFloor,
    /// Floors raised by verified signed documents, read on every dial. Set
    /// via [`Self::with_signed_floors`].
    signed_floors: Option<SharedClientFloors>,
    /// Where the anonymous tokens this tunnel presents come from. `None`
    /// presents no token: the dial fails under the default admission and
    /// sends the wallet-signed request only under an opted-in
    /// [`SessionAdmission::TokensOrWallet`]. Set via
    /// [`Self::with_session_tokens`].
    session_tokens: Option<Arc<dyn SessionTokenSource>>,
    /// Whether the wallet-signed request may be sent at all. Set via
    /// [`Self::with_session_admission`].
    admission: SessionAdmission,
    /// The session this leg joins, presented verbatim instead of walking a
    /// stack. Set via [`Self::joining`].
    join: Option<Join>,
    /// The address an independent token dial names. Set via
    /// [`Self::resuming`].
    resume: Option<Ipv4Addr>,
    /// When a session admitted on a token sends its lease refresh requests.
    /// Set via [`Self::with_lease_refresh_schedule`].
    lease_schedule: LeaseRefreshSchedule,
    /// Exits that answered an `IpRequestV7Detailed` with the plain `Rejected`:
    /// they predate it, so this tunnel's later token setups there send
    /// `IpRequestV7`.
    exits_predating_token_detail: std::sync::Mutex<std::collections::HashSet<[u8; EXIT_ID_LEN]>>,
    /// Exits that answered a dated setup with the plain `Rejected`: they
    /// predate session binding, so this tunnel's later setups there send the
    /// legacy request.
    exits_predating_dated_setup: std::sync::Mutex<std::collections::HashSet<[u8; EXIT_ID_LEN]>>,
    /// Exits whose mark in `exits_predating_dated_setup` was cleared once
    /// because they refused the legacy request: never cleared twice, so an
    /// exit that really predates the dated request and refuses the account
    /// is not asked in a loop.
    exits_retried_dated_setup: std::sync::Mutex<std::collections::HashSet<[u8; EXIT_ID_LEN]>>,
    /// The clock a dated setup carries. `None` reads the device clock. Set
    /// via [`Self::with_setup_clock`].
    setup_clock: Option<SetupClock>,
    /// Where a clock refusal is counted. Set via
    /// [`Self::with_clock_skew_watch`].
    clock_skew: ClockSkewWatch,
    /// The identity each dialed node must prove in band. Set via
    /// [`Self::with_node_identities`]; empty asks no node for a proof.
    node_identities: NodeIdentityBook,
}

/// The identity key set each node a client may dial must prove with the
/// node proof `/v2`, by the key its TLS presents (the key a dial pins).
/// Clones share one book, so the client that verified a directory and
/// every tunnel it builds read the same entries. A node absent from the
/// book is dialed on its TLS key alone, as a node the directory names by
/// its Ed25519 key only, or a directory read under `/v2`, requires.
#[derive(Clone, Default)]
pub struct NodeIdentityBook(Arc<std::sync::RwLock<HashMap<tls::WarrenPubkey, NodeIdentity>>>);

impl NodeIdentityBook {
    /// Replace every entry with `entries`, the identities of the directory
    /// just verified.
    pub fn replace(&self, entries: impl IntoIterator<Item = (tls::WarrenPubkey, NodeIdentity)>) {
        let fresh = entries.into_iter().collect();
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = fresh;
    }

    /// The identity the node whose TLS presents `tls_key` must prove.
    #[must_use]
    pub fn identity_for(&self, tls_key: &tls::WarrenPubkey) -> Option<NodeIdentity> {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(tls_key)
            .cloned()
    }
}

impl std::fmt::Debug for NodeIdentityBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let nodes = self
            .0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        f.debug_struct("NodeIdentityBook")
            .field("nodes", &nodes)
            .finish()
    }
}

/// What a bonded leg repeats of the session it joins.
struct Join {
    admission: Admission,
    address: Ipv4Addr,
}

impl MultihopClientTunnel {
    /// Create a tunnel dialer bound to the given account key.
    #[must_use]
    pub fn new(signing_key: SigningKey) -> Self {
        Self {
            signing_key,
            bind_local_ip: None,
            auto_local_ip: false,
            wants_ipv6: false,
            transport_config: None,
            idle_cover: false,
            cover_domain: None,
            tcp_fallback: false,
            socket_bypass: None,
            carrier_in_tunnel: false,
            alt_endpoint: None,
            daita_support: false,
            exit_mlkem768: None,
            min_suite: KemSuite::DEFAULT_FLOOR,
            // Every group the client offers, until an environment's signed
            // floor asks for the hybrid once its whole fleet negotiates it.
            min_tls_kx: KxFloor::Classical,
            signed_floors: None,
            session_tokens: None,
            // Never the wallet by default: a request that names the wallet
            // tells the exit which account the session belongs to, so a
            // caller sends one only by opting in.
            admission: SessionAdmission::TokensOnly,
            join: None,
            resume: None,
            lease_schedule: LeaseRefreshSchedule::PRODUCTION,
            exits_predating_token_detail: std::sync::Mutex::default(),
            exits_predating_dated_setup: std::sync::Mutex::default(),
            exits_retried_dated_setup: std::sync::Mutex::default(),
            setup_clock: None,
            clock_skew: ClockSkewWatch::process(),
            node_identities: NodeIdentityBook::default(),
            #[cfg(test)]
            rekey_policy_for_test: None,
        }
    }

    /// Require each node this tunnel dials to prove the identity `book`
    /// holds for the key its TLS presents, with the node proof `/v2`, before
    /// the setup reply is read: a node that sends no proof, or a proof made
    /// on another connection or by another key set, fails the dial with
    /// [`MultihopError::RelayIdentity`].
    #[must_use]
    pub fn with_node_identities(mut self, book: NodeIdentityBook) -> Self {
        self.node_identities = book;
        self
    }

    /// Test seam: the sessions this tunnel opens rotate on `policy` instead
    /// of the engine's default.
    #[cfg(test)]
    #[must_use]
    fn with_rekey_policy_for_test(mut self, policy: RekeyPolicy) -> Self {
        self.rekey_policy_for_test = Some(policy);
        self
    }

    /// Dates every setup with `clock` instead of the device clock. An exit
    /// refuses a time too far from its own, so a caller that corrects its API
    /// calls from the server's clock passes the same corrected source.
    #[must_use]
    pub fn with_setup_clock(mut self, clock: SetupClock) -> Self {
        self.setup_clock = Some(clock);
        self
    }

    /// Counts this tunnel's clock refusals in `watch` instead of
    /// [`ClockSkewWatch::process`].
    #[must_use]
    pub fn with_clock_skew_watch(mut self, watch: ClockSkewWatch) -> Self {
        self.clock_skew = watch;
        self
    }

    /// Presents anonymous v7 tokens from `source` instead of the wallet: the
    /// exit admits the session without learning the account. The dial leads
    /// with the first token of the source's stack it can claim and, when the
    /// exit refuses it (its serial is leased to a session on another exit, or
    /// it does not verify), redials leading with the next one: one dial per
    /// token, at most [`MAX_SESSION_TOKENS`].
    /// With every token refused or none to claim,
    /// [`SessionAdmission::TokensOnly`] (the default) fails with
    /// [`MultihopError::NoSessionToken`], and
    /// [`SessionAdmission::TokensOrWallet`], when the caller opted into it,
    /// sends the wallet-signed request, where the engine's own supervisor
    /// stops on the refusal.
    ///
    /// An exit renews a serial leased on itself, so a second session leading
    /// with the same token on the SAME exit is admitted rather than refused;
    /// the placement hint every dial sends keeps it off the first one's inner
    /// address.
    #[must_use]
    pub fn with_session_tokens(mut self, source: Arc<dyn SessionTokenSource>) -> Self {
        self.session_tokens = Some(source);
        self
    }

    /// Admits the session under `admission` instead of the default
    /// [`SessionAdmission::TokensOnly`], under which no request naming the
    /// wallet is ever built.
    ///
    /// [`SessionAdmission::TokensOrWallet`] opts into the wallet-signed
    /// setup: when no token is admitted, the dial sends the exit a request
    /// signed by the wallet, carrying its public key, so that exit learns
    /// which account the session belongs to and can link it to the account's
    /// other sessions.
    #[must_use]
    pub fn with_session_admission(mut self, admission: SessionAdmission) -> Self {
        self.admission = admission;
        self
    }

    /// Sends the lease refresh requests of a session admitted on a token on
    /// `schedule` instead of [`LeaseRefreshSchedule::PRODUCTION`].
    ///
    /// Every session this tunnel admits on a token from its
    /// [`Self::with_session_tokens`] source announces to the exit that it
    /// refreshes its lease, and, when the exit reports the lease of a past
    /// epoch, moves it onto a token of the current one. A session admitted on
    /// the wallet holds no lease and never does.
    #[must_use]
    pub fn with_lease_refresh_schedule(mut self, schedule: LeaseRefreshSchedule) -> Self {
        self.lease_schedule = schedule;
        self
    }

    /// Makes this dial a bonded leg of `session`: it presents that session's
    /// token and shares its hold (or the wallet, when the session was admitted
    /// on the wallet), and names the session's address, so the exit resolves
    /// both to one serial and one tunnel address.
    #[must_use]
    pub fn joining(mut self, session: &MultihopSession) -> Self {
        self.join = Some(Join {
            admission: session.admission().clone(),
            address: session.assigned_ipv4(),
        });
        self
    }

    /// Names `address` in the setup of an independent token dial instead of
    /// asking for an address no live session of the serial holds: the address
    /// the client's previous session on this exit was placed on.
    ///
    /// An exit admits a setup on a live serial only when it names an address
    /// that serial's session holds, and places it there, with every forwarded
    /// port bound to that address: a client back on its predecessor's serial
    /// (a restart on a kept token rotation, a redial after a silence the exit
    /// has not timed out yet) gets its address and its public ports at once.
    /// A setup on another serial naming that address is placed afresh. The
    /// wallet-signed request never names it: that key is the same for every
    /// session of the account, two of which must never share an address.
    #[must_use]
    pub fn resuming(mut self, address: Ipv4Addr) -> Self {
        self.resume = Some(address);
        self
    }

    /// Advertises DAITA support so the exit samples and returns the machine
    /// spec (`IpAssign.daita_spec`): the negotiated enablement model. The
    /// caller reads the grant back via
    /// [`MultihopSession::assignment`]`().daita_spec` and drives it on the
    /// uplink; `None` in the reply means the exit declined and the defense is
    /// NOT running.
    #[must_use]
    pub fn with_daita(mut self, enable: bool) -> Self {
        self.daita_support = enable;
        self
    }

    /// Override the local bind address (defaults to the unspecified address with
    /// an OS-chosen port, matching the dialed address family).
    #[must_use]
    pub fn with_bind_local_ip(mut self, addr: SocketAddr) -> Self {
        self.bind_local_ip = Some(addr);
        self
    }

    /// The dialed hop's address on the other family (`VerifiedExit.endpoint_v6`),
    /// so a host with no route to the primary can still reach it. Ignored when
    /// the host can reach the primary, which keeps every dual-stack dial on its
    /// current path.
    #[must_use]
    pub fn with_alt_endpoint(mut self, addr: Option<SocketAddr>) -> Self {
        self.alt_endpoint = addr;
        self
    }

    /// Auto-detect the default-route source IP for the exit and bind to it
    /// (multi-NIC determinism). Ignored when [`with_bind_local_ip`](Self::with_bind_local_ip)
    /// is set; falls back to an unspecified bind if detection fails.
    #[must_use]
    pub fn with_auto_local_ip(mut self) -> Self {
        self.auto_local_ip = true;
        self
    }

    /// Request a dual-stack IPv6 assignment alongside the IPv4. The exit may
    /// still decline (the reply's `ipv6` is the capability echo).
    #[must_use]
    pub fn with_ipv6(mut self, enable: bool) -> Self {
        self.wants_ipv6 = enable;
        self
    }

    /// Overrides the QUIC transport config (advanced). The default is already the
    /// shared production engine client profile (anti-DPI obfuscation, spin-bit
    /// defense, fast dead-exit detection), so this is only for a caller that needs
    /// a bespoke `quinn::TransportConfig`. See ARCHITECTURE.md "QUIC handshake
    /// obfuscation".
    #[must_use]
    pub fn with_transport_config(mut self, cfg: std::sync::Arc<quinn::TransportConfig>) -> Self {
        self.transport_config = Some(cfg);
        self
    }

    /// Enables ADR-0006 idle cover traffic: the keep-alive PING is disabled and
    /// the caller drives [`warrenguard_pump::idle_cover::IdleCoverDriver`] over the returned
    /// session so jittered, size-varied dummies replace the fixed keep-alive
    /// beacon. No effect when an explicit
    /// [`with_transport_config`](Self::with_transport_config) override is set. Off
    /// by default. The caller MUST spawn the cover driver, or the session has no
    /// keep-alive.
    #[must_use]
    pub fn with_idle_cover(mut self, enable: bool) -> Self {
        self.idle_cover = enable;
        self
    }

    /// Opts into X.509 cover-domain mode (ADR-0004): dial `cover_domain` as the
    /// TLS SNI and validate the relay's real certificate via WebPKI (Mozilla roots)
    /// instead of pinning its raw public key. The relay then proves its Warren
    /// identity in-band (see the module docs). Pass `None` to revert to RPK mode.
    ///
    /// The `exit_pubkey` passed to [`Self::connect`] doubles as the expected
    /// relay Ed25519 key for the in-band proof, so both the WebPKI cert and the
    /// proof must pass before the session is accepted.
    #[must_use]
    pub fn with_cover_domain(mut self, cover_domain: Option<String>) -> Self {
        self.cover_domain = cover_domain;
        self
    }

    /// Arms the TLS-over-TCP anti-censorship carrier (roster v10) for the entry
    /// dial: when the UDP/QUIC handshake to the entry fails on a UDP-hostile
    /// network, retry the SAME QUIC datagrams inside one cover-domain TLS stream
    /// on the entry's `:443/tcp`. Effective ONLY in cover-domain mode (see
    /// [`Self::with_cover_domain`]); the SDK caller sets this only when the dialed
    /// entry advertises the carrier. The carrier is dormant unless UDP fails, so
    /// arming it whenever available costs nothing on an open path. Off by default.
    #[must_use]
    pub fn with_tcp_fallback(mut self, enabled: bool) -> Self {
        self.tcp_fallback = enabled;
        self
    }

    /// Carry the dialed exit's signed ML-KEM-768 recipient key (the X-Wing
    /// hybrid-seal half) from the verified directory, so the multihop setup
    /// seals with the post-quantum `/v2` seal. Pass the value the SDK surfaced
    /// in `VerifiedExit::exit_mlkem768_pubkey`: `Some` only when the exit's PQ
    /// operational signature bound the key, `None` otherwise. Without a key the
    /// dial is refused under the default [`KemSuite::DEFAULT_FLOOR`]
    /// ([`MultihopError::PostQuantumUnavailable`]) and seals with the classical
    /// `/v1` seal under a [`KemSuite::Dhkem`] one. A build without the
    /// `pq-hpke` feature keeps the key and seals to it never.
    #[must_use]
    pub fn with_exit_mlkem768(mut self, exit_mlkem768: Option<Vec<u8>>) -> Self {
        self.exit_mlkem768 = exit_mlkem768;
        self
    }

    /// Sets the weakest suite a session is sealed with (the seal floor).
    /// The default, [`KemSuite::DEFAULT_FLOOR`], refuses an exit that offers no
    /// post-quantum key rather than sealing classically, and refuses every
    /// exit on a build without the `pq-hpke` feature.
    /// [`KemSuite::Dhkem`] accepts the classical `/v1` seal when the exit
    /// offers nothing stronger, for an exit that publishes no ML-KEM key.
    #[must_use]
    pub fn with_min_suite(mut self, min_suite: KemSuite) -> Self {
        self.min_suite = min_suite;
        self
    }

    /// The seal floor set by [`Self::with_min_suite`].
    #[must_use]
    pub fn min_suite(&self) -> KemSuite {
        self.min_suite
    }

    /// Sets the weakest TLS key exchange the dialed node may settle on. The
    /// client lists the post-quantum hybrid first on every carrier, and an
    /// exit follows the client's order, so the client is the only place the
    /// hybrid can be required. Under [`KxFloor::Hybrid`] a connection that
    /// settled on a classical group is closed before the setup exchange and
    /// the dial fails with [`MultihopError::TlsKeyExchangeBelowFloor`]. The
    /// default, [`KxFloor::Classical`], admits every group.
    #[must_use]
    pub fn with_min_tls_kx(mut self, floor: KxFloor) -> Self {
        self.min_tls_kx = floor;
        self
    }

    /// The key-exchange floor set by [`Self::with_min_tls_kx`].
    #[must_use]
    pub fn min_tls_kx(&self) -> KxFloor {
        self.min_tls_kx
    }

    /// Reads `floors` on every dial: a dial seals and settles its key
    /// exchange at the higher of [`Self::with_min_suite`] and the shared seal
    /// floor, and of [`Self::with_min_tls_kx`] and the shared key-exchange
    /// floor, so a floor a verified directory raises after this tunnel was
    /// built reaches its next dial.
    #[must_use]
    pub fn with_signed_floors(mut self, floors: SharedClientFloors) -> Self {
        self.signed_floors = Some(floors);
        self
    }

    /// The seal floor and the key-exchange floor the next dial runs at.
    #[must_use]
    pub fn dial_floors(&self) -> (KemSuite, KxFloor) {
        let Some(signed) = &self.signed_floors else {
            return (self.min_suite, self.min_tls_kx);
        };
        let now = signed.current();
        (
            self.min_suite.max(now.seal()),
            self.min_tls_kx.max(now.tls_kx()),
        )
    }

    /// Mark or bind the QUIC carrier socket before its first send
    /// (`SO_MARK` on Linux, `IP_BOUND_IF` on macOS, `IP_UNICAST_IF` on Windows).
    ///
    /// The privileged TUN datapath sets this to keep the socket on the physical
    /// link, out of the full-tunnel capture it installs, so it can drop the
    /// `<exit_ip>/32` host route: with the escape keyed on the socket instead of
    /// the exit destination, application traffic to the exit IP is tunnelled
    /// like anything else and cannot leak (Port Fail / TunnelCrack ServerIP). A
    /// userland datapath sets it to the interface of a system tunnel it dials
    /// inside, with [`Self::with_carrier_in_tunnel`]. Leave unset to follow the
    /// routing table, and on mobile (`VpnService.protect`).
    #[must_use]
    pub fn with_socket_bypass(mut self, bypass: SocketBypass) -> Self {
        self.socket_bypass = Some(bypass);
        self
    }

    /// The socket bypass pinned by [`Self::with_socket_bypass`], if any.
    #[must_use]
    pub fn socket_bypass(&self) -> Option<SocketBypass> {
        self.socket_bypass
    }

    /// Whether [`Self::with_auto_local_ip`] asked for the routing table's
    /// source toward the exit.
    #[must_use]
    pub fn auto_local_ip(&self) -> bool {
        self.auto_local_ip
    }

    /// Tell the dial that its carrier travels inside another tunnel: a system
    /// VPN carries this host and the carrier socket goes through it, sent
    /// there by the routing table or bound there by
    /// [`Self::with_socket_bypass`].
    ///
    /// The interface of that tunnel refuses any datagram above its own MTU,
    /// so the dial starts its path MTU search at the QUIC floor, which every
    /// tunnel carries, and DPLPMTUD raises it to what the path measures.
    /// Measured 2026-12-05 on macOS beside the Warren app, whose interface
    /// has an MTU of 1280: a dial started at the default size never
    /// connected, the same dial started at the floor was up in 1 s. A config
    /// given to [`Self::with_transport_config`] is used as it is.
    ///
    /// The dial does not arm its TLS-over-TCP carrier either
    /// ([`Self::with_tcp_fallback`]): that carrier is for a network that
    /// blocks UDP, and the tunnel carries UDP whatever the network under it
    /// does. Its TCP socket takes no binding, so toward a node the tunnel's
    /// own firewall keeps for its daemon it would get no answer and hold the
    /// dial until the system gives up the connect. Off by default.
    #[must_use]
    pub fn with_carrier_in_tunnel(mut self, in_tunnel: bool) -> Self {
        self.carrier_in_tunnel = in_tunnel;
        self
    }

    /// Whether [`Self::with_carrier_in_tunnel`] was set.
    #[must_use]
    pub fn carrier_in_tunnel(&self) -> bool {
        self.carrier_in_tunnel
    }

    /// Whether this dial races its UDP handshake against the TLS-over-TCP
    /// carrier: armed by its caller, and never inside another tunnel
    /// ([`Self::with_carrier_in_tunnel`]).
    fn arms_tcp_carrier(&self) -> bool {
        self.tcp_fallback && !self.carrier_in_tunnel
    }

    /// The transport config this dial hands its carrier, `None` standing for
    /// the engine client profile every dial takes by default.
    fn transport_profile(&self) -> Option<std::sync::Arc<quinn::TransportConfig>> {
        // An explicit override wins. Else a carrier inside a tunnel starts at
        // the floor, and with idle cover on the keep-alive is off so the cover
        // driver replaces the beacon.
        self.transport_config.clone().or_else(|| {
            if self.carrier_in_tunnel {
                Some(crate::client::warren_transport_config_in_tunnel(
                    self.idle_cover,
                ))
            } else {
                self.idle_cover
                    .then(|| crate::client::warren_transport_config_with_idle_cover(true))
            }
        })
    }

    /// The account public key (TLS identity and PoP key).
    #[must_use]
    pub fn node_id(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Connect to a dialed peer and complete the multihop setup exchange.
    ///
    /// `exit_pubkey` is the Ed25519 identity of the dialed peer: in RPK mode it
    /// is pinned as the TLS raw public key; in X.509 cover-domain mode (see
    /// [`Self::with_cover_domain`]) it is the expected relay identity for the
    /// in-band relay-auth proof (ADR-0004). `exit_x25519` and `exit_id` come from
    /// the verified multihop directory: the HPKE recipient key and the cleartext
    /// routing tag.
    ///
    /// # Errors
    ///
    /// See [`MultihopError`]. In particular [`MultihopError::Setup`] wraps a
    /// policy rejection ([`SetupError::Rejected`], or
    /// [`SetupError::SetupRefused`] with code 0), a refusal of the dated setup
    /// that reselects ([`SetupError::SetupRefused`]: the clock, a replay, a
    /// busy exit) or pool exhaustion ([`SetupError::IpExhausted`]);
    /// [`MultihopError::ClockSkew`] means a second, different exit refused this
    /// device's time; [`MultihopError::PostQuantumUnavailable`] means the exit
    /// offers no suite at the seal floor ([`Self::with_min_suite`]) and nothing
    /// was sent; and [`MultihopError::RelayIdentity`] means the relay's
    /// in-band identity proof was absent, malformed, or signed by the wrong key
    /// (X.509 cover-domain mode only).
    ///
    /// An exit that predates the dated setup costs one extra handshake the
    /// first time this tunnel dials it.
    ///
    /// With session tokens ([`Self::with_session_tokens`]) the dial may take
    /// several handshakes, one per token the exit refuses;
    /// [`MultihopError::NoSessionToken`] then means no token was admitted
    /// under [`SessionAdmission::TokensOnly`].
    pub async fn connect(
        &self,
        exit_pubkey: [u8; 32],
        exit_x25519: [u8; 32],
        exit_id: [u8; EXIT_ID_LEN],
        exit_addr: SocketAddr,
    ) -> Result<MultihopSession, MultihopError> {
        self.check_seal_floor()?;
        let target = Target {
            exit_pubkey,
            exit_x25519,
            exit_id,
            exit_addr,
        };
        let session = self.connect_admitted(target).await?;
        Ok(self.refreshing_lease(session))
    }

    /// Refuses, before any packet is sent, a dial whose exit offers no suite
    /// this build can seal at or above the floor ([`exit_offers_seal_at`]),
    /// over the key the verified directory carried for this exit.
    fn check_seal_floor(&self) -> Result<(), MultihopError> {
        if exit_offers_seal_at(self.dial_floors().0, self.exit_mlkem768.as_deref()) {
            Ok(())
        } else {
            Err(MultihopError::PostQuantumUnavailable)
        }
    }

    /// The dial of [`Self::connect`]: a bonded leg repeats its session's
    /// admission, an independent session walks its token stack and falls
    /// back on the wallet where the policy allows it.
    async fn connect_admitted(&self, target: Target) -> Result<MultihopSession, MultihopError> {
        if let Some(join) = &self.join {
            let placement = Some(join.address);
            return match &join.admission.0 {
                Admitted::Token { token, hold } => Ok(self
                    .connect_once(&target, Some(token), placement, TokenRequestKind::Plain)
                    .await?
                    .admitted_on(Admission::on_token(**token, hold.clone()))),
                Admitted::Wallet => {
                    self.connect_on_wallet(&target, TokenWalk::default(), placement)
                        .await
                }
            };
        }
        // An independent session: never co-housed on an address another live
        // session of this serial or wallet holds on the exit, unless a token
        // dial resumes the address its own predecessor held.
        let placement = Some(Ipv4Addr::UNSPECIFIED);
        let token_placement = Some(self.resume.unwrap_or(Ipv4Addr::UNSPECIFIED));
        let stack = self
            .session_tokens
            .as_ref()
            .map(|source| source.stack())
            .unwrap_or_default();
        let mut walk = TokenWalk::default();
        for token in stack.iter().take(MAX_SESSION_TOKENS) {
            let Some(hold) = self
                .session_tokens
                .as_ref()
                .and_then(|source| source.claim(token))
            else {
                continue;
            };
            match self.connect_on_token(&target, token, token_placement).await {
                Ok(session) => return Ok(session.admitted_on(Admission::on_token(*token, hold))),
                // A refusal spends nothing: release the token and lead the
                // next dial with the next one.
                Err(e) if is_token_refusal(&e) => walk.refused(&e),
                Err(e) => return Err(e),
            }
        }
        self.connect_on_wallet(&target, walk, placement).await
    }

    /// Starts the lease refresh of `session` when it was admitted on a token
    /// this tunnel's source can follow with tokens of later epochs. A wallet
    /// session holds no lease; a session with no source to draw from never
    /// announces a refresh it could not make. Every bonded leg runs its own:
    /// the exit asks one connection of the session, and the leg asked answers.
    fn refreshing_lease(&self, mut session: MultihopSession) -> MultihopSession {
        if let (true, Some(tokens)) = (session.admission.is_anonymous(), &self.session_tokens) {
            session.lease = Some(LeaseRefresh::start(
                Arc::downgrade(&session.inner),
                Arc::clone(tokens),
                self.lease_schedule,
            ));
        }
        session
    }

    /// One token setup leading with `token`: the detailed request, which an
    /// exit answers with why it refuses the token, unless `target` already
    /// showed it predates that request. An exit that answers the detailed
    /// request with the plain `Rejected` refused it unread and spent nothing,
    /// so it is remembered and asked again with the same token, plainly.
    async fn connect_on_token(
        &self,
        target: &Target,
        token: &SessionToken,
        placement: Option<Ipv4Addr>,
    ) -> Result<MultihopSession, MultihopError> {
        if self.predates_token_detail(&target.exit_id) {
            return self
                .connect_once(target, Some(token), placement, TokenRequestKind::Plain)
                .await;
        }
        match self
            .connect_once(target, Some(token), placement, TokenRequestKind::Detailed)
            .await
        {
            Err(MultihopError::Setup(SetupError::Rejected)) => {
                self.exits_predating_token_detail
                    .lock()
                    .expect("predating-exit lock")
                    .insert(target.exit_id);
                self.connect_once(target, Some(token), placement, TokenRequestKind::Plain)
                    .await
            }
            other => other,
        }
    }

    fn predates_token_detail(&self, exit_id: &[u8; EXIT_ID_LEN]) -> bool {
        self.exits_predating_token_detail
            .lock()
            .expect("predating-exit lock")
            .contains(exit_id)
    }

    /// The wallet-signed dial, once the token `walk` admitted nothing, or
    /// refused outright under [`SessionAdmission::TokensOnly`].
    async fn connect_on_wallet(
        &self,
        target: &Target,
        walk: TokenWalk,
        placement: Option<Ipv4Addr>,
    ) -> Result<MultihopSession, MultihopError> {
        match self.admission {
            SessionAdmission::TokensOrWallet => Ok(self
                .connect_once(target, None, placement, TokenRequestKind::Plain)
                .await?
                .admitted_on(Admission::on_wallet())),
            // Tokens only, and any policy this build does not know: never
            // name the wallet.
            _ => Err(MultihopError::NoSessionToken(walk.cause())),
        }
    }

    /// One setup presenting `token` or, without one, the wallet, with
    /// `placement` as the session-placement hint: the dated request, or the
    /// legacy request of `kind` at an exit that showed it predates the dated
    /// one. A clock refusal is counted in this tunnel's [`ClockSkewWatch`].
    async fn connect_once(
        &self,
        target: &Target,
        token: Option<&SessionToken>,
        placement: Option<Ipv4Addr>,
        kind: TokenRequestKind,
    ) -> Result<MultihopSession, MultihopError> {
        let exit_id = target.exit_id;
        let mut marked_here = false;
        let result = loop {
            if !self.predates_dated_setup(&exit_id) {
                let dated = SetupRequest::Dated(self.setup_unix_secs());
                match self.dial_and_set_up(target, token, placement, dated).await {
                    // An exit that decodes the dated request never answers it
                    // with the plain `Rejected`: this one refused it unread.
                    Err(MultihopError::Setup(SetupError::Rejected)) => {
                        lock(&self.exits_predating_dated_setup).insert(exit_id);
                        marked_here = true;
                    }
                    other => break other,
                }
            }
            let legacy = self
                .dial_and_set_up(target, token, placement, SetupRequest::Legacy(kind))
                .await;
            // A mark from an earlier dial may predate an upgrade: an exit
            // that now requires bound sessions refuses the legacy request the
            // way its sender reads as the account's or the token's. Ask it
            // the dated request once more before believing that refusal.
            if !marked_here
                && refused_as_bound_only(&legacy, token.is_some())
                && lock(&self.exits_retried_dated_setup).insert(exit_id)
            {
                lock(&self.exits_predating_dated_setup).remove(&exit_id);
                continue;
            }
            break legacy;
        };
        self.judge_clock(exit_id, result)
    }

    fn predates_dated_setup(&self, exit_id: &[u8; EXIT_ID_LEN]) -> bool {
        lock(&self.exits_predating_dated_setup).contains(exit_id)
    }

    /// The time a dated setup carries now.
    fn setup_unix_secs(&self) -> u64 {
        self.setup_clock
            .as_ref()
            .map_or_else(warrenguard_config::unix_now, |clock| clock())
    }

    /// Applies the clock rule to the outcome of a setup at `exit_id`: an
    /// admitted setup clears the earlier refusals, and a clock refusal turns
    /// into [`MultihopError::ClockSkew`] once a second, different exit made
    /// one. Every other outcome keeps the engine's verdict.
    fn judge_clock(
        &self,
        exit_id: [u8; EXIT_ID_LEN],
        result: Result<MultihopSession, MultihopError>,
    ) -> Result<MultihopSession, MultihopError> {
        match &result {
            Ok(_) => self.clock_skew.admitted(),
            Err(MultihopError::Setup(SetupError::SetupRefused(code)))
                if warrenguard_multihop::SetupRefusalCode::from_code(*code)
                    == warrenguard_multihop::SetupRefusalCode::ClockSkew
                    && self.clock_skew.record(exit_id).is_fatal() =>
            {
                return Err(MultihopError::ClockSkew);
            }
            Err(_) => {}
        }
        result
    }

    /// One dial and one setup exchange sending `request`, presenting `token`
    /// or, without one, the wallet.
    async fn dial_and_set_up(
        &self,
        target: &Target,
        token: Option<&SessionToken>,
        placement: Option<Ipv4Addr>,
        request: SetupRequest,
    ) -> Result<MultihopSession, MultihopError> {
        let Target {
            exit_pubkey,
            exit_x25519,
            exit_id,
            exit_addr,
        } = *target;
        let transport_config = self.transport_profile();

        // In X.509 cover-domain mode, dial the cover domain as the SNI and
        // validate the relay's real X.509 chain via WebPKI (Mozilla roots),
        // exactly like a browser. In RPK mode (no cover domain), pin the relay's
        // Ed25519 pubkey in the SNI and use the raw-public-key verifier. The
        // relay's Warren identity is verified in-band after the setup frame is
        // sent (cover-domain mode, inside `setup_over_stream` below) or at the
        // TLS layer (RPK mode).
        // Which family this host can actually reach. Decided before anything
        // is built, by the shared engine helper, so this transport and the
        // engine's own client can never answer it differently; the probe is
        // ours because it has to carry this datapath's socket bypass.
        let exit_addr = warrenguard_multihop::dial::select_from(
            &warrenguard_multihop::dial::candidates_of(exit_addr, self.alt_endpoint),
            self.bind_local_ip
                .unwrap_or_else(|| crate::client::unspecified_like(exit_addr)),
            |candidate| crate::client::reachability(candidate, self.socket_bypass),
        )
        .ok_or(MultihopError::NoRouteToHop)?;
        let bind = effective_bind(
            self.bind_local_ip,
            self.auto_local_ip,
            exit_addr,
            self.socket_bypass,
        );
        let (endpoint, conn, carrier) = if let Some(ref domain) = self.cover_domain {
            if self.arms_tcp_carrier() {
                // Carrier armed (roster v10): race the UDP/QUIC handshake against
                // the cover-domain TLS-over-TCP carrier on the entry's :443/tcp, so
                // a UDP-blocked network still connects. Both legs use the WebPKI
                // cover posture; the relay identity is proven in-band below exactly
                // as the plain webpki dial. The policy gate folds the armed signal
                // (opt-in + advertised, decided by the caller) with the cover domain
                // we are already inside; a disabled policy would make the fallback
                // dial the plain `dial_quic_webpki` verbatim.
                let policy = crate::tcp_fallback::resolve_fallback_policy(
                    self.tcp_fallback,
                    self.tcp_fallback,
                    Some(domain),
                );
                let cover = policy
                    .tcp_fallback_enabled
                    .then(|| -> Result<_, MultihopError> {
                        Ok(crate::tcp_fallback::CoverTls {
                            addr: SocketAddr::new(
                                exit_addr.ip(),
                                crate::tcp_fallback::COVER_TCP_PORT,
                            ),
                            domain,
                            client_config: crate::client::cover_tls_client_config()
                                .map_err(MultihopError::Tls)?,
                        })
                    })
                    .transpose()?;
                // A process that has watched UDP sessions establish and die
                // right after the handshake tries the carrier before racing it:
                // the race alone never reaches the carrier when the handshake
                // itself passes (the 2026-09-07 Kaliningrad pattern).
                match warrenguard_transport::udp_hostility::preference() {
                    warrenguard_tcp_fallback::DialPreference::CarrierFirst => {
                        crate::tcp_fallback::dial_quic_webpki_carrier_first(
                            domain,
                            exit_addr,
                            bind,
                            transport_config,
                            self.socket_bypass,
                            &policy,
                            cover,
                        )
                        .await?
                    }
                    warrenguard_tcp_fallback::DialPreference::Race => {
                        crate::tcp_fallback::dial_quic_webpki_with_fallback(
                            domain,
                            exit_addr,
                            bind,
                            transport_config,
                            self.socket_bypass,
                            &policy,
                            cover,
                        )
                        .await?
                    }
                }
            } else {
                let (endpoint, conn) = dial_quic_webpki(
                    domain,
                    exit_addr,
                    bind,
                    transport_config,
                    self.socket_bypass,
                )
                .await?;
                (endpoint, conn, Carrier::Udp)
            }
        } else {
            let (endpoint, conn) = dial_quic(
                exit_pubkey,
                exit_addr,
                bind,
                transport_config,
                self.socket_bypass,
            )
            .await?;
            (endpoint, conn, Carrier::Udp)
        };

        // One check after every carrier: the group the handshake settled on
        // meets the floor, or the connection is closed before the setup frame
        // carries anything.
        let (min_suite, min_tls_kx) = self.dial_floors();
        warrenguard_tls::enforce_kx_floor(&conn, min_tls_kx)
            .map_err(|warrenguard_tls::KxBelowFloor| MultihopError::TlsKeyExchangeBelowFloor)?;

        // X.509 cover-domain mode (ADR-0004): `exit_pubkey` doubles as the
        // expected relay identity for the in-band proof; the engine verifies it
        // internally (inside `setup_over_stream`, right after the setup frame is
        // written and before the reply is read). RPK mode (no cover domain)
        // pins the identity at the TLS layer already and needs no in-band proof.
        let relay_auth_pubkey = self
            .cover_domain
            .is_some()
            .then(|| tls::WarrenPubkey::from_bytes(exit_pubkey));

        // The engine seals with X-Wing when the exit's signed ML-KEM key
        // decodes, and with the classical `/v1` session only when the exit
        // publishes no key and the floor is `Dhkem`.
        #[cfg(feature = "pq-hpke")]
        let inner = MultiHopClient::from_established_connection_pq(
            endpoint.clone(),
            conn.clone(),
            ExitId::from_bytes(exit_id),
            &exit_x25519,
            self.exit_mlkem768.as_deref(),
            min_suite,
            relay_auth_pubkey,
        )
        .map_err(map_engine_err)?;
        // A build without the seal reaches only the classical session, which
        // `check_seal_floor` already held to the floor.
        #[cfg(not(feature = "pq-hpke"))]
        let _ = min_suite;
        #[cfg(not(feature = "pq-hpke"))]
        let inner = MultiHopClient::from_established_connection(
            endpoint.clone(),
            conn.clone(),
            ExitId::from_bytes(exit_id),
            &exit_x25519,
            relay_auth_pubkey,
        )
        .map_err(map_engine_err)?;
        // A node the verified directory names with a composite identity
        // proves it in band on this very connection, after the setup frame
        // and before the reply is read; the TLS key alone carries no trust
        // for it.
        let inner = match self
            .node_identities
            .identity_for(&tls::WarrenPubkey::from_bytes(exit_pubkey))
        {
            Some(identity) => inner.with_node_identity(identity),
            None => inner,
        };
        // The session keeps the engine's default rekey policy, the one the
        // production apps run: it rotates on its own, invisibly to the
        // traffic, with no caller action.
        #[cfg(test)]
        let inner = {
            let mut inner = inner;
            if let Some(policy) = self.rekey_policy_for_test {
                inner.set_rekey_policy(policy);
            }
            inner
        };

        // The negotiated DAITA model: `wants_daita` only advertises support;
        // the exit samples the machine and returns it in the assignment. A
        // caller that advertises MUST drive the granted spec on its uplink,
        // otherwise the session would be misreported as defended, the exact
        // lie the /v3 capability echo exists to prevent.
        // A token request never carries the wallet key, whatever the engine
        // would do with it.
        let presented = token.map(std::slice::from_ref);
        let identity = presented.is_none().then_some(&self.signing_key);
        let opened = match request {
            SetupRequest::Dated(client_unix_secs) => {
                inner
                    .setup_over_stream_dated(
                        identity,
                        self.wants_ipv6,
                        self.daita_support,
                        presented,
                        placement,
                        client_unix_secs,
                    )
                    .await
            }
            SetupRequest::Legacy(kind) => {
                inner
                    .setup_over_stream_with_token_request(
                        identity,
                        self.wants_ipv6,
                        self.daita_support,
                        presented,
                        placement,
                        kind,
                    )
                    .await
            }
        }
        .map_err(map_engine_err)?;

        // `setup_over_stream` succeeds once the reply authenticates, regardless
        // of which control message it carries (a `Rejected` / `IpExhausted`
        // policy refusal opens just as cleanly as an `IpAssign`), so interpret
        // `opened` exactly like `ClientSession::open_setup_reply` would. The
        // engine already decoded a successful `IpAssign` as a side effect
        // (`MultiHopClient::assignment`); read it back rather than
        // reconstructing it here (`IpAssignment` is `#[non_exhaustive]` outside
        // its defining crate, so this wrapper cannot build one itself).
        setup_reply_refusal(&opened).map_err(MultihopError::Setup)?;
        let assignment = inner.assignment().ok_or(MultihopError::MissingAssignment)?;

        let inner = Arc::new(inner);
        let session = MultihopSession {
            metrics: Arc::new(MultihopMetrics::tracking(&inner)),
            inner,
            conn,
            endpoint,
            carrier,
            assignment,
            drain_tx: tokio::sync::watch::channel(None).0,
            admission: Admission::on_wallet(),
            lease: None,
        };
        session.send_first_frame();
        Ok(session)
    }
}

/// Whether this build can seal at or above `floor` to an exit whose verified
/// directory entry carries `exit_mlkem768` (the post-quantum seal key, present
/// only under the operational signature that covers it). The offer is the
/// engine's single reading of that key ([`warren_multihop::exit_seal_offer`]):
/// a key that is present and does not decode offers nothing, so every floor
/// refuses it. Selection leaves out the exits this refuses, and a dial refuses
/// them before any packet is sent.
#[must_use]
pub fn exit_offers_seal_at(floor: KemSuite, exit_mlkem768: Option<&[u8]>) -> bool {
    let sealable = warren_multihop::exit_seal_offer(exit_mlkem768)
        .into_iter()
        .filter(|suite| cfg!(feature = "pq-hpke") || *suite == KemSuite::Dhkem);
    KemSuite::strongest_offered_at_or_above(floor, sealable).is_some()
}

/// Live data-plane counters for a multihop session, cheaply shareable (`Arc`):
/// a clone can be held past the session (e.g. by a proxy handle) to read totals.
#[derive(Debug)]
pub struct MultihopMetrics {
    bytes_sent: AtomicU64,
    bytes_recv: AtomicU64,
    packets_sent: AtomicU64,
    packets_recv: AtomicU64,
    cover_packets_sent: AtomicU64,
    /// The epoch and rotation count last read from `engine`, which is where
    /// they move: the session rotates inside the engine, on its own.
    epoch: AtomicU32,
    rekeys: AtomicU64,
    engine: std::sync::Weak<MultiHopClient>,
    connected_since: Instant,
    anonymous: std::sync::atomic::AtomicBool,
}

impl Default for MultihopMetrics {
    /// Zeroed counters at epoch 0, for a caller that needs a metrics handle
    /// without a session (a fake datapath in a test).
    fn default() -> Self {
        Self::new(0)
    }
}

impl MultihopMetrics {
    fn new(epoch: u32) -> Self {
        Self {
            bytes_sent: AtomicU64::new(0),
            bytes_recv: AtomicU64::new(0),
            packets_sent: AtomicU64::new(0),
            packets_recv: AtomicU64::new(0),
            cover_packets_sent: AtomicU64::new(0),
            epoch: AtomicU32::new(epoch),
            rekeys: AtomicU64::new(0),
            engine: std::sync::Weak::new(),
            connected_since: Instant::now(),
            anonymous: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Reads the epoch and the rotation count from the engine while it lives.
    fn refresh_rotations(&self) {
        if let Some(engine) = self.engine.upgrade() {
            self.epoch.store(engine.current_epoch(), Ordering::Relaxed);
            self.rekeys
                .store(engine.metrics().rekey_count, Ordering::Relaxed);
        }
    }

    /// Counters that read the epoch and the rotation count of `engine` for as
    /// long as it lives, and keep the values it had when its session ended.
    fn tracking(engine: &Arc<MultiHopClient>) -> Self {
        Self {
            engine: Arc::downgrade(engine),
            ..Self::new(engine.current_epoch())
        }
    }

    /// A point-in-time snapshot of the counters.
    ///
    /// Read from a detached handle, so it carries no [`PathQuality`]: only a live
    /// session can answer for the path it runs on. Use
    /// [`MultihopSession::metrics_snapshot`] for the complete view.
    #[must_use]
    pub fn snapshot(&self) -> MultihopMetricsSnapshot {
        self.refresh_rotations();
        MultihopMetricsSnapshot {
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_recv: self.bytes_recv.load(Ordering::Relaxed),
            packets_sent: self.packets_sent.load(Ordering::Relaxed),
            packets_recv: self.packets_recv.load(Ordering::Relaxed),
            cover_packets_sent: self.cover_packets_sent.load(Ordering::Relaxed),
            epoch: self.epoch.load(Ordering::Relaxed),
            rekeys: self.rekeys.load(Ordering::Relaxed),
            uptime_secs: self.connected_since.elapsed().as_secs(),
            path: None,
            anonymous: self.anonymous.load(Ordering::Relaxed),
        }
    }
}

/// Which outer carrier the QUIC session actually runs on.
///
/// The engine races native QUIC over UDP against the anti-censorship
/// TLS-over-TCP carrier, and a UDP-blocked or reduced-MTU path silently ends up
/// on the slower one. The two differ enough in throughput, latency and MTU that
/// a report which does not name the carrier cannot be interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    /// Native QUIC over UDP.
    Udp,
    /// The TLS-over-TCP carrier on the entry's `:443/tcp` (roster v10).
    TlsTcp,
}

impl Carrier {
    /// A stable lowercase tag for logs and the FFI boundary.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::TlsTcp => "tls-tcp",
        }
    }
}

/// Live quality of the QUIC path under a session, read at snapshot time.
///
/// Every one of these is a variable a datapath incident turns on, and none of
/// them was reachable from outside the transport before: a client could report
/// that traffic stalled, never which path shape stalled. `black_holes` in
/// particular is quinn's own count of detected black holes, the exact phenomenon
/// the reduced-MTU and nested-VPN incidents are about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathQuality {
    /// Which outer carrier the session runs on.
    pub carrier: Carrier,
    /// Smoothed round-trip time to the first hop, milliseconds.
    pub rtt_ms: u32,
    /// Largest UDP payload the path currently supports (the PMTU quinn settled
    /// on, which the black-hole window is defined in terms of).
    pub path_mtu: u16,
    /// Largest inner IP packet this session can carry, after frame overhead.
    pub max_inner_payload: u32,
    /// Black holes quinn detected on this path since connect.
    pub black_holes: u64,
    /// QUIC packets that actually went out on this path.
    ///
    /// The session's `packets_sent` counts what the application offered the
    /// datagram queue, retransmissions of the inner TCP included; on a
    /// saturated uplink most of that never reaches the wire. The offered count
    /// alone cannot separate a lossy path from a queue that is dropping, and
    /// the 2026-09-13 exit-versus-client comparison was inconclusive for
    /// exactly that reason.
    pub sent_packets: u64,
    /// Packets lost on this path.
    pub lost_packets: u64,
    /// Congestion events on this path.
    pub congestion_events: u64,
    /// Outgoing datagrams the send queue discarded because they sat past the
    /// AQM's latency target.
    pub dg_dropped_aqm: u64,
    /// Outgoing datagrams the send queue evicted because it was full.
    pub dg_dropped_overflow: u64,
    /// PLPMTUD probes sent, and how many were lost: a rising loss count is an
    /// MTU ceiling being discovered the hard way.
    pub plpmtud_probes_sent: u64,
    /// See [`Self::plpmtud_probes_sent`].
    pub plpmtud_probes_lost: u64,
}

impl Default for PathQuality {
    /// A quiet native-QUIC path with nothing measured yet.
    ///
    /// The type is `#[non_exhaustive]` so it can gain fields without breaking
    /// consumers, which also means no consumer can build one by literal. This is
    /// how a caller (a test shaping a report, an FFI binding) gets a value to
    /// fill in.
    fn default() -> Self {
        Self {
            carrier: Carrier::Udp,
            rtt_ms: 0,
            path_mtu: 0,
            max_inner_payload: 0,
            black_holes: 0,
            sent_packets: 0,
            lost_packets: 0,
            congestion_events: 0,
            dg_dropped_aqm: 0,
            dg_dropped_overflow: 0,
            plpmtud_probes_sent: 0,
            plpmtud_probes_lost: 0,
        }
    }
}

/// A serializable point-in-time view of a session's counters. Scalars plus one
/// optional flat record ([`PathQuality`]), so it maps cleanly across the FFI
/// boundary to the sibling-language SDKs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MultihopMetricsSnapshot {
    /// Total inner IP bytes sealed and sent.
    pub bytes_sent: u64,
    /// Total inner IP bytes received and opened.
    pub bytes_recv: u64,
    /// Total IP packets sent.
    pub packets_sent: u64,
    /// Total IP packets received.
    pub packets_recv: u64,
    /// Total DAITA cover-traffic (dummy) frames sent (not app data).
    pub cover_packets_sent: u64,
    /// Current HPKE epoch: `0` at setup, `+1` at each key rotation.
    pub epoch: u32,
    /// Key rotations this session completed (automatic and explicit).
    pub rekeys: u64,
    /// Seconds since the session was established.
    pub uptime_secs: u64,
    /// Live path quality, present only when the snapshot was taken from the live
    /// session rather than a detached counters handle.
    pub path: Option<PathQuality>,
    /// Whether the exit admitted the session on an anonymous token, so it
    /// never learned the wallet.
    pub anonymous: bool,
}

/// When a session rotates its key: after this many frames it sealed under
/// one key, or this much time on it, whichever comes first. Every session
/// this SDK opens runs the engine's default ([`RekeyPolicy::default`]), the
/// one the production apps run; [`MultihopSession::rekey_policy`] reads it
/// back.
pub use warrenguard_transport::multihop::RekeyPolicy;

/// Maintenance-drain advisory the exit emitted mid-session (ADR 36).
///
/// The exit publishes a sealed `ExitDraining` control frame on the live
/// downlink when an operator drains it for maintenance.
/// [`MultihopSession::recv_packet`] decodes it and republishes it on the
/// session's drain watch so an upper layer (the SDK supervisor / FFI host)
/// can migrate off the draining exit before its hard-close deadline.
/// `Copy + Eq` so a `watch` can dedupe identical re-emits. The type is the
/// engine's (single advisory home, next to the drain-reaction policy).
pub use warrenguard_transport::drain_policy::ExitDrainAdvisory as DrainAdvisory;

/// Extract a drain advisory from a decoded control plaintext, or `None`
/// if it is not an `ExitDraining` frame (DAITA dummy, other control
/// variant, or a malformed frame).
fn drain_advisory_from_plaintext(plaintext: &[u8]) -> Option<DrainAdvisory> {
    match try_decode_control(plaintext) {
        Ok(Some(msg)) => DrainAdvisory::from_control(&msg),
        _ => None,
    }
}

/// An established multihop session: IP packets travel as per-packet sealed
/// `WarrenMultihopFrame`s over QUIC datagrams.
///
/// The session can rotate its HPKE epoch in place ([`rekey`](Self::rekey)) while
/// the datapath keeps sealing under `&self`. All of the wire protocol (HPKE
/// seal/open, rekey/epoch, anti-replay) is delegated to the shared engine
/// [`MultiHopClient`]; this type keeps only the SDK-specific per-session byte
/// metrics, the drain-advisory watch, the lease refresh of a session admitted
/// on a token, and the drop-and-retry resilience contract of
/// [`Self::recv_packet`].
pub struct MultihopSession {
    /// Shared with the lease refresh task, which holds it weakly.
    inner: Arc<MultiHopClient>,
    // A cheap clone of the engine's connection (quinn::Connection is an Arc-backed
    // handle), for `Self::connection`'s `&self -> &Connection` borrow contract:
    // the engine only exposes to-be-cloned or higher-level accessors.
    conn: quinn::Connection,
    /// The endpoint `conn` was dialed on, this session's alone: its idle
    /// point is the moment the session's close has left.
    endpoint: quinn::Endpoint,
    /// Which leg of the UDP/TCP dial race produced `conn`. Fixed for the session:
    /// a carrier change means a fresh dial, so it is recorded once here rather
    /// than re-derived (quinn cannot tell the two apart, the carrier presents a
    /// synthetic UDP socket).
    carrier: Carrier,
    assignment: IpAssignment,
    metrics: Arc<MultihopMetrics>,
    /// ADR 36: republishes a mid-session `ExitDraining` advisory to the upper
    /// layer. Holds `None` until the exit signals a drain.
    drain_tx: tokio::sync::watch::Sender<Option<DrainAdvisory>>,
    /// What the exit admitted this session on; a token stays held until the
    /// session drops.
    admission: Admission,
    /// The lease refresh of a session admitted on a token, ended with the
    /// session.
    lease: Option<LeaseRefresh>,
}

/// The dialed exit, as [`MultihopClientTunnel::connect`] received it.
#[derive(Clone, Copy)]
struct Target {
    exit_pubkey: [u8; 32],
    exit_x25519: [u8; 32],
    exit_id: [u8; EXIT_ID_LEN],
    exit_addr: SocketAddr,
}

/// Which setup request one dial sends.
#[derive(Clone, Copy)]
enum SetupRequest {
    /// The dated request, carrying this time (Unix seconds): the exit binds
    /// the connection to the keys it announces.
    Dated(u64),
    /// The legacy request of this kind, for an exit that predates the dated
    /// one.
    Legacy(TokenRequestKind),
}

/// Whether a legacy setup was refused the way an exit that requires bound
/// sessions refuses every legacy request: the plain `Rejected` to a wallet
/// request, or the unexplained `TokenRejected` to a detailed token request. A
/// plain `Rejected` to a token request is excluded: an exit that predates the
/// detailed refusal answers that way about one token, and the walk reads it.
fn refused_as_bound_only(result: &Result<MultihopSession, MultihopError>, token: bool) -> bool {
    match result {
        Err(MultihopError::Setup(SetupError::Rejected)) => !token,
        Err(MultihopError::Setup(SetupError::TokenRejected(code))) => {
            warren_wire::TokenRejectCode::from_code(*code)
                == warren_wire::TokenRejectCode::Unspecified
        }
        _ => false,
    }
}

/// A lock on one of the tunnel's per-exit memories; a poisoned one still
/// holds a usable set.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl MultihopSession {
    /// The exit's IP assignment for this session.
    #[must_use]
    pub fn assignment(&self) -> &IpAssignment {
        &self.assignment
    }

    /// What the exit admitted this session on: an anonymous token, or the
    /// wallet. Pass it to [`MultihopClientTunnel::joining`] to bond another
    /// leg onto the same session.
    #[must_use]
    pub fn admission(&self) -> &Admission {
        &self.admission
    }

    fn admitted_on(mut self, admission: Admission) -> Self {
        self.metrics
            .anonymous
            .store(admission.is_anonymous(), Ordering::Relaxed);
        self.admission = admission;
        self
    }

    /// The assigned tunnel IPv4.
    #[must_use]
    pub fn assigned_ipv4(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.assignment.ipv4)
    }

    /// The assigned tunnel IPv6, if the exit granted dual-stack.
    #[must_use]
    pub fn assigned_ipv6(&self) -> Option<Ipv6Addr> {
        self.assignment.ipv6.map(Ipv6Addr::from)
    }

    /// The stable identifier of the exit this session reached.
    ///
    /// A datapath that keeps state across reconnects (a NAT table, a set of
    /// local clients) keys it on this: it survives an exit's key rotation,
    /// unlike the Ed25519 pubkey, so "the same exit came back" stays
    /// recognizable. Identity material, so it is never rendered in a trace.
    #[must_use]
    pub fn exit_id(&self) -> [u8; EXIT_ID_LEN] {
        *self.inner.exit_id().as_bytes()
    }

    /// The largest datagram payload the current path can carry, if known.
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.inner.max_datagram_size()
    }

    /// The largest inner IP packet that fits in one sealed datagram: the path
    /// datagram size minus the worst-case frame overhead. Falls back to the
    /// 1280-byte base MTU before the first PMTU probe.
    #[must_use]
    pub fn max_inner_payload(&self) -> usize {
        self.inner.max_inner_payload()
    }

    /// The underlying quinn connection, for read-only inspection (stats, RTT,
    /// path MTU) and the datagram pump's lifecycle wiring.
    ///
    /// INVARIANT: callers MUST NOT send raw datagrams on this connection. Every
    /// uplink datagram has to be a sealed [`WarrenMultihopFrame`](warren_wire::multihop::WarrenMultihopFrame) produced by
    /// [`Self::send_packet`] / [`Self::send_cover_traffic`]; a raw send would put
    /// cleartext on the wire and break the HPKE confidentiality the exit relies
    /// on. Use the sealing methods for all writes.
    #[must_use]
    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    /// QUIC path round-trip time to the first hop of this multihop
    /// connection, smoothed post-handshake. Feeds the client-side RTT
    /// proximity cache (doc 52 §6.2 client): for a single-region path it is
    /// a good proximity signal for reaching this exit.
    #[must_use]
    pub fn path_rtt(&self) -> std::time::Duration {
        self.conn.stats().path.rtt
    }

    /// ACK frames received on this connection so far.
    ///
    /// The one counter that separates a dead peer from a quiet one: only the
    /// peer can acknowledge what it received from us, so a rising count proves
    /// the path is carrying traffic in both directions. Received bytes cannot
    /// do that job once the peer sends unsolicited traffic of its own (DAITA
    /// cover, idle padding), and an idle client still ACKs its keep-alives.
    #[must_use]
    pub fn acks_received(&self) -> u64 {
        self.conn.stats().frame_rx.acks
    }

    /// Seal one IP packet and send it as a QUIC datagram.
    ///
    /// # Errors
    ///
    /// [`MultihopError::Setup`] if sealing fails, [`MultihopError::Frame`] if
    /// the frame fails to encode, [`MultihopError::SendDatagram`] if quinn
    /// refuses the datagram.
    pub fn send_packet(&self, ip_packet: &[u8]) -> Result<(), MultihopError> {
        self.inner.send_packet(ip_packet).map_err(map_engine_err)?;
        self.metrics.packets_sent.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .bytes_sent
            .fetch_add(ip_packet.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    /// Rotate the key now, ahead of [`Self::rekey_policy`]. The session rotates
    /// on its own; this is for a caller with a reason of its own.
    ///
    /// A fresh KEM (new `encapsulated_key`) and epoch `+1`, announced to the
    /// exit under the current epoch; the forward sequence keeps running, and
    /// data stays on the current epoch until the exit acknowledges the new
    /// one. While the previous rotation is not over (unacknowledged, or its
    /// epoch still inside the overlap that lets in-flight replies open) this
    /// changes nothing and returns the current epoch.
    ///
    /// # Errors
    ///
    /// [`MultihopError::Setup`] if the fresh `setup_sender` fails.
    pub fn rekey(&self) -> Result<u32, MultihopError> {
        self.inner.rekey().map_err(map_engine_err)
    }

    /// End the previous epoch's overlap now instead of at the engine's 5 s:
    /// old-epoch replies no longer open, and the next rotation may start.
    /// A no-op until the exit acknowledged the current epoch. Idempotent.
    pub fn prune_old_epoch(&self) {
        self.inner.prune_old_epoch();
    }

    /// The current HPKE epoch: `0` at setup, `+1` at each rotation.
    #[must_use]
    pub fn current_epoch(&self) -> u32 {
        self.inner.current_epoch()
    }

    /// Time since the current epoch was installed (setup or last rotation).
    #[must_use]
    pub fn since_last_rekey(&self) -> Duration {
        self.inner.since_last_rekey()
    }

    /// The policy this session rotates its key on.
    #[must_use]
    pub fn rekey_policy(&self) -> RekeyPolicy {
        self.inner.rekey_policy()
    }

    /// Sends a DAITA cover-traffic (dummy) frame: a sealed frame whose plaintext
    /// begins with the dummy tag (`0xFF`) followed by `padding_len` zero bytes,
    /// which the exit drops on receipt (it is not an IP packet). Client-unilateral
    /// traffic shaping to blur real-traffic timing/volume; carries no app data and
    /// is not counted in the app-data metrics. This is the cover-traffic building
    /// block; a full DAITA defense schedule that decides WHEN to emit dummies is
    /// driven above this seam (and validated against a real exit before relied on).
    ///
    /// # Errors
    ///
    /// Same as [`send_packet`](Self::send_packet) (seal, encode, or datagram send).
    pub fn send_cover_traffic(&self, padding_len: usize) -> Result<(), MultihopError> {
        self.inner
            .send_cover_traffic(padding_len)
            .map_err(map_engine_err)?;
        self.metrics
            .cover_packets_sent
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// A cheap, cloneable handle to this session's live counters. Hold it past the
    /// session (e.g. a proxy handle) to read totals without the session itself.
    #[must_use]
    pub fn metrics(&self) -> Arc<MultihopMetrics> {
        Arc::clone(&self.metrics)
    }

    /// A point-in-time snapshot of this session's counters, complete with the
    /// live [`PathQuality`] only a session can answer for.
    #[must_use]
    pub fn metrics_snapshot(&self) -> MultihopMetricsSnapshot {
        let mut snapshot = self.metrics.snapshot();
        snapshot.path = Some(self.path_quality());
        snapshot
    }

    /// The live quality of the QUIC path under this session.
    #[must_use]
    pub fn path_quality(&self) -> PathQuality {
        let stats = self.conn.stats();
        let path = stats.path;
        PathQuality {
            carrier: self.carrier,
            rtt_ms: u32::try_from(path.rtt.as_millis()).unwrap_or(u32::MAX),
            path_mtu: path.current_mtu,
            max_inner_payload: u32::try_from(self.max_inner_payload()).unwrap_or(u32::MAX),
            black_holes: path.black_holes_detected,
            sent_packets: path.sent_packets,
            lost_packets: path.lost_packets,
            congestion_events: path.congestion_events,
            dg_dropped_aqm: stats.datagram_tx.dropped_aqm,
            dg_dropped_overflow: stats.datagram_tx.dropped_overflow,
            plpmtud_probes_sent: path.sent_plpmtud_probes,
            plpmtud_probes_lost: path.lost_plpmtud_probes,
        }
    }

    /// Which outer carrier this session runs on.
    #[must_use]
    pub fn carrier(&self) -> Carrier {
        self.carrier
    }

    /// The local address this session's QUIC endpoint is bound to.
    ///
    /// The migration watchdog mixes its port into the session identity it
    /// samples: an `Arc` address alone can be reused by the very next session,
    /// the wildcard bind's ephemeral port cannot.
    ///
    /// # Errors
    ///
    /// The `getsockname` error from the underlying socket.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// `true` when this session rides the TLS-over-TCP fallback carrier, whose
    /// synthetic socket cannot be swapped: it can never migrate, so its only
    /// recovery from a network change is a full redial.
    #[must_use]
    pub fn is_over_carrier(&self) -> bool {
        self.inner.is_over_carrier()
    }

    /// Rebinds this session's QUIC endpoint onto a fresh wildcard socket built
    /// the way the dial builds its own, applying `policy` before quinn can send
    /// anything on it. The relay revalidates the new 4-tuple in about one RTT
    /// and the connection survives, with the connection-ID rotation quinn does
    /// on a local-address change.
    ///
    /// # Errors
    ///
    /// [`RebindError::OverCarrier`] when the session rides the TLS-over-TCP
    /// carrier, or [`RebindError::Io`] when the bind, the escape policy or the
    /// endpoint rebind failed. On any error the session keeps its socket.
    pub fn rebind_wildcard(&self, policy: RebindPolicy) -> Result<(), RebindError> {
        self.inner.rebind_wildcard(policy)
    }

    /// Closes the relay connection with the forced-reconnect application code,
    /// so the datapath above redials from a fresh socket. Used by the migration
    /// watchdog when a network change left the QUIC path dead and the rebind
    /// did not recover it; the close reads as a transient loss, never as a
    /// policy rejection.
    pub fn force_close_for_reconnect(&self) {
        self.inner.force_close_for_reconnect();
    }

    /// Ends the session at the exit now: closes the connection and waits, at
    /// most `budget`, until its close has left. Returns whether it left in
    /// time. An exit learns that a client vanished without a close only at
    /// the idle timeout, and frees what the session held (its inner address,
    /// its forwarded ports) only after the orphan reaper's grace on top.
    pub async fn close_gracefully(&self, budget: std::time::Duration) -> bool {
        self.conn.close(
            quinn::VarInt::from_u32(CLIENT_CLOSED_CODE),
            b"client-closed",
        );
        tokio::time::timeout(budget, self.endpoint.wait_idle())
            .await
            .is_ok()
    }

    /// Sends one path-MTU-sized DAITA padding datagram: the migration
    /// watchdog's in-tunnel liveness probe (any answer bumps the session's
    /// received-datagram counter).
    ///
    /// # Errors
    ///
    /// Same as [`send_packet`](Self::send_packet).
    pub async fn send_daita_padding(&self) -> Result<usize, MultihopError> {
        let sent = self
            .inner
            .send_daita_padding()
            .await
            .map_err(map_engine_err)?;
        self.metrics
            .cover_packets_sent
            .fetch_add(1, Ordering::Relaxed);
        Ok(sent)
    }

    /// Await the next inbound IP packet, opening sealed datagrams and skipping
    /// DAITA dummies, control messages, and frames that fail the exit-id pin,
    /// the anti-replay window, or the AEAD open.
    ///
    /// # Errors
    ///
    /// [`MultihopError::ReadDatagram`] if the connection closed.
    pub async fn recv_packet(&self) -> Result<Vec<u8>, MultihopError> {
        loop {
            let plaintext = match self.inner.recv().await {
                Ok(p) => p,
                // `MultiHopClient::recv`'s documented error set is exactly
                // { Recv, Decode, UnexpectedExitId, Replay, Session }: `Recv`
                // means the QUIC connection itself closed (fatal, matching this
                // method's `ReadDatagram` contract below); the other four are
                // per-frame decode/replay/exit-id/AEAD failures. This session has
                // always dropped and retried those rather than surfaced them (a
                // single malformed, hostile, or replayed datagram must never kill
                // the whole recv path - a hostile relay could otherwise DoS the
                // downlink with one poisoned frame). Contrast
                // `warrenguard_pump`'s own consumer, which intentionally treats
                // the same per-frame errors as fatal at the connection level:
                // this SDK's drop-and-retry contract is a deliberate, tested
                // SDK-side choice, preserved here rather than adopting the
                // engine's own (differently reliable) pump-loop policy.
                Err(EngineMultihopError::Recv(e)) => return Err(MultihopError::ReadDatagram(e)),
                Err(_) => continue,
            };
            match plaintext.first() {
                // DAITA padding: not an IP packet, discarded.
                Some(&DAITA_DUMMY_FIRST_BYTE) => continue,
                // A control message on the data plane (the setup control
                // exchange is already complete).
                Some(&CONTROL_FIRST_BYTE) => {
                    // The exit's answer to this session's lease refresh.
                    if let Some(lease) = &self.lease
                        && let Ok(Some(WarrenControlMessage::LeaseRefreshAck { status })) =
                            try_decode_control(&plaintext)
                    {
                        lease.ack(status);
                        continue;
                    }
                    // The ADR 36 maintenance-drain advisory: surface it on
                    // the drain watch so the upper layer can migrate off the
                    // draining exit before its hard-close deadline.
                    if let Some(adv) = drain_advisory_from_plaintext(&plaintext) {
                        // Dedupe: the exit re-emits the same advisory every few
                        // seconds until the deadline. Publish only on a real
                        // change so a `changed()`-based consumer is not woken by
                        // every identical re-emit (`DrainAdvisory: Eq`).
                        self.drain_tx.send_if_modified(|cur| {
                            if *cur == Some(adv) {
                                false
                            } else {
                                *cur = Some(adv);
                                true
                            }
                        });
                    }
                    continue;
                }
                Some(_) => {
                    self.metrics.packets_recv.fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .bytes_recv
                        .fetch_add(plaintext.len() as u64, Ordering::Relaxed);
                    return Ok(plaintext);
                }
                None => continue,
            }
        }
    }

    /// Subscribe to mid-session maintenance-drain advisories (ADR 36).
    ///
    /// The receiver holds `None` until the exit signals it is draining, then
    /// yields `Some(DrainAdvisory)`. An upper layer (the SDK supervisor / FFI
    /// host) reacts by migrating off the draining exit before its hard-close
    /// deadline (make-before-break).
    #[must_use]
    pub fn watch_drain(&self) -> tokio::sync::watch::Receiver<Option<DrainAdvisory>> {
        self.drain_tx.subscribe()
    }

    /// Close the connection cleanly.
    pub fn disconnect(&self) {
        self.inner.close(0, b"client disconnect");
    }
}

impl MultihopSession {
    /// Puts one cover datagram on the connection the moment its setup
    /// completes.
    ///
    /// An exit that refreshes a `/v2` session only from the connection's own
    /// traffic forgets a session that stays silent for five seconds after its
    /// setup, and drops every later frame of it until the client's next rekey.
    /// Such exits are deployed, and a session can sit idle right after its
    /// setup (a bonded member no packet has been striped onto yet, a proxy no
    /// application uses yet), so the session speaks first. The datagram is
    /// idle cover, dropped by the exit before its TUN and sized from the same
    /// distribution as every other cover datagram, from a seed of its own:
    /// the idle-cover driver seeds from
    /// [`CoverSink::cover_seed`](warrenguard_pump::idle_cover::CoverSink::cover_seed),
    /// and sharing it would open that driver with a datagram of the same size.
    /// A send that fails means the connection is already dying, which the
    /// caller learns on its first use.
    fn send_first_frame(&self) {
        use rand_core::RngCore;

        let budget = self.max_inner_payload();
        let now = Instant::now();
        let seed = rand_core::UnwrapErr(rand_core::OsRng).next_u64();
        let size =
            warrenguard_pump::idle_cover::IdleCover::new(seed, now, Some(budget)).fire_size(now);
        let _ = self.send_cover_traffic(size.saturating_sub(1).min(budget.saturating_sub(1)));
    }
}

impl warrenguard_pump::idle_cover::CoverSink for MultihopSession {
    fn send_cover(&self, padding_len: usize) -> bool {
        self.send_cover_traffic(padding_len).is_ok()
    }
    fn max_inner_payload(&self) -> usize {
        self.max_inner_payload()
    }
    fn cover_seed(&self) -> u64 {
        self.conn.stable_id() as u64
    }
}

/// The application code of a session its client ended on purpose: the
/// generic "no error" code, which an exit reads as an ordinary close.
const CLIENT_CLOSED_CODE: u32 = 0;

impl Drop for MultihopSession {
    fn drop(&mut self) {
        // A detached metrics handle outlives the engine: leave it the
        // session's final epoch and rotation count.
        self.metrics.refresh_rotations();
    }
}

#[cfg(test)]
impl MultihopSession {
    /// Builds a session over an already-dialed raw connection, skipping the
    /// setup/IpAssign exchange. Used to drive the multihop echo exit (which does
    /// not run the setup stream) through the live rekey datapath in tests.
    fn from_raw_for_test(
        endpoint: quinn::Endpoint,
        conn: quinn::Connection,
        exit_id: [u8; EXIT_ID_LEN],
        exit_x25519: [u8; 32],
    ) -> Self {
        let inner = MultiHopClient::from_established_connection(
            endpoint.clone(),
            conn.clone(),
            ExitId::from_bytes(exit_id),
            &exit_x25519,
            None,
        )
        .expect("from_established_connection");
        let inner = Arc::new(inner);
        Self {
            metrics: Arc::new(MultihopMetrics::tracking(&inner)),
            inner,
            conn,
            endpoint,
            // The test constructor dials plain UDP QUIC, never the carrier.
            carrier: Carrier::Udp,
            assignment: IpAssignment::placeholder_for_test(),
            drain_tx: tokio::sync::watch::channel(None).0,
            admission: Admission::on_wallet(),
            lease: None,
        }
    }
}

/// Wire-compatibility validation against the genuine `warren-core` exit.
///
/// These tests spawn the real `warren-exit` binary in multihop echo mode (the
/// reference implementation, not the in-repo fake) and drive its HPKE datagram
/// plane with this SDK's [`ClientSession`](warren_multihop::ClientSession). They
/// are the authoritative wire-compat oracle: if the per-packet key derivation,
/// the AAD layout, the encapsulated-key serialization, the postcard frame shape,
/// or the rekey contract drift from the reference, the round-trip stops opening.
///
/// They are gated on the `WARREN_EXIT_BIN` env var (absolute path to a built
/// `warren-exit`); without it each test returns immediately so `cargo test`
/// stays green on machines that do not have the reference checkout. Build the
/// binary with `cargo build -p warren-exit` in the `warren-core` checkout and
/// point `WARREN_EXIT_BIN` at `target/debug/warren-exit`.
#[cfg(test)]
mod real_exit_tests {
    use super::*;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    use warren_multihop::{ClientSession, ExitId, parse_exit_x25519_pubkey};
    use warren_wire::multihop::WarrenMultihopFrame;

    /// Frozen BIP39 test vector. The exit derives BOTH its Ed25519 QUIC RPK
    /// (via the identity HKDF) and its long-lived X25519 multihop key from this
    /// mnemonic; we re-derive the RPK locally to pin the TLS peer.
    const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    /// Matches the `--multihop-exit-id` hex we pass the exit.
    const TEST_EXIT_ID: [u8; EXIT_ID_LEN] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    const TEST_EXIT_ID_HEX: &str = "00112233445566778899aabbccddeeff";
    /// Deterministic client identity (the value is irrelevant in permissive mode).
    const CLIENT_SEED: [u8; 32] = [0x77; 32];

    /// Kills the spawned exit on drop so a panicking test never leaks the process.
    struct ExitGuard(Child);
    impl Drop for ExitGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A bound-then-released loopback UDP port. Small TOCTOU window before the
    /// exit rebinds it; acceptable for a serial, opt-in integration test.
    fn free_udp_port() -> u16 {
        std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .expect("bind ephemeral udp")
            .local_addr()
            .expect("local_addr")
            .port()
    }

    /// Spawns the real exit in multihop echo mode. Returns `None` when
    /// `WARREN_EXIT_BIN` is unset (the test then no-ops to keep CI green).
    /// On success: the running exit, its address, its X25519 multihop pubkey,
    /// and its Ed25519 RPK (re-derived here from the same mnemonic).
    fn spawn_real_exit() -> Option<(ExitGuard, SocketAddr, [u8; 32], [u8; 32])> {
        let bin = std::env::var("WARREN_EXIT_BIN").ok()?;

        let dir = tempfile::tempdir().expect("tempdir");
        let mnemonic_file = dir.path().join("mnemonic.txt");
        std::fs::write(&mnemonic_file, format!("{TEST_MNEMONIC}\n")).expect("write mnemonic");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&mnemonic_file, std::fs::Permissions::from_mode(0o600))
                .expect("chmod mnemonic");
        }
        let pubkey_out = dir.path().join("multihop_pub.hex");
        let port = free_udp_port();

        let child = Command::new(&bin)
            .arg("--multihop")
            .arg("--allow-anonymous-clients")
            .arg("--bind-addr")
            .arg(format!("127.0.0.1:{port}"))
            .arg("--mnemonic-file")
            .arg(&mnemonic_file)
            .arg("--multihop-exit-id")
            .arg(TEST_EXIT_ID_HEX)
            .arg("--multihop-pubkey-out")
            .arg(&pubkey_out)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn warren-exit (is WARREN_EXIT_BIN a valid path?)");
        let guard = ExitGuard(child);

        // The exit writes its X25519 pubkey just before binding the endpoint, so
        // poll for it as a readiness signal (then still retry the QUIC dial).
        let mut exit_x25519 = [0u8; 32];
        let mut ready = false;
        for _ in 0..100 {
            if let Ok(s) = std::fs::read_to_string(&pubkey_out) {
                let s = s.trim();
                if s.len() == 64 && hex::decode_to_slice(s, &mut exit_x25519).is_ok() {
                    ready = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(ready, "exit did not publish its X25519 multihop pubkey");

        // Re-derive the exit's Ed25519 RPK from the same mnemonic (identical
        // frozen identity derivation): pinning it proves both ends agree.
        let exit_rpk = warren_identity::WarrenIdentity::from_mnemonic(TEST_MNEMONIC)
            .expect("derive exit identity")
            .public_key();

        Some((
            guard,
            (Ipv4Addr::LOCALHOST, port).into(),
            exit_x25519,
            exit_rpk,
        ))
    }

    /// Dials the exit's raw multihop QUIC plane, retrying until it is listening.
    async fn dial_with_retry(
        exit_rpk: [u8; 32],
        addr: SocketAddr,
    ) -> (quinn::Endpoint, quinn::Connection) {
        for attempt in 0..50u32 {
            match crate::client::dial_quic(
                exit_rpk,
                addr,
                effective_bind(None, false, addr, None),
                None,
                None,
            )
            .await
            {
                Ok(pair) => return pair,
                Err(_) if attempt < 49 => tokio::time::sleep(Duration::from_millis(100)).await,
                Err(e) => panic!("dial_quic never succeeded: {e:?}"),
            }
        }
        unreachable!()
    }

    /// One sealed forward datagram, echoed back and opened. Asserts the exit
    /// returned our exact plaintext through the reverse HPKE direction.
    async fn echo_roundtrip(
        conn: &quinn::Connection,
        session: &ClientSession,
        epoch: u32,
        seq: u64,
        payload: &[u8],
    ) {
        let frame = session.seal(payload, epoch, seq).expect("seal");
        conn.send_datagram(frame.encode().expect("encode").into())
            .expect("send_datagram");
        let resp = tokio::time::timeout(Duration::from_secs(5), conn.read_datagram())
            .await
            .expect("echo within 5s")
            .expect("read_datagram");
        let resp_frame = WarrenMultihopFrame::decode(&resp).expect("decode echo");
        let opened = session.open_response(&resp_frame).expect("open echo");
        assert_eq!(
            opened, payload,
            "echo must match the sealed payload byte-for-byte"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rekey_round_trips_across_epochs_against_the_real_exit() {
        let Some((_exit, addr, exit_x25519, exit_rpk)) = spawn_real_exit() else {
            eprintln!("skipping: WARREN_EXIT_BIN not set");
            return;
        };

        let _client_key = SigningKey::from_bytes(&CLIENT_SEED);
        let (endpoint, conn) = dial_with_retry(exit_rpk, addr).await;

        let mut rng = rand_core::UnwrapErr(rand_core::OsRng);
        let exit_key = parse_exit_x25519_pubkey(&exit_x25519).expect("parse exit x25519");
        let mut session = ClientSession::new(&exit_key, ExitId::from_bytes(TEST_EXIT_ID), &mut rng)
            .expect("HPKE setup_sender");

        // Epoch 0: a handful of frames open cleanly (baseline datapath).
        for seq in 0..8u64 {
            let payload: Vec<u8> = (0..200).map(|i| (i as u64 ^ seq) as u8).collect();
            echo_roundtrip(&conn, &session, 0, seq, &payload).await;
        }

        // Rekey: a fresh encapsulated_key makes the exit's session cache MISS and
        // run a brand new `setup_receiver`. The new-epoch datapath must round-trip.
        // The engine rekey returns the new encapsulated key and bumps the epoch
        // internally; read the epoch back for the round-trip assertions.
        session.rekey(&exit_key, &mut rng).expect("rekey");
        let new_epoch = session.epoch();
        assert_eq!(new_epoch, 1);
        for seq in 0..8u64 {
            let payload: Vec<u8> = (0..200).map(|i| (i as u64 ^ seq ^ 0xA5) as u8).collect();
            echo_roundtrip(&conn, &session, new_epoch, seq, &payload).await;
        }

        // The overlap window keeps the OLD epoch openable for in-flight REVERSE
        // frames the exit already sealed under it. The engine `ClientSession` is
        // a pure crypto primitive: `seal` binds the payload to whatever (epoch,
        // seq) the caller passes, and the transport's `seal_and_send` only ever
        // passes the current epoch (read under the session lock), so a forward
        // seal at a retired epoch cannot occur in real operation. Closing the
        // overlap is client-side bookkeeping: it drops the old context used to
        // open reverse stragglers.
        session.prune_pending_old_epoch();

        // The current epoch is unaffected by the prune.
        echo_roundtrip(&conn, &session, new_epoch, 8, b"current epoch still works").await;

        conn.close(0u32.into(), b"done");
        drop(endpoint);
    }

    /// Sends an IP-looking packet through the live session and asserts the exit
    /// echoes it back through `recv_packet` (so the whole driver, not just the
    /// raw `ClientSession`, survives the round-trip).
    async fn session_echo(sess: &MultihopSession, payload: &[u8]) {
        sess.send_packet(payload).expect("send_packet");
        let got = tokio::time::timeout(Duration::from_secs(5), sess.recv_packet())
            .await
            .expect("echo within 5s")
            .expect("recv_packet");
        assert_eq!(
            got, payload,
            "echo must match the sent packet byte-for-byte"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn live_session_rekeys_in_place_against_the_real_exit() {
        let Some((_exit, addr, exit_x25519, exit_rpk)) = spawn_real_exit() else {
            eprintln!("skipping: WARREN_EXIT_BIN not set");
            return;
        };

        let _client_key = SigningKey::from_bytes(&CLIENT_SEED);
        let (endpoint, conn) = dial_with_retry(exit_rpk, addr).await;
        let session = MultihopSession::from_raw_for_test(endpoint, conn, TEST_EXIT_ID, exit_x25519);

        // An IPv4-looking packet (first nibble 4) so recv_packet returns it
        // instead of dropping it as DAITA padding or a control message.
        let make_pkt = |tag: u8| -> Vec<u8> {
            let mut p = vec![0x45u8];
            p.extend((0..160u16).map(|i| (i as u8) ^ tag));
            p
        };

        assert_eq!(session.current_epoch(), 0);
        for tag in 0..6u8 {
            session_echo(&session, &make_pkt(tag)).await;
        }

        // Rotate the live session in place under &self: fresh KEM, epoch+1, the
        // forward sequence keeps running. The datapath must keep working without
        // tearing down the connection.
        let new_epoch = session.rekey().expect("rekey");
        assert_eq!(new_epoch, 1);
        assert_eq!(session.current_epoch(), 1);
        assert_eq!(
            session.metrics_snapshot().epoch,
            1,
            "metrics reflect the rotated epoch"
        );

        for tag in 6..12u8 {
            session_echo(&session, &make_pkt(tag)).await;
        }

        // Inside the previous epoch's overlap a second rotation waits.
        assert_eq!(session.rekey().expect("rekey during the overlap"), 1);
        // Pruning the overlap is safe, leaves the current epoch usable, and
        // lets the next rotation start (the epoch counter keeps climbing).
        session.prune_old_epoch();
        session_echo(&session, &make_pkt(0xD4)).await;
        assert_eq!(session.rekey().expect("rekey 2"), 2);
        session_echo(&session, &make_pkt(0xC3)).await;

        session.disconnect();
    }

    /// Connects to an ALREADY-RUNNING full exit (TUN termination + allocator),
    /// addressed by `WARREN_EXIT_ADDR` (e.g. `127.0.0.1:4434`), with its X25519
    /// multihop pubkey at `WARREN_EXIT_PUBKEY_FILE`. Unlike the echo harness, this
    /// exit performs the real setup handshake and assigns a tunnel IP, so it
    /// validates `connect()` end-to-end and the sticky-IP allocator (multipath
    /// coherence). Needs the exit run under root (`--use-tun`); skipped otherwise.
    fn running_full_exit() -> Option<(SocketAddr, [u8; 32], [u8; 32])> {
        let addr: SocketAddr = std::env::var("WARREN_EXIT_ADDR")
            .ok()?
            .parse()
            .expect("WARREN_EXIT_ADDR must be host:port");
        let pubkey_file = std::env::var("WARREN_EXIT_PUBKEY_FILE")
            .unwrap_or_else(|_| "/tmp/warren-exit-poc/pub.hex".to_string());
        let mut exit_x25519 = [0u8; 32];
        hex::decode_to_slice(
            std::fs::read_to_string(&pubkey_file)
                .expect("read WARREN_EXIT_PUBKEY_FILE")
                .trim(),
            &mut exit_x25519,
        )
        .expect("exit pubkey hex");
        let exit_rpk = warren_identity::WarrenIdentity::from_mnemonic(TEST_MNEMONIC)
            .expect("derive exit identity")
            .public_key();
        Some((addr, exit_x25519, exit_rpk))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn full_handshake_assigns_a_real_ip_with_sticky_multipath_coherence() {
        let Some((addr, exit_x25519, exit_rpk)) = running_full_exit() else {
            eprintln!("skipping: WARREN_EXIT_ADDR not set (needs a rooted --use-tun exit)");
            return;
        };

        // First connection completes the real sealed IpRequest -> IpAssign exchange.
        let key = SigningKey::from_bytes(&CLIENT_SEED);
        let s1 = MultihopClientTunnel::new(key.clone())
            .with_min_suite(crate::KemSuite::Dhkem)
            .connect(exit_rpk, exit_x25519, TEST_EXIT_ID, addr)
            .await
            .expect("full multihop handshake");
        let ip1 = s1.assigned_ipv4();
        assert_eq!(
            (ip1.octets()[0], ip1.octets()[1]),
            (10, 66),
            "assigned a real 10.66.0.0/16 tunnel IP, got {ip1}"
        );

        // A second connection under the SAME account identity must land on the
        // SAME tunnel IP: this is exactly the multipath/bonding coherence the exit
        // guarantees via its sticky allocator keyed on client_pubkey.
        let s2 = MultihopClientTunnel::new(key.clone())
            .with_min_suite(crate::KemSuite::Dhkem)
            .connect(exit_rpk, exit_x25519, TEST_EXIT_ID, addr)
            .await
            .expect("second same-identity handshake");
        assert_eq!(
            s2.assigned_ipv4(),
            ip1,
            "same identity must receive the same sticky IP across the bundle"
        );

        // A DISTINCT identity must get a DISTINCT IP (the allocator does not share
        // an address across accounts).
        let other = SigningKey::from_bytes(&[0x42u8; 32]);
        let s3 = MultihopClientTunnel::new(other)
            .with_min_suite(crate::KemSuite::Dhkem)
            .connect(exit_rpk, exit_x25519, TEST_EXIT_ID, addr)
            .await
            .expect("distinct-identity handshake");
        assert_ne!(
            s3.assigned_ipv4(),
            ip1,
            "a distinct account must receive a distinct tunnel IP"
        );

        s1.disconnect();
        s2.disconnect();
        s3.disconnect();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn daita_cover_traffic_is_accepted_by_a_daita_active_exit() {
        let Some((addr, exit_x25519, exit_rpk)) = running_full_exit() else {
            eprintln!("skipping: WARREN_EXIT_ADDR not set (needs a rooted --use-tun exit)");
            return;
        };

        // The exit advertises DAITA (e.g. a tamaraw machine). The client's
        // cover-traffic frame (first byte 0xFF, high nibble not 4/6) must be
        // recognised as a dummy and dropped, never mistaken for an IP packet that
        // would fault the session. Interleave dummies with IP-looking packets.
        let key = SigningKey::from_bytes(&CLIENT_SEED);
        let session = MultihopClientTunnel::new(key)
            .with_min_suite(crate::KemSuite::Dhkem)
            .connect(exit_rpk, exit_x25519, TEST_EXIT_ID, addr)
            .await
            .expect("handshake against the DAITA-active exit");

        for i in 0..16u8 {
            session
                .send_cover_traffic(200)
                .expect("exit accepts cover traffic");
            if i % 4 == 0 {
                let mut pkt = vec![0x45u8];
                pkt.extend((0..120u16).map(|b| b as u8 ^ i));
                session
                    .send_packet(&pkt)
                    .expect("exit accepts a real packet");
            }
        }

        // Give any exit-side rejection time to surface as a connection close.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            session.connection().close_reason().is_none(),
            "the DAITA-active exit must not reset the session over cover traffic: {:?}",
            session.connection().close_reason()
        );
        let snap = session.metrics_snapshot();
        assert_eq!(snap.cover_packets_sent, 16, "all dummies were counted");

        session.disconnect();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn daita_driver_emits_scheduled_padding_against_the_real_exit() {
        use std::sync::Arc;

        use tokio::sync::Notify;
        use warren_daita::{DaitaConfig, DaitaPool, DaitaState};

        use crate::daita_driver::DaitaDriver;

        let Some((addr, exit_x25519, exit_rpk)) = running_full_exit() else {
            eprintln!("skipping: WARREN_EXIT_ADDR not set (needs a rooted --use-tun exit)");
            return;
        };

        let key = SigningKey::from_bytes(&CLIENT_SEED);
        let session = Arc::new(
            MultihopClientTunnel::new(key)
                .with_min_suite(crate::KemSuite::Dhkem)
                .connect(exit_rpk, exit_x25519, TEST_EXIT_ID, addr)
                .await
                .expect("handshake for the DAITA driver"),
        );

        // Drive the curated Tamaraw machine, but with a permissive padding cap so
        // its constant-rate schedule actually emits within the short test window
        // (the pool's 0.15 cap would throttle padding without sustained traffic).
        let base = DaitaPool::default_pool()
            .pick_named_os("tamaraw")
            .expect("tamaraw entry");
        let cfg = DaitaConfig::from_specs(base.machine_specs, 0.9, 0.0);
        let state = DaitaState::from_config(&cfg, std::time::Instant::now()).expect("daita state");
        assert!(state.is_enabled());

        let driver = DaitaDriver::new(Arc::clone(&session), state);
        let handle = driver.handle();
        let stop = Arc::new(Notify::new());
        let run = tokio::spawn(Arc::clone(&driver).run(Arc::clone(&stop)));

        // Feed real uplink events so the machine stays in its padding state and
        // the cap keeps headroom; the driver schedules and emits cover frames.
        for _ in 0..10 {
            handle.note_uplink();
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        stop.notify_one();
        run.await.expect("driver task joins");

        assert!(
            driver.metrics().padding_fired >= 1,
            "the maybenot machine scheduled at least one padding action"
        );
        assert!(
            session.metrics_snapshot().cover_packets_sent >= 1,
            "the driver emitted cover frames the real exit accepted"
        );
        assert!(
            session.connection().close_reason().is_none(),
            "the exit kept the session up through the driven padding"
        );

        session.disconnect();
    }
}

#[cfg(test)]
mod path_quality_tests {
    use super::*;

    async fn loopback_session() -> MultihopSession {
        use warren_test_support::spawn_fake_multihop_exit;

        let exit_key = SigningKey::from_bytes(&[9u8; 32]);
        let (exit_addr, keys) = spawn_fake_multihop_exit(exit_key).await;
        MultihopClientTunnel::new(SigningKey::from_bytes(&[4u8; 32]))
            .with_min_suite(crate::KemSuite::Dhkem)
            .with_session_admission(SessionAdmission::TokensOrWallet)
            .connect(
                keys.ed25519_pubkey,
                keys.x25519_pubkey,
                keys.exit_id,
                exit_addr,
            )
            .await
            .expect("loopback multihop connect")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_live_session_names_the_exit_it_reached() {
        // What a device keys its cross-epoch state on: the identifier the dial
        // pinned, read back from the live session.
        let exit_key = SigningKey::from_bytes(&[9u8; 32]);
        let (exit_addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
        let session = MultihopClientTunnel::new(SigningKey::from_bytes(&[4u8; 32]))
            .with_min_suite(crate::KemSuite::Dhkem)
            .with_session_admission(SessionAdmission::TokensOrWallet)
            .connect(
                keys.ed25519_pubkey,
                keys.x25519_pubkey,
                keys.exit_id,
                exit_addr,
            )
            .await
            .expect("loopback multihop connect");

        assert_eq!(
            session.exit_id(),
            keys.exit_id,
            "the session reports the exit it was dialed to"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_live_session_reports_its_path_quality() {
        let session = loopback_session().await;
        let path = session.path_quality();

        assert_eq!(path.carrier, Carrier::Udp, "a plain dial is native QUIC");
        // The QUIC base MTU is 1200; anything below it means the value is not
        // really coming from the path.
        assert!(path.path_mtu >= 1200, "path_mtu was {}", path.path_mtu);
        assert!(
            path.max_inner_payload > 0
                && u64::from(path.max_inner_payload) < u64::from(path.path_mtu),
            "the inner payload must fit inside the path MTU, after frame overhead"
        );
        // A loopback path has nothing to lose and no black hole to detect.
        assert_eq!(path.black_holes, 0);
        assert_eq!(path.plpmtud_probes_lost, 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_path_separates_what_reached_the_wire_from_what_the_queue_dropped() {
        // `packets_sent` counts what the application OFFERED the datagram queue;
        // on a saturated uplink most of that never reaches the wire, and a
        // reader with only that counter cannot tell a lossy path from a queue
        // that is dropping. The path reports the two other numbers: QUIC
        // packets that actually went out, and datagrams the queue itself
        // discarded, by AQM and by overflow.
        let session = loopback_session().await;
        let before = session.path_quality().sent_packets;
        session
            .send_packet(&[
                0x45, 0, 0, 20, 0, 0, 0, 0, 64, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
            ])
            .expect("loopback send");
        // The datagram leaves on the endpoint's driver, not synchronously.
        let mut path = session.path_quality();
        for _ in 0..50 {
            if path.sent_packets > before {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            path = session.path_quality();
        }

        assert!(
            path.sent_packets > before,
            "one offered datagram must show as at least one wire packet"
        );
        assert_eq!(path.dg_dropped_aqm, 0, "an idle queue drops nothing by AQM");
        assert_eq!(path.dg_dropped_overflow, 0, "an idle queue never overflows");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_session_snapshot_carries_the_path_and_a_detached_one_does_not() {
        // The distinction is the whole contract: only a live session can answer
        // for the path, and a detached counters handle must say so rather than
        // invent a value.
        let session = loopback_session().await;
        assert!(
            session.metrics_snapshot().path.is_some(),
            "a live session must report its path"
        );
        assert!(
            session.metrics().snapshot().path.is_none(),
            "a detached counters handle cannot know the path"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_counters_are_the_same_on_both_snapshot_paths() {
        let session = loopback_session().await;
        session
            .send_packet(&[
                0x45, 0, 0, 20, 0, 0, 0, 0, 64, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
            ])
            .expect("loopback send");
        let live = session.metrics_snapshot();
        let detached = session.metrics().snapshot();
        assert_eq!(live.packets_sent, 1);
        assert_eq!(live.packets_sent, detached.packets_sent);
        assert_eq!(live.epoch, detached.epoch);
    }
}

#[cfg(test)]
mod rotation_tests {
    use super::*;

    async fn loopback_session(policy: Option<RekeyPolicy>) -> MultihopSession {
        let exit_key = SigningKey::from_bytes(&[9u8; 32]);
        let (exit_addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
        let mut tunnel = MultihopClientTunnel::new(SigningKey::from_bytes(&[4u8; 32]))
            .with_min_suite(crate::KemSuite::Dhkem)
            .with_session_admission(SessionAdmission::TokensOrWallet);
        if let Some(policy) = policy {
            tunnel = tunnel.with_rekey_policy_for_test(policy);
        }
        tunnel
            .connect(
                keys.ed25519_pubkey,
                keys.x25519_pubkey,
                keys.exit_id,
                exit_addr,
            )
            .await
            .expect("loopback multihop connect")
    }

    fn packet() -> [u8; 20] {
        [
            0x45, 0, 0, 20, 0, 0, 0, 0, 64, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        ]
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_session_rotates_on_the_engine_default_policy() {
        // The production apps never touch the policy, so their sessions rotate
        // on the engine's default: an SDK session must run the same one.
        let session = loopback_session(None).await;
        let running = session.rekey_policy();
        let default = RekeyPolicy::default();
        assert_eq!(running.max_frames, default.max_frames);
        assert_eq!(running.max_age, default.max_age);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_automatic_rotation_shows_in_both_snapshots() {
        // The setup frame and the first cover frame are the epoch's first
        // two: the second send below is the one that crosses three.
        let session = loopback_session(Some(RekeyPolicy {
            max_frames: 3,
            max_age: Duration::from_secs(3600),
        }))
        .await;
        let before = session.metrics_snapshot();
        assert_eq!((before.epoch, before.rekeys), (0, 0));

        session.send_packet(&packet()).expect("first send");
        session
            .send_packet(&packet())
            .expect("the second send crosses the policy");

        let live = session.metrics_snapshot();
        assert_eq!(live.epoch, 1, "the session rotated on its own");
        assert_eq!(live.rekeys, 1);
        let detached = session.metrics().snapshot();
        assert_eq!(
            (detached.epoch, detached.rekeys),
            (1, 1),
            "a handle held apart from the session sees the rotation too"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_handle_first_read_after_the_session_ended_keeps_its_rotations() {
        let session = loopback_session(Some(RekeyPolicy {
            max_frames: 3,
            max_age: Duration::from_secs(3600),
        }))
        .await;
        let handle = session.metrics();
        session.send_packet(&packet()).expect("first send");
        session.send_packet(&packet()).expect("the rotation");
        drop(session);
        let last = handle.snapshot();
        assert_eq!(
            (last.epoch, last.rekeys),
            (1, 1),
            "the session's last epoch, not the one it started with"
        );
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn a_tunnel_admits_on_tokens_only_unless_its_caller_opts_into_the_wallet() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        assert_eq!(
            MultihopClientTunnel::new(key.clone()).admission,
            SessionAdmission::TokensOnly,
            "a request naming the wallet tells the exit the session's account: never by default"
        );
        assert_eq!(
            MultihopClientTunnel::new(key.clone()).admission,
            SessionAdmission::default(),
            "the tunnel's default is the engine's own, so the two cannot drift apart"
        );
        assert_eq!(
            MultihopClientTunnel::new(key)
                .with_session_admission(SessionAdmission::TokensOrWallet)
                .admission,
            SessionAdmission::TokensOrWallet
        );
    }

    fn drain_close() -> quinn::ConnectionError {
        quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: quinn::VarInt::from_u32(warrenguard_multihop::WARREN_MH_DRAINING),
            reason: bytes::Bytes::new(),
        })
    }

    #[test]
    fn a_drain_close_during_setup_retries_the_same_target() {
        // A reselect here would hand a hostile entry relay the choice of exits.
        use warrenguard_transport::Retryability;
        let err = map_engine_err(EngineMultihopError::SetupClosed(drain_close()));
        assert!(
            matches!(err.retryability(), Retryability::RetrySameTarget),
            "a close during setup must never reselect, got {err:?}"
        );
    }

    #[test]
    fn a_drain_close_at_any_step_is_a_drain_refusal_and_nothing_else_is() {
        assert!(map_engine_err(EngineMultihopError::SetupClosed(drain_close())).is_drain_refusal());
        assert!(MultihopError::ReadDatagram(drain_close()).is_drain_refusal());
        let lease = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: quinn::VarInt::from_u32(warrenguard_multihop::WARREN_MH_LEASE_EXPIRED),
            reason: bytes::Bytes::new(),
        });
        assert!(!MultihopError::SetupClosed(lease).is_drain_refusal());
        assert!(!MultihopError::SetupClosed(quinn::ConnectionError::Reset).is_drain_refusal());
    }

    #[test]
    fn a_session_the_exit_ended_for_an_expired_lease_redials_the_same_exit() {
        // The exit ended a token session whose lease went stale: a token of
        // the current epoch on the same exit resolves it, so it is neither a
        // drain to move away from nor a refusal to stop on.
        use warrenguard_transport::Retryability;
        let err = MultihopError::ReadDatagram(quinn::ConnectionError::ApplicationClosed(
            quinn::ApplicationClose {
                error_code: quinn::VarInt::from_u32(warrenguard_multihop::WARREN_MH_LEASE_EXPIRED),
                reason: bytes::Bytes::new(),
            },
        ));
        assert!(
            matches!(err.retryability(), Retryability::RetrySameTarget),
            "an expired lease redials the same exit, got {err:?}"
        );
    }

    #[test]
    fn a_close_during_setup_keeps_the_peer_close_code() {
        // A drain refusal read as a malformed reply sends whoever reads the
        // journal after the wrong cause.
        let err = map_engine_err(EngineMultihopError::SetupClosed(drain_close()));
        assert!(
            matches!(
                &err,
                MultihopError::SetupClosed(quinn::ConnectionError::ApplicationClosed(ac))
                    if u64::from(ac.error_code) == u64::from(warrenguard_multihop::WARREN_MH_DRAINING)
            ),
            "the close must survive the mapping, got {err:?}"
        );
    }

    #[test]
    fn socket_bypass_is_threaded_from_the_builder() {
        // A privileged TUN datapath keys its carrier-socket escape on a socket
        // mark/bind (Port Fail fix), which the tunnel must carry down to the QUIC
        // socket bind. The builder pins it and exposes it for the dialer.
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let bypass = SocketBypass::Fwmark(0x7761_7272);
        let tunnel = MultihopClientTunnel::new(key).with_socket_bypass(bypass);
        assert_eq!(tunnel.socket_bypass(), Some(bypass));
    }

    type Build = fn(MultihopClientTunnel) -> MultihopClientTunnel;

    /// The rendering of the transport profile the dial `build` configures
    /// hands its carrier.
    fn profile_of(build: Build) -> String {
        let dial = build(MultihopClientTunnel::new(SigningKey::from_bytes(
            &[7u8; 32],
        )));
        format!(
            "{:?}",
            crate::client::effective_transport_config(dial.transport_profile())
        )
    }

    /// A dial whose carrier is in no tunnel keeps the engine client profile
    /// to the last field, whether it follows the routing table or is pinned
    /// to a physical link: the floor start is for a carrier inside a tunnel.
    #[test]
    fn a_dial_outside_any_tunnel_keeps_the_engine_client_profile() {
        let engine = format!(
            "{:?}",
            warrenguard_transport_core::warren_transport_config_client()
        );
        assert_eq!(profile_of(|dial| dial), engine);
        assert_eq!(
            profile_of(|dial| dial.with_socket_bypass(SocketBypass::Fwmark(0x7761_7272))),
            engine
        );
        assert_eq!(
            profile_of(|dial| dial.with_idle_cover(true)),
            format!(
                "{:?}",
                warrenguard_transport_core::warren_transport_config_client_with_idle_cover(
                    true, true
                )
            )
        );
        assert!(
            !MultihopClientTunnel::new(SigningKey::from_bytes(&[7u8; 32])).carrier_in_tunnel(),
            "a dial is in no tunnel until its caller says so"
        );
    }

    /// The interface of the tunnel that carries the dial refuses a datagram
    /// above its own MTU, so the search starts at the size every QUIC path
    /// carries. Nothing else in the profile moves, whichever way the carrier
    /// got into the tunnel and whatever keeps the session alive.
    #[test]
    fn a_dial_carried_inside_a_tunnel_starts_at_the_quic_floor() {
        // What the engine starts a client at here: its default, or the value
        // of the `WARREN_TUNNEL_INITIAL_MTU` knob when the environment of the
        // test run sets it.
        let default_start = format!(
            "initial_mtu: {}",
            warrenguard_config::knobs::client_initial_mtu()
        );
        let floor_start = format!("initial_mtu: {}", warrenguard_config::TUNNEL_MIN_MTU);
        let dials: [(&str, Build, Build); 3] = [
            (
                "sent into the tunnel by the routing table",
                |dial| dial,
                |dial| dial.with_carrier_in_tunnel(true),
            ),
            (
                "bound to the interface of the tunnel",
                |dial| dial.with_socket_bypass(SocketBypass::BoundIf(14)),
                |dial| {
                    dial.with_socket_bypass(SocketBypass::BoundIf(14))
                        .with_carrier_in_tunnel(true)
                },
            ),
            (
                "kept alive by idle cover",
                |dial| dial.with_idle_cover(true),
                |dial| dial.with_idle_cover(true).with_carrier_in_tunnel(true),
            ),
        ];
        for (case, outside, inside) in dials {
            let outside = profile_of(outside);
            assert!(
                outside.contains(&default_start),
                "{case}: outside a tunnel the dial starts at the default size: {outside}"
            );
            assert_eq!(
                profile_of(inside),
                outside.replace(&default_start, &floor_start),
                "{case}"
            );
        }
    }

    #[test]
    fn a_transport_config_given_by_the_caller_is_used_as_it_is_inside_a_tunnel() {
        let given = crate::client::warren_transport_config();
        let dial = MultihopClientTunnel::new(SigningKey::from_bytes(&[7u8; 32]))
            .with_transport_config(std::sync::Arc::clone(&given))
            .with_carrier_in_tunnel(true);
        let used = dial.transport_profile().expect("the caller's config");
        assert!(std::sync::Arc::ptr_eq(&given, &used));
    }

    #[test]
    fn the_alt_endpoint_is_absent_by_default_and_carried_when_set() {
        // Absent by default keeps every existing dial single-address; set, it is
        // what a host with no IPv4 route reaches the hop on.
        let key = SigningKey::from_bytes(&[11u8; 32]);
        assert_eq!(MultihopClientTunnel::new(key.clone()).alt_endpoint, None);
        let v6: SocketAddr = "[2001:db8::10]:443".parse().expect("static addr parses");
        assert_eq!(
            MultihopClientTunnel::new(key)
                .with_alt_endpoint(Some(v6))
                .alt_endpoint,
            Some(v6)
        );
    }

    #[test]
    fn the_v6_address_is_chosen_when_this_host_has_no_ipv4_route() {
        // The decision this transport delegates to the engine, exercised with
        // the same inputs the dial passes: candidates in published order, the
        // wildcard bind, and a probe standing in for the kernel. This is the
        // 2026-09-20 incident shape (an IPv6-only mobile network), and the
        // answer has to be the v6 address rather than a doomed v4 dial.
        let v4: SocketAddr = "192.0.2.10:443".parse().expect("static addr parses");
        let v6: SocketAddr = "[2001:db8::10]:443".parse().expect("static addr parses");
        let chosen = warrenguard_multihop::dial::select_from(
            &warrenguard_multihop::dial::candidates_of(v4, Some(v6)),
            crate::client::unspecified_like(v4),
            |candidate| {
                if candidate.is_ipv6() {
                    warrenguard_multihop::dial::Reachability::Routed
                } else {
                    warrenguard_multihop::dial::Reachability::Refused
                }
            },
        );
        assert_eq!(chosen, Some(v6));
    }

    #[test]
    fn a_host_with_no_route_at_all_yields_the_typed_no_route_error() {
        // `select_from` returning `None` is what `connect` turns into
        // `NoRouteToHop`, the error a client surfaces instead of dialing a
        // network it cannot reach. The message carries no address.
        let v4: SocketAddr = "192.0.2.10:443".parse().expect("static addr parses");
        let chosen = warrenguard_multihop::dial::select_from(
            &warrenguard_multihop::dial::candidates_of(v4, None),
            crate::client::unspecified_like(v4),
            |_| warrenguard_multihop::dial::Reachability::Refused,
        );
        assert_eq!(chosen, None);
        let rendered = MultihopError::NoRouteToHop.to_string();
        assert!(!rendered.contains("192.0.2.10"), "no address in the error");
    }

    #[test]
    fn a_dial_marks_and_binds_nothing_until_its_caller_asks() {
        // A dial that nobody configured follows the routing table: the default
        // is `None` (verbatim bind).
        let key = SigningKey::from_bytes(&[9u8; 32]);
        assert_eq!(MultihopClientTunnel::new(key).socket_bypass(), None);
    }

    /// The carrier is for a network that blocks UDP. Inside a tunnel the dial
    /// sees no such network, and its TCP socket would follow the routing table
    /// where the QUIC socket is bound.
    #[test]
    fn a_dial_carried_inside_a_tunnel_does_not_arm_the_tcp_carrier() {
        let dial = || MultihopClientTunnel::new(SigningKey::from_bytes(&[9u8; 32]));
        assert!(!dial().arms_tcp_carrier(), "off until the caller arms it");
        assert!(dial().with_tcp_fallback(true).arms_tcp_carrier());
        assert!(
            !dial()
                .with_tcp_fallback(true)
                .with_carrier_in_tunnel(true)
                .arms_tcp_carrier()
        );
    }

    #[test]
    fn multihop_error_display_never_leaks_the_source_detail() {
        // No-log discipline: the top-level Display is a static label; the wrapped
        // source (which may carry an address) is reachable via `source()` for
        // debugging but must never appear in the rendered message.
        let secret = "10.66.13.37:51820";
        let io = std::io::Error::other(format!("connect to {secret} refused"));
        let bind = MultihopError::Bind(io);
        assert!(
            !bind.to_string().contains(secret),
            "Bind leaked the address: {bind}"
        );

        let setup_io = MultihopError::SetupIo {
            context: "open setup stream",
            source: format!("peer {secret} reset").into(),
        };
        assert!(
            !setup_io.to_string().contains(secret),
            "SetupIo leaked the address: {setup_io}"
        );
        // The static context label is fine (it is a step name, not identity).
        assert!(setup_io.to_string().contains("open setup stream"));
    }

    #[test]
    fn missing_assignment_is_a_typed_error_not_a_panic() {
        // The `IpAssign`-reply arm used to `.expect()` the decoded assignment,
        // panicking the whole process if the engine ever authenticated the reply
        // without surfacing it. The defensive replacement returns this typed
        // variant instead: a static, address-free label and a same-target retry
        // verdict (an engine self-inconsistency, not a policy/pool signal).
        use warrenguard_transport::Retryability;
        let err = MultihopError::MissingAssignment;
        assert_eq!(err.to_string(), "missing IP assignment in setup reply");
        assert!(matches!(err.retryability(), Retryability::RetrySameTarget));
    }

    #[test]
    fn drain_advisory_decodes_an_exit_draining_control_frame() {
        // ADR 36: the exit's sealed ExitDraining frame, once HPKE-opened to
        // its plaintext, must decode to a DrainAdvisory carrying the exact
        // deadline + reason so the upper layer can migrate before the close.
        let plaintext = warren_wire::control::encode_control(&WarrenControlMessage::ExitDraining {
            deadline_unix_secs: 1_700_000_000,
            reason_code: 7,
        })
        .expect("encode ExitDraining");
        let adv =
            drain_advisory_from_plaintext(&plaintext).expect("ExitDraining must yield an advisory");
        assert_eq!(adv.deadline_unix_secs, 1_700_000_000);
        assert_eq!(adv.reason_code, 7);
    }

    #[test]
    fn drain_advisory_ignores_other_control_and_data_frames() {
        // A non-draining control frame (Rejected) is not an advisory...
        let rejected = warren_wire::control::encode_control(&WarrenControlMessage::Rejected)
            .expect("encode Rejected");
        assert!(drain_advisory_from_plaintext(&rejected).is_none());
        // ...and a raw IPv4 packet (first nibble 4) is not even a control frame.
        assert!(drain_advisory_from_plaintext(&[0x45, 0x00, 0x00, 0x14]).is_none());
    }
}

#[cfg(test)]
mod migration_tests {
    use super::*;

    /// A live session against a loopback exit that ACCEPTS migration, the way
    /// every client-facing production endpoint does. The generic engine server
    /// config disables it (`warrenguard_tls::make_server_config`), and each
    /// production endpoint overrides that, so a fake exit built on the generic
    /// default would model no real relay.
    async fn migratable_loopback_session() -> MultihopSession {
        use warren_test_support::spawn_migratable_multihop_exit;

        let exit_key = SigningKey::from_bytes(&[9u8; 32]);
        let (exit_addr, keys, _observed) = spawn_migratable_multihop_exit(exit_key, true).await;
        MultihopClientTunnel::new(SigningKey::from_bytes(&[4u8; 32]))
            .with_min_suite(crate::KemSuite::Dhkem)
            .with_session_admission(SessionAdmission::TokensOrWallet)
            .connect(
                keys.ed25519_pubkey,
                keys.x25519_pubkey,
                keys.exit_id,
                exit_addr,
            )
            .await
            .expect("loopback multihop connect")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_native_session_migrates_onto_a_fresh_socket_and_keeps_serving() {
        // What the migration watchdog does on a network change: the session
        // moves to a brand-new socket and the SAME connection keeps carrying
        // traffic, because the relay revalidates the new 4-tuple instead of
        // requiring a handshake.
        let session = migratable_loopback_session().await;
        assert!(
            !session.is_over_carrier(),
            "a plain UDP dial is migratable; only the TCP carrier is not"
        );
        // Prove the path carries traffic BEFORE the rebind, so a failure after
        // it can only be the migration.
        let warmup = [
            0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 0, 0, 0, 1, 1, 1, 1, 3, 3, 3, 3,
        ];
        session
            .send_packet(&warmup)
            .expect("send before the rebind");
        let echoed = tokio::time::timeout(Duration::from_secs(5), session.recv_packet())
            .await
            .expect("the dialed path must answer")
            .expect("the exit echoes on the dialed path");
        assert_eq!(echoed, warmup);
        let before = session.local_addr().expect("bound before the rebind");

        session
            .rebind_wildcard(RebindPolicy::Plain)
            .expect("the userland datapath rebinds with no per-socket escape");

        let after = session.local_addr().expect("bound after the rebind");
        assert_ne!(
            before, after,
            "a rebind must put the session on a fresh socket, or the migration \
             leaves the dead path in place"
        );
        // The watchdog's own liveness probe rides this path first.
        session
            .send_daita_padding()
            .await
            .expect("liveness probe on the migrated path");
        let packet = [
            0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        ];
        session.send_packet(&packet).expect("send after the rebind");
        let echoed = tokio::time::timeout(Duration::from_secs(5), session.recv_packet())
            .await
            .expect("the migrated path must answer")
            .expect("the exit echoes the packet on the migrated path");
        assert_eq!(
            echoed, packet,
            "the migrated session must carry traffic end to end"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_forced_reconnect_close_ends_the_session_locally() {
        // The watchdog's fallback: close so the datapath above redials. A
        // LOCAL close is the point, since a locally-closed connection is never
        // mapped to a policy rejection and so reads as a transient loss.
        let session = migratable_loopback_session().await;
        session.force_close_for_reconnect();

        assert!(
            session.recv_packet().await.is_err(),
            "a forced-reconnect close must end the session"
        );
        assert!(
            matches!(
                session.connection().close_reason(),
                Some(quinn::ConnectionError::LocallyClosed)
            ),
            "the close must be local, so the redial path treats it as transient"
        );
    }
}

#[cfg(all(test, feature = "pq-hpke"))]
mod seal_floor_tests {
    use super::*;

    fn tunnel(min_suite: KemSuite, key: Option<Vec<u8>>) -> MultihopClientTunnel {
        MultihopClientTunnel::new(SigningKey::from_bytes(&[5u8; 32]))
            .with_min_suite(min_suite)
            .with_exit_mlkem768(key)
    }

    #[test]
    fn an_xwing_floor_dials_an_exit_whose_key_has_the_mlkem_length() {
        let key = vec![7u8; warren_multihop::MLKEM768_ENCAPS_KEY_LEN];

        assert!(
            tunnel(KemSuite::XWing768, Some(key))
                .check_seal_floor()
                .is_ok()
        );
    }

    #[test]
    fn an_xwing_floor_refuses_a_key_of_the_wrong_length() {
        let short = vec![7u8; warren_multihop::MLKEM768_ENCAPS_KEY_LEN - 1];

        assert!(matches!(
            tunnel(KemSuite::XWing768, Some(short)).check_seal_floor(),
            Err(MultihopError::PostQuantumUnavailable)
        ));
    }

    /// A key that is present and does not decode is never read as an absent
    /// one: the classical floor refuses it too.
    #[test]
    fn a_dhkem_floor_refuses_a_key_of_the_wrong_length() {
        let short = vec![7u8; warren_multihop::MLKEM768_ENCAPS_KEY_LEN - 1];

        assert!(matches!(
            tunnel(KemSuite::Dhkem, Some(short)).check_seal_floor(),
            Err(MultihopError::PostQuantumUnavailable)
        ));
    }

    #[test]
    fn a_dhkem_floor_dials_an_exit_without_a_key() {
        assert!(tunnel(KemSuite::Dhkem, None).check_seal_floor().is_ok());
    }
}
