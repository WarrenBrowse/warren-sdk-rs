//! Warren QUIC transport.
//!
//! [`MultihopClientTunnel`] dials an exit over QUIC with a TLS 1.3 handshake
//! ([`tls`]), completes the HPKE-sealed multihop setup exchange, and yields a
//! [`MultihopSession`] that carries IP packets as RFC 9221 datagrams. The
//! session is the data-plane seam the `warren-net` backends drive.
//!
//! Pure protocol logic: no TUN, routing, DNS or OS coupling here.

pub mod client;
pub mod daita_driver;
mod lease_refresh;
pub mod multihop;
pub mod reconnect;
pub mod session_tokens;
pub(crate) mod tcp_fallback;
pub mod tls;

pub use client::{TunnelError, local_ip_for_endpoint};
// ADR-0006 idle cover: the scheduler + driver live in the engine
// (`warrenguard_pump::idle_cover`), the single home. Re-exported here so SDK
// consumers keep the `warren_transport::{CoverSink, IdleCoverDriver, ..}` path;
// the SDK's `MultihopSession` implements the engine `CoverSink`.
pub use warrenguard_pump::idle_cover::{
    CoverSink, IdleCover, IdleCoverDriver, IdleCoverDriverHandle,
};
// Re-export so callers can build a custom transport config (e.g. a fork-patched
// system-VPN workspace injecting the engine's obfuscated config) and pass it to
// `with_transport_config` without depending on quinn directly. The type is
// fork-agnostic: identical whether the workspace patches quinn or not.
pub use daita_driver::{DaitaDriver, DaitaDriverHandle};
pub use lease_refresh::LeaseRefreshSchedule;
pub use multihop::{
    Carrier, ClockSkewWatch, DRAIN_CLOSE_LABEL, DrainAdvisory, MultihopClientTunnel, MultihopError,
    MultihopMetrics, MultihopMetricsSnapshot, MultihopSession, NodeIdentityBook, PathQuality,
    RebindError, RebindPolicy, RekeyPolicy, SetupClock, close_label, exit_offers_seal_at,
};
// The identity a node proves in band, which a `NodeIdentityBook` holds,
// re-exported so a consumer filling the book does not reach into the engine.
pub use warrenguard_transport::NodeIdentity;
// The engine setup-failure type carried by `MultihopError::Setup`, re-exported so
// a consumer can match on / construct the policy verdict (`Rejected`,
// `IpExhausted`) without reaching into the engine crate directly.
pub use quinn::TransportConfig;
pub use reconnect::{
    Backoff, BackoffIter, ConnectionState, JitterBackoff, RetryError, connect_with_retry,
    connect_with_state,
};
pub use session_tokens::{
    Admission, NoSessionTokenCause, SessionAdmission, SessionTokenSource, TokenHold,
};
pub use tls::{WarrenTlsError, default_crypto_provider, make_client_config, make_server_config};
pub use warren_multihop::SetupError;
pub use warren_wire::{SESSION_TOKEN_LEN, SessionToken};
// The engine's reconnect verdict (fatal / retry-same / retry-reselect) and its
// fatal cause, re-exported so a supervisor consuming a `TunnelError` /
// `MultihopError` verdict names them without depending on the engine crate.
pub use warrenguard_transport::{FatalCause, Retryability};
// The seal floor of `MultihopClientTunnel::with_min_suite`, re-exported so a
// consumer setting it does not reach into the engine crate.
pub use warrenguard_transport::KemSuite;
// The key-exchange floor of `MultihopClientTunnel::with_min_tls_kx`, and the
// floors of `MultihopClientTunnel::with_signed_floors`, for the same reason.
pub use warrenguard_transport::{ClientFloors, KxFloor, SharedClientFloors, SignedFloorOutcome};
// The reusable in-tunnel egress-liveness probe scheduler + its IO trait. The SDK
// proxy supervisor implements `EgressProbeIo` over its userland datapath, so the
// dead-exit-forwards-nothing verdict is decided once, in the engine.
pub use warrenguard_transport::egress_probe;
// The drain-reaction anti-stampede policy (jitter, cooldown, avoid TTL) is
// engine-owned; consumers spread reconnects with it instead of re-deciding.
pub use warrenguard_transport::drain_policy;
// The client redial schedule (shared backoff preset + the healthy-vs-flapping
// session verdict) is engine-owned; supervisors draw delays from it instead
// of re-declaring a local schedule.
pub use warrenguard_transport::redial_policy;

/// The process-wide UDP-hostility memory behind the carrier-first dial: the
/// supervisor feeds it how each epoch ended, the dial asks which transport to
/// try first. Shared with the engine's own supervisor when both run in one
/// process, so the verdict is the same whichever datapath a host uses.
pub use warrenguard_transport::udp_hostility;
// The "host moved to another network" detection (preferred-path probe +
// change watcher) is engine-owned; supervisors arm it and react with their own
// redial machinery.
pub use warrenguard_transport::network_monitor;
// The migration watchdog's decision loop, timings and IO trait are engine-owned
// (one home for every client surface); a consumer supplies only the platform
// bindings of `MigrationIo` over its own route-event source and session.
pub use warrenguard_transport::migration_watchdog;
// The per-OS carrier-socket bypass value a privileged TUN datapath pins on the
// tunnel (via `MultihopClientTunnel::with_socket_bypass`) so the SDK can name it
// without depending on the engine crate directly.
pub use warrenguard_socket_bypass::SocketBypass;
