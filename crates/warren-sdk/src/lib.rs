//! Warren VPN client SDK: the single crate applications depend on.
//!
//! [`WarrenClient`] composes the layers into one flow. The recommended path is
//! the sealed multihop tunnel (the handshake production exits accept) behind a
//! local SOCKS5 proxy the integrating app points itself at:
//!
//! ```no_run
//! # async fn run() -> Result<(), warren_sdk::SdkError> {
//! use warren_sdk::{Circuit, WarrenClient, identity::WarrenIdentity};
//! use warren_sdk::net::ProxyConfig;
//!
//! let (identity, _mnemonic) = WarrenIdentity::generate();
//! let client = WarrenClient::builder()
//!     .identity(identity)
//!     .api_base("https://api.warrenbrowse.com")
//!     // The pinned server pubkey: 32 bytes (64 hex chars). Ship the real one.
//!     .server_pubkey_pin("0000000000000000000000000000000000000000000000000000000000000000")
//!     .build()?;
//!
//! // Read and verify the signed exit list and the signed multihop directory
//! // (full PKI chain), and keep the exits both of them name.
//! let exits = client.fetch_fleet().await?.vouched_exits();
//! if let Some(exit) = exits.first() {
//!     // Start the non-root datapath: a local SOCKS5 listener (127.0.0.1:1080
//!     // by default) whose traffic egresses at the exit over the sealed tunnel.
//!     let proxy = client
//!         .start_proxy(&Circuit::SingleHop(exit.clone()), &ProxyConfig::default())
//!         .await?;
//!     // Point the app's SOCKS5 client at `proxy.local_addr()`; drop the handle
//!     // (or call `shutdown`) to stop the datapath.
//!     let _ = proxy.local_addr();
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Account, payment and incident operations are reached through
//! [`WarrenClient::api`].
//!
//! Beyond the one-shot [`WarrenClient::start_proxy`]:
//! - [`WarrenClient::start_proxy_supervised`] returns a
//!   [`SupervisedProxyHandle`] that keeps the tunnel up across drops behind a
//!   stable local address, reporting [`ConnectionState`] transitions (the
//!   app-driven alternative is to watch [`ProxyHandle::state`] and reconnect).
//!   [`WarrenClient::start_proxy_supervised_failover`] does the same over
//!   a prioritized exit list, rotating past a broken or unreachable exit.
//! - [`ProxyHandle::forward_port`] maps a tunnel-side port at the exit (NAT-PMP)
//!   and relays inbound connections to a local server, returning a
//!   [`warren_net::ForwardedPort`].

pub use warren_api as api;
pub use warren_discovery as discovery;
pub use warren_identity as identity;
pub use warren_net as net;
pub use warren_transport as transport;

/// Lifecycle state of a supervised connection (`Connecting`, `Connected`,
/// `Reconnecting`, `Failed`), re-exported for [`SupervisedProxyHandle`].
pub use warren_transport::ConnectionState;

/// What [`SupervisedProxyHandle::metrics`] and [`MetricsReader::read`] return:
/// the datapath's counters plus the live quality of the path they ran on.
/// Re-exported at the root so an app reading them needs no second dependency.
pub use warren_transport::{Carrier, MultihopMetrics, MultihopMetricsSnapshot, PathQuality};

/// How a tunnel is admitted at the exit (see
/// [`WarrenClientBuilder::session_admission`]): the policy, what a session was
/// admitted on, and why a tokens-only dial found no token. A client is
/// tokens-only unless it opts into [`SessionAdmission::TokensOrWallet`], whose
/// fallback names the wallet to the exit.
pub use warren_transport::{Admission, NoSessionTokenCause, SessionAdmission};

/// The suites a multihop session is sealed with, and the floor a client sets
/// on them (see [`WarrenClientBuilder::min_suite`]), and the rule an exit
/// choice leaves out an exit below that floor with: a host that picks exits
/// itself applies the same rule the dial enforces.
pub use warren_transport::{KemSuite, exit_offers_seal_at};

/// The engine's rule for reading a received-payload counter as evidence about
/// the exit, re-exported because a host that runs its OWN liveness probe over
/// this SDK's listener needs the same discriminant the SDK's in-tunnel probe
/// uses, and a second copy of a verdict rule diverges silently
/// (`warrenguard` `5e5c87e` single-homed the first two copies of it).
///
/// Feed it [`MultihopMetricsSnapshot::bytes_recv`], which counts decoded inner
/// IP packets only: a frame or datagram counter keeps advancing over an armed
/// exit's cover traffic and would make the guard protect a dead exit forever.
pub use warren_transport::egress_probe::{ExitEvidence, exit_evidence_from};

mod client;
mod device;
pub mod egress;
mod egress_probe;
mod entitlements;
mod error;
mod file_lock;
mod fleet;
mod host_route;
/// One-shot in-tunnel egress proof for a datapath that has no local listener
/// to probe through (see [`socks_egress`] for the proxy datapath's own).
pub mod packet_egress;
mod pin;
mod placement;
mod portfollow;
/// Product/deployment anchors (API base URL, pinned server keys, canonical
/// override env names), resolved for this build's release channel, so
/// downstream consumers read one source of truth instead of local literals.
pub mod product;
mod proxy;
mod rotation;
mod seal_keys;
mod session_tokens;
pub mod socks_egress;
mod store;
mod supervisor;
#[cfg(all(unix, feature = "experimental-tun"))]
mod tun_setup;
#[cfg(all(unix, feature = "experimental-tun"))]
mod tun_supervised;
mod udp_forward;

#[cfg(all(unix, feature = "experimental-tun"))]
pub use client::TunDatapathHandle;
pub use client::{
    Circuit, DefaultClient, GenerationStore, InMemoryGenerationStore, PacketDatapathConfig,
    ServerKeyStore, WarrenClient, WarrenClientBuilder,
};
pub use error::{BuildError, SdkError};
pub use fleet::Fleet;
pub use host_route::SystemExit;
pub use pin::{ExitPin, ExitPlace, PinPolicy, PinState};
pub use portfollow::{
    AvoidSet, DEFAULT_AVOID_TTL, DEFAULT_PREFLIGHT_TIMEOUT, MigrationDecision, MigrationEvent,
    MigrationOutcome, PortFollowConfig, PortFollowOutcome, PortFollowPolicy, plan_migration,
};
pub use proxy::{ProxyForwarder, ProxyHandle, ProxyListeners, TunnelState};
pub use store::{
    FileAnchorStore, FileGenerationStore, FileServerKeyStore, forget_device_identity,
    keep_device_name, kept_device_identity, kept_token_rotation,
};
pub use supervisor::{
    EpochEnd, EpochEndCause, FIRST_SESSION_WITHIN, FirstSessionError, MetricsReader,
    PacketForwarder, PortRelease, SupervisedForwardedPort, SupervisedPacketHandle,
    SupervisedProxyHandle,
};
#[cfg(all(unix, feature = "experimental-tun"))]
pub use tun_supervised::SupervisedTunHandle;
pub use udp_forward::{SupervisedUdpSocket, UdpEpoch, UdpSocketCloser, UdpSocketState};
/// The anchors the `/v3` signed documents are verified under, followed
/// along their succession chains, and where a client keeps what they
/// reached ([`WarrenClientBuilder::anchor_store`]).
pub use warren_api::{AnchorStore, FollowedAnchors, InMemoryAnchorStore};

#[cfg(test)]
mod tests;
