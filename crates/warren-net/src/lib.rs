//! Warren networking backends.
//!
//! Two datapaths sit behind one packet-plane seam ([`PacketSink`]) and share the
//! QUIC core in `warren-transport`:
//!
//! 1. **Proxy (default, non-root).** A local SOCKS5 listener ([`Socks5Proxy`])
//!    terminates application TCP flows; a userspace netstack ([`netstack`],
//!    smoltcp) synthesizes inner IP packets and drives them through a
//!    [`PacketSink`] over the tunnel. Feature-complete on Linux, macOS and
//!    Windows with no elevated privileges, and validated end to end in-process.
//!    An optional HTTP proxy listener ([`HttpConnectProxy`]: CONNECT tunnels and
//!    plain `http://` forwarding) is supported, and
//!    domain targets are resolved over the tunnel via the gateway DNS forwarder
//!    ([`dns`]), so lookups never leak to the host resolver.
//! 2. **TUN (optional, privileged).** A real TUN device feeds inner IP packets
//!    straight into a [`PacketSink`], with split-default routing, DNS push and an
//!    OS-enforced [`killswitch`]. Built per OS behind the `tun` feature. Per the
//!    datapath research: a non-root TUN mode is only possible on Linux
//!    (`CAP_NET_ADMIN` or a pre-owned device); macOS and Windows require
//!    privilege, which is exactly why the proxy datapath is the default.
//!
//! What is implemented and tested today: the [`PacketSink`] seam and its
//! multihop implementation ([`MultihopPacketSink`]), the SOCKS5 codec and proxy server, the
//! smoltcp userspace netstack and its tunnel connector ([`TunnelConnector`]),
//! the leak-level model ([`KillSwitchLevel`]), and the proxy datapath config
//! ([`ProxyConfig`]). The per-OS TUN devices, routing/DNS plumbing and OS
//! firewall killswitch are feature-gated work tracked in the roadmap (the TUN
//! datapath config lives in the `warren-tun` crate).

#[cfg(feature = "proxy")]
pub mod device;
#[cfg(feature = "proxy")]
pub mod dns;
pub mod error;
#[cfg(feature = "proxy")]
pub mod host_egress;
#[cfg(feature = "proxy")]
mod http_forward;
pub mod killswitch;
pub mod mode;
#[cfg(feature = "proxy")]
pub mod netstack;
#[cfg(feature = "proxy")]
pub mod portforward;
#[cfg(feature = "proxy")]
pub mod proxy;
pub mod proxy_auth;
#[cfg(feature = "proxy")]
pub mod raw_udp;
pub mod sink;
pub mod socks5;
pub mod tun_sink;
#[cfg(feature = "proxy")]
pub mod udp;

#[cfg(feature = "proxy")]
pub use device::{EXIT_ID_LEN, EpochAddressing, EpochId, EpochPacketDevice, ExitId};
#[cfg(feature = "proxy")]
pub use dns::{DnsError, RecordType, encode_query, parse_response};
pub use error::NetError;
#[cfg(feature = "proxy")]
pub use host_egress::BoundHostConnector;
pub use killswitch::{KillSwitch, KillSwitchLevel, ProxyOnlyKillSwitch};
pub use mode::ProxyConfig;
#[cfg(feature = "proxy")]
pub use netstack::{
    Ipv6Addressing, NetstackConfig, NetstackListener, NetstackStream, NetstackUdpSender,
    NetstackUdpSocket, TunnelConnector, spawn_engine, spawn_over_sink,
};
#[cfg(feature = "proxy")]
pub use portforward::{
    CredentialProvider, ForwardedPort, MapSpec, PortForwardError, PortMapping, RawForwardedPort,
    forward_port, forward_port_raw, forward_port_with_suggested, map_cycle, map_with_credential,
    relay_to_local, run_refresh, serve_inbound,
};
#[cfg(feature = "proxy")]
pub use proxy::{
    Connector, DirectConnector, HANDOVER_DEADLINE, Handover, HttpConnectProxy, LiveConnections,
    Socks5Proxy, UdpConnector, UdpFlow,
};
pub use proxy_auth::{
    CredentialsError, ListenerKind, ListenerProofError, ProxyCredentials, Socks5ClientError,
    prove_http_listener, prove_socks5_listener, socks5_connect,
};
#[cfg(feature = "proxy")]
pub use raw_udp::{RawUdpDemux, RawUdpFlow, build_udp_packet};
pub use sink::{BondedPacketSink, CloseRttObserver, MultihopPacketSink, PacketSink};
pub use tun_sink::{
    PumpStats, TunBridge, TunPacketSink, forward_bidirectional, forward_bidirectional_with_stats,
    tun_channels,
};
#[cfg(feature = "proxy")]
pub use udp::{BoxUdpFlow, BoxUdpFuture, DynUdpFlow, DynUdpOpener, UdpOpener};
/// The NAT-PMP mapping protocol selector (TCP or UDP) and the gateway result
/// code, re-exported from the wire codec so callers can name them (notably to
/// classify a strict suggestion refusal) without depending on `warren-wire`
/// directly.
pub use warren_wire::natpmp::{MapProto, ResultCode};
