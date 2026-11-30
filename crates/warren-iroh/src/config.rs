//! QUIC transport parameters for a path whose budget moves.
//!
//! The tunnel's datagram budget is live: it shrinks when the path under the
//! tunnel narrows, grows back, and falls below what QUIC needs on the
//! TLS-over-TCP carrier. iroh fixes its QUIC parameters when the endpoint
//! binds, so they are chosen to hold for any budget rather than the one seen
//! at bind:
//!
//! - every path starts at the QUIC minimum (1200 bytes), which every Warren
//!   tunnel fit for QUIC carries;
//! - path MTU discovery may climb to a fixed ceiling, re-probing every
//!   minute. The transport drops any datagram above the live budget, so a
//!   probe above it is lost and discovery settles at the real budget; when the
//!   budget grows, the next probe finds the room;
//! - when the budget shrinks under the size a path already uses, the transport
//!   drops the larger packets and QUIC's black-hole detection brings the path
//!   back to the minimum, then discovery climbs again;
//! - below the minimum, the transport refuses every send and stops announcing
//!   the address: the Warren path is gone and the relay carries the
//!   connection until the budget returns.

use std::time::Duration;

use iroh::endpoint::{MtuDiscoveryConfig, QuicTransportConfig};

/// The smallest UDP payload QUIC can run on (RFC 9000 section 14): a tunnel
/// whose datagram budget is below it cannot carry a Warren path at all. The
/// TLS-over-TCP carrier (inner MTU 1100, so 1072 bytes of UDP payload) is
/// such a tunnel.
pub const QUIC_MIN_DATAGRAM: usize = 1200;

/// The ceiling path MTU discovery may climb to: an inner MTU of 1480 less
/// the IPv4 and UDP headers, above anything a Warren tunnel carries today.
pub const MAX_DATAGRAM_CEILING: u16 = 1452;

/// How often a path re-probes for a larger MTU, so a budget that grew is
/// used within a minute.
pub const MTU_PROBE_INTERVAL: Duration = Duration::from_secs(60);

/// How long a path may go silent before it is abandoned. Below iroh's 15 s,
/// so a Warren path that died with an exit (the peer's mapping is gone, every
/// packet to it is lost) gives way to the relay sooner.
pub const PATH_IDLE_TIMEOUT: Duration = Duration::from_secs(6);

/// Per-path keep-alive, a third of [`PATH_IDLE_TIMEOUT`] so two lost probes
/// do not kill a live path.
pub const PATH_KEEP_ALIVE: Duration = Duration::from_secs(2);

/// The QUIC transport configuration of a Warren endpoint: the same whatever
/// the tunnel's budget at bind (see the module documentation).
///
/// The configuration is endpoint-wide, so it also governs relay paths: the
/// ceiling costs a relay path nothing, the relay carries whatever it gets.
#[must_use]
pub fn quic_transport_config() -> QuicTransportConfig {
    let floor = u16::try_from(QUIC_MIN_DATAGRAM).unwrap_or(u16::MAX);
    let mut discovery = MtuDiscoveryConfig::default();
    discovery
        .upper_bound(MAX_DATAGRAM_CEILING)
        .interval(MTU_PROBE_INTERVAL);
    QuicTransportConfig::builder()
        .default_path_max_idle_timeout(PATH_IDLE_TIMEOUT)
        .default_path_keep_alive_interval(PATH_KEEP_ALIVE)
        .initial_mtu(floor)
        .min_mtu(floor)
        .mtu_discovery_config(Some(discovery))
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_start_at_the_quic_minimum_and_may_climb_to_the_ceiling_every_minute() {
        let rendered = format!("{:?}", quic_transport_config());

        assert!(rendered.contains("initial_mtu: 1200"), "{rendered}");
        assert!(rendered.contains("min_mtu: 1200"), "{rendered}");
        assert!(rendered.contains("upper_bound: 1452"), "{rendered}");
        assert!(rendered.contains("interval: 60s"), "{rendered}");
    }
}
