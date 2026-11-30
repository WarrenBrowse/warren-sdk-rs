//! QUIC transport parameters derived from the tunnel's live budget.

use std::time::Duration;

use iroh::endpoint::{MtuDiscoveryConfig, QuicTransportConfig};

/// The smallest UDP payload QUIC can run on (RFC 9000 section 14): a tunnel
/// whose datagram budget is below it cannot carry a Warren path at all. The
/// TLS-over-TCP carrier (inner MTU 1100, so 1072 bytes of UDP payload) is
/// such a tunnel.
pub const QUIC_MIN_DATAGRAM: usize = 1200;

/// How long a path may go silent before it is abandoned. Below iroh's 15 s,
/// so a Warren path that died with an exit (the peer's mapping is gone, every
/// packet to it is lost) gives way to the relay sooner.
pub const PATH_IDLE_TIMEOUT: Duration = Duration::from_secs(6);

/// Per-path keep-alive, a third of [`PATH_IDLE_TIMEOUT`] so two lost probes
/// do not kill a live path.
pub const PATH_KEEP_ALIVE: Duration = Duration::from_secs(2);

/// What a tunnel budget allows the QUIC path MTU to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtuPlan {
    /// QUIC fits: start at the protocol minimum and let path MTU discovery
    /// climb, never above what one tunnel datagram carries.
    Carried {
        /// The first UDP payload size QUIC uses.
        initial: u16,
        /// The ceiling path MTU discovery probes up to.
        upper_bound: u16,
    },
    /// The tunnel cannot carry QUIC: no Warren path, relay only.
    TooNarrow,
}

impl MtuPlan {
    /// The plan for a tunnel whose datagram carries `max_datagram` bytes of
    /// UDP payload (`None` while the tunnel is down, planned as the minimum,
    /// which every Warren tunnel fit for QUIC carries).
    #[must_use]
    pub fn for_budget(max_datagram: Option<usize>) -> Self {
        let budget = max_datagram.unwrap_or(QUIC_MIN_DATAGRAM);
        if budget < QUIC_MIN_DATAGRAM {
            return Self::TooNarrow;
        }
        let floor = u16::try_from(QUIC_MIN_DATAGRAM).unwrap_or(u16::MAX);
        Self::Carried {
            initial: floor,
            upper_bound: u16::try_from(budget).unwrap_or(u16::MAX),
        }
    }
}

/// The QUIC transport configuration for an endpoint over a tunnel that
/// carries `max_datagram` bytes per datagram.
///
/// The configuration is endpoint-wide, so it also governs relay paths: a
/// ceiling sized for the tunnel costs a relay path nothing, since the relay
/// carries whatever the tunnel does.
#[must_use]
pub fn quic_transport_config(max_datagram: Option<usize>) -> QuicTransportConfig {
    let builder = QuicTransportConfig::builder()
        .default_path_max_idle_timeout(PATH_IDLE_TIMEOUT)
        .default_path_keep_alive_interval(PATH_KEEP_ALIVE);
    match MtuPlan::for_budget(max_datagram) {
        MtuPlan::Carried {
            initial,
            upper_bound,
        } => {
            let mut discovery = MtuDiscoveryConfig::default();
            discovery.upper_bound(upper_bound);
            builder
                .initial_mtu(initial)
                .min_mtu(initial)
                .mtu_discovery_config(Some(discovery))
                .build()
        }
        // Relay only: nothing to discover on a path that does not exist.
        MtuPlan::TooNarrow => builder.mtu_discovery_config(None).build(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_tunnel_lets_discovery_climb_to_its_datagram_budget() {
        assert_eq!(
            MtuPlan::for_budget(Some(1252)),
            MtuPlan::Carried {
                initial: 1200,
                upper_bound: 1252,
            }
        );
    }

    #[test]
    fn exactly_the_quic_minimum_is_carried_with_no_room_to_climb() {
        assert_eq!(
            MtuPlan::for_budget(Some(1200)),
            MtuPlan::Carried {
                initial: 1200,
                upper_bound: 1200,
            }
        );
    }

    #[test]
    fn the_tcp_carrier_budget_cannot_carry_quic() {
        // Inner MTU 1100 less the IPv4 and UDP headers.
        assert_eq!(MtuPlan::for_budget(Some(1072)), MtuPlan::TooNarrow);
    }

    #[test]
    fn a_down_tunnel_is_planned_at_the_minimum() {
        assert_eq!(
            MtuPlan::for_budget(None),
            MtuPlan::Carried {
                initial: 1200,
                upper_bound: 1200,
            }
        );
    }

    #[test]
    fn the_transport_config_carries_the_plan() {
        let rendered = format!("{:?}", quic_transport_config(Some(1252)));

        assert!(rendered.contains("upper_bound: 1252"), "{rendered}");
        assert!(rendered.contains("initial_mtu: 1200"), "{rendered}");
    }
}
