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
//!
//! Flow control is sized for the path too: a stream's window is what it may
//! move per round trip, and a path through two exits has a longer round trip
//! than the direct one the stack's defaults assume.

use std::time::Duration;

use iroh::endpoint::{IdleTimeout, MtuDiscoveryConfig, QuicTransportConfig, VarInt};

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

/// How long a connection lives with nothing received on any of its paths:
/// the longest tunnel gap a connection rides through.
///
/// The relay connection rides the same tunnel as the Warren path, so a gap
/// of the tunnel (down, or narrower than QUIC) silences every path of a
/// connection at once, on the side whose tunnel it is and, for want of
/// anything to hear, on its peer. Under QUIC's default (30 s) the side that
/// hears nothing for 30 s closes the connection and forgets its peer, while
/// the other side, whose deadline QUIC stretches to three probe timeouts of
/// a relay leg slowed by the gap, can keep a connection its peer no longer
/// has: on real exits a 75 s squeeze of the dialer's tunnel ended the
/// listener's side 72 s in, in 3 runs of 11, and the dialer held its side
/// for minutes more with no path that could ever carry it.
///
/// Five minutes covers that gap (both paths silent for about 125 s) twice
/// over; once both tunnels carry QUIC again, the keeper's regain or the
/// peer's call-in brings the Warren path back. The cost is how soon a peer
/// that vanished without closing (its host gone) is reported: up to five
/// minutes. A peer that closes its connection, or whose endpoint still runs
/// and answers, is reported at once. QUIC keeps the smaller of the two
/// peers' timeouts: both must run this value for a connection to ride the
/// gap.
pub const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// [`CONNECTION_IDLE_TIMEOUT`] in milliseconds, as QUIC carries it.
const CONNECTION_IDLE_TIMEOUT_MS: u32 = 300_000;
const _: () = assert!(CONNECTION_IDLE_TIMEOUT.as_millis() == CONNECTION_IDLE_TIMEOUT_MS as u128);

/// The rate one stream is sized for, in bytes per second (1 Gbit/s).
const WINDOW_TARGET_BYTES_PER_SECOND: u32 = 125_000_000;

/// The round trip the windows are sized for. Two peers behind two exits add
/// both client-to-exit legs to the path between the exits, so 100 ms is an
/// ordinary Warren path, where it is a long one on the open internet.
const WINDOW_TARGET_RTT_MS: u32 = 100;

/// Flow-control credit of one stream: the target rate over the target round
/// trip. A stream cannot move more than its window per round trip, and the
/// QUIC stack's default (1.25 MB) held a single transfer to 137 Mbit/s at
/// 61 ms and to 170 Mbit/s at 49 ms on real exits: the same 84 % of one
/// window per round trip in both cases.
pub const STREAM_RECEIVE_WINDOW: u32 = WINDOW_TARGET_BYTES_PER_SECOND / 1000 * WINDOW_TARGET_RTT_MS;

/// Flow-control credit of a whole connection, one and a half stream windows:
/// room for a second stream beside one that fills its window, and the bound
/// on what a peer can make this endpoint buffer per connection when the
/// application stops reading (the stack's default leaves it unbounded).
pub const RECEIVE_WINDOW: u32 = STREAM_RECEIVE_WINDOW / 2 * 3;

/// Bytes sent and not yet acknowledged, per connection: what the peer's
/// connection window can admit, and the bound on send-side memory toward a
/// peer that grants more credit than that.
pub const SEND_WINDOW: u64 = 18_750_000;

// A second stream must not be starved by one that fills its window.
const _: () = assert!(RECEIVE_WINDOW > STREAM_RECEIVE_WINDOW);

/// The QUIC transport configuration of a Warren endpoint: the same whatever
/// the tunnel's budget at bind (see the module documentation), and refusing
/// QUIC datagrams (see [`crate::WarrenEndpointBuilder::datagram_receive_buffer`]).
///
/// The configuration is endpoint-wide, so it also governs relay paths: the
/// ceiling costs a relay path nothing, the relay carries whatever it gets.
#[must_use]
pub fn quic_transport_config() -> QuicTransportConfig {
    quic_transport_builder()
        .datagram_receive_buffer_size(None)
        .build()
}

pub(crate) fn quic_transport_builder() -> iroh::endpoint::QuicTransportConfigBuilder {
    let floor = u16::try_from(QUIC_MIN_DATAGRAM).unwrap_or(u16::MAX);
    let mut discovery = MtuDiscoveryConfig::default();
    discovery
        .upper_bound(MAX_DATAGRAM_CEILING)
        .interval(MTU_PROBE_INTERVAL);
    QuicTransportConfig::builder()
        .max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(
            CONNECTION_IDLE_TIMEOUT_MS,
        ))))
        .default_path_max_idle_timeout(PATH_IDLE_TIMEOUT)
        .default_path_keep_alive_interval(PATH_KEEP_ALIVE)
        .initial_mtu(floor)
        .min_mtu(floor)
        .mtu_discovery_config(Some(discovery))
        .stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW))
        .receive_window(VarInt::from_u32(RECEIVE_WINDOW))
        .send_window(SEND_WINDOW)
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

    #[test]
    fn one_stream_may_fill_a_gigabit_path_and_a_connection_buffers_a_bounded_amount() {
        let rendered = format!("{:?}", quic_transport_config());

        assert!(
            rendered.contains("stream_receive_window: 12500000"),
            "{rendered}"
        );
        assert!(rendered.contains("receive_window: 18750000"), "{rendered}");
        assert!(rendered.contains("send_window: 18750000"), "{rendered}");
    }

    #[test]
    fn a_connection_outlives_five_minutes_of_silence() {
        let rendered = format!("{:?}", quic_transport_config());

        assert!(
            rendered.contains("max_idle_timeout: Some(300000)"),
            "{rendered}"
        );
    }

    #[test]
    fn the_shared_configuration_refuses_quic_datagrams() {
        let rendered = format!("{:?}", quic_transport_config());

        assert!(
            rendered.contains("datagram_receive_buffer_size: None"),
            "{rendered}"
        );
    }
}
