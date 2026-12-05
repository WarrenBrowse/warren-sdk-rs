//! Opt-in TLS-over-TCP fallback for the QUIC dial.
//!
//! When outbound UDP/443 is blocked or throttled, a QUIC/UDP-only dial does not
//! connect. This module races the existing UDP handshake against the engine's
//! [`connect_with_fallback`] policy and, only when the deployer opted in AND the
//! selected exit advertises the carrier capability in its signed roster AND it
//! carries a cover domain, retries the SAME QUIC datagrams inside one real TLS
//! 1.3 stream to the exit's cover domain on `:443/tcp` (the
//! [`warrenguard_tcp_fallback`] carrier). The inner QUIC config is byte-for-byte
//! the UDP dial's, so the only thing that changes is the socket underneath.
//!
//! Off by default: with no opt-in, or an exit that does not advertise the
//! capability, the policy is disabled and the TCP path is never even
//! constructed. The disabled path delegates straight to the plain UDP
//! [`dial_quic_webpki`](crate::client::dial_quic_webpki) with no timeout wrapper,
//! so the default behaviour (and its typed errors) is unchanged.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpStream;
use warrenguard_tcp_fallback::tls::connect_cover_tls;
use warrenguard_tcp_fallback::{
    CarrierFirstAttempt, FallbackPolicy, TcpCarrierSocket, build_carrier_client_endpoint,
    connect_carrier_first, connect_with_fallback,
};

use crate::multihop::Carrier;

// The fallback-carrier arming rule and its cover-domain fingerprint constants
// have a single home in `warrenguard-tcp-fallback`, shared with the privileged
// system-VPN transport so neither the policy nor the on-wire fingerprint can skew
// between datapaths. Re-exported at crate scope for the transport client/multihop
// (which resolve the policy and build the per-dial cover target) and the SDK dial
// glue below (which wraps the engine's UDP-vs-TCP race around the userland dial).
pub(crate) use warrenguard_tcp_fallback::{
    COVER_TCP_ALPN, COVER_TCP_PORT, CoverTls, resolve_fallback_policy,
};

use crate::client::{QuicDialError, build_inner_webpki_client_config, dial_quic_webpki};

/// Dials the relay's QUIC endpoint in the X.509 cover-domain posture (the
/// production exits run it), falling back to the TLS-over-TCP carrier only when
/// `policy` is enabled and a `cover` target is present. Both the UDP leg
/// ([`dial_quic_webpki`]) and the carrier-inner QUIC validate the exit's real
/// certificate against Mozilla roots with `server_name` (the cover domain) as the
/// SNI; the relay's Warren identity is proven in-band after the dial, exactly as
/// the plain multihop dial does. With the policy disabled this is the plain
/// [`dial_quic_webpki`] verbatim: no timeout wrapper, typed errors preserved, and
/// the TCP path never constructed.
///
/// # Errors
/// [`QuicDialError`] from the UDP dial (disabled path), or
/// [`QuicDialError::Fallback`] wrapping the engine's typed outcome when the race
/// ends without a connection.
pub(crate) async fn dial_quic_webpki_with_fallback(
    server_name: &str,
    exit_addr: SocketAddr,
    bind_local_ip: Option<SocketAddr>,
    transport_config: Arc<quinn::TransportConfig>,
    socket_bypass: Option<warrenguard_socket_bypass::SocketBypass>,
    policy: &FallbackPolicy,
    cover: Option<CoverTls<'_>>,
) -> Result<(quinn::Endpoint, quinn::Connection, Carrier), QuicDialError> {
    let cover = cover.filter(|_| policy.tcp_fallback_enabled);
    let Some(cover) = cover else {
        let (endpoint, conn) = dial_quic_webpki(
            server_name,
            exit_addr,
            bind_local_ip,
            transport_config,
            socket_bypass,
        )
        .await?;
        return Ok((endpoint, conn, Carrier::Udp));
    };

    // Each leg tags the connection it produces, and the race returns whichever
    // one won, tag included. That is why the engine's `connect_with_fallback` is
    // generic over the connection type: the winner is knowable without the
    // engine having to report it, so nothing in warrenguard changes.
    let udp_transport_config = transport_config.clone();
    let udp = async move {
        dial_quic_webpki(
            server_name,
            exit_addr,
            bind_local_ip,
            udp_transport_config,
            socket_bypass,
        )
        .await
        .map(|(endpoint, conn)| (endpoint, conn, Carrier::Udp))
        .map_err(|_| io::Error::other("udp quic handshake failed"))
    };
    let tcp = || async move {
        dial_tcp_carrier_webpki(server_name, exit_addr, cover, transport_config)
            .await
            .map(|(endpoint, conn)| (endpoint, conn, Carrier::TlsTcp))
    };

    connect_with_fallback(policy, udp, tcp)
        .await
        .map_err(QuicDialError::Fallback)
}

/// [`dial_quic_webpki_with_fallback`] for a process whose UDP-hostility memory
/// says the UDP handshake passes and the flow dies afterwards
/// ([`warrenguard_transport::udp_hostility`]): the cover-domain carrier is
/// dialled FIRST and the ordinary race runs only if it fails. The attempt's
/// outcome is fed back to that memory, so a carrier that is dead too cools the
/// preference down instead of costing a TCP dial on every redial. With the
/// policy disabled or no cover target this is [`dial_quic_webpki_with_fallback`]
/// verbatim.
///
/// # Errors
/// As [`dial_quic_webpki_with_fallback`].
pub(crate) async fn dial_quic_webpki_carrier_first(
    server_name: &str,
    exit_addr: SocketAddr,
    bind_local_ip: Option<SocketAddr>,
    transport_config: Arc<quinn::TransportConfig>,
    socket_bypass: Option<warrenguard_socket_bypass::SocketBypass>,
    policy: &FallbackPolicy,
    cover: Option<CoverTls<'_>>,
) -> Result<(quinn::Endpoint, quinn::Connection, Carrier), QuicDialError> {
    let Some(cover) = cover.filter(|_| policy.tcp_fallback_enabled) else {
        return dial_quic_webpki_with_fallback(
            server_name,
            exit_addr,
            bind_local_ip,
            transport_config,
            socket_bypass,
            policy,
            None,
        )
        .await;
    };
    let udp_transport_config = transport_config.clone();
    let udp = async move {
        dial_quic_webpki(
            server_name,
            exit_addr,
            bind_local_ip,
            udp_transport_config,
            socket_bypass,
        )
        .await
        .map(|(endpoint, conn)| (endpoint, conn, Carrier::Udp))
        .map_err(|_| io::Error::other("udp quic handshake failed"))
    };
    // Called for the carrier-first attempt and again by the race if that
    // attempt fails, so the cover target is cloned per call.
    let tcp = || {
        let cover = cover.clone();
        let transport_config = transport_config.clone();
        async move {
            dial_tcp_carrier_webpki(server_name, exit_addr, cover, transport_config)
                .await
                .map(|(endpoint, conn)| (endpoint, conn, Carrier::TlsTcp))
        }
    };
    let (dialed, attempt) = connect_carrier_first(policy, udp, tcp).await;
    match attempt {
        CarrierFirstAttempt::Won => {
            warrenguard_transport::udp_hostility::record_carrier_dial_succeeded();
        }
        CarrierFirstAttempt::Failed => {
            warrenguard_transport::udp_hostility::record_carrier_dial_failed();
        }
    }
    dialed.map_err(QuicDialError::Fallback)
}

/// WebPKI (X.509 cover-domain) analogue of [`dial_tcp_carrier`]: the inner QUIC
/// over the carrier uses the cover posture, with the cover domain as both the
/// outer cover-TLS SNI and the inner QUIC SNI, matching [`dial_quic_webpki`]. The
/// relay's Warren identity is proven in-band by the caller after the dial, not
/// pinned at the TLS layer, so `server_name` (the cover domain) is the only
/// identity input the dial itself needs.
async fn dial_tcp_carrier_webpki(
    server_name: &str,
    peer: SocketAddr,
    cover: CoverTls<'_>,
    transport_config: Arc<quinn::TransportConfig>,
) -> io::Result<(quinn::Endpoint, quinn::Connection)> {
    let tcp = TcpStream::connect(cover.addr).await?;
    let stream = connect_cover_tls(cover.domain, tcp, cover.client_config)
        .await
        .map_err(|_| io::Error::other("cover-domain tls handshake failed"))?;
    // The synthetic quinn peer MUST equal the address passed to `connect`, so
    // quinn routes the carrier's inbound datagrams to this connection's path.
    let socket = TcpCarrierSocket::new(stream, peer);
    let inner_config = build_inner_webpki_client_config(transport_config)
        .map_err(|_| io::Error::other("inner quic client config failed"))?;
    let endpoint = build_carrier_client_endpoint(socket, inner_config)
        .map_err(|_| io::Error::other("carrier quic endpoint build failed"))?;
    let conn = endpoint
        .connect(peer, server_name)
        .map_err(|_| io::Error::other("carrier quic connect setup failed"))?
        .await
        .map_err(|_| io::Error::other("carrier quic handshake failed"))?;
    Ok((endpoint, conn))
}

#[cfg(test)]
mod tests {
    mod real_exit {
        //! Real-exit validation of the WebPKI (X.509 cover-posture) carrier dial
        //! against a LIVE production exit, gated `#[ignore]`. The UDP leg is aimed
        //! at a black-hole port so the QUIC/UDP handshake never completes (a
        //! UDP-blocked censored network), forcing the carrier: the inner QUIC then
        //! rides one real cover-domain TLS stream on the exit's `:443/tcp` and must
        //! validate the exit dispatcher's real X.509 cover certificate against
        //! Mozilla roots. Run with:
        //!   WARREN_CARRIER_EXIT_IP=<ip> WARREN_CARRIER_COVER_DOMAIN=<host> \
        //!     cargo test -p warren-transport --lib \
        //!     real_exit::webpki_carrier_dial_over_blocked_udp -- --ignored --nocapture

        use std::net::SocketAddr;
        use std::time::Duration;

        use warrenguard_tcp_fallback::FallbackPolicy;

        use super::super::{CoverTls, dial_quic_webpki_with_fallback};

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "real-exit: needs WARREN_CARRIER_EXIT_IP + WARREN_CARRIER_COVER_DOMAIN"]
        async fn webpki_carrier_dial_over_blocked_udp() {
            let exit_ip: std::net::IpAddr = std::env::var("WARREN_CARRIER_EXIT_IP")
                .expect("set WARREN_CARRIER_EXIT_IP")
                .parse()
                .expect("WARREN_CARRIER_EXIT_IP must be an IP address");
            let cover_domain = std::env::var("WARREN_CARRIER_COVER_DOMAIN")
                .expect("set WARREN_CARRIER_COVER_DOMAIN");

            // A short UDP deadline so the black-hole leg fails fast and the carrier
            // takes over, exactly as it would on a UDP-hostile network.
            let policy = FallbackPolicy {
                tcp_fallback_enabled: true,
                udp_handshake_timeout: Duration::from_millis(800),
                ..FallbackPolicy::default()
            };
            let cover = CoverTls {
                addr: SocketAddr::new(exit_ip, super::super::COVER_TCP_PORT),
                domain: &cover_domain,
                client_config: crate::client::cover_tls_client_config()
                    .expect("cover-domain WebPKI client config builds"),
            };
            // The UDP/QUIC leg targets the discard port: nothing answers, so the
            // handshake times out and the dial must fall back to the carrier.
            let exit_addr = SocketAddr::new(exit_ip, 9);

            let (_endpoint, conn, carrier) = tokio::time::timeout(
                Duration::from_secs(20),
                dial_quic_webpki_with_fallback(
                    &cover_domain,
                    exit_addr,
                    None,
                    crate::client::carrier_transport_config(None, false),
                    None,
                    &policy,
                    Some(cover),
                ),
            )
            .await
            .expect("the carrier dial completes within the deadline")
            .expect("blocked UDP must fall back to the real cover-posture carrier and connect");

            assert!(
                conn.close_reason().is_none(),
                "the QUIC connection established over the carrier must be live"
            );
            // The reported carrier must be the leg that actually won, otherwise a
            // report blames the wrong path shape for a session's behaviour.
            assert_eq!(
                carrier,
                super::super::Carrier::TlsTcp,
                "a session forced onto the carrier must report itself as such"
            );
        }
    }

    mod race_tagging {
        //! The dial reports which leg won by tagging each arm's value, which only
        //! works because the engine's race is generic over the connection type.
        //! These pin that contract without a network.

        use std::io;
        use std::time::Duration;

        use warrenguard_tcp_fallback::{FallbackPolicy, connect_with_fallback};

        use crate::multihop::Carrier;

        fn racing_policy() -> FallbackPolicy {
            FallbackPolicy {
                tcp_fallback_enabled: true,
                udp_handshake_timeout: Duration::from_millis(200),
                tcp_race_delay: Duration::from_millis(10),
            }
        }

        #[tokio::test]
        async fn a_winning_udp_leg_reports_udp() {
            let udp = async { Ok::<_, io::Error>(Carrier::Udp) };
            let tcp = || async { Ok::<_, io::Error>(Carrier::TlsTcp) };
            let won = connect_with_fallback(&racing_policy(), udp, tcp)
                .await
                .expect("the udp leg succeeds");
            assert_eq!(won, Carrier::Udp);
        }

        #[tokio::test]
        async fn a_udp_leg_that_fails_hands_the_tag_to_the_carrier() {
            let udp = async { Err::<Carrier, _>(io::Error::other("udp blocked")) };
            let tcp = || async { Ok::<_, io::Error>(Carrier::TlsTcp) };
            let won = connect_with_fallback(&racing_policy(), udp, tcp)
                .await
                .expect("the carrier takes over");
            assert_eq!(won, Carrier::TlsTcp);
        }

        #[tokio::test]
        async fn a_stalled_udp_leg_hands_the_tag_to_the_carrier() {
            // The shape the anti-censorship carrier exists for: UDP neither
            // succeeds nor fails, it just never answers.
            let udp = async {
                std::future::pending::<()>().await;
                unreachable!()
            };
            let tcp = || async { Ok::<_, io::Error>(Carrier::TlsTcp) };
            let won = connect_with_fallback(&racing_policy(), udp, tcp)
                .await
                .expect("the carrier takes over from a stalled udp leg");
            assert_eq!(won, Carrier::TlsTcp);
        }

        #[test]
        fn the_carrier_tags_are_stable_and_distinct() {
            // They reach logs and the FFI boundary; a rename silently breaks a
            // fleet query that filters on them.
            assert_eq!(Carrier::Udp.as_str(), "udp");
            assert_eq!(Carrier::TlsTcp.as_str(), "tls-tcp");
        }
    }
}
