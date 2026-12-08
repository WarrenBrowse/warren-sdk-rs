//! Opt-in TLS-over-TCP fallback for the QUIC dial.
//!
//! When outbound UDP/443 is blocked or throttled, a QUIC/UDP-only dial does not
//! connect. This module races the existing UDP handshake against the engine's
//! [`warrenguard_tcp_fallback::connect_with_fallback`] policy and, only when the deployer opted in AND the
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
    connect_carrier_first, connect_lost_a_syn, connect_with_fallback_then_udp_again,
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
    transport_config: Option<Arc<quinn::TransportConfig>>,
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
    let udp_transport_config_again = transport_config.clone();
    let udp = async move {
        dial_quic_webpki(
            server_name,
            exit_addr,
            bind_local_ip,
            udp_transport_config,
            socket_bypass,
        )
        .await
        .map(|(endpoint, conn)| (endpoint, conn, Carrier::Udp, false))
        .map_err(|_| io::Error::other("udp quic handshake failed"))
    };
    let tcp = || async move {
        dial_tcp_carrier_webpki(
            server_name,
            exit_addr,
            cover,
            transport_config,
            socket_bypass,
        )
        .await
        .map(|(endpoint, conn, lost_a_syn)| (endpoint, conn, Carrier::TlsTcp, lost_a_syn))
    };

    // A carrier win after a silence (late, or over a connect that lost a SYN)
    // asks UDP once more (see `race_then_udp_again`).
    let udp_again = move || async move {
        dial_quic_webpki(
            server_name,
            exit_addr,
            bind_local_ip,
            udp_transport_config_again,
            socket_bypass,
        )
        .await
        .map(|(endpoint, conn)| (endpoint, conn, Carrier::Udp, false))
        .map_err(|_| io::Error::other("udp quic handshake failed"))
    };
    race_then_udp_again(
        policy,
        udp,
        tcp,
        udp_again,
        |dialed| dialed.2,
        |dialed| dialed.3,
    )
    .await
    .map(|(endpoint, conn, carrier, _)| (endpoint, conn, carrier))
    .map_err(QuicDialError::Fallback)
}

/// The engine's [`connect_with_fallback_then_udp_again`] over the SDK's
/// [`Carrier`] tag: a carrier that won after the UDP arm ran out, or whose TCP
/// connect lost a SYN, came back from a silence rather than from a network
/// that blocks UDP, so one more UDP handshake runs and a UDP answer replaces
/// the carrier connection before any setup was sent on it. A session left on
/// the carrier never returns to UDP and keeps the profile's fixed start MTU,
/// below what a QUIC connection inside the tunnel needs.
pub(crate) async fn race_then_udp_again<C, U, T, TFut, A, AFut>(
    policy: &FallbackPolicy,
    udp: U,
    tcp: T,
    udp_again: A,
    carrier_of: impl Fn(&C) -> Carrier,
    connect_lost_a_syn: impl Fn(&C) -> bool,
) -> Result<C, warrenguard_tcp_fallback::FallbackError>
where
    U: Future<Output = io::Result<C>>,
    T: FnOnce() -> TFut,
    TFut: Future<Output = io::Result<C>>,
    A: FnOnce() -> AFut,
    AFut: Future<Output = io::Result<C>>,
{
    connect_with_fallback_then_udp_again(
        policy,
        udp,
        tcp,
        udp_again,
        |dialed| carrier_of(dialed) == Carrier::TlsTcp,
        connect_lost_a_syn,
    )
    .await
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
    transport_config: Option<Arc<quinn::TransportConfig>>,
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
            dial_tcp_carrier_webpki(
                server_name,
                exit_addr,
                cover,
                transport_config,
                socket_bypass,
            )
            .await
            .map(|(endpoint, conn, _)| (endpoint, conn, Carrier::TlsTcp))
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
    transport_config: Option<Arc<quinn::TransportConfig>>,
    socket_bypass: Option<warrenguard_socket_bypass::SocketBypass>,
) -> io::Result<(quinn::Endpoint, quinn::Connection, bool)> {
    let connect_started = tokio::time::Instant::now();
    let tcp = connect_carrier_tcp(cover.addr, socket_bypass).await?;
    let lost_a_syn = connect_lost_a_syn(connect_started.elapsed());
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
    Ok((endpoint, conn, lost_a_syn))
}

/// Opens the carrier's TCP connection to `addr`. With a `bypass`, the socket
/// takes it before its first SYN, as the UDP carrier does
/// ([`warrenguard_socket_bypass::apply_pre_connect`]): under a privileged
/// datapath's split routes an unmarked socket would go into the tunnel it is
/// meant to carry. Fail closed: a socket the bypass cannot be applied to is
/// not connected.
async fn connect_carrier_tcp(
    addr: SocketAddr,
    bypass: Option<warrenguard_socket_bypass::SocketBypass>,
) -> io::Result<TcpStream> {
    connect_carrier_tcp_with(addr, bypass, warrenguard_socket_bypass::apply_pre_connect).await
}

/// [`connect_carrier_tcp`] with the bypass applied by `apply`.
async fn connect_carrier_tcp_with(
    addr: SocketAddr,
    bypass: Option<warrenguard_socket_bypass::SocketBypass>,
    apply: impl Fn(&socket2::Socket, bool, warrenguard_socket_bypass::SocketBypass) -> io::Result<()>,
) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    if let Some(bypass) = bypass {
        apply(&socket2::SockRef::from(&socket), addr.is_ipv6(), bypass)?;
    }
    socket.connect(addr).await
}

#[cfg(test)]
mod tests {
    /// The carrier's TCP connection takes the dial's socket bypass before its
    /// first SYN, like the UDP carrier. A privileged datapath routes every
    /// unmarked socket into its own TUN device; a carrier dialed there
    /// between two sessions waited on the kernel's SYN retries with nothing
    /// to carry them (a redial hung over 40 s after an exit restart, third
    /// bench, 2026-12-06).
    mod carrier_bypass {
        use std::sync::Mutex;

        use warrenguard_socket_bypass::SocketBypass;

        use super::super::connect_carrier_tcp_with;

        #[tokio::test]
        async fn the_carrier_socket_takes_the_bypass_before_it_connects() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let applied = Mutex::new(Vec::new());
            let bypass = SocketBypass::Fwmark(0x7761_7272);
            let stream = connect_carrier_tcp_with(addr, Some(bypass), |_, is_v6, b| {
                applied.lock().unwrap().push((is_v6, b));
                Ok(())
            })
            .await
            .expect("the carrier connects");
            assert!(listener.accept().await.is_ok());
            assert_eq!(*applied.lock().unwrap(), vec![(false, bypass)]);
            drop(stream);
        }

        /// A dial with no bypass (the userland proxy, which may ride inside the
        /// system Warren tunnel and must follow the system route) leaves its
        /// carrier socket as it was: nothing bound, marked or set on it.
        #[tokio::test]
        async fn a_carrier_dial_with_no_bypass_changes_nothing_on_its_socket() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let stream = connect_carrier_tcp_with(addr, None, |_, _, _| {
                panic!("no bypass, no socket option")
            })
            .await
            .expect("a dial with no bypass connects as before");
            assert!(listener.accept().await.is_ok());
            let sref = socket2::SockRef::from(&stream);
            #[cfg(target_os = "linux")]
            assert_eq!(sref.mark().unwrap(), 0, "no mark on the carrier socket");
            #[cfg(target_os = "linux")]
            assert_eq!(sref.device().unwrap(), None, "no device bound");
            let _ = sref;
        }

        #[tokio::test]
        async fn a_carrier_socket_the_bypass_cannot_mark_never_connects() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let refused =
                connect_carrier_tcp_with(addr, Some(SocketBypass::Fwmark(1)), |_, _, _| {
                    Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
                })
                .await;
            assert!(
                refused.is_err(),
                "fail closed: an unmarked carrier would loop"
            );
            let accepted =
                tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept())
                    .await;
            assert!(accepted.is_err(), "no SYN left the unmarked socket");
        }
    }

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
                    None,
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

    mod udp_again {
        //! A race the carrier wins only after the UDP arm ran out is a network
        //! that was silent for all of it: a gap, or blocked UDP. The carrier's
        //! TCP connect retries its SYN on the kernel's schedule and lands the
        //! moment a gap ends, so without a second UDP handshake a client whose
        //! network blocks nothing stays on the carrier for the session's life,
        //! below the datagram size QUIC needs inside the tunnel (third bench,
        //! 2026-12-05: every dialer session after a 40 s or 75 s silence).

        use std::future::Future;
        use std::io;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;

        use warrenguard_tcp_fallback::FallbackPolicy;

        use warrenguard_tcp_fallback::UDP_AGAIN_BUDGET;

        use super::super::race_then_udp_again;
        use crate::multihop::Carrier;

        type Dial = Pin<Box<dyn Future<Output = io::Result<Carrier>>>>;

        fn policy() -> FallbackPolicy {
            FallbackPolicy {
                tcp_fallback_enabled: true,
                udp_handshake_timeout: Duration::from_secs(5),
                tcp_race_delay: Duration::from_millis(400),
            }
        }

        /// How long after its dial a late carrier lands: past the UDP deadline
        /// (counted from the race's start, the head start earlier), inside the
        /// carrier's own deadline.
        const LATE: Duration = Duration::from_millis(4_800);

        /// A UDP arm that never answers: the silence of a gap.
        async fn silent() -> io::Result<Carrier> {
            std::future::pending::<()>().await;
            unreachable!()
        }

        /// A carrier whose connect lands `after` it starts.
        fn carrier_after(after: Duration) -> impl FnOnce() -> Dial {
            move || {
                Box::pin(async move {
                    tokio::time::sleep(after).await;
                    Ok(Carrier::TlsTcp)
                })
            }
        }

        /// A second UDP handshake answering `answer` after `after`, counted.
        fn udp_again(
            calls: &Arc<AtomicUsize>,
            answer: io::Result<Carrier>,
            after: Duration,
        ) -> impl FnOnce() -> Dial {
            let calls = Arc::clone(calls);
            move || {
                calls.fetch_add(1, Ordering::Relaxed);
                Box::pin(async move {
                    tokio::time::sleep(after).await;
                    answer
                })
            }
        }

        #[tokio::test(start_paused = true)]
        async fn a_carrier_landing_after_the_udp_arm_ran_out_gives_way_to_udp_that_answers() {
            let calls = Arc::new(AtomicUsize::new(0));
            let won = race_then_udp_again(
                &policy(),
                silent(),
                carrier_after(LATE),
                udp_again(&calls, Ok(Carrier::Udp), Duration::from_millis(30)),
                |c: &Carrier| *c,
                |_: &Carrier| false,
            )
            .await
            .expect("a dial completes");
            assert_eq!(
                won,
                Carrier::Udp,
                "the network answers UDP again: the session must not stay on the carrier"
            );
            assert_eq!(calls.load(Ordering::Relaxed), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn a_blocked_udp_keeps_the_carrier_after_one_bounded_try() {
            let calls = Arc::new(AtomicUsize::new(0));
            let start = tokio::time::Instant::now();
            let won = race_then_udp_again(
                &policy(),
                silent(),
                carrier_after(LATE),
                udp_again(
                    &calls,
                    Err(io::Error::other("blocked")),
                    Duration::from_secs(3600),
                ),
                |c: &Carrier| *c,
                |_: &Carrier| false,
            )
            .await
            .expect("the carrier stays");
            assert_eq!(won, Carrier::TlsTcp);
            assert!(
                calls.load(Ordering::Relaxed) == 1,
                "one more UDP handshake, not a loop"
            );
            assert!(
                start.elapsed() <= policy().tcp_race_delay + LATE + UDP_AGAIN_BUDGET,
                "the try costs at most its budget: {:?}",
                start.elapsed()
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_carrier_whose_connect_lost_a_syn_gives_way_to_udp_inside_the_udp_deadline() {
            // A silence that ends inside the UDP deadline: the carrier's
            // retried SYN lands before the UDP arm's next Initial. Its connect
            // lost a SYN, which a network that only blocks UDP never costs it.
            let calls = Arc::new(AtomicUsize::new(0));
            let won = race_then_udp_again(
                &policy(),
                silent(),
                carrier_after(Duration::from_millis(1200)),
                udp_again(&calls, Ok(Carrier::Udp), Duration::from_millis(30)),
                |c: &Carrier| *c,
                |c: &Carrier| *c == Carrier::TlsTcp,
            )
            .await
            .expect("a dial completes");
            assert_eq!(
                won,
                Carrier::Udp,
                "a carrier that lost a SYN came back from a silence: UDP must be asked again"
            );
            assert_eq!(calls.load(Ordering::Relaxed), 1);
        }

        #[tokio::test(start_paused = true)]
        async fn a_carrier_that_wins_while_udp_still_runs_is_taken_as_it_is() {
            // A UDP-blocked network: the carrier lands within a second while
            // the UDP arm is still inside its deadline. Another UDP handshake
            // would teach nothing and delay every censored dial.
            let calls = Arc::new(AtomicUsize::new(0));
            let won = race_then_udp_again(
                &policy(),
                silent(),
                carrier_after(Duration::from_millis(600)),
                udp_again(&calls, Ok(Carrier::Udp), Duration::ZERO),
                |c: &Carrier| *c,
                |_: &Carrier| false,
            )
            .await
            .expect("the carrier wins");
            assert_eq!(won, Carrier::TlsTcp);
            assert_eq!(calls.load(Ordering::Relaxed), 0);
        }

        #[tokio::test(start_paused = true)]
        async fn a_udp_win_is_never_tried_again() {
            let calls = Arc::new(AtomicUsize::new(0));
            let won = race_then_udp_again(
                &policy(),
                async { Ok(Carrier::Udp) },
                carrier_after(Duration::ZERO),
                udp_again(&calls, Ok(Carrier::Udp), Duration::ZERO),
                |c: &Carrier| *c,
                |_: &Carrier| false,
            )
            .await
            .expect("udp wins");
            assert_eq!(won, Carrier::Udp);
            assert_eq!(calls.load(Ordering::Relaxed), 0);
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
