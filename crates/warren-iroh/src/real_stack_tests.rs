//! Two `WarrenEndpoint`s over real `SupervisedUdpSocket`s and the SDK's
//! netstack, against in-process exits whose NAT behaves like the fleet's
//! (see [`crate::exits`]), in three variants:
//!
//! - (a) today's fleet: inbound DNAT only, outbound from a fresh port per
//!   destination, no path between two clients of one exit;
//! - (b) source-stable mappings on both exits;
//! - (c) both peers on the same exit, which hairpins.

use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::RelayMap;
use iroh::protocol::Router;
use tokio::sync::watch;
use warren_sdk::{SupervisedUdpSocket, UdpEpoch};

use crate::exits::{Answer, Exit, Internet, Tunnel};
use crate::tests::{ECHO, Echo, echo_once, keep_talking, relay, selected, settled, wait_until};
use crate::{PATH_ALPN, WarrenEndpoint, is_warren_direct};

const PORT: u16 = 41_641;
/// An inner MTU of 1280: 1252 bytes of UDP payload.
const INNER: usize = 1280;
const E1: Ipv4Addr = Ipv4Addr::new(51, 15, 20, 1);
const E2: Ipv4Addr = Ipv4Addr::new(95, 216, 30, 1);
const E3: Ipv4Addr = Ipv4Addr::new(65, 108, 40, 1);
const E4: Ipv4Addr = Ipv4Addr::new(46, 101, 60, 1);

/// A peer whose tunnel the test moves between exits, as the supervisor does.
struct StackPeer {
    ep: WarrenEndpoint,
    epochs: watch::Sender<Option<UdpEpoch>>,
    tunnel: Mutex<Option<Tunnel>>,
    _router: Router,
}

impl StackPeer {
    async fn on(exit: &Arc<Exit>, relay: &RelayMap) -> Self {
        Self::bind(exit, relay, false).await
    }

    /// A dialer whose first connection to a peer it reaches over Warren
    /// starts there (see [`crate::tests::with_held_test_relay`]).
    async fn dialer_on(exit: &Arc<Exit>, relay: &RelayMap) -> Self {
        Self::bind(exit, relay, true).await
    }

    async fn bind(exit: &Arc<Exit>, relay: &RelayMap, held: bool) -> Self {
        let tunnel = exit.attach(INNER);
        let (epochs, rx) = watch::channel(Some(tunnel.epoch.clone()));
        let socket = SupervisedUdpSocket::over_netstack_epochs(rx, PORT);
        let builder = WarrenEndpoint::builder(socket).alpns(vec![ECHO.to_vec()]);
        let builder = if held {
            crate::tests::with_held_test_relay(builder, relay).await
        } else {
            crate::tests::with_test_relay(builder, relay).await
        };
        let ep = builder.bind().await.expect("bind");
        let mut public = ep.watch_warren_addr();
        let _ =
            tokio::time::timeout(Duration::from_secs(10), public.wait_for(Option::is_some)).await;
        let router = Router::builder(ep.endpoint().clone())
            .accept(ECHO, Echo)
            .accept(PATH_ALPN, ep.path_protocol())
            .spawn();
        ep.endpoint().online().await;
        Self {
            ep,
            epochs,
            tunnel: Mutex::new(Some(tunnel)),
            _router: router,
        }
    }

    /// The tunnel goes down: the exit forgets this client.
    fn down(&self) {
        if let Some(tunnel) = self.tunnel.lock().unwrap().take() {
            tunnel.tear_down();
        }
        self.epochs.send_replace(None);
    }

    /// A new epoch on `exit` (a failover when it is another exit).
    fn up(&self, exit: &Arc<Exit>) {
        let tunnel = exit.attach(INNER);
        self.epochs.send_replace(Some(tunnel.epoch.clone()));
        *self.tunnel.lock().unwrap() = Some(tunnel);
    }

    fn move_to(&self, exit: &Arc<Exit>) {
        self.down();
        self.up(exit);
    }

    fn set_inner_mtu(&self, inner: usize) {
        if let Some(tunnel) = self.tunnel.lock().unwrap().as_ref() {
            tunnel.budget.store(inner, Ordering::Relaxed);
        }
    }
}

async fn pair(
    internet: &Internet,
    a_exit: &Arc<Exit>,
    b_exit: &Arc<Exit>,
    relay: &RelayMap,
) -> (StackPeer, StackPeer, iroh::endpoint::Connection) {
    let _ = internet;
    let a = StackPeer::dialer_on(a_exit, relay).await;
    let b = StackPeer::on(b_exit, relay).await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(
        wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await,
        "direct from the start: {:?}",
        selected(&conn)
    );
    (a, b, conn)
}

/// The connection regains a Warren path and keeps it past the idle timeout.
async fn regains(conn: &iroh::endpoint::Connection) {
    // A path to an address that just went away still reads as selected until
    // it is given up: only a Warren path that outlives the idle timeout counts.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            wait_until(remaining, || is_warren_direct(conn)).await,
            "selected path stayed {:?}",
            selected(conn)
        );
        tokio::time::sleep(crate::PATH_IDLE_TIMEOUT + Duration::from_secs(1)).await;
        if is_warren_direct(conn) {
            return;
        }
    }
}

// (a) today's fleet ---------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn fleet_two_exits_carry_a_transfer_over_the_warren_path() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let (_a, _b, conn) = pair(
        &net,
        &net.exit(E1, false, false),
        &net.exit(E2, false, false),
        &map,
    )
    .await;

    let payload = vec![0x5A; 256 * 1024];
    assert_eq!(echo_once(&conn, &payload).await, payload);
    assert!(is_warren_direct(&conn));
}

#[tokio::test(flavor = "multi_thread")]
async fn fleet_one_peer_failing_over_comes_back_onto_warren() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let (_a, b, conn) = pair(
        &net,
        &net.exit(E1, false, false),
        &net.exit(E2, false, false),
        &map,
    )
    .await;
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    b.move_to(&net.exit(E3, false, false));

    regains(&conn).await;
    assert!(!talker.is_finished(), "the stream never broke");
}

#[tokio::test(flavor = "multi_thread")]
async fn fleet_both_peers_failing_over_at_once_converge_onto_warren() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let (a, b, conn) = pair(
        &net,
        &net.exit(E1, false, false),
        &net.exit(E2, false, false),
        &map,
    )
    .await;
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    a.move_to(&net.exit(E3, false, false));
    b.move_to(&net.exit(E4, false, false));

    regains(&conn).await;
    assert!(!talker.is_finished(), "the stream never broke");
}

#[tokio::test(flavor = "multi_thread")]
async fn fleet_a_renewal_answered_with_another_port_keeps_the_warren_path() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let b_exit = net.exit_with_lifetime(E2, false, false, 4);
    let (_a, b, conn) = pair(&net, &net.exit(E1, false, false), &b_exit, &map).await;
    let first = b.ep.warren_addr();
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);
    // The next renewal, once the pair is up, is answered with another port.
    b_exit.answer(&[Answer::Rotate, Answer::Grant]);

    let rotated = wait_until(Duration::from_secs(10), || b.ep.warren_addr() != first).await;
    assert!(rotated, "the renewal moved the port");

    regains(&conn).await;
    assert!(!talker.is_finished(), "the stream never broke");
}

#[tokio::test(flavor = "multi_thread")]
async fn fleet_a_refused_mapping_leaves_the_relay_carrying_and_nothing_announced() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let b_exit = net.exit(E2, false, false);
    b_exit.answer(&[Answer::Refuse(
        warrenguard_natpmp_protocol::ResultCode::NotAuthorized,
    )]);
    let a = StackPeer::on(&net.exit(E1, false, false), &map).await;
    let b = StackPeer::on(&b_exit, &map).await;

    assert_eq!(b.ep.warren_addr(), None, "no mapping, no address");
    let conn =
        a.ep.connect(b.ep.addr(), ECHO)
            .await
            .expect("connect over the relay");
    assert_eq!(echo_once(&conn, b"relay").await, b"relay");
    assert!(!is_warren_direct(&conn));
}

#[tokio::test(flavor = "multi_thread")]
async fn fleet_a_tunnel_gap_on_the_same_exit_comes_back_onto_warren() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let b_exit = net.exit(E2, false, false);
    let (_a, b, conn) = pair(&net, &net.exit(E1, false, false), &b_exit, &map).await;
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    b.down();
    tokio::time::sleep(Duration::from_secs(3)).await;
    b.up(&b_exit);

    regains(&conn).await;
    assert!(!talker.is_finished(), "the stream never broke");
}

#[tokio::test(flavor = "multi_thread")]
async fn fleet_a_budget_drop_below_quic_rides_the_relay_until_it_recovers() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let (a, _b, conn) = pair(
        &net,
        &net.exit(E1, false, false),
        &net.exit(E2, false, false),
        &map,
    )
    .await;
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    // The TLS-over-TCP carrier's inner MTU: 1072 bytes of UDP payload.
    a.set_inner_mtu(1100);
    assert!(
        wait_until(Duration::from_secs(20), || !is_warren_direct(&conn)).await,
        "no Warren path below the QUIC minimum"
    );
    let before = echoed.load(Ordering::Relaxed);
    assert!(
        wait_until(Duration::from_secs(20), || echoed.load(Ordering::Relaxed)
            > before)
        .await,
        "the relay carries the stream"
    );
    a.set_inner_mtu(INNER);

    regains(&conn).await;
    assert!(!talker.is_finished(), "the stream never broke");
}

#[tokio::test(flavor = "multi_thread")]
async fn fleet_a_silent_peer_is_let_go_onto_the_relay() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let (_a, b, conn) = pair(
        &net,
        &net.exit(E1, false, false),
        &net.exit(E2, false, false),
        &map,
    )
    .await;
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    b.down();

    let released = wait_until(Duration::from_secs(45), || {
        conn.paths().iter().any(|p| p.is_selected() && p.is_relay())
    })
    .await;
    assert!(released, "selected: {:?}", selected(&conn));
    let before = echoed.load(Ordering::Relaxed);
    assert!(
        wait_until(Duration::from_secs(20), || echoed.load(Ordering::Relaxed)
            > before)
        .await,
        "the relay carries the stream"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn fleet_two_peers_on_one_exit_without_a_hairpin_use_the_relay() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let exit = net.exit(E1, false, false);
    let a = StackPeer::on(&exit, &map).await;
    let b = StackPeer::on(&exit, &map).await;

    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");

    assert_eq!(echo_once(&conn, b"same exit").await, b"same exit");
    assert!(
        !is_warren_direct(&conn),
        "no path between two clients of one exit"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dropping_the_endpoint_releases_the_mapping_at_the_exit() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let exit = net.exit(E1, false, false);
    let a = StackPeer::on(&exit, &map).await;
    assert_eq!(exit.mapped_ports(), 1);

    drop(a);

    let released = wait_until(Duration::from_secs(5), || exit.mapped_ports() == 0).await;
    assert!(released, "the mapping is deleted, not left renewing");
}

// (b) source-stable mappings ------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn stable_mappings_are_requested_from_the_mapped_socket_and_carry_the_transfer() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let a_exit = net.exit(E1, true, false);
    let (_a, _b, conn) = pair(&net, &a_exit, &net.exit(E2, true, false), &map).await;

    let payload = vec![0x5A; 256 * 1024];
    assert_eq!(echo_once(&conn, &payload).await, payload);
    assert!(is_warren_direct(&conn));
    assert!(
        a_exit.maps().iter().all(|(src, _)| src.port() == PORT),
        "the consent signal: every request from the mapped port"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn stable_one_peer_failing_over_comes_back_onto_warren() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let (_a, b, conn) = pair(
        &net,
        &net.exit(E1, true, false),
        &net.exit(E2, true, false),
        &map,
    )
    .await;
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    b.move_to(&net.exit(E3, true, false));

    regains(&conn).await;
    assert!(!talker.is_finished(), "the stream never broke");
}

#[tokio::test(flavor = "multi_thread")]
async fn stable_both_peers_failing_over_at_once_converge_onto_warren() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let (a, b, conn) = pair(
        &net,
        &net.exit(E1, true, false),
        &net.exit(E2, true, false),
        &map,
    )
    .await;
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    a.move_to(&net.exit(E3, true, false));
    b.move_to(&net.exit(E4, true, false));

    regains(&conn).await;
    assert!(!talker.is_finished(), "the stream never broke");
}

// (c) one exit that hairpins ------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn one_hairpinning_exit_carries_a_transfer_between_its_two_clients() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let exit = net.exit(E1, true, true);
    let (_a, _b, conn) = pair(&net, &exit, &exit, &map).await;

    let payload = vec![0x5A; 128 * 1024];
    assert_eq!(echo_once(&conn, &payload).await, payload);
    assert!(is_warren_direct(&conn));
}

#[tokio::test(flavor = "multi_thread")]
async fn one_hairpinning_exit_keeps_the_path_when_a_peer_fails_over_to_it() {
    let (map, _relay) = relay().await;
    let net = Internet::default();
    let shared = net.exit(E1, true, true);
    let (_a, b, conn) = pair(&net, &shared, &net.exit(E2, true, true), &map).await;
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    // B fails over onto A's exit: the path now hairpins.
    b.move_to(&shared);

    regains(&conn).await;
    assert!(!talker.is_finished(), "the stream never broke");
}

/// The in-process transfer bench: each peer on its own runtime, with named
/// threads, so a profiler can attribute the CPU of the listener and of the
/// dialer. `WARREN_BENCH_MB` (default 200) is echoed back, so both sides
/// send and receive the same amount.
#[test]
#[ignore = "a bench, run by hand under a profiler"]
fn bench_in_process_transfer() {
    let runtime = |name: &str| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name(name)
            .enable_all()
            .build()
            .expect("runtime")
    };
    let (shared, listener_rt, dialer_rt) = (
        runtime("bench-shared"),
        runtime("bench-listener"),
        runtime("bench-dialer"),
    );
    let (map, _relay) = shared.block_on(relay());
    let net = Internet::default();
    let (a_exit, b_exit) = (net.exit(E1, false, false), net.exit(E2, false, false));
    let listener = listener_rt.block_on(StackPeer::on(&b_exit, &map));
    let dialer = dialer_rt.block_on(StackPeer::on(&a_exit, &map));
    let bytes: usize = std::env::var("WARREN_BENCH_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200)
        * 1_000_000;
    let target = listener.ep.addr();

    dialer_rt.block_on(async {
        let conn = dialer.ep.connect(target, ECHO).await.expect("connect");
        assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
        let (mut send, mut recv) = conn.open_bi().await.expect("stream");
        let start = std::time::Instant::now();
        let writer = tokio::spawn(async move {
            let chunk = vec![0x5Au8; 64 * 1024];
            let mut left = bytes;
            while left > 0 {
                let n = left.min(chunk.len());
                send.write_all(&chunk[..n]).await.expect("write");
                left -= n;
            }
            send.finish().expect("finish");
        });
        let mut buf = vec![0u8; 256 * 1024];
        let mut got = 0;
        while let Some(n) = recv.read(&mut buf).await.expect("read") {
            got += n;
        }
        writer.await.expect("writer");
        let span = start.elapsed();
        println!(
            "BENCH bytes={got} secs={:.2} mbps_each_way={:.1} path={}",
            span.as_secs_f64(),
            got as f64 * 8.0 / span.as_secs_f64() / 1e6,
            if is_warren_direct(&conn) {
                "warren"
            } else {
                "relay"
            }
        );
    });
    drop(listener);
    drop(dialer);
}
