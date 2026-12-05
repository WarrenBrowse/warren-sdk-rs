//! Abuse by a peer the application talks to, or by a stranger who knows the
//! endpoint id: each test plays one, and passes only when this endpoint holds
//! bounded state, runs bounded work, and sends a bounded number of datagrams
//! to addresses it did not choose.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::{EndpointAddr, TransportAddr};

use crate::keeper::{Message, encode};
use crate::sim::{FULL_BUDGET, SimNet};
use crate::tests::{
    ECHO, EXIT_1, EXIT_2, EXIT_3, Peer, echo_once, keep_talking, peer, peer_with,
    peer_with_held_relay, relay, settled, wait_until,
};
use crate::{PATH_ALPN, is_warren_direct};

/// A bare control connection from `from` to `to` over the relay.
pub(crate) async fn control_over_relay(from: &Peer, to: &Peer) -> Connection {
    let relay_only = EndpointAddr::from_parts(
        to.ep.id(),
        to.ep
            .endpoint()
            .addr()
            .addrs
            .into_iter()
            .filter(|a| matches!(a, TransportAddr::Relay(_))),
    );
    from.ep
        .endpoint()
        .connect(relay_only, PATH_ALPN)
        .await
        .expect("control over the relay")
}

/// Sends `message` on a fresh stream of `conn` and waits until it was read.
pub(crate) async fn send(conn: &Connection, message: &Message) {
    let Ok(mut stream) = conn.open_uni().await else {
        return;
    };
    let _ = stream.write_all(&encode(message)).await;
    let _ = stream.finish();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.stopped()).await;
}

pub(crate) fn fresh(i: u32) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::from(0x2E00_0000 + i), 50_000)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_flooding_fresh_addresses_gets_none_admitted() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert_eq!(echo_once(&conn, b"x").await, b"x");
    let control = control_over_relay(&b, &a).await;

    for i in 0..60 {
        send(&control, &Message::Announce(Some(fresh(i)))).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;

    let admitted = (0..60).filter(|i| a.ep.admits(*fresh(*i).ip())).count();
    assert!(
        admitted <= 1,
        "an announcement introduces one address at a time, none proven: {admitted}"
    );
    assert!(
        a.ep.ingress_len() <= 4,
        "admissions stay bounded: {}",
        a.ep.ingress_len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_pokes_starts_one_dial_back() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert_eq!(echo_once(&conn, b"x").await, b"x");
    let control = control_over_relay(&a, &b).await;

    for _ in 0..30 {
        send(&control, &Message::Poke).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;

    assert!(
        b.ep.dial_backs_started() <= 1,
        "{} dial-backs for one burst of pokes",
        b.ep.dial_backs_started()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_cannot_claim_the_address_of_another_peer() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    let c = peer_with_held_relay(&net, EXIT_3, &map).await;
    a.ep.endpoint().online().await;
    b.ep.endpoint().online().await;
    // C dials A: A knows C's address only from C's own announcement, proven.
    let c_conn = c.ep.connect(a.ep.addr(), ECHO).await.expect("c to a");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&c_conn)).await);
    let b_conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("a to b");
    assert_eq!(echo_once(&b_conn, b"x").await, b"x");
    let c_addr = c.ep.warren_addr().unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let control = control_over_relay(&b, &a).await;

    for _ in 0..5 {
        send(&control, &Message::Announce(Some(c_addr))).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let claimed_for_b =
        a.ep.probes_started()
            .iter()
            .any(|(id, addr)| *id == b.ep.id() && *addr == c_addr);
    assert!(!claimed_for_b, "A never probed C's address on B's word");
    tokio::time::sleep(crate::PATH_IDLE_TIMEOUT).await;
    assert_eq!(echo_once(&c_conn, b"still c").await, b"still c");
    assert!(is_warren_direct(&c_conn), "C's path was not diverted");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_cannot_evict_a_legitimate_introduction() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let p = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    let mallory = peer(&net, EXIT_3, FULL_BUDGET, Some(&map)).await;
    a.ep.endpoint().online().await;
    let p_control = control_over_relay(&p, &a).await;
    send(&p_control, &Message::Hello(p.ep.warren_addr())).await;
    assert!(
        wait_until(Duration::from_secs(5), || a.ep.admits(EXIT_2)).await,
        "P's introduction admits it"
    );

    let m_control = control_over_relay(&mallory, &a).await;
    for i in 0..80 {
        send(&m_control, &Message::Hello(Some(fresh(i)))).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    assert!(a.ep.admits(EXIT_2), "P's introduction survives the flood");
    let admitted = (1..80).filter(|i| a.ep.admits(*fresh(*i).ip())).count();
    assert_eq!(
        admitted, 0,
        "one hello per connection: only the first could count"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn alternating_announcements_cannot_buy_unlimited_probes() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert_eq!(echo_once(&conn, b"x").await, b"x");
    let control = control_over_relay(&b, &a).await;
    let (x1, x2) = (
        SocketAddrV4::new(Ipv4Addr::new(46, 101, 70, 1), 50_001),
        SocketAddrV4::new(Ipv4Addr::new(46, 101, 70, 2), 50_002),
    );

    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    let mut turn = false;
    while tokio::time::Instant::now() < deadline {
        send(
            &control,
            &Message::Announce(Some(if turn { x1 } else { x2 })),
        )
        .await;
        turn = !turn;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    let probes =
        a.ep.probes_started()
            .iter()
            .filter(|(id, _)| *id == b.ep.id())
            .count();
    assert!(
        probes <= 3,
        "{probes} probes bought by alternating two addresses"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_application_decides_who_may_introduce_itself() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let p = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    let mallory = peer(&net, EXIT_3, FULL_BUDGET, Some(&map)).await;
    let known = p.ep.id();
    let a = peer_with(&net, EXIT_1, FULL_BUDGET, Some(&map), |builder| {
        builder.introductions(move |id| id == known)
    })
    .await;
    a.ep.endpoint().online().await;

    let m_control = control_over_relay(&mallory, &a).await;
    send(&m_control, &Message::Hello(mallory.ep.warren_addr())).await;
    let p_control = control_over_relay(&p, &a).await;
    send(&p_control, &Message::Hello(p.ep.warren_addr())).await;

    assert!(
        wait_until(Duration::from_secs(5), || a.ep.admits(EXIT_2)).await,
        "the id the policy accepts is introduced"
    );
    assert!(!a.ep.admits(EXIT_3), "any other id is not");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_spending_its_probes_cannot_starve_another_peers_failover() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer_with_held_relay(&net, EXIT_1, &map).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    let c = peer(&net, EXIT_3, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    c.ep.endpoint().online().await;
    let b_conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("a to b");
    assert_eq!(echo_once(&b_conn, b"x").await, b"x");
    let c_conn = a.ep.connect(c.ep.addr(), ECHO).await.expect("a to c");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&c_conn)).await);
    let (echoed, _talker) = keep_talking(c_conn.clone());
    assert!(
        settled(&c_conn, &echoed).await,
        "the connection settles first"
    );
    let control = control_over_relay(&b, &a).await;
    for i in 0..20 {
        send(&control, &Message::Announce(Some(fresh(i)))).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let new_exit = Ipv4Addr::new(78, 46, 10, 1);
    c.handle.move_to(new_exit);
    let mut watch = c.ep.watch_warren_addr();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        watch.wait_for(|w| w.is_some_and(|addr| *addr.ip() == new_exit)),
    )
    .await;
    let moved = c.ep.warren_addr().expect("c has a new address");

    let probed = wait_until(Duration::from_secs(30), || {
        a.ep.probes_started().contains(&(c.ep.id(), moved))
    })
    .await;
    assert!(probed, "C's new address was probed despite B's probes");
    // The old address no longer exists in the simulated internet: a Warren
    // path still selected and carrying data past the idle timeout carries
    // C's new address.
    tokio::time::sleep(crate::PATH_IDLE_TIMEOUT + Duration::from_secs(1)).await;
    let before = echoed.load(Ordering::Relaxed);
    let flowing = wait_until(Duration::from_secs(20), || {
        is_warren_direct(&c_conn) && echoed.load(Ordering::Relaxed) > before
    })
    .await;
    assert!(flowing, "C is back on Warren and data flows");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_opening_control_connections_in_a_loop_keeps_one_alive() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    a.ep.endpoint().online().await;
    // B dials A: A only accepted B's application connection.
    let conn = b.ep.connect(a.ep.addr(), ECHO).await.expect("b to a");
    assert_eq!(echo_once(&conn, b"x").await, b"x");

    let mut surplus = Vec::new();
    for _ in 0..30 {
        surplus.push(control_over_relay(&b, &a).await);
    }

    let bounded = wait_until(Duration::from_secs(5), || {
        surplus
            .iter()
            .filter(|c| c.close_reason().is_none())
            .count()
            <= 1
    })
    .await;
    let live = surplus
        .iter()
        .filter(|c| c.close_reason().is_none())
        .count();
    assert!(
        bounded,
        "{live} control connections from one peer kept alive"
    );
}

/// A stranger: a bare iroh endpoint that reaches `to` over the relay only.
pub(crate) async fn stranger_control(
    map: &iroh::RelayMap,
    to: &Peer,
) -> (iroh::Endpoint, Connection) {
    let ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .clear_ip_transports()
        .relay_mode(iroh::RelayMode::Custom(map.clone()))
        .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
        .bind()
        .await
        .expect("stranger bind");
    let relay_only = EndpointAddr::from_parts(
        to.ep.id(),
        to.ep
            .endpoint()
            .addr()
            .addrs
            .into_iter()
            .filter(|a| matches!(a, TransportAddr::Relay(_))),
    );
    let conn = ep
        .connect(relay_only, PATH_ALPN)
        .await
        .expect("stranger over the relay");
    (ep, conn)
}

#[tokio::test(flavor = "multi_thread")]
async fn strangers_spending_the_shared_hello_budget_cannot_deny_a_connected_peer() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    a.ep.endpoint().online().await;
    let conn = b.ep.connect(a.ep.addr(), ECHO).await.expect("b to a");
    assert_eq!(echo_once(&conn, b"x").await, b"x");
    let mut strangers = Vec::new();
    for i in 0..24 {
        let (ep, control) = stranger_control(&map, &a).await;
        send(&control, &Message::Hello(Some(fresh(i)))).await;
        strangers.push((ep, control));
    }

    // B moved to an address on another exit; its announcement introduces it.
    let moved = SocketAddrV4::new(Ipv4Addr::new(78, 46, 20, 1), 50_000);
    let b_control = control_over_relay(&b, &a).await;
    send(&b_control, &Message::Announce(Some(moved))).await;

    assert!(
        wait_until(Duration::from_secs(5), || a.ep.admits(*moved.ip())).await,
        "the connected peer's new address is admitted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_peer_cannot_claim_the_port_of_another_client_of_its_exit() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    // Another subscriber of B's exit, with its own forwarded port.
    let (neighbour, _handle) = net.socket(EXIT_2, true, FULL_BUDGET);
    let neighbour =
        (*crate::DatagramPlane::watch_public_addr(&neighbour).borrow()).expect("neighbour address");
    a.ep.endpoint().online().await;
    let conn = b.ep.connect(a.ep.addr(), ECHO).await.expect("b to a");
    assert_eq!(echo_once(&conn, b"x").await, b"x");
    let own = b.ep.warren_addr().expect("b has an address");
    assert!(
        wait_until(Duration::from_secs(5), || a.ep.proven_of(b.ep.id())
            == Some(own))
        .await,
        "a handshake with b's key proves the address b announced"
    );
    let control = control_over_relay(&b, &a).await;

    send(&control, &Message::Announce(Some(neighbour))).await;
    tokio::time::sleep(crate::probe::PROBE_BUDGET + Duration::from_secs(1)).await;

    assert_eq!(
        a.ep.proven_of(b.ep.id()),
        Some(own),
        "the port of another client b named is never proven for b"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn strangers_holding_pending_slots_cannot_shut_out_a_connected_peer() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    a.ep.endpoint().online().await;
    // 64 ids each hold a pending control connection and reopen it at once
    // when it is closed.
    let mut strangers = tokio::task::JoinSet::new();
    let a_addr = a.ep.endpoint().addr();
    let filled = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for _ in 0..64 {
        let (map, a_addr, filled) = (map.clone(), a_addr.clone(), filled.clone());
        strangers.spawn(async move {
            let ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
                .clear_ip_transports()
                .relay_mode(iroh::RelayMode::Custom(map))
                .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
                .bind()
                .await
                .expect("stranger bind");
            let relay_only = EndpointAddr::from_parts(
                a_addr.id,
                a_addr
                    .addrs
                    .iter()
                    .filter(|t| matches!(t, TransportAddr::Relay(_)))
                    .cloned(),
            );
            let mut first = true;
            loop {
                if let Ok(conn) = ep.connect(relay_only.clone(), PATH_ALPN).await {
                    if first {
                        filled.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        first = false;
                    }
                    conn.closed().await;
                }
            }
        });
    }
    assert!(
        wait_until(Duration::from_secs(30), || {
            filled.load(std::sync::atomic::Ordering::Relaxed) == 64
        })
        .await
    );

    let conn = b.ep.connect(a.ep.addr(), ECHO).await.expect("b to a");
    assert_eq!(echo_once(&conn, b"x").await, b"x");

    assert!(
        wait_until(Duration::from_secs(10), || b.ep.announcements_received()
            >= 1)
        .await,
        "a holds b's control connection and announces on it"
    );
}

/// Holds every `PATH_ALPN` connection it accepts, so only the dialer can end
/// one.
#[derive(Debug, Clone)]
struct Hold(tokio::sync::mpsc::UnboundedSender<Connection>);

impl iroh::protocol::ProtocolHandler for Hold {
    async fn accept(&self, connection: Connection) -> Result<(), iroh::protocol::AcceptError> {
        let _ = self.0.send(connection);
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_control_connection_outlives_no_peer_entry() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    // B accepts the control protocol but not the application's ALPN.
    let (socket, _handle) = net.socket(EXIT_2, true, FULL_BUDGET);
    let b = crate::tests::with_test_relay(
        crate::WarrenEndpoint::builder(socket).ingress(crate::IngressPolicy::Open),
        &map,
    )
    .await
    .bind()
    .await
    .expect("bind");
    let (held_tx, mut held_rx) = tokio::sync::mpsc::unbounded_channel();
    let _router = iroh::protocol::Router::builder(b.endpoint().clone())
        .accept(PATH_ALPN, Hold(held_tx))
        .spawn();
    b.endpoint().online().await;

    assert!(
        a.ep.connect(b.addr(), ECHO).await.is_err(),
        "b refuses the ALPN"
    );
    let mut held = Vec::new();
    while let Ok(Some(conn)) =
        tokio::time::timeout(Duration::from_millis(500), held_rx.recv()).await
    {
        held.push(conn);
    }
    assert!(!held.is_empty(), "the warm-up reached b");

    let closed = wait_until(
        crate::keeper::UNCONNECTED_GRACE + Duration::from_secs(5),
        || held.iter().all(|c| c.close_reason().is_some()),
    )
    .await;
    assert!(closed, "the warm-up went with the peer entry");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_id_holding_an_application_connection_hears_nothing() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let stranger = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    let a = peer_with(&net, EXIT_1, FULL_BUDGET, Some(&map), |builder| {
        builder.introductions(|_| false)
    })
    .await;
    a.ep.endpoint().online().await;
    stranger.ep.endpoint().online().await;

    let conn = stranger
        .ep
        .connect(a.ep.addr(), ECHO)
        .await
        .expect("over the relay");
    assert_eq!(echo_once(&conn, b"x").await, b"x");
    tokio::time::sleep(Duration::from_secs(3)).await;

    assert_eq!(
        stranger.ep.announcements_received(),
        0,
        "a never announced its Warren address to an id its policy refuses"
    );
    assert_eq!(a.ep.tracked_peers(), 0, "and keeps no state for it");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_cannot_park_datagrams_on_an_endpoint_that_does_not_take_them() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;

    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");

    assert_eq!(conn.max_datagram_size(), None, "b grants no datagram room");
    assert!(conn.send_datagram(vec![0u8; 100].into()).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn datagrams_on_a_control_connection_are_read_and_dropped() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    // An application that takes datagrams turns them on for every connection.
    let a = peer_with(&net, EXIT_1, FULL_BUDGET, Some(&map), |builder| {
        builder.datagram_receive_buffer(64 * 1024)
    })
    .await;
    let b = peer_with(&net, EXIT_2, FULL_BUDGET, Some(&map), |builder| {
        builder.datagram_receive_buffer(64 * 1024)
    })
    .await;
    b.ep.endpoint().online().await;
    let control = control_over_relay(&a, &b).await;

    for _ in 0..100 {
        control
            .send_datagram_wait(vec![0u8; 1000].into())
            .await
            .expect("b grants datagram room");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }

    let drained = wait_until(Duration::from_secs(5), || {
        b.ep.control_datagrams_dropped() >= 90
    })
    .await;
    assert!(
        drained,
        "the control reader drains what a peer sends: {}",
        b.ep.control_datagrams_dropped()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dial_back_whose_job_is_aborted_closes_its_connection() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    // B holds every control connection it accepts: only A can end one.
    let (socket, _handle) = net.socket(EXIT_2, true, FULL_BUDGET);
    let b = crate::tests::with_test_relay(
        crate::WarrenEndpoint::builder(socket).ingress(crate::IngressPolicy::Open),
        &map,
    )
    .await
    .bind()
    .await
    .expect("bind");
    let (held_tx, mut held_rx) = tokio::sync::mpsc::unbounded_channel();
    let _router = iroh::protocol::Router::builder(b.endpoint().clone())
        .accept(PATH_ALPN, Hold(held_tx))
        .spawn();
    b.endpoint().online().await;
    a.ep.add_peer_addr(b.addr());

    let job = tokio::spawn(a.ep.dial_back_job(b.id()));
    let held = tokio::time::timeout(Duration::from_secs(5), held_rx.recv())
        .await
        .expect("the dial-back reached b")
        .expect("held");
    job.abort();

    let closed = wait_until(Duration::from_secs(3), || held.close_reason().is_some()).await;
    assert!(
        closed,
        "nothing outlives the aborted job to keep the connection open"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_id_the_policy_revokes_is_forgotten_once_its_connections_close() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let allowed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let policy = std::sync::Arc::clone(&allowed);
    let a = peer_with(&net, EXIT_1, FULL_BUDGET, Some(&map), move |builder| {
        builder.introductions(move |_| policy.load(Ordering::Relaxed))
    })
    .await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    a.ep.endpoint().online().await;
    let conn = b.ep.connect(a.ep.addr(), ECHO).await.expect("connect");
    assert_eq!(echo_once(&conn, b"x").await, b"x");
    assert!(wait_until(Duration::from_secs(3), || a.ep.tracked_peers() == 1).await);

    allowed.store(false, Ordering::Relaxed);
    conn.close(0u32.into(), b"");

    let forgotten = wait_until(Duration::from_secs(5), || a.ep.tracked_peers() == 0).await;
    assert!(
        forgotten,
        "a keeps nothing for a revoked id whose connections ended"
    );
    assert!(
        b.ep.connect(a.ep.addr(), ECHO).await.is_ok(),
        "the application decides on new connections itself"
    );
    assert_eq!(a.ep.tracked_peers(), 0, "but the keeper takes none from it");
}

/// A peer on a Warren-direct connection that announces no address, then its
/// address, over and over, cannot make this endpoint signal that a Warren path
/// is obtainable: it already runs on one.
#[tokio::test(flavor = "multi_thread")]
async fn a_direct_peer_flipping_its_announcement_fires_no_regain_event() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let own = b.ep.warren_addr().expect("b has an address");
    let control = control_over_relay(&b, &a).await;
    let before = a.ep.rejoin_events();

    for _ in 0..5 {
        send(&control, &Message::Announce(None)).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        send(&control, &Message::Announce(Some(own))).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
    }

    assert_eq!(
        a.ep.rejoin_events(),
        before,
        "no event on a direct connection"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), a.ep.warren_regainable(b.ep.id()))
            .await
            .is_err(),
        "nothing to regain on a direct connection"
    );
}

/// A stranger opening and closing connections to this endpoint creates and
/// removes inbound entries at its own rate; none of them was ever let go, so
/// none wakes the waiters of other peers.
#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_churning_connections_wakes_no_regain_waiter() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let c = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    a.ep.endpoint().online().await;
    let before = a.ep.rejoin_events();

    for _ in 0..5 {
        let conn = c.ep.connect(a.ep.addr(), ECHO).await.expect("connect");
        assert_eq!(echo_once(&conn, b"x").await, b"x");
        conn.close(0u32.into(), b"bye");
        assert!(
            wait_until(Duration::from_secs(5), || a.ep.tracked_peers() == 0).await,
            "the stranger's entry goes with its connection"
        );
    }

    assert_eq!(
        a.ep.rejoin_events(),
        before,
        "no wake for entries never let go"
    );
}

/// A peer we only accepted aims our call-ins at a host of its choice no more
/// than it aims probes: an address it announces on an IP its traffic was
/// never proven on gets the probe budget (a burst of 3, then one a minute),
/// and announcing its own address over and over cannot make us call in
/// faster than the call-in budget (a burst of 4, then one every 4 s).
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_cannot_aim_our_call_ins_off_its_exit_nor_hurry_them() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    // c's first connection must start on Warren (see `with_held_test_relay`).
    let c = peer_with_held_relay(&net, EXIT_2, &map).await;
    a.ep.endpoint().online().await;
    let conn = c.ep.connect(a.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);
    let own = c.ep.warren_addr().expect("c has an address");
    let control = control_over_relay(&c, &a).await;
    let elsewhere = SocketAddrV4::new(EXIT_3, own.port());

    assert!(
        wait_until(Duration::from_secs(10), || a
            .ep
            .proven_of(c.ep.id())
            .is_some())
        .await,
        "a proves the address c's traffic comes from"
    );
    // c's tunnel goes, so a's side of the connection loses its Warren path,
    // and c names an address on another exit, again and again (its keeper
    // may still announce its own address in between).
    c.handle.down();
    let down = std::time::Instant::now();
    while down.elapsed() < Duration::from_secs(15) {
        send(&control, &Message::Announce(Some(elsewhere))).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let off_exit = |list: &[(iroh::EndpointId, SocketAddrV4)]| {
        list.iter().filter(|(_, t)| *t.ip() == EXIT_3).count()
    };
    let aimed = off_exit(&a.ep.call_ins_started());
    assert!(
        aimed <= 3,
        "{aimed} call-ins in 15 s to an address off the peer's exit"
    );

    // Its own address, announced again and again: call-ins go there, at the
    // call-in budget's pace.
    while down.elapsed() < Duration::from_secs(35) {
        send(&control, &Message::Announce(Some(own))).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let call_ins = a.ep.call_ins_started();
    let home = call_ins.iter().filter(|(_, t)| *t == own).count();
    assert!(home > 0, "a calls in to the peer's own address");
    assert_eq!(off_exit(&call_ins), aimed, "and no longer off its exit");
    assert!(home <= 4 + 35 / 4 + 1, "{home} call-ins in 35 s");
}
