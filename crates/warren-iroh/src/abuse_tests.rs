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
    ECHO, EXIT_1, EXIT_2, EXIT_3, Peer, echo_once, keep_talking, peer, peer_with, relay, settled,
    wait_until,
};
use crate::{PATH_ALPN, is_warren_direct};

/// A bare control connection from `from` to `to` over the relay.
async fn control_over_relay(from: &Peer, to: &Peer) -> Connection {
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
async fn send(conn: &Connection, message: &Message) {
    let Ok(mut stream) = conn.open_uni().await else {
        return;
    };
    let _ = stream.write_all(&encode(message)).await;
    let _ = stream.finish();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.stopped()).await;
}

fn fresh(i: u32) -> SocketAddrV4 {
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
    assert_eq!(admitted, 0, "no unproven address is admitted");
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
    let c = peer(&net, EXIT_3, FULL_BUDGET, Some(&map)).await;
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
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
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
