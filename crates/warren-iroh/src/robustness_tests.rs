//! What the keeper owes a live connection beyond a single failover: who may
//! speak to it, what it announces and when, and when it lets go.

use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use iroh::{EndpointAddr, TransportAddr};

use crate::sim::{FULL_BUDGET, SimNet};
use crate::tests::{
    ECHO, EXIT_1, EXIT_2, EXIT_3, echo_once, keep_talking, peer, relay, selected, settled,
    wait_until,
};
use crate::{PATH_ALPN, is_warren_direct, warren_transport_addr};

#[tokio::test(flavor = "multi_thread")]
async fn a_scanner_that_knows_the_address_gets_no_answer() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let scanner = peer(&net, EXIT_3, FULL_BUDGET, Some(&map)).await;
    let target = EndpointAddr::from_parts(
        a.ep.id(),
        [warren_transport_addr(a.ep.warren_addr().unwrap())],
    );

    let answered = tokio::time::timeout(
        Duration::from_secs(3),
        scanner.ep.endpoint().connect(target, PATH_ALPN),
    )
    .await;

    assert!(
        !matches!(answered, Ok(Ok(_))),
        "the handshake never completes"
    );
    assert!(
        a.ep.ingress_dropped() > 0,
        "the Initials were dropped before iroh"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bare_keeper_connection_cannot_get_its_address_admitted() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let mallory = peer(&net, EXIT_3, FULL_BUDGET, Some(&map)).await;
    a.ep.endpoint().online().await;
    mallory.ep.endpoint().online().await;
    let relay_only = EndpointAddr::from_parts(
        a.ep.id(),
        a.ep.endpoint()
            .addr()
            .addrs
            .into_iter()
            .filter(|t| matches!(t, TransportAddr::Relay(_))),
    );
    let conn = mallory
        .ep
        .endpoint()
        .connect(relay_only, PATH_ALPN)
        .await
        .expect("relay");
    let mut stream = conn.open_uni().await.unwrap();
    let announce =
        crate::keeper::encode(&crate::keeper::Message::Announce(mallory.ep.warren_addr()));
    stream.write_all(&announce).await.unwrap();
    stream.finish().unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.stopped()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert!(
        a.ep.announcements_received() >= 1,
        "the announcement arrived"
    );
    assert!(!a.ep.admits(EXIT_3), "and changed nothing");
    assert_eq!(
        a.ep.tracked_peers(),
        0,
        "no state for a peer with no application connection"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_keeper_forgets_a_peer_with_its_last_connection() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert_eq!(echo_once(&conn, b"x").await, b"x");
    assert!(a.ep.admits(EXIT_2));

    conn.close(0u32.into(), b"bye");
    let forgotten = wait_until(Duration::from_secs(5), || a.ep.tracked_peers() == 0).await;

    assert!(forgotten, "still tracking {} peers", a.ep.tracked_peers());
    assert!(!a.ep.admits(EXIT_2), "its admission went with it");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gap_that_gives_the_same_address_back_is_announced_once_when_it_ends() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    a.ep.endpoint().online().await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert_eq!(echo_once(&conn, b"x").await, b"x");
    // A move of the dialer reaches the peer over the relay path only, and
    // the dialer's first announcement is in before counting starts.
    assert!(
        wait_until(Duration::from_secs(10), || {
            conn.paths().iter().any(|p| p.is_relay()) && b.ep.announcements_received() >= 1
        })
        .await
    );
    let before = b.ep.announcements_received();

    a.handle.gap(Duration::from_secs(1)).await;
    // The end of the gap is announced, so a peer that let the dialer go
    // meanwhile learns it is back; once, not on every tick.
    assert!(
        wait_until(Duration::from_secs(10), || b.ep.announcements_received()
            > before)
        .await,
        "the end of a gap is announced"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    let after_gap = b.ep.announcements_received();
    assert_eq!(after_gap, before + 1, "one announcement for one gap");

    a.handle.move_to(EXIT_3);
    let announced = wait_until(Duration::from_secs(10), || {
        b.ep.announcements_received() > after_gap
    })
    .await;
    assert!(announced, "a real move is announced");
}

#[tokio::test(flavor = "multi_thread")]
async fn both_peers_failing_over_at_once_converge_back_onto_warren() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    a.handle.move_to(EXIT_3);
    b.handle.move_to(Ipv4Addr::new(46, 101, 60, 1));
    let before = echoed.load(Ordering::Relaxed);

    assert!(
        wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await,
        "the old path is given up"
    );
    let regained = wait_until(Duration::from_secs(40), || is_warren_direct(&conn)).await;
    assert!(regained, "selected path stayed {:?}", selected(&conn));
    tokio::time::sleep(crate::PATH_IDLE_TIMEOUT + Duration::from_secs(1)).await;
    assert!(is_warren_direct(&conn), "the regained path lives");
    assert!(echoed.load(Ordering::Relaxed) > before, "data kept flowing");
    assert!(!talker.is_finished(), "the stream never broke");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_never_comes_back_over_warren_is_let_go_onto_the_relay() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    // B's tunnel stays down: its relay still works, its Warren path never
    // comes back.
    b.handle.down();

    let released = wait_until(Duration::from_secs(40), || {
        conn.paths().iter().any(|p| p.is_selected() && p.is_relay())
    })
    .await;
    assert!(
        released,
        "the relay is selected again: {:?}",
        selected(&conn)
    );
    let before = echoed.load(Ordering::Relaxed);
    assert!(
        wait_until(Duration::from_secs(20), || echoed.load(Ordering::Relaxed)
            > before)
        .await,
        "and carries the stream"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_announcing_no_warren_address_is_let_go_onto_the_relay() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    // B's tunnel narrows below QUIC: it stops announcing an address.
    b.handle.set_budget(1072);

    let released = wait_until(Duration::from_secs(30), || {
        conn.paths().iter().any(|p| p.is_selected() && p.is_relay())
    })
    .await;
    assert!(
        released,
        "the relay is selected again: {:?}",
        selected(&conn)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_budget_dip_below_quic_falls_back_to_the_relay_and_the_warren_path_returns() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    a.handle.set_budget(1072);
    assert!(
        wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await,
        "no Warren path while the dialer's tunnel is too narrow"
    );
    let before = echoed.load(Ordering::Relaxed);
    assert!(
        wait_until(Duration::from_secs(20), || echoed.load(Ordering::Relaxed)
            > before)
        .await,
        "the relay carries the stream"
    );
    a.handle.set_budget(FULL_BUDGET);

    let back = wait_until(Duration::from_secs(30), || is_warren_direct(&conn)).await;
    assert!(back, "selected path stayed {:?}", selected(&conn));
    assert!(!talker.is_finished(), "the stream never broke");
}

/// How soon a connection that fell to the relay over a tunnel gap is back on
/// the Warren path once the tunnel carries QUIC again: a keeper tick, one
/// control dial, and iroh's path opening, with room for a loaded test host.
const REGAIN_BOUND: Duration = Duration::from_secs(10);

/// A gap longer than the keeper's lost limit (20 s under test, 60 s in
/// release), on one side's own tunnel: what a black-hole verdict that holds
/// the budget at the floor for a minute looks like to the crate.
const LONG_GAP: Duration = Duration::from_secs(25);

#[tokio::test(flavor = "multi_thread")]
async fn a_long_gap_in_the_dialers_own_tunnel_does_not_let_the_peer_go() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    // The dialer's tunnel sits at the floor, below QUIC, for longer than the
    // lost limit: the loss is its own, the peer never went anywhere.
    a.handle.set_budget(1048);
    assert!(wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await);
    tokio::time::sleep(LONG_GAP).await;
    a.handle.set_budget(FULL_BUDGET);

    let back = wait_until(REGAIN_BOUND, || is_warren_direct(&conn)).await;
    assert!(back, "selected path stayed {:?}", selected(&conn));
    assert!(!talker.is_finished(), "the stream never broke");
}

/// Open: the dialer lets the listener go after the lost limit (it cannot
/// tell the listener's own tunnel gap from its absence), and iroh 1.5 does not
/// select the Warren path again on a live connection once the relay is
/// selected. Neither a re-proof nor a dial-back on the listener's return
/// brought it back in 60 s (2026-12-02).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "open defect: a released peer does not come back onto Warren on a live connection"]
async fn a_long_gap_in_the_listeners_tunnel_ends_on_warren_once_it_carries_quic_again() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    b.handle.set_budget(1048);
    assert!(wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await);
    tokio::time::sleep(LONG_GAP).await;
    b.handle.set_budget(FULL_BUDGET);

    let back = wait_until(REGAIN_BOUND, || is_warren_direct(&conn)).await;
    assert!(back, "selected path stayed {:?}", selected(&conn));
    assert!(!talker.is_finished(), "the stream never broke");
}
