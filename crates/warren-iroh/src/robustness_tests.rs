//! What the keeper owes a live connection beyond a single failover: who may
//! speak to it, what it announces and when, and when it lets go.

use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use iroh::{EndpointAddr, TransportAddr};

use crate::sim::{FULL_BUDGET, SimNet};
use crate::tests::{
    ECHO, EXIT_1, EXIT_2, EXIT_3, echo_once, keep_talking, knows_address, peer, peer_with, relay,
    selected, settled, wait_until,
};
use crate::{PATH_ALPN, PeerRestart, WarrenRegain, is_warren_direct, warren_transport_addr};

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
/// the Warren path once the tunnel carries QUIC again: the keeper's worst case
/// and one second for iroh's path validation on the simulated network.
const REGAIN_BOUND: Duration =
    crate::keeper::REGAIN_WORST_CASE.saturating_add(Duration::from_secs(1));

/// A gap three times the keeper's hold (8 s), on one side's own tunnel: what
/// a black-hole verdict that holds the budget at the floor looks like to the
/// crate. The peer is let go onto the relay during it.
const LONG_GAP: Duration = Duration::from_secs(25);

/// The peer is let go during the dialer's own gap, and calls in once the
/// dialer's tunnel carries QUIC again: the live connection is back on Warren.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_gap_in_the_dialers_own_tunnel_comes_back_on_warren() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);
    assert!(
        knows_address(&b, &a).await,
        "the listener holds the dialer's address"
    );

    // The dialer's tunnel sits at the floor, below QUIC, for longer than the
    // hold: the loss is its own, the peer never went anywhere.
    a.handle.set_budget(1048);
    assert!(wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await);
    tokio::time::sleep(LONG_GAP).await;
    a.handle.set_budget(FULL_BUDGET);

    let back = wait_until(REGAIN_BOUND, || is_warren_direct(&conn)).await;
    assert!(back, "selected path stayed {:?}", selected(&conn));
    assert!(!talker.is_finished(), "the stream never broke");
}

/// A peer of an earlier version of this crate, which never calls in: a
/// connection let go onto the relay comes back on Warren only through the
/// application's cycle.
async fn earlier_version_peer(net: &SimNet, map: &iroh::RelayMap) -> crate::tests::Peer {
    peer_with(net, EXIT_2, FULL_BUDGET, Some(map), |b| {
        b.test_without_call_in()
    })
    .await
}

/// Whether a restart left the next connection to start fresh: the restart
/// removed the entry, or the keeper already forgot the peer with its last
/// connection. The keeper's forget races the application's call after the
/// close: one second after it the outcome is `Unknown` on every platform, and
/// Windows CI polled late enough to see it 3 times out of 3.
fn restarted(outcome: PeerRestart) -> bool {
    matches!(outcome, PeerRestart::Restarted | PeerRestart::Unknown)
}

/// A gap on the listener's tunnel past the dialer's hold, against a listener
/// of an earlier version, which never calls in: the dialer cannot tell the
/// gap from the listener's absence and lets it go onto the relay, and iroh
/// 1.5 does not reselect the Warren path on a live connection by itself. The
/// crate says when the path is obtainable again; the application closes its
/// connection, restarts the peer and connects again, and the new connection
/// is direct.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_let_go_over_its_own_gap_is_regained_by_the_applications_restart() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = earlier_version_peer(&net, &map).await;
    b.ep.endpoint().online().await;
    let bid = b.ep.id();
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    b.handle.set_budget(1048);
    assert!(wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await);
    tokio::time::sleep(LONG_GAP).await;
    b.handle.set_budget(FULL_BUDGET);

    let regainable =
        tokio::time::timeout(Duration::from_secs(20), a.ep.warren_regainable(bid)).await;
    assert_eq!(
        regainable,
        Ok(WarrenRegain::Obtainable),
        "the crate says the Warren path is back"
    );
    assert_eq!(
        a.ep.restart_peer(bid),
        PeerRestart::StillConnected,
        "nothing is restarted under a live connection"
    );
    conn.close(0u32.into(), b"restart");
    assert!(
        wait_until(Duration::from_secs(5), || restarted(a.ep.restart_peer(bid))).await,
        "the restart goes through once the application's connection closed"
    );
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), a.ep.warren_regainable(bid)).await,
        Ok(WarrenRegain::Forgotten),
        "a waiter on a forgotten peer is told so"
    );

    let fresh = a.ep.connect(b.ep.addr(), ECHO).await.expect("reconnect");
    assert!(
        wait_until(REGAIN_BOUND, || is_warren_direct(&fresh)).await,
        "selected: {:?}",
        selected(&fresh)
    );
    assert_eq!(echo_once(&fresh, b"y").await, b"y");
}

/// The same gap on the listener's tunnel, past the dialer's hold, against a
/// listener that calls in: once its tunnel carries QUIC again it dials the
/// dialer over Warren under its own identity, the dialer's iroh selects the
/// Warren path again and opens it on the live connection. No restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_let_go_over_its_own_gap_comes_back_on_warren_by_its_call_in() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);
    assert!(
        knows_address(&b, &a).await,
        "the listener holds the dialer's address"
    );

    b.handle.set_budget(1048);
    assert!(wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await);
    tokio::time::sleep(LONG_GAP).await;
    assert!(
        conn.paths().iter().any(|p| p.is_selected() && p.is_relay()),
        "let go onto the relay: {:?}",
        selected(&conn)
    );
    b.handle.set_budget(FULL_BUDGET);

    let back = wait_until(CALL_IN_BOUND, || is_warren_direct(&conn)).await;
    assert!(back, "selected path stayed {:?}", selected(&conn));
    let call_ins = b.ep.call_ins_started();
    assert!(
        !call_ins.is_empty()
            && call_ins
                .iter()
                .all(|(id, target)| *id == a.ep.id() && *target.ip() == EXIT_1),
        "the listener called in, to the dialer's own address only: {} call-ins",
        call_ins.len()
    );
    let before = echoed.load(Ordering::Relaxed);
    assert!(
        wait_until(Duration::from_secs(5), || echoed.load(Ordering::Relaxed)
            > before)
        .await,
        "and the live connection carries the stream on it"
    );
    assert!(!talker.is_finished(), "the stream never broke");
}

/// How soon a connection we only accepted is back on Warren once both
/// tunnels carry QUIC: the call-in worst case and one second for iroh's path
/// validation on the simulated network.
const CALL_IN_BOUND: Duration =
    crate::keeper::CALL_IN_WORST_CASE.saturating_add(Duration::from_secs(1));

/// Our own tunnel stays unable to carry QUIC past the hold: the peer is let
/// go onto the relay, so a new connection to it opens during the gap instead
/// of following a kept selection the transport refuses.
#[tokio::test(flavor = "multi_thread")]
async fn an_own_gap_past_its_limit_lets_new_connections_open_over_the_relay() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    a.handle.set_budget(1048);
    assert!(wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await);
    tokio::time::sleep(crate::keeper::HOLD_LIMIT + Duration::from_secs(5)).await;

    let second = tokio::time::timeout(Duration::from_secs(15), a.ep.connect(b.ep.addr(), ECHO))
        .await
        .expect("a new connection opens during the gap")
        .expect("connect");
    assert_eq!(echo_once(&second, b"z").await, b"z");
}

/// A peer that really left Warren is let go once the hold has run out, even
/// when own gaps recur more often than the hold (a black-hole verdict
/// re-searched again and again): the hold counts both kinds of time.
#[tokio::test(flavor = "multi_thread")]
async fn own_gaps_recurring_inside_the_hold_still_let_a_gone_peer_go() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    b.handle.down();
    let released = || conn.paths().iter().any(|p| p.is_selected() && p.is_relay());
    let start = std::time::Instant::now();
    let mut let_go = false;
    // 3 s dialable then a 2 s own gap, over and over: no stretch reaches the
    // 8 s hold, the sum does after about 8 s.
    while start.elapsed() < Duration::from_secs(40) && !let_go {
        let_go = wait_until(Duration::from_secs(3), released).await;
        if let_go {
            break;
        }
        a.handle.set_budget(1048);
        tokio::time::sleep(Duration::from_secs(2)).await;
        a.handle.set_budget(FULL_BUDGET);
    }
    assert!(let_go, "selected: {:?}", selected(&conn));
}

/// The end of the listener's gap is announced, that announcement restarts the
/// dialer's regain backoff, and the path comes back within the regain bound.
///
/// The test first waits for the dialer to hold the listener's announcement
/// of its address. A listener whose first announcement is still pending when
/// its tunnel narrows announces that it has no Warren address, and the
/// dialer lets it go at once: on 16-CPU builders the old form of this test,
/// which pinned a regain backoff grown during the gap, failed 5 times in 5
/// for want of any regain.
#[tokio::test(flavor = "multi_thread")]
async fn the_end_of_the_listeners_gap_is_announced_and_the_warren_path_returns() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let bid = b.ep.id();
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);
    let b_addr = b.ep.warren_addr().expect("b has an address");
    assert!(
        wait_until(Duration::from_secs(10), || a
            .ep
            .announcements_applied()
            .contains(&(bid, Some(b_addr))))
        .await,
        "the dialer holds the listener's address announcement"
    );

    b.handle.set_budget(1048);
    assert!(wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await);
    tokio::time::sleep(LONG_GAP).await;
    let before = a.ep.announcements_received();
    b.handle.set_budget(FULL_BUDGET);
    assert!(
        wait_until(Duration::from_secs(3), || a.ep.announcements_received()
            > before)
        .await,
        "the end of the gap is announced"
    );
    assert_eq!(
        a.ep.regain_backoff(bid),
        None,
        "the announcement restarts the regain backoff"
    );
    assert!(
        wait_until(REGAIN_BOUND, || is_warren_direct(&conn)).await,
        "selected: {:?}",
        selected(&conn)
    );
}

/// A peer the application has named, or is connecting to, was never let go:
/// a restart keeps its entry, and the connection that follows lands on Warren
/// with its name and proof intact.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_keeps_a_peer_that_was_never_let_go() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let bid = b.ep.id();
    assert_eq!(a.ep.restart_peer(bid), PeerRestart::Unknown);
    a.ep.add_peer_addr(b.ep.addr());
    assert_eq!(
        a.ep.restart_peer(bid),
        PeerRestart::NotReleased,
        "a named peer keeps its entry"
    );
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    assert_eq!(a.ep.restart_peer(bid), PeerRestart::NotReleased);
    assert_eq!(echo_once(&conn, b"x").await, b"x");
}

/// A peer let go onto the relay comes back on another address (a failover
/// longer than the hold): its address is proven again, and an
/// application that asks only after that proof still learns the Warren path
/// is obtainable, then ends the cycle on it.
#[tokio::test(flavor = "multi_thread")]
async fn a_released_peer_back_on_a_new_address_stays_regainable_after_its_proof() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = earlier_version_peer(&net, &map).await;
    b.ep.endpoint().online().await;
    let bid = b.ep.id();
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    b.handle.set_budget(1048);
    assert!(wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await);
    tokio::time::sleep(LONG_GAP).await;
    b.handle.move_to(EXIT_3);
    b.handle.set_budget(FULL_BUDGET);
    assert!(
        wait_until(Duration::from_secs(10), || b.ep.warren_addr().is_some()).await,
        "b maps its new address"
    );
    let moved = b.ep.warren_addr().expect("b has its new address");
    assert!(
        wait_until(Duration::from_secs(20), || a.ep.proven_of(bid)
            == Some(moved))
        .await,
        "the new address is proven"
    );
    // Asked only after the proof.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), a.ep.warren_regainable(bid)).await,
        Ok(WarrenRegain::Obtainable)
    );
    conn.close(0u32.into(), b"restart");
    assert!(wait_until(Duration::from_secs(5), || restarted(a.ep.restart_peer(bid))).await);
    let fresh = a.ep.connect(b.ep.addr(), ECHO).await.expect("reconnect");
    assert!(
        wait_until(REGAIN_BOUND, || is_warren_direct(&fresh)).await,
        "selected: {:?}",
        selected(&fresh)
    );
    assert_eq!(echo_once(&fresh, b"y").await, b"y");
}

/// Released over our own gap, the peer announces while our tunnel still
/// cannot carry QUIC: a reconnect now would get no warm-up and land on the
/// relay, so the Warren path is not reported obtainable until our tunnel
/// carries QUIC again; then the cycle ends direct.
#[tokio::test(flavor = "multi_thread")]
async fn a_regain_is_reported_only_once_our_own_tunnel_carries_quic() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = earlier_version_peer(&net, &map).await;
    b.ep.endpoint().online().await;
    let bid = b.ep.id();
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    a.handle.set_budget(1048);
    b.handle.set_budget(1048);
    assert!(wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await);
    tokio::time::sleep(crate::keeper::HOLD_LIMIT + Duration::from_secs(5)).await;
    let before = a.ep.rejoin_events();
    // The peer's gap ends first: it announces, we are still in ours.
    b.handle.set_budget(FULL_BUDGET);
    assert!(
        wait_until(Duration::from_secs(10), || a.ep.rejoin_events() > before).await,
        "the peer's announcement marks it rejoinable"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(3), a.ep.warren_regainable(bid))
            .await
            .is_err(),
        "not obtainable while our own tunnel cannot carry QUIC"
    );

    a.handle.set_budget(FULL_BUDGET);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(10), a.ep.warren_regainable(bid)).await,
        Ok(WarrenRegain::Obtainable)
    );
    conn.close(0u32.into(), b"restart");
    assert!(wait_until(Duration::from_secs(5), || restarted(a.ep.restart_peer(bid))).await);
    let fresh = a.ep.connect(b.ep.addr(), ECHO).await.expect("reconnect");
    assert!(
        wait_until(REGAIN_BOUND, || is_warren_direct(&fresh)).await,
        "selected: {:?}",
        selected(&fresh)
    );
}

/// A restart refuses a peer with a connect in flight, whose handshake relies
/// on the entry; a connect whose future is dropped stops counting at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_waits_for_a_connect_in_flight_and_not_for_a_dropped_one() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let nobody = iroh::SecretKey::generate().public();
    // A Warren address nothing answers on: the connect warms up on it for
    // its full budget.
    let target = EndpointAddr::from_parts(
        nobody,
        [warren_transport_addr(std::net::SocketAddrV4::new(
            Ipv4Addr::new(95, 216, 30, 250),
            50_000,
        ))],
    );
    let mut connecting = Box::pin(a.ep.connect(target, ECHO));
    tokio::select! {
        _ = &mut connecting => panic!("nothing answers, the connect cannot complete yet"),
        () = tokio::time::sleep(Duration::from_millis(300)) => {}
    }
    assert_eq!(a.ep.restart_peer(nobody), PeerRestart::Connecting);

    drop(connecting);
    assert_ne!(
        a.ep.restart_peer(nobody),
        PeerRestart::Connecting,
        "a dropped connect no longer counts"
    );
}
