//! Tunnel gaps that take the relay leg with them.
//!
//! The relay connection rides the same tunnel as the Warren path (through
//! the SDK's proxy), so a gap of the tunnel (down, or narrower than QUIC)
//! leaves a connection with no path that delivers anything. QUIC closes a
//! connection that hears nothing for its idle timeout; the side that closes
//! first forgets its peer, and the peer's regain can no longer reach it.
//! These tests stall a peer's relay leg for the length of its tunnel gap and
//! check that the connection outlives the gap and is back on the Warren path
//! within the regain bound once the tunnels carry QUIC.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::is_warren_direct;
use crate::sim::{FULL_BUDGET, SimHandle, SimNet};
use crate::tests::{
    ECHO, EXIT_1, EXIT_2, RelayLeg, keep_talking, knows_address, peer_with_stalling_relay, relay,
    selected, settled, wait_until,
};

/// Longer than QUIC's default idle timeout (30 s) with nothing received on
/// any path, and than iroh's 30 s idle close of the relay path; well past
/// the keeper's hold (8 s), so the Warren path comes back by the peer's
/// call-in whenever the dialer's own regain no longer holds.
const SILENT_GAP: Duration = Duration::from_secs(40);

/// The regain bound of the keeper (a tick, three dials and one backoff) and
/// one second for iroh's path validation on the simulated network.
const REGAIN_BOUND: Duration =
    crate::keeper::REGAIN_WORST_CASE.saturating_add(Duration::from_secs(1));

/// Narrows a peer's tunnel below QUIC and stalls its relay leg, as a tunnel
/// gap does to both.
fn gap_starts(handle: &SimHandle, leg: &RelayLeg) {
    handle.set_budget(1048);
    leg.stall();
}

/// The tunnel carries QUIC again. The relay connection that backed off
/// through the gap stays stuck; a new one goes through at once.
fn gap_ends(handle: &SimHandle, leg: &RelayLeg) {
    handle.set_budget(FULL_BUDGET);
    leg.wedge();
}

/// Waits until `echoed` grows, and says how long it took.
async fn flowing(echoed: &AtomicU64, budget: Duration) -> Option<Duration> {
    let start = std::time::Instant::now();
    let before = echoed.load(Ordering::Relaxed);
    wait_until(budget, || echoed.load(Ordering::Relaxed) > before)
        .await
        .then(|| start.elapsed())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_outlives_a_silent_gap_of_the_dialers_tunnel_and_regains_warren() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let (a, a_leg) = peer_with_stalling_relay(&net, EXIT_1, &map).await;
    let (b, _b_leg) = peer_with_stalling_relay(&net, EXIT_2, &map).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);
    assert!(
        knows_address(&b, &a).await,
        "the listener holds the dialer's address"
    );

    gap_starts(&a.handle, &a_leg);
    tokio::time::sleep(SILENT_GAP).await;
    gap_ends(&a.handle, &a_leg);

    let back = wait_until(REGAIN_BOUND, || is_warren_direct(&conn)).await;
    assert!(
        back,
        "selected path stayed {:?}, closed: {:?}, the listener holds it: {}",
        selected(&conn),
        conn.close_reason(),
        b.ep.has_app_with(a.ep.id())
    );
    let took = flowing(&echoed, Duration::from_secs(60)).await;
    eprintln!("data flowing again after {took:?}");
    assert!(took.is_some(), "and carries the stream");
    assert!(!talker.is_finished(), "the stream never broke");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_outlives_a_silent_gap_of_both_tunnels_and_regains_warren() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let (a, a_leg) = peer_with_stalling_relay(&net, EXIT_1, &map).await;
    let (b, b_leg) = peer_with_stalling_relay(&net, EXIT_2, &map).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);
    assert!(
        knows_address(&b, &a).await,
        "the listener holds the dialer's address"
    );

    gap_starts(&a.handle, &a_leg);
    gap_starts(&b.handle, &b_leg);
    tokio::time::sleep(SILENT_GAP).await;
    gap_ends(&b.handle, &b_leg);
    gap_ends(&a.handle, &a_leg);

    let back = wait_until(REGAIN_BOUND, || is_warren_direct(&conn)).await;
    assert!(
        back,
        "selected path stayed {:?}, closed: {:?}",
        selected(&conn),
        conn.close_reason()
    );
    let took = flowing(&echoed, Duration::from_secs(60)).await;
    eprintln!("data flowing again after {took:?}");
    assert!(took.is_some(), "and carries the stream");
    assert!(!talker.is_finished(), "the stream never broke");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_outlives_a_silent_gap_of_the_listeners_tunnel_and_regains_warren() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let (a, _a_leg) = peer_with_stalling_relay(&net, EXIT_1, &map).await;
    let (b, b_leg) = peer_with_stalling_relay(&net, EXIT_2, &map).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);
    assert!(
        knows_address(&b, &a).await,
        "the listener holds the dialer's address"
    );

    // Past the dialer's hold (8 s): the dialer cannot tell
    // the listener's gap from its absence.
    gap_starts(&b.handle, &b_leg);
    tokio::time::sleep(SILENT_GAP).await;
    gap_ends(&b.handle, &b_leg);

    let back = wait_until(REGAIN_BOUND, || is_warren_direct(&conn)).await;
    assert!(
        back,
        "selected path stayed {:?}, closed: {:?}",
        selected(&conn),
        conn.close_reason()
    );
    let took = flowing(&echoed, Duration::from_secs(60)).await;
    eprintln!("data flowing again after {took:?}");
    assert!(took.is_some(), "and carries the stream");
    assert!(!talker.is_finished(), "the stream never broke");
}
