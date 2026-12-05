//! Tunnel gaps that take the relay leg with them.
//!
//! The relay connection rides the same tunnel as the Warren path (through
//! the SDK's proxy), so a gap of the tunnel (down, or narrower than QUIC)
//! leaves a connection with no path that delivers anything. QUIC closes a
//! connection that hears nothing for its idle timeout; the side that closes
//! first forgets its peer, and the peer's regain can no longer reach it.
//! These tests stall a peer's relay leg for the length of its tunnel gap and
//! check that the connection outlives the gap and is back on the Warren path
//! within the regain bound once the tunnels carry QUIC, with a new stream
//! carrying at once. A stream that had bytes in flight on the Warren path when
//! the gap began carries again only after noq's drain of the idled path (the
//! last test).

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

/// Which tunnels a gap silences.
#[derive(Clone, Copy)]
enum Gapped {
    Dialer,
    Listener,
    Both,
}

/// Two peers talking over Warren, then the tunnels `which` names silent for
/// `gap` with their relay legs stalled, then back. Returns once the connection
/// is on the Warren path again, with the stream that was carrying data
/// through the gap.
async fn through_a_gap(
    which: Gapped,
    gap: Duration,
) -> (
    iroh::endpoint::Connection,
    std::sync::Arc<AtomicU64>,
    tokio::task::JoinHandle<Option<String>>,
    impl std::any::Any,
) {
    let (map, relay) = relay().await;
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

    let (dialer, listener) = match which {
        Gapped::Dialer => (true, false),
        Gapped::Listener => (false, true),
        Gapped::Both => (true, true),
    };
    if dialer {
        gap_starts(&a.handle, &a_leg);
    }
    if listener {
        gap_starts(&b.handle, &b_leg);
    }
    tokio::time::sleep(gap).await;
    if listener {
        gap_ends(&b.handle, &b_leg);
    }
    if dialer {
        gap_ends(&a.handle, &a_leg);
    }

    let back = wait_until(REGAIN_BOUND, || is_warren_direct(&conn)).await;
    assert!(
        back,
        "selected path stayed {:?}, closed: {:?}, the listener holds it: {}",
        selected(&conn),
        conn.close_reason(),
        b.ep.has_app_with(a.ep.id())
    );
    (conn, echoed, talker, (relay, a, b, a_leg, b_leg))
}

/// How long a stream opened after the regain may take to echo once.
const NEW_STREAM_BOUND: Duration = Duration::from_secs(5);

/// The connection is back on Warren and a stream opened now carries at once;
/// the stream that was carrying data through the gap is still open. When that
/// stream carries again follows noq's drain of the idled path, not the
/// regain: see the last test.
async fn a_new_stream_carries_at_once(
    conn: &iroh::endpoint::Connection,
    talker: &tokio::task::JoinHandle<Option<String>>,
) {
    let fresh = tokio::time::timeout(NEW_STREAM_BOUND, crate::tests::echo_once(conn, b"after"))
        .await
        .expect("a new stream carries at once");
    assert_eq!(fresh, b"after");
    assert!(is_warren_direct(conn), "over the Warren path");
    assert!(!talker.is_finished(), "the stream in flight never broke");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_outlives_a_silent_gap_of_the_dialers_tunnel_and_regains_warren() {
    let (conn, _echoed, talker, _keep) = through_a_gap(Gapped::Dialer, SILENT_GAP).await;
    a_new_stream_carries_at_once(&conn, &talker).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_outlives_a_silent_gap_of_the_listeners_tunnel_and_regains_warren() {
    let (conn, _echoed, talker, _keep) = through_a_gap(Gapped::Listener, SILENT_GAP).await;
    a_new_stream_carries_at_once(&conn, &talker).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_outlives_a_silent_gap_of_both_tunnels_and_regains_warren() {
    let (conn, _echoed, talker, _keep) = through_a_gap(Gapped::Both, SILENT_GAP).await;
    a_new_stream_carries_at_once(&conn, &talker).await;
}

/// A gap just past the path idle timeout: the Warren path idles out on both
/// sides with stream bytes in flight on it.
const SHORT_SILENT_GAP: Duration = crate::PATH_IDLE_TIMEOUT.saturating_add(Duration::from_secs(2));

/// When the stream that had bytes in flight on the idled Warren path carries
/// again: noq 1.5 declares those bytes lost only once the peer's PATH_ABANDON
/// for that path has arrived and three of the path's PTOs have run, and an
/// acknowledgement that crossed the gap took one RTT sample of about the gap's
/// length, which makes that drain about 3.4 times the gap (see the crate
/// documentation). Twice that, for a loaded host.
fn drain_bound(gap: Duration) -> Duration {
    gap.mul_f64(3.4 * 2.0)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_with_bytes_in_flight_resumes_within_the_drain_after_a_gap_of_both_tunnels() {
    let (_conn, echoed, talker, _keep) = through_a_gap(Gapped::Both, SHORT_SILENT_GAP).await;

    let took = flowing(&echoed, drain_bound(SHORT_SILENT_GAP)).await;
    eprintln!("the stream in flight carried again after {took:?}");
    assert!(
        took.is_some(),
        "the stream in flight did not carry within {:?}",
        drain_bound(SHORT_SILENT_GAP)
    );
    assert!(!talker.is_finished(), "the stream never broke");
}
