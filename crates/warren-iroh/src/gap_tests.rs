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
//! the gap began carries again only after noq's drain of the idled path, which
//! the keeper reports to the side whose bytes wait, and which the restart
//! policy cuts short.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use crate::sim::{FULL_BUDGET, SimHandle, SimNet};
use crate::tests::{
    ECHO, EXIT_1, EXIT_2, Peer, RelayLeg, echo_once, keep_talking, knows_address,
    peer_with_stalling_relay, relay, selected, settled, wait_until,
};
use crate::{WarrenEndpointBuilder, WarrenReturn, is_warren_direct};

/// Longer than QUIC's default idle timeout (30 s) with nothing received on
/// any path, and than iroh's 30 s idle close of the relay path; well past
/// the keeper's hold (8 s), so the Warren path comes back by the peer's
/// call-in whenever the dialer's own regain no longer holds.
const SILENT_GAP: Duration = Duration::from_secs(40);

/// The regain bound of the keeper (a tick, three dials and one backoff) and
/// one second for iroh's path validation on the simulated network.
const REGAIN_BOUND: Duration =
    crate::keeper::REGAIN_WORST_CASE.saturating_add(Duration::from_secs(1));

/// A tunnel budget below QUIC's 1200 bytes, as a gap leaves it.
const NARROW_BUDGET: usize = 1048;

/// Narrows a peer's tunnel below QUIC and stalls its relay leg, as a tunnel
/// gap does to both.
fn gap_starts(handle: &SimHandle, leg: &RelayLeg) {
    handle.set_budget(NARROW_BUDGET);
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

/// What the silence does to a tunnel.
#[derive(Clone, Copy)]
enum Silence {
    /// The session lives through it, narrowed below QUIC: the same mapping
    /// comes back.
    Narrow,
    /// It outlasts the exit's idle timeout, so the SDK dials a new session
    /// whose forward comes back on the same exit, on the same port when
    /// `same_port` and on another one otherwise, with `delay` each way
    /// between the socket and its exit from then on.
    Replaced { same_port: bool, delay: Duration },
}

/// What a gap test holds on to: the dialer `a`, the listener `b`, and the
/// relay and relay legs they ride.
struct Kept {
    a: Peer,
    b: Peer,
    _rest: Box<dyn std::any::Any + Send>,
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
    Kept,
) {
    through_a_gap_with(which, gap, |builder| builder, true).await
}

/// [`through_a_silence`] for a silence the sessions live through.
async fn through_a_gap_with(
    which: Gapped,
    gap: Duration,
    customize: impl Fn(WarrenEndpointBuilder) -> WarrenEndpointBuilder,
    until_warren: bool,
) -> (
    iroh::endpoint::Connection,
    std::sync::Arc<AtomicU64>,
    tokio::task::JoinHandle<Option<String>>,
    Kept,
) {
    through_a_silence(which, Silence::Narrow, gap, customize, until_warren).await
}

/// [`through_a_gap`] for a silence of `kind`, with both peers' builders
/// adjusted by `customize`, and returning at the gap's end unless
/// `until_warren`.
async fn through_a_silence(
    which: Gapped,
    kind: Silence,
    gap: Duration,
    customize: impl Fn(WarrenEndpointBuilder) -> WarrenEndpointBuilder,
    until_warren: bool,
) -> (
    iroh::endpoint::Connection,
    std::sync::Arc<AtomicU64>,
    tokio::task::JoinHandle<Option<String>>,
    Kept,
) {
    let (map, relay) = relay().await;
    let net = SimNet::new();
    let (a, a_leg) = peer_with_stalling_relay(&net, EXIT_1, &map, &customize).await;
    let (b, b_leg) = peer_with_stalling_relay(&net, EXIT_2, &map, &customize).await;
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
    let silenced = [
        (dialer, &a.handle, &a_leg, EXIT_1),
        (listener, &b.handle, &b_leg, EXIT_2),
    ];
    let ports = [a.handle.forwarded_port(), b.handle.forwarded_port()];
    for (on, handle, leg, _) in silenced {
        if on {
            match kind {
                Silence::Narrow => gap_starts(handle, leg),
                Silence::Replaced { .. } => {
                    handle.down();
                    leg.stall();
                }
            }
        }
    }
    tokio::time::sleep(gap).await;
    for ((on, handle, leg, exit), port) in silenced.into_iter().zip(ports).rev() {
        if on {
            match kind {
                Silence::Narrow => gap_ends(handle, leg),
                Silence::Replaced { same_port, delay } => {
                    handle.set_delay(delay);
                    match port.filter(|_| same_port) {
                        Some(port) => handle.up_on_port(exit, port, FULL_BUDGET),
                        None => handle.up(exit, FULL_BUDGET),
                    }
                    leg.wedge();
                }
            }
        }
    }

    let back = !until_warren || wait_until(REGAIN_BOUND, || is_warren_direct(&conn)).await;
    assert!(
        back,
        "selected path stayed {:?}, closed: {:?}, the listener holds it: {}",
        selected(&conn),
        conn.close_reason(),
        b.ep.has_app_with(a.ep.id())
    );
    let rest: Box<dyn std::any::Any + Send> = Box::new((relay, a_leg, b_leg));
    (conn, echoed, talker, Kept { a, b, _rest: rest })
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

/// A silence longer than the exit's idle timeout (25 s) ends the tunnel
/// session at the exit: the SDK dials a new one, and its forward comes back
/// on another port. The connection is back on Warren within the regain bound
/// of the moment the new session carries QUIC, on the new address, which the
/// peer proved by a handshake.
async fn regains_warren_after_a_replaced_session(which: Gapped, same_port: bool, delay: Duration) {
    let (conn, _echoed, talker, kept) = through_a_silence(
        which,
        Silence::Replaced { same_port, delay },
        SILENT_GAP,
        |builder| builder,
        true,
    )
    .await;
    let (moved, peer) = match which {
        Gapped::Dialer | Gapped::Both => (&kept.a, &kept.b),
        Gapped::Listener => (&kept.b, &kept.a),
    };
    let new = moved.ep.warren_addr().expect("the new session's forward");
    assert!(
        wait_until(REGAIN_BOUND, || peer.ep.proven_of(moved.ep.id())
            == Some(new))
        .await,
        "the peer proved the new address"
    );
    a_new_stream_carries_at_once(&conn, &talker).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silence_that_replaces_the_dialers_session_regains_warren_on_its_new_port() {
    regains_warren_after_a_replaced_session(Gapped::Dialer, false, Duration::ZERO).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silence_that_replaces_the_listeners_session_regains_warren_on_its_new_port() {
    regains_warren_after_a_replaced_session(Gapped::Listener, false, Duration::ZERO).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silence_that_replaces_both_sessions_regains_warren_on_their_new_ports() {
    regains_warren_after_a_replaced_session(Gapped::Both, false, Duration::ZERO).await;
}

/// The dialer's new session given its port back, on a slower path (150 ms
/// each way):
/// the peer's call-in opens a Warren path on the dialer's connection that
/// validates after iroh ran its selection. iroh 1.5 selects again only on a
/// path event or a new connection, so that path stays unselected until
/// something else happens; on real exits that was the dialer's next poke, up
/// to 30 s later (third bench, 2026-12-06: back on Warren 38.9 s after the
/// forward was mapped).
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_warren_path_that_validates_after_the_selection_is_selected_within_the_bound() {
    regains_warren_after_a_replaced_session(Gapped::Dialer, true, Duration::from_millis(150)).await;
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

/// How long after the connection is back on Warren the keeper reports its
/// return: two ticks, and a second for the acknowledgement that crossed the
/// gap to reach noq on a loaded host.
const RETURN_REPORTED: Duration = Duration::from_secs(2);

/// Either side's report of the connection's return, whichever comes first:
/// each side learns of the bytes it sent, which only its own drain holds.
async fn first_return(conn: &iroh::endpoint::Connection, kept: &Kept) -> Option<WarrenReturn> {
    let accepted = kept.b.ep.app_connections_with(kept.a.ep.id());
    let listener = async {
        match accepted.first() {
            Some(theirs) => kept.b.ep.warren_returned(theirs).await,
            None => std::future::pending().await,
        }
    };
    tokio::time::timeout(RETURN_REPORTED, async {
        tokio::select! {
            found = kept.a.ep.warren_returned(conn) => found,
            found = listener => found,
        }
    })
    .await
    .ok()
}

/// A gap that idles out the Warren path with stream bytes in flight on it:
/// once the connection is back on Warren, the side whose bytes wait learns
/// how long they may, and that figure bounds the wait. With the restart
/// policy off nothing else changes: the connection stays open and the stream
/// carries again on it.
#[tokio::test(flavor = "multi_thread")]
async fn the_application_learns_how_long_a_stream_in_flight_may_wait_after_a_gap_idled_its_path_out()
 {
    let (conn, echoed, talker, kept) = through_a_gap(Gapped::Both, SHORT_SILENT_GAP).await;

    let back = std::time::Instant::now();
    let returned = first_return(&conn, &kept)
        .await
        .expect("the return is reported");
    let WarrenReturn::Stalled { stall } = returned else {
        panic!("reported {returned:?}");
    };
    eprintln!("a stream in flight may wait {stall:?}");
    assert!(
        stall >= SHORT_SILENT_GAP && stall <= drain_bound(SHORT_SILENT_GAP),
        "a stall of {stall:?} after a gap of {SHORT_SILENT_GAP:?}"
    );
    let took = flowing(&echoed, stall + Duration::from_secs(5)).await;
    eprintln!(
        "the stream in flight carried again {:?} after the return, {took:?} after the report",
        back.elapsed()
    );
    assert!(took.is_some(), "the stream in flight waited past {stall:?}");
    assert!(conn.close_reason().is_none(), "the connection was kept");
    assert!(!talker.is_finished(), "the stream never broke");
}

/// A gap shorter than the path idle timeout never idles the Warren path out:
/// nothing is reported, and with the restart policy on nothing is restarted.
#[tokio::test(flavor = "multi_thread")]
async fn a_gap_that_never_idles_the_path_out_reports_nothing_and_restarts_nothing() {
    let gap = crate::PATH_IDLE_TIMEOUT.saturating_sub(Duration::from_secs(3));
    let (conn, echoed, talker, kept) = through_a_gap_with(
        Gapped::Both,
        gap,
        |builder| builder.restart_after_gap(true),
        true,
    )
    .await;

    tokio::time::sleep(Duration::from_secs(15).saturating_sub(RETURN_REPORTED)).await;
    let returned = first_return(&conn, &kept).await;
    assert!(returned.is_none(), "reported {returned:?}");
    assert!(conn.close_reason().is_none(), "the connection was kept");
    assert!(
        flowing(&echoed, Duration::from_secs(5)).await.is_some(),
        "the stream carries"
    );
    assert!(!talker.is_finished(), "the stream never broke");
}

/// How long the dialing application takes, once it learns of the restart,
/// to have a new connection on Warren carrying a stream: the first-contact
/// introduction over the relay, which waits out its dial budget (4 s) while
/// the relay connection the gap wedged is still stuck, the warm-up's control
/// connection (at most 1.5 s), then the handshake and one echo (3 s on a
/// loaded host).
const RECONNECT_BOUND: Duration = crate::keeper::DIAL_BUDGET
    .saturating_add(Duration::from_millis(1500))
    .saturating_add(Duration::from_secs(3));

/// With the restart policy on, a connection that carries again with a stream
/// stalled behind the idled path's drain is closed at once, the application
/// connects again, and the new connection carries within seconds of the
/// return instead of minutes, on Warren. The new connection is not
/// restarted.
#[tokio::test(flavor = "multi_thread")]
async fn with_the_restart_policy_a_stalled_connection_is_restarted_and_the_new_one_carries_at_once()
{
    let (conn, _echoed, _talker, kept) = through_a_gap_with(
        Gapped::Both,
        SHORT_SILENT_GAP,
        |builder| builder.restart_after_gap(true),
        false,
    )
    .await;

    // The connection carries again within the regain bound, and is closed
    // then.
    let back = std::time::Instant::now();
    let returned = tokio::time::timeout(
        REGAIN_BOUND.saturating_add(RETURN_REPORTED),
        kept.a.ep.warren_returned(&conn),
    )
    .await
    .expect("the restart is reported");
    assert_eq!(returned, WarrenReturn::Restarted);
    assert!(
        conn.close_reason().is_some(),
        "the stalled connection closed"
    );

    let again = tokio::time::timeout(RECONNECT_BOUND, async {
        let fresh = kept
            .a
            .ep
            .connect(kept.b.ep.addr(), ECHO)
            .await
            .expect("connect again");
        let echoed = echo_once(&fresh, b"again").await;
        (fresh, echoed)
    })
    .await
    .expect("the new connection carries within the bound");
    let (fresh, echoed) = again;
    assert_eq!(echoed, b"again");
    assert!(
        wait_until(REGAIN_BOUND, || is_warren_direct(&fresh)).await,
        "the new connection is on Warren"
    );
    eprintln!("data flowed again {:?} after the return", back.elapsed());

    let (_new_echoed, new_talker) = keep_talking(fresh.clone());
    let again =
        tokio::time::timeout(Duration::from_secs(10), kept.a.ep.warren_returned(&fresh)).await;
    assert!(again.is_err(), "the new connection was reported {again:?}");
    assert!(fresh.close_reason().is_none(), "and kept");
    assert!(!new_talker.is_finished(), "its stream carries");
}

/// On real exits a connection sometimes comes back from a silent gap on the
/// relay alone, its Warren path still gone, and the stream that had bytes in
/// flight on the idled Warren path waits for its drain all the same: the
/// return is reported once the relay carries.
#[tokio::test(flavor = "multi_thread")]
async fn a_return_on_the_relay_alone_is_reported_too() {
    let (map, relay) = relay().await;
    let net = SimNet::new();
    let (a, a_leg) = peer_with_stalling_relay(&net, EXIT_1, &map, |builder| builder).await;
    let (b, b_leg) = peer_with_stalling_relay(&net, EXIT_2, &map, |builder| builder).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    gap_starts(&a.handle, &a_leg);
    gap_starts(&b.handle, &b_leg);
    tokio::time::sleep(SHORT_SILENT_GAP).await;
    // The relay legs come back; both tunnels stay too narrow for QUIC.
    a_leg.wedge();
    b_leg.wedge();
    let kept = Kept {
        a,
        b,
        _rest: Box::new((relay, a_leg, b_leg)),
    };

    let returned = tokio::time::timeout(RELAY_RETURN_BOUND, kept.a.ep.warren_returned(&conn))
        .await
        .expect("the return on the relay is reported");
    assert!(
        matches!(returned, WarrenReturn::Stalled { .. }),
        "reported {returned:?}"
    );
    assert!(!is_warren_direct(&conn), "the connection is on the relay");
}

/// How long the relay takes to carry again once its leg is back, from iroh
/// 1.5's relay client (`socket/transports/relay/actor.rs`): it finds the
/// connection the gap left stuck dead one ping interval and one send timeout
/// after its last ping (15 s each), may have a dial into the stalled leg
/// waiting out its connect timeout (10 s), and redials after a backoff of at
/// most 16 s.
const RELAY_RETURN_BOUND: Duration = Duration::from_secs(15 + 15 + 10 + 16);
