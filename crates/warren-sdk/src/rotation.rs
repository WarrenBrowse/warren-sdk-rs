//! The dial order of a failover datapath over a fixed list of candidates.
//!
//! The list is in priority order and several candidates may leave the network
//! by the same exit, each through another entry relay. One of them may fail
//! for a reason of its own (a relay that does not answer this host, a system
//! VPN that keeps its node's address for its own daemon) while another reaches
//! the exit, so the candidates of one exit are judged one by one, and an exit
//! that announces it is leaving takes all of them with it. An exit that
//! restarts keeps its session: the candidate that carried it is redialed for
//! [`RESTART_GRACE`] before anything counts against it.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

// The clock of the redial pauses, so an instant read here and a pause slept
// on it agree.
use tokio::time::Instant;
use warren_transport::Retryability;

use crate::error::SdkError;

/// How long the candidate that carried the last session keeps being redialed,
/// counted from the first redial that follows that session, before a failed
/// redial counts against it.
///
/// An exit that restarts closes its sessions and refuses dials until it
/// listens again. A first refusal that counted would move the session to the
/// next exit of the list, where it would stay. The price is paid when the
/// exit stays down while its host keeps refusing: the next exit of the list
/// is dialed when the grace ends, or when the redial then in flight returns
/// (5.4 to 8.2 s after the session ended on the bench exits, 5 stops, where a
/// first refusal that counted took 0.1 s).
///
/// Basis, measured on 2026-12-06: an exit of the build the fleets run listens
/// again 0.6 to 1.8 s after its stop signal, 3.2 s when it cannot reach the
/// API, and a session is back on a bench exit 0.6 to 0.8 s after its clean
/// restart. A later exit build is ready 0.16 s after a kill, and the grace
/// stays at 5 s with it: a shorter one would only speed up the rare exit that
/// stays down while its host refuses, and would move the session of a slow
/// restart (a loaded host, a reboot of the service) to the next exit of the
/// list for good, which changes its egress.
///
/// No longer than the default UDP handshake timeout of a dial (5 s): a node
/// that answers nothing then fails its first redial at or past the grace, and
/// is dialed once. Under a shorter timeout it is dialed again inside the
/// grace.
pub(crate) const RESTART_GRACE: Duration = Duration::from_secs(5);

/// Which candidate a failover datapath dials next, and what it remembers of
/// the ones that did not answer.
///
/// - A candidate that carried a session is dialed again when that session
///   ends, so the egress and the circuit stay where they are, and it keeps
///   being redialed for [`RESTART_GRACE`] while its exit restarts.
/// - A candidate that fails to connect is set aside for the TTL, and the
///   first candidate of the list not set aside is dialed.
/// - With every candidate set aside, the one that has waited longest is
///   dialed, so the walk keeps turning over the list. Candidates set aside at
///   the same instant (the circuits of an exit that is left) take turns.
///
/// No `Debug`: the state names exits by id, which no log line carries.
pub(crate) struct Rotation {
    /// The exit each candidate leaves the network by, in priority order.
    exits: Vec<[u8; 16]>,
    /// When each candidate was last set aside: `None` when it never was, or
    /// has connected since.
    set_aside: Vec<Option<Instant>>,
    /// How long a candidate set aside stays behind the others.
    ttl: Duration,
    /// The candidate that carried the last session, until it fails itself or
    /// its exit is left.
    held: Option<usize>,
    /// The candidate dialed last.
    last: usize,
}

impl Rotation {
    /// A rotation over candidates that leave the network by `exits`, in
    /// priority order. A candidate set aside stays behind the others for
    /// [`crate::portfollow::DEFAULT_AVOID_TTL`].
    pub(crate) fn new(exits: Vec<[u8; 16]>) -> Self {
        Self {
            set_aside: vec![None; exits.len()],
            exits,
            ttl: crate::portfollow::DEFAULT_AVOID_TTL,
            held: None,
            last: 0,
        }
    }

    /// The candidate to dial at `now`. An empty list yields 0: the failover
    /// datapaths refuse one before they build a rotation.
    fn pick_at(&mut self, now: Instant) -> usize {
        let aside = |i: usize| {
            self.set_aside[i].is_some_and(|at| now.saturating_duration_since(at) < self.ttl)
        };
        let count = self.exits.len();
        let idx = self
            .held
            .or_else(|| (0..count).find(|&i| !aside(i)))
            // Every candidate is set aside, so each carries an instant: the
            // earliest one wins, and among equals the first after the
            // candidate dialed last.
            .or_else(|| {
                (1..=count)
                    .map(|step| (self.last + step) % count)
                    .min_by_key(|&i| self.set_aside[i])
            })
            .unwrap_or(0);
        self.last = idx;
        idx
    }

    fn connected(&mut self, idx: usize) {
        self.set_aside[idx] = None;
        self.held = Some(idx);
    }

    /// While a candidate is held it is the one dialed, so the dial that
    /// failed was its own.
    fn failed_at(&mut self, idx: usize, now: Instant) {
        self.set_aside[idx] = Some(now);
        self.held = None;
    }

    fn leave_exit_at(&mut self, now: Instant) {
        let Some(&exit) = self.exits.get(self.last) else {
            return;
        };
        for (mark, _) in self
            .set_aside
            .iter_mut()
            .zip(&self.exits)
            .filter(|(_, e)| **e == exit)
        {
            *mark = Some(now);
        }
        self.held = None;
    }
}

/// Whether a failed redial is one an exit that restarts would cause.
///
/// A close with the drain code during setup keeps the verdict of a transient
/// failure, so that an entry relay's word never chooses which exits are
/// avoided. Here it only ends the grace of the circuit it was dialed on,
/// which a relay that answers nothing ends just as well.
fn may_be_a_restart(refusal: &SdkError) -> bool {
    refusal.retryability() == Retryability::RetrySameTarget && !refusal.is_drain_refusal()
}

/// A [`Rotation`] shared between the connect closure of a supervised datapath
/// and its drain hook.
#[derive(Clone)]
pub(crate) struct SharedRotation(Arc<Mutex<Rotation>>);

impl SharedRotation {
    /// See [`Rotation::new`].
    pub(crate) fn new(exits: Vec<[u8; 16]>) -> Self {
        Self(Arc::new(Mutex::new(Rotation::new(exits))))
    }

    /// Runs `dial` on the candidate the rotation picks and records whether it
    /// connected.
    ///
    /// The candidate that carried the last session is dialed again, at the
    /// redial pace, while its dials fail inside [`RESTART_GRACE`]: an exit
    /// that restarts refuses for less than that, and a node that answers
    /// nothing holds its first dial as long. A refusal that stops the
    /// datapath, asks for another exit or carries the drain code is no
    /// restart, and is handed back at once. Any other candidate is dialed
    /// once.
    ///
    /// The supervisor's wake does not cut a pause of the grace short: a
    /// redial it asks for waits for the pause in progress, 4 s at most.
    pub(crate) async fn dial<T, Fut>(
        &self,
        mut dial: impl FnMut(usize) -> Fut,
    ) -> Result<T, SdkError>
    where
        Fut: std::future::Future<Output = Result<T, SdkError>>,
    {
        let started = Instant::now();
        let (idx, carried) = {
            let mut rotation = self.lock();
            let idx = rotation.pick_at(started);
            (idx, rotation.held == Some(idx))
        };
        let grace_ends = started + RESTART_GRACE;
        let mut pace = warren_transport::redial_policy::REDIAL_BACKOFF.forever();
        loop {
            let dialed = dial(idx).await;
            let now = Instant::now();
            let restarting =
                carried && now < grace_ends && matches!(&dialed, Err(e) if may_be_a_restart(e));
            if restarting {
                // The last redial starts when the grace ends, never later.
                tokio::time::sleep(pace.next_delay().min(grace_ends - now)).await;
                continue;
            }
            let mut rotation = self.lock();
            match dialed {
                Ok(_) => rotation.connected(idx),
                Err(_) => rotation.failed_at(idx, now),
            }
            return dialed;
        }
    }

    /// The exit of the last dial is to be left (it drains, it refused the
    /// session and asked for another exit, or it forwards nothing): every
    /// candidate that leaves by it is set aside.
    pub(crate) fn leave_exit(&self) {
        self.lock().leave_exit_at(Instant::now());
    }

    /// The state is plain data that every method leaves whole, so a lock
    /// poisoned by a panic elsewhere is still read.
    fn lock(&self) -> std::sync::MutexGuard<'_, Rotation> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: [u8; 16] = [0xa; 16];
    const B: [u8; 16] = [0xb; 16];
    const C: [u8; 16] = [0xc; 16];
    const TTL: Duration = crate::portfollow::DEFAULT_AVOID_TTL;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    /// The rotation hears of a dial that connects, of one that fails and of an
    /// exit to leave. A session that ends (closed by its exit, reset, idle) is
    /// none of these: nothing is set aside, and every redial goes back to the
    /// candidate that carried it.
    #[test]
    fn a_candidate_that_carried_a_session_is_dialed_again_when_it_ends() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, B]);
        assert_eq!(r.pick_at(t0), 0, "the list is in priority order");
        r.connected(0);
        assert_eq!(
            r.pick_at(t0 + secs(3600)),
            0,
            "the egress stays where it is"
        );
        r.connected(0);
        assert_eq!(r.pick_at(t0 + secs(3601)), 0, "and again, a second later");
        assert_eq!(r.set_aside, vec![None, None]);
    }

    /// One exit, offered through two relays, restarts: every circuit to it is
    /// refused while the node is down. The walk turns over its two circuits,
    /// the one that has waited longest first.
    #[test]
    fn an_exit_that_restarts_is_redialed_through_its_own_circuits() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, A]);
        assert_eq!(r.pick_at(t0), 0);
        r.connected(0);
        let down = t0 + secs(60);
        assert_eq!(r.pick_at(down), 0);
        r.failed_at(0, down);
        assert_eq!(r.pick_at(down), 1);
        r.failed_at(1, down + secs(1));
        assert_eq!(
            r.pick_at(down + secs(2)),
            0,
            "both set aside: the first circuit has waited longest"
        );
        r.connected(0);
        assert_eq!(r.pick_at(down + secs(3600)), 0);
    }

    #[test]
    fn a_candidate_that_fails_stays_behind_the_others_for_the_ttl() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, B, C]);
        r.failed_at(0, t0);
        assert_eq!(r.pick_at(t0), 1);
        r.failed_at(1, t0 + secs(10));
        assert_eq!(r.pick_at(t0 + TTL - secs(1)), 2, "both still set aside");
        assert_eq!(
            r.pick_at(t0 + TTL),
            0,
            "the first candidate of the list comes back first"
        );
    }

    /// One relay to an exit does not answer this host and another reaches it:
    /// the other circuits of that exit stay candidates. An avoidance keyed by
    /// exit would take them out with the first one, and send the walk back to
    /// the exit that just announced its drain.
    #[test]
    fn the_circuits_of_one_exit_are_set_aside_one_by_one() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, B, A]);
        assert_eq!(r.pick_at(t0), 0);
        r.failed_at(0, t0);
        assert_eq!(r.pick_at(t0), 1);
        r.connected(1);
        r.leave_exit_at(t0 + secs(60));
        assert_eq!(
            r.pick_at(t0 + secs(60)),
            2,
            "the exit left is B: A through its other relay is the candidate that remains"
        );
    }

    #[test]
    fn leaving_an_exit_sets_all_its_circuits_aside() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, B, A, B]);
        assert_eq!(r.pick_at(t0), 0);
        r.connected(0);
        r.leave_exit_at(t0);
        assert_eq!(r.pick_at(t0), 1, "B through its first relay");
        r.failed_at(1, t0);
        assert_eq!(r.pick_at(t0), 3, "then B through its second, A being left");
    }

    /// A refusal that asks for another exit reaches the rotation twice: the
    /// dial failed, then the exit is to be left. It must cost one candidate.
    #[test]
    fn a_refusal_that_asks_for_another_exit_passes_no_exit_over() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, B, C]);
        assert_eq!(r.pick_at(t0), 0);
        r.failed_at(0, t0);
        r.leave_exit_at(t0);
        assert_eq!(r.pick_at(t0), 1);
    }

    /// The first relay to an exit did not answer and the second carries the
    /// session. When that session ends, the redial goes to the circuit that
    /// carried it, also once the first relay is no longer set aside: a relay
    /// that keeps answering nothing would cost every reconnection its whole
    /// dial. The first relay is dialed again when the second fails.
    #[test]
    fn a_session_stays_on_the_circuit_that_carried_it_when_an_earlier_one_is_free_again() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, A]);
        assert_eq!(r.pick_at(t0), 0);
        r.failed_at(0, t0);
        assert_eq!(r.pick_at(t0), 1);
        r.connected(1);
        assert_eq!(r.pick_at(t0 + TTL - secs(1)), 1, "inside the TTL");
        r.connected(1);
        assert_eq!(r.pick_at(t0 + TTL), 1, "and past it");
        r.failed_at(1, t0 + TTL);
        assert_eq!(
            r.pick_at(t0 + TTL),
            0,
            "the circuit that carried the session failed: the list is walked again"
        );
    }

    #[test]
    fn a_candidate_that_fails_after_carrying_a_session_is_set_aside_like_any_other() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, B]);
        assert_eq!(r.pick_at(t0), 0);
        r.connected(0);
        r.failed_at(0, t0 + secs(60));
        assert_eq!(r.pick_at(t0 + secs(60)), 1);
    }

    #[test]
    fn with_every_candidate_set_aside_the_one_that_waited_longest_is_dialed() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, B, C]);
        r.failed_at(0, t0);
        r.failed_at(1, t0 + secs(1));
        r.failed_at(2, t0 + secs(2));
        assert_eq!(r.pick_at(t0 + secs(3)), 0);
        r.failed_at(0, t0 + secs(3));
        assert_eq!(r.pick_at(t0 + secs(4)), 1, "the walk keeps turning");
        r.connected(1);
        r.failed_at(1, t0 + secs(5));
        assert_eq!(
            r.pick_at(t0 + secs(5)),
            2,
            "connecting cleared B's mark, failing set a new one: C has waited longest"
        );
    }

    /// One exit through two relays, and the node that answers closes with the
    /// drain code: both circuits are set aside at the same instant. The next
    /// dial takes the other circuit, and they take turns from there, so a
    /// refusal that came from one relay never keeps the walk on that relay.
    #[test]
    fn circuits_set_aside_together_take_turns() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, A]);
        assert_eq!(r.pick_at(t0), 0);
        r.connected(0);
        r.leave_exit_at(t0);
        assert_eq!(r.pick_at(t0), 1, "the circuit after the one dialed last");
        // Refused the same way: the dial failed, then the exit is to be left.
        r.failed_at(1, t0 + secs(1));
        r.leave_exit_at(t0 + secs(1));
        assert_eq!(r.pick_at(t0 + secs(1)), 0);
        r.failed_at(0, t0 + secs(2));
        r.leave_exit_at(t0 + secs(2));
        assert_eq!(r.pick_at(t0 + secs(2)), 1);
    }

    #[tokio::test]
    async fn a_shared_rotation_records_each_dial_and_hands_its_outcome_back() {
        let rotation = SharedRotation::new(vec![A, B]);
        let refused: Result<usize, SdkError> = rotation
            .dial(|idx| async move {
                assert_eq!(idx, 0, "the first candidate of the list");
                Err(SdkError::NoMultihopExit)
            })
            .await;
        assert!(matches!(refused, Err(SdkError::NoMultihopExit)));
        let carried = rotation.dial(|idx| async move { Ok(idx) }).await;
        assert!(
            matches!(carried, Ok(1)),
            "the failed candidate is passed: {carried:?}"
        );
        let again = rotation.dial(|idx| async move { Ok(idx) }).await;
        assert!(
            matches!(again, Ok(1)),
            "the candidate that connected is kept: {again:?}"
        );
        rotation.leave_exit();
        let moved = rotation.dial(|idx| async move { Ok(idx) }).await;
        assert!(
            matches!(moved, Ok(0)),
            "B is left, A has waited longest: {moved:?}"
        );
    }

    /// A rotation over A then B whose last session was carried by A.
    async fn rotation_that_carried_a_session_on_a() -> SharedRotation {
        let rotation = SharedRotation::new(vec![A, B]);
        let carried = rotation.dial(|idx| async move { Ok(idx) }).await;
        assert!(matches!(carried, Ok(0)), "{carried:?}");
        rotation
    }

    /// What a node answers a dial it refuses.
    type Refusal = fn() -> SdkError;

    /// The candidates of each dial `rotation` makes in one call that every
    /// candidate answers with `refusal`, after `held` of waiting.
    async fn dials_refused_with(
        rotation: &SharedRotation,
        held: Duration,
        refusal: Refusal,
    ) -> Vec<usize> {
        let dialed = Mutex::new(Vec::new());
        let refused: Result<(), SdkError> = rotation
            .dial(|idx| {
                dialed.lock().unwrap().push(idx);
                async move {
                    tokio::time::sleep(held).await;
                    Err(refusal())
                }
            })
            .await;
        assert!(refused.is_err());
        dialed.into_inner().unwrap()
    }

    fn drain_close_during_setup() -> SdkError {
        SdkError::Multihop(warren_transport::MultihopError::SetupClosed(
            quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                error_code: quinn::VarInt::from_u32(warrenguard_multihop::WARREN_MH_DRAINING),
                reason: bytes::Bytes::new(),
            }),
        ))
    }

    /// Three refusals no restart causes, each answered at once by the exit
    /// that carried the session: the account is refused, the exit asks for
    /// another one, the node closes the setup with the drain code. None is
    /// redialed, and the next dial goes to the next candidate.
    #[tokio::test(start_paused = true)]
    async fn a_refusal_no_restart_causes_ends_the_grace_at_once() {
        let refusals: [(&str, Refusal); 3] = [
            ("the account is refused", || {
                SdkError::Api(warren_api::ClientError::NotSubscribed)
            }),
            ("the exit asks for another one", || {
                SdkError::Multihop(warren_transport::MultihopError::Setup(
                    warren_transport::SetupError::IpExhausted,
                ))
            }),
            ("a drain close during setup", drain_close_during_setup),
        ];
        for (case, refusal) in refusals {
            let rotation = rotation_that_carried_a_session_on_a().await;
            assert_eq!(
                dials_refused_with(&rotation, Duration::ZERO, refusal).await,
                vec![0],
                "{case}"
            );
            let next = rotation.dial(|idx| async move { Ok(idx) }).await;
            assert!(matches!(next, Ok(1)), "{case}: {next:?}");
        }
    }

    /// The node that carried the session answers nothing: its redial holds
    /// until the handshake times out, as long as the grace. It is dialed
    /// once.
    #[tokio::test(start_paused = true)]
    async fn a_redial_that_holds_for_the_whole_grace_is_not_repeated() {
        let rotation = rotation_that_carried_a_session_on_a().await;
        assert_eq!(
            dials_refused_with(&rotation, RESTART_GRACE, || SdkError::NoMultihopExit).await,
            vec![0]
        );
        let next = rotation.dial(|idx| async move { Ok(idx) }).await;
        assert!(matches!(next, Ok(1)), "{next:?}");
    }
}
