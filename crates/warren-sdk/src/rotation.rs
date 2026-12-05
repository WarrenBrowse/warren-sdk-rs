//! The dial order of a failover datapath over a fixed list of candidates.
//!
//! The list is in priority order and several candidates may leave the network
//! by the same exit: the same exit through two entry relays, or dialed
//! directly then through a relay. One of them may fail for a reason of its own
//! (a relay that does not answer this host, a system VPN that keeps its node's
//! address for its own daemon) while another reaches the exit, so the
//! candidates of one exit are judged one by one, and an exit that announces it
//! is leaving takes all of them with it.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Which candidate a failover datapath dials next, and what it remembers of
/// the ones that did not answer.
///
/// - A candidate that carried a session is dialed again when that session
///   ends, so the egress stays where it is. An earlier candidate of the same
///   exit is tried first once it is no longer set aside, which is how a
///   session returns to the circuit the list prefers for that exit.
/// - A candidate that fails to connect is set aside for the TTL, and the
///   first candidate of the list not set aside is dialed.
/// - With every candidate set aside, the one that has waited longest is
///   dialed, so the walk keeps turning over the list.
#[derive(Debug)]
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
        let idx = self
            .held
            .and_then(|held| (0..=held).find(|&i| self.exits[i] == self.exits[held] && !aside(i)))
            .or_else(|| (0..self.exits.len()).find(|&i| !aside(i)))
            // Every candidate is set aside, so each carries an instant: the
            // earliest one wins, and the first of the list among equals.
            .or_else(|| (0..self.exits.len()).min_by_key(|&i| self.set_aside[i]))
            .unwrap_or(0);
        self.last = idx;
        idx
    }

    fn connected(&mut self, idx: usize) {
        self.set_aside[idx] = None;
        self.held = Some(idx);
    }

    /// An earlier candidate of the exit that failed leaves `held` as it is:
    /// the session returns to the candidate that carried it.
    fn failed_at(&mut self, idx: usize, now: Instant) {
        self.set_aside[idx] = Some(now);
        if self.held == Some(idx) {
            self.held = None;
        }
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

/// A [`Rotation`] shared between the connect closure of a supervised datapath
/// and its drain hook.
#[derive(Debug, Clone)]
pub(crate) struct SharedRotation(Arc<Mutex<Rotation>>);

impl SharedRotation {
    /// See [`Rotation::new`].
    pub(crate) fn new(exits: Vec<[u8; 16]>) -> Self {
        Self(Arc::new(Mutex::new(Rotation::new(exits))))
    }

    /// One dial: runs `dial` on the candidate the rotation picks and records
    /// whether it connected.
    pub(crate) async fn dial<T, E, Fut>(&self, dial: impl FnOnce(usize) -> Fut) -> Result<T, E>
    where
        Fut: std::future::Future<Output = Result<T, E>>,
    {
        let idx = self.lock().pick_at(Instant::now());
        let dialed = dial(idx).await;
        let mut rotation = self.lock();
        match dialed {
            Ok(_) => rotation.connected(idx),
            Err(_) => rotation.failed_at(idx, Instant::now()),
        }
        dialed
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

    /// A list of one: whatever happened to it, the candidate is the one of
    /// every dial. Being set aside orders the candidates, it never delays a
    /// dial: the pace between two attempts is the supervisor's backoff.
    #[test]
    fn the_only_candidate_is_dialed_on_every_attempt() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A]);
        assert_eq!(r.pick_at(t0), 0);
        r.failed_at(0, t0);
        assert_eq!(r.pick_at(t0), 0, "it never connected, and is dialed again");
        r.connected(0);
        // Its exit restarts: the session ends and the node refuses the redial.
        r.failed_at(0, t0 + secs(60));
        assert_eq!(r.pick_at(t0 + secs(60)), 0);
        r.failed_at(0, t0 + secs(61));
        assert_eq!(r.pick_at(t0 + secs(61)), 0);
        r.connected(0);
        r.leave_exit_at(t0 + secs(120));
        assert_eq!(
            r.pick_at(t0 + secs(120)),
            0,
            "a drain has nowhere to send it"
        );
    }

    /// One exit, dialed directly and through a relay, restarts: every circuit
    /// to it is refused while the node is down. The walk stays on that exit,
    /// and the session comes back on the direct dial.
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
            "both set aside: the direct dial has waited longest"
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

    /// The exit refuses this process's direct dial and a relay reaches it:
    /// the other circuits of that exit stay candidates. An avoidance keyed by
    /// exit would take them out with the direct one, and send the walk back to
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
            "the exit left is B: A through a relay is the candidate that remains"
        );
    }

    #[test]
    fn leaving_an_exit_sets_all_its_circuits_aside() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, B, A, B]);
        assert_eq!(r.pick_at(t0), 0);
        r.connected(0);
        r.leave_exit_at(t0);
        assert_eq!(r.pick_at(t0), 1, "B directly");
        r.failed_at(1, t0);
        assert_eq!(r.pick_at(t0), 3, "then B through a relay, A being left");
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

    #[test]
    fn a_session_through_a_relay_returns_to_the_direct_dial_once_it_is_no_longer_set_aside() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, A]);
        assert_eq!(r.pick_at(t0), 0);
        r.failed_at(0, t0);
        assert_eq!(r.pick_at(t0), 1);
        r.connected(1);
        assert_eq!(
            r.pick_at(t0 + TTL - secs(1)),
            1,
            "inside the TTL the session is rebuilt where it ran"
        );
        assert_eq!(
            r.pick_at(t0 + TTL),
            0,
            "then the direct dial is tried first"
        );
        r.connected(0);
        assert_eq!(r.pick_at(t0 + TTL + secs(5)), 0);
    }

    /// The direct dial is tried again and still refused: the session goes back
    /// to the relay that carried it, never to another exit, whose egress
    /// address is another one.
    #[test]
    fn a_failed_return_to_the_direct_dial_keeps_the_exit() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, B, A]);
        r.failed_at(0, t0);
        r.failed_at(1, t0);
        assert_eq!(r.pick_at(t0), 2);
        r.connected(2);
        let later = t0 + TTL;
        assert_eq!(r.pick_at(later), 0);
        r.failed_at(0, later);
        assert_eq!(
            r.pick_at(later),
            2,
            "B is no longer set aside, and the session still returns to A's relay"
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

    /// One exit, which drains: there is nowhere else to go, and the redial
    /// takes its first circuit, the direct one.
    #[test]
    fn leaving_the_only_exit_redials_its_first_circuit() {
        let t0 = Instant::now();
        let mut r = Rotation::new(vec![A, A, A]);
        assert_eq!(r.pick_at(t0), 0);
        r.connected(0);
        r.leave_exit_at(t0);
        assert_eq!(r.pick_at(t0), 0);
    }

    #[tokio::test]
    async fn a_shared_rotation_records_each_dial_and_hands_its_outcome_back() {
        let rotation = SharedRotation::new(vec![A, B]);
        let refused: Result<(), &str> = rotation
            .dial(|idx| async move { Err(["a", "b"][idx]) })
            .await;
        assert_eq!(refused, Err("a"));
        let carried: Result<usize, &str> = rotation.dial(|idx| async move { Ok(idx) }).await;
        assert_eq!(carried, Ok(1), "the failed candidate is passed");
        let again: Result<usize, &str> = rotation.dial(|idx| async move { Ok(idx) }).await;
        assert_eq!(again, Ok(1), "the candidate that connected is kept");
        rotation.leave_exit();
        let moved: Result<usize, &str> = rotation.dial(|idx| async move { Ok(idx) }).await;
        assert_eq!(moved, Ok(0), "B is left, A has waited longest");
    }
}
