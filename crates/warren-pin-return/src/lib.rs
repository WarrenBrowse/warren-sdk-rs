//! When a datapath that left its location pin goes back to it: the pacing of
//! the signed exit list's re-reads while off the pin, and the hold before the
//! return. One home for every Warren client that leaves a withdrawn pin: the
//! desktop daemon (warren-app `mullvad-daemon`) keys it on the user's location
//! settings, the SDK's pinned proxy on nothing, since its pin never changes.
//!
//! The rule:
//!
//! - While off the pin, the list is re-read 30 s after leaving, then 60 s
//!   later, then every 120 s, each period jittered by +/-20 % so the clients a
//!   rollout moved together do not poll in step: 24 to 36 s, then 48 to 72 s,
//!   then 96 to 144 s apart. After an hour of awake time off the pin, every
//!   30 min.
//! - The return waits until the list has shown the pin servable continuously
//!   for the hold, confirmed by a read that succeeded at its end; a failed
//!   read extends the hold by one poll. One read showing the pin withdrawn
//!   again, or a move to another fallback, restarts the hold.
//! - The hold is 60 s and doubles, up to 16 min, each time the pin is lost
//!   again within 30 min of a return, then falls back to 60 s after a quiet
//!   30 min: a rollout can drain a node, reboot it, then restart it once more,
//!   and each cycle would otherwise cost two moves.
//!
//! All durations are on tokio's clock, which stops while the host sleeps.

use std::time::Duration;

use tokio::time::Instant;

/// First roster re-read after leaving the pin, and after it was seen servable.
pub const ROSTER_POLL_MIN: Duration = Duration::from_secs(30);
/// Longest period between two roster re-reads while off the pin.
pub const ROSTER_POLL_MAX: Duration = Duration::from_secs(120);
/// How long the pin must stay servable before the circuit returns to it.
pub const RETURN_HOLD: Duration = Duration::from_secs(60);
/// Ceiling on the hold of a pin that keeps being withdrawn again.
pub const RETURN_HOLD_MAX: Duration = Duration::from_secs(16 * 60);
/// A pin left again within this long after a return counts as a flap.
/// Measured on tokio's clock, which stops while the host sleeps: this is
/// awake time.
pub const FLAP_WINDOW: Duration = Duration::from_secs(30 * 60);
/// Off the pin for this long, the roster is re-read at [`ROSTER_POLL_LONG`].
/// Awake time, like [`FLAP_WINDOW`].
pub const LONG_EPISODE: Duration = Duration::from_secs(60 * 60);
/// Period between two roster re-reads once off the pin for [`LONG_EPISODE`].
pub const ROSTER_POLL_LONG: Duration = Duration::from_secs(30 * 60);

/// What a pass may do about the pin it left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pace {
    /// The circuit is on its pin, or the user chose another one: nothing
    /// holds the selection back.
    Free,
    /// The pin is still withdrawn: stay on the fallback.
    Stay,
    /// The pin is servable, but not for long enough yet.
    Hold(Duration),
    /// The pin has been servable for the whole hold: go back.
    Return,
}

#[derive(Debug)]
struct OffPin<K> {
    pin: K,
    left_at: Instant,
    /// Start of the current run of reads that showed the pin servable.
    servable_since: Option<Instant>,
    /// Roster reads since the pin was left or last seen servable.
    polls: u32,
    hold: Duration,
}

/// The state of the way back to a pin, owned by the directory updater.
#[derive(Debug)]
pub struct PinReturn<K> {
    off_pin: Option<OffPin<K>>,
    last_return: Option<Instant>,
    /// Pins left again within [`FLAP_WINDOW`] of a return, in a row.
    flaps: u32,
    /// The first hold of an episode, before any doubling.
    base_hold: Duration,
}

impl<K> Default for PinReturn<K> {
    fn default() -> Self {
        Self {
            off_pin: None,
            last_return: None,
            flaps: 0,
            base_hold: RETURN_HOLD,
        }
    }
}

#[cfg(any(test, feature = "test-hold"))]
impl<K> PinReturn<K> {
    /// A way back whose first hold is `hold` instead of [`RETURN_HOLD`]; the
    /// doubling and its [`RETURN_HOLD_MAX`] ceiling are unchanged. Behind the
    /// `test-hold` feature: only a consumer's tests shorten the hold, which
    /// every shipped client keeps at the daemon's value.
    #[must_use]
    pub fn with_hold(hold: Duration) -> Self {
        Self {
            base_hold: hold,
            ..Self::default()
        }
    }
}

impl<K: PartialEq> PinReturn<K> {
    /// Whether the circuit runs outside the pin the user chose.
    pub fn is_off_pin(&self) -> bool {
        self.off_pin.is_some()
    }

    /// The circuit just left `pin` for a fallback. Leaving it again (the
    /// fallback broke and the pass moved to another) restarts a hold in
    /// progress: the pass that moved did so because it could not return.
    pub fn left_pin(&mut self, pin: K, now: Instant) {
        if let Some(off) = self.off_pin.as_mut().filter(|off| off.pin == pin) {
            if off.servable_since.take().is_some() {
                off.polls = 0;
            }
            return;
        }
        self.flaps = match self.last_return {
            Some(at) if now.saturating_duration_since(at) < FLAP_WINDOW => {
                self.flaps.saturating_add(1)
            }
            _ => 0,
        };
        let hold = self
            .base_hold
            .checked_mul(1 << self.flaps.min(8))
            .map_or(RETURN_HOLD_MAX, |hold| hold.min(RETURN_HOLD_MAX));
        self.off_pin = Some(OffPin {
            pin,
            left_at: now,
            servable_since: None,
            polls: 0,
            hold,
        });
    }

    /// The circuit is back on its pin.
    pub fn returned(&mut self, now: Instant) {
        self.off_pin = None;
        self.last_return = Some(now);
    }

    /// What this pass may do, given whether the strict selection found the
    /// pin `servable` under the current roster, and whether that roster was
    /// `fresh`: read successfully by this pass. A pass under another pin than
    /// the one left ends the episode: the user chose elsewhere.
    pub fn decide(&mut self, pin: &K, servable: bool, fresh: bool, now: Instant) -> Pace {
        let Some(off) = self.off_pin.as_mut() else {
            return Pace::Free;
        };
        if off.pin != *pin {
            self.off_pin = None;
            return Pace::Free;
        }
        if !servable {
            if off.servable_since.take().is_some() {
                off.polls = 0;
            }
            return Pace::Stay;
        }
        let since = *off.servable_since.get_or_insert(now);
        let held = now.saturating_duration_since(since);
        if held >= off.hold && fresh {
            Pace::Return
        } else if held >= off.hold {
            Pace::Hold(ROSTER_POLL_MIN)
        } else {
            Pace::Hold(off.hold - held)
        }
    }

    /// When to re-read the roster next, given the deadline already set
    /// (`None` after it fired). `jitter` is drawn uniformly from `[0, 1)`.
    pub fn poll_deadline(
        &mut self,
        armed: Option<Instant>,
        now: Instant,
        jitter: f64,
    ) -> Option<Instant> {
        let off = self.off_pin.as_mut()?;
        if let Some(since) = off.servable_since {
            let end = since + off.hold;
            return Some(if end > now {
                end
            } else {
                now + ROSTER_POLL_MIN
            });
        }
        if let Some(at) = armed.filter(|at| *at > now) {
            return Some(at);
        }
        let period = if now.saturating_duration_since(off.left_at) >= LONG_EPISODE {
            ROSTER_POLL_LONG
        } else {
            ROSTER_POLL_MIN
                .checked_mul(1 << off.polls.min(8))
                .map_or(ROSTER_POLL_MAX, |p| p.min(ROSTER_POLL_MAX))
        };
        off.polls = off.polls.saturating_add(1);
        Some(now + period.mul_f64(0.8 + 0.4 * jitter.clamp(0.0, 1.0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(country: &str) -> String {
        country.to_owned()
    }

    const MID: f64 = 0.5;

    #[test]
    fn a_shorter_first_hold_returns_sooner_and_still_doubles_on_a_flap() {
        let t0 = Instant::now();
        let mut pacing = PinReturn::<String>::with_hold(Duration::from_secs(2));
        pacing.left_pin(pin("nl"), t0);
        pacing.decide(&pin("nl"), true, true, t0 + Duration::from_secs(1));

        assert_eq!(
            pacing.decide(&pin("nl"), true, true, t0 + Duration::from_secs(3)),
            Pace::Return
        );
        pacing.returned(t0 + Duration::from_secs(3));
        let t1 = t0 + Duration::from_secs(10);
        pacing.left_pin(pin("nl"), t1);
        assert_eq!(
            pacing.decide(&pin("nl"), true, true, t1),
            Pace::Hold(Duration::from_secs(4))
        );
    }

    #[test]
    fn a_pin_seen_servable_again_is_returned_to_only_after_the_hold() {
        let t0 = Instant::now();
        let mut pacing = PinReturn::<String>::default();
        pacing.left_pin(pin("nl"), t0);

        let early = pacing.decide(&pin("nl"), true, true, t0 + Duration::from_secs(10));
        let later = pacing.decide(&pin("nl"), true, true, t0 + Duration::from_secs(70));

        assert_eq!(early, Pace::Hold(RETURN_HOLD));
        assert_eq!(later, Pace::Return);
    }

    #[test]
    fn a_move_to_another_fallback_during_the_hold_restarts_it() {
        let t0 = Instant::now();
        let mut pacing = PinReturn::<String>::default();
        pacing.left_pin(pin("nl"), t0);
        pacing.decide(&pin("nl"), true, true, t0 + Duration::from_secs(10));

        pacing.left_pin(pin("nl"), t0 + Duration::from_secs(30));

        assert_eq!(
            pacing.decide(&pin("nl"), true, true, t0 + Duration::from_secs(40)),
            Pace::Hold(RETURN_HOLD)
        );
    }

    #[test]
    fn the_hold_ends_only_on_a_read_that_succeeded() {
        let t0 = Instant::now();
        let mut pacing = PinReturn::<String>::default();
        pacing.left_pin(pin("nl"), t0);
        pacing.decide(&pin("nl"), true, true, t0);
        let end = t0 + RETURN_HOLD;

        let unconfirmed = pacing.decide(&pin("nl"), true, false, end);
        let next_read = pacing.poll_deadline(None, end, 0.5);
        let confirmed = pacing.decide(&pin("nl"), true, true, end + ROSTER_POLL_MIN);

        assert_eq!(unconfirmed, Pace::Hold(ROSTER_POLL_MIN));
        assert_eq!(next_read, Some(end + ROSTER_POLL_MIN));
        assert_eq!(confirmed, Pace::Return);
    }

    #[test]
    fn a_pin_withdrawn_again_during_the_hold_restarts_it() {
        let t0 = Instant::now();
        let mut pacing = PinReturn::<String>::default();
        pacing.left_pin(pin("nl"), t0);
        pacing.decide(&pin("nl"), true, true, t0);

        let withdrawn = pacing.decide(&pin("nl"), false, true, t0 + Duration::from_secs(50));
        let again = pacing.decide(&pin("nl"), true, true, t0 + Duration::from_secs(70));

        assert_eq!(withdrawn, Pace::Stay);
        assert_eq!(again, Pace::Hold(RETURN_HOLD));
    }

    #[test]
    fn a_pin_left_again_soon_after_a_return_doubles_the_hold_up_to_its_ceiling() {
        let mut now = Instant::now();
        let mut pacing = PinReturn::<String>::default();
        let mut holds = Vec::new();
        for _ in 0..7 {
            pacing.left_pin(pin("nl"), now);
            let Pace::Hold(hold) = pacing.decide(&pin("nl"), true, true, now) else {
                panic!("a pin just seen servable is held");
            };
            holds.push(hold.as_secs());
            now += hold;
            assert_eq!(pacing.decide(&pin("nl"), true, true, now), Pace::Return);
            pacing.returned(now);
            now += Duration::from_secs(60);
        }

        assert_eq!(holds, vec![60, 120, 240, 480, 960, 960, 960]);
    }

    #[test]
    fn a_quiet_spell_after_a_return_restores_the_short_hold() {
        let t0 = Instant::now();
        let mut pacing = PinReturn::<String>::default();
        pacing.left_pin(pin("nl"), t0);
        pacing.returned(t0 + Duration::from_secs(120));
        pacing.left_pin(pin("nl"), t0 + Duration::from_secs(180));
        pacing.returned(t0 + Duration::from_secs(400));
        let quiet = t0 + Duration::from_secs(400) + FLAP_WINDOW;

        pacing.left_pin(pin("nl"), quiet);

        assert_eq!(
            pacing.decide(&pin("nl"), true, true, quiet),
            Pace::Hold(RETURN_HOLD)
        );
    }

    #[test]
    fn choosing_another_location_ends_the_way_back() {
        let t0 = Instant::now();
        let mut pacing = PinReturn::<String>::default();
        pacing.left_pin(pin("nl"), t0);

        assert_eq!(pacing.decide(&pin("de"), true, true, t0), Pace::Free);
        assert!(!pacing.is_off_pin());
    }

    #[test]
    fn a_pass_on_the_pin_is_never_held() {
        let mut pacing = PinReturn::<String>::default();

        assert_eq!(
            pacing.decide(&pin("nl"), true, true, Instant::now()),
            Pace::Free
        );
    }

    #[test]
    fn the_roster_is_reread_ever_less_often_while_the_pin_stays_withdrawn() {
        let t0 = Instant::now();
        let mut pacing = PinReturn::<String>::default();
        pacing.left_pin(pin("nl"), t0);

        let mut now = t0;
        let mut periods = Vec::new();
        for _ in 0..5 {
            let at = pacing.poll_deadline(None, now, MID).expect("off the pin");
            periods.push(at.duration_since(now).as_secs());
            now = at;
            assert_eq!(pacing.decide(&pin("nl"), false, true, now), Pace::Stay);
        }

        assert_eq!(periods, vec![30, 60, 120, 120, 120]);
    }

    #[test]
    fn a_pin_withdrawn_for_over_an_hour_is_reread_at_the_directory_period() {
        let t0 = Instant::now();
        let mut pacing = PinReturn::<String>::default();
        pacing.left_pin(pin("nl"), t0);
        let late = t0 + LONG_EPISODE;

        let at = pacing.poll_deadline(None, late, MID).expect("off the pin");

        assert_eq!(at.duration_since(late), ROSTER_POLL_LONG);
    }

    #[test]
    fn a_poll_period_is_jittered_within_a_fifth_either_way() {
        let t0 = Instant::now();
        let mut low = PinReturn::<String>::default();
        let mut high = PinReturn::<String>::default();
        low.left_pin(pin("nl"), t0);
        high.left_pin(pin("nl"), t0);

        let low = low.poll_deadline(None, t0, 0.0).unwrap().duration_since(t0);
        let high = high
            .poll_deadline(None, t0, 0.999_999)
            .unwrap()
            .duration_since(t0);

        assert_eq!(low, Duration::from_secs(24));
        assert!(high > Duration::from_millis(35_990) && high < Duration::from_secs(36));
    }

    #[test]
    fn an_armed_poll_is_kept_until_it_fires() {
        let t0 = Instant::now();
        let mut pacing = PinReturn::<String>::default();
        pacing.left_pin(pin("nl"), t0);
        let armed = pacing.poll_deadline(None, t0, MID);

        let later = pacing.poll_deadline(armed, t0 + Duration::from_secs(5), MID);

        assert_eq!(later, armed);
    }

    #[test]
    fn the_hold_ends_on_a_fresh_read_of_the_roster() {
        let t0 = Instant::now();
        let mut pacing = PinReturn::<String>::default();
        pacing.left_pin(pin("nl"), t0);
        let seen = t0 + Duration::from_secs(30);
        pacing.decide(&pin("nl"), true, true, seen);

        assert_eq!(
            pacing.poll_deadline(None, seen, MID),
            Some(seen + RETURN_HOLD)
        );
    }

    #[test]
    fn nothing_is_polled_on_the_pin() {
        let mut pacing = PinReturn::<String>::default();

        assert_eq!(pacing.poll_deadline(None, Instant::now(), MID), None);
    }
}
