//! A token bucket: a burst, then a steady rate. Nothing a peer sends refills
//! it; only time does.

use std::time::Instant;

pub(crate) struct Bucket {
    tokens: f64,
    burst: f64,
    per_second: f64,
    last: Option<Instant>,
}

impl Bucket {
    pub(crate) fn new(burst: f64, per_second: f64) -> Self {
        Self {
            tokens: burst,
            burst,
            per_second,
            last: None,
        }
    }

    /// Takes one token if there is one.
    pub(crate) fn take(&mut self, now: Instant) -> bool {
        self.take_leaving(now, 0.0)
    }

    /// Takes one token if `keep` tokens are still there after it.
    pub(crate) fn take_leaving(&mut self, now: Instant, keep: f64) -> bool {
        if let Some(last) = self.last {
            let refill = now.saturating_duration_since(last).as_secs_f64() * self.per_second;
            self.tokens = (self.tokens + refill).min(self.burst);
        }
        self.last = Some(now);
        if self.tokens >= keep + 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Whether the bucket holds its whole burst: nothing spent is pending.
    pub(crate) fn full(&self, now: Instant) -> bool {
        let refill = self.last.map_or(0.0, |last| {
            now.saturating_duration_since(last).as_secs_f64() * self.per_second
        });
        self.tokens + refill >= self.burst
    }

    /// Whether a token is there, without taking it.
    pub(crate) fn has(&self, now: Instant) -> bool {
        let refill = self.last.map_or(0.0, |last| {
            now.saturating_duration_since(last).as_secs_f64() * self.per_second
        });
        (self.tokens + refill).min(self.burst) >= 1.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_burst_then_the_rate() {
        let mut bucket = Bucket::new(3.0, 0.5);
        let t0 = Instant::now();

        assert!(bucket.take(t0) && bucket.take(t0) && bucket.take(t0));
        assert!(!bucket.take(t0), "the burst is spent");
        assert!(!bucket.has(t0 + Duration::from_secs(1)));
        assert!(
            bucket.take(t0 + Duration::from_secs(2)),
            "two seconds buy one token"
        );
        assert!(!bucket.take(t0 + Duration::from_secs(2)));
    }

    #[test]
    fn idle_time_refills_no_more_than_the_burst() {
        let mut bucket = Bucket::new(2.0, 1.0);
        let t0 = Instant::now();
        assert!(bucket.take(t0));

        let later = t0 + Duration::from_secs(3600);
        assert!(bucket.take(later) && bucket.take(later));
        assert!(!bucket.take(later));
    }

    #[test]
    fn a_take_that_must_leave_tokens_stops_short_of_them() {
        let mut bucket = Bucket::new(4.0, 1.0);
        let t0 = Instant::now();

        assert!(bucket.take_leaving(t0, 2.0) && bucket.take_leaving(t0, 2.0));
        assert!(!bucket.take_leaving(t0, 2.0), "two must stay");
        assert!(bucket.take(t0) && bucket.take(t0), "a plain take gets them");
        assert!(!bucket.take(t0));
    }

    #[test]
    fn full_means_the_whole_burst_is_back() {
        let mut bucket = Bucket::new(2.0, 1.0);
        let t0 = Instant::now();
        assert!(bucket.full(t0));
        assert!(bucket.take(t0));

        assert!(!bucket.full(t0 + Duration::from_millis(500)));
        assert!(bucket.full(t0 + Duration::from_secs(1)));
    }
}
