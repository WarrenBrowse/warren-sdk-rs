//! Weighted exit selector over a resolved relay list.

use rand::Rng;
use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::proximity::{DEFAULT_RTT_TTL_SECS, RttCache, effective_rtt_ms, proximity_score};
use crate::query::ExitQuery;
use crate::relay::{Relay, RelayList};

/// Error returned when no relay satisfies a query.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelectorError {
    /// No active relay with `weight > 0` satisfies the query constraints.
    #[error("no relay matches the query")]
    NoRelayMatch,
}

/// Selects an exit from a [`RelayList`] subject to an [`ExitQuery`].
#[derive(Debug, Clone)]
pub struct ExitSelector {
    relays: RelayList,
    /// When the list was read, for its stale marks; `None` when unknown.
    read: Option<crate::ListRead>,
    /// The keys the signed directory names, when the host holds it: the
    /// fleet the list is judged over. `None` judges the list over itself.
    directory: Option<Vec<[u8; 32]>>,
}

impl ExitSelector {
    /// Builds a selector from a resolved relay list whose read time is
    /// unknown: its stale marks are never believed. Right only for a list of
    /// unknown age; a list just fetched or cached with its read time takes
    /// [`Self::read_at`], and a host that holds the signed directory takes
    /// [`Self::read_with_directory`].
    ///
    /// No selector applies the pinned proxy's "past its expiry the list
    /// withdraws nothing" rule: a selector judges its list as unexpired.
    #[must_use]
    pub fn new(relays: RelayList) -> Self {
        Self {
            relays,
            read: None,
            directory: None,
        }
    }

    /// Builds a selector over a list read at `read`: its stale marks are
    /// believed while the list is young ([`crate::ListJudge`]), measured at
    /// each selection, so a selector held for a long time ages with its list.
    ///
    /// `read` is when the list was actually read from the API:
    /// [`ListRead::now`](crate::ListRead::now) right after a fetch,
    /// [`ListRead::from_saved_wall`](crate::ListRead::from_saved_wall) for a
    /// list loaded from a cache, with the wall-clock time saved beside it
    /// when it was read. A host that caches the list must persist that time
    /// with it: a cached list read at `now` would look young, and keep its
    /// marks believed for another window after every load.
    #[must_use]
    pub fn read_at(relays: RelayList, read: crate::ListRead) -> Self {
        Self {
            relays,
            read: Some(read),
            directory: None,
        }
    }

    /// [`Self::read_at`] judging the list over the exits the signed
    /// directory names (`directory_keys`, their Ed25519 keys), as a pinned
    /// proxy does: one fleet, so this selector and that proxy cannot disagree
    /// on whether the list's marks are believed. A listed exit the directory
    /// does not name (added to the list before the directory is republished)
    /// is never selected here, though [`Self::read_at`] selects it: a client
    /// can only dial what the signed directory names.
    #[must_use]
    pub fn read_with_directory(
        relays: RelayList,
        directory_keys: Vec<[u8; 32]>,
        read: crate::ListRead,
    ) -> Self {
        Self {
            relays,
            read: Some(read),
            directory: Some(directory_keys),
        }
    }

    /// The relays a selection draws from: those `query` matches under the
    /// list's stale marks now, the known-fresh ones only when there are any,
    /// so an exit whose stale mark is merely not believed is tried after one
    /// known to serve.
    fn eligible(&self, query: &ExitQuery) -> Vec<&Relay> {
        let judge = self.relays.judge(
            self.directory.clone(),
            self.read.map_or(u64::MAX, |read| read.age_secs()),
        );
        let matching: Vec<&Relay> = self
            .relays
            .relays()
            .iter()
            .filter(|relay| query.matches_under(relay, &judge))
            .collect();
        let fresh: Vec<&Relay> = matching
            .iter()
            .copied()
            .filter(|relay| judge.candidacy(&relay.endpoint_id()).serves_a_return())
            .collect();
        if fresh.is_empty() { matching } else { fresh }
    }

    /// All relays in the underlying list (e.g. to cross-check another source,
    /// such as the multihop directory, against the pinned relay list).
    #[must_use]
    pub fn relays(&self) -> &[Relay] {
        self.relays.relays()
    }

    /// The exits the underlying signed list names as evicted.
    #[must_use]
    pub fn evicted(&self) -> &[warrenguard_wire::WarrenPubkey] {
        self.relays.evicted()
    }

    /// Deterministically selects the first matching relay. A relay weighted
    /// to zero is parked and never returned, here as on the weighted paths.
    ///
    /// # Errors
    ///
    /// [`SelectorError::NoRelayMatch`] if nothing matches.
    pub fn select(&self, query: &ExitQuery) -> Result<&Relay, SelectorError> {
        self.eligible(query)
            .first()
            .copied()
            .ok_or(SelectorError::NoRelayMatch)
    }

    /// Selects a weighted-random matching relay using the thread RNG.
    ///
    /// This is the recommended default: it honors `weight` and excludes
    /// zero-weight relays, like every path here; [`Self::select`] returns the
    /// first match instead of a weighted draw. Use [`Self::select_for_attempt`] when you
    /// need a deterministic, per-retry choice.
    ///
    /// # Errors
    ///
    /// [`SelectorError::NoRelayMatch`] if no active, positive-weight relay
    /// matches.
    pub fn select_weighted(&self, query: &ExitQuery) -> Result<&Relay, SelectorError> {
        self.select_with_rng(query, &mut rand::thread_rng())
    }

    /// Selects a relay weighted by `weight`, excluding `weight == 0`.
    ///
    /// # Errors
    ///
    /// [`SelectorError::NoRelayMatch`] if no active, positive-weight relay
    /// matches.
    pub fn select_with_rng<R: Rng + ?Sized>(
        &self,
        query: &ExitQuery,
        rng: &mut R,
    ) -> Result<&Relay, SelectorError> {
        let candidates = self.eligible(query);
        if candidates.is_empty() {
            return Err(SelectorError::NoRelayMatch);
        }
        Ok(weighted_pick(&candidates, rng))
    }

    /// Selects a weighted-random matching relay, biased toward exits with a
    /// lower measured RTT (doc 52 §6.2 client). The effective score is
    /// `weight * f(rtt)` per [`crate::proximity`]: at equal weight a nearer
    /// exit is preferred, an unprobed exit is scored at a neutral baseline,
    /// and a fleet with no measurements yields exactly the weight-only
    /// distribution of [`Self::select_weighted`]. `now_unix_secs` drives the
    /// cache's TTL; the caller passes the clock so selection stays testable.
    ///
    /// # Errors
    ///
    /// [`SelectorError::NoRelayMatch`] if no active, positive-weight relay
    /// matches.
    pub fn select_weighted_by_proximity(
        &self,
        query: &ExitQuery,
        rtt_cache: &RttCache,
        now_unix_secs: u64,
    ) -> Result<&Relay, SelectorError> {
        self.select_by_proximity_with_rng(query, rtt_cache, now_unix_secs, &mut rand::thread_rng())
    }

    /// [`Self::select_weighted_by_proximity`] with an injected RNG (tests).
    ///
    /// # Errors
    ///
    /// [`SelectorError::NoRelayMatch`] if no active, positive-weight relay
    /// matches.
    pub fn select_by_proximity_with_rng<R: Rng + ?Sized>(
        &self,
        query: &ExitQuery,
        rtt_cache: &RttCache,
        now_unix_secs: u64,
        rng: &mut R,
    ) -> Result<&Relay, SelectorError> {
        let scored: Vec<(&Relay, u64)> = self
            .eligible(query)
            .into_iter()
            .map(|relay| {
                let rtt = effective_rtt_ms(
                    rtt_cache,
                    relay.endpoint_id(),
                    now_unix_secs,
                    DEFAULT_RTT_TTL_SECS,
                );
                (relay, proximity_score(relay.weight(), rtt))
            })
            .collect();
        if scored.is_empty() {
            return Err(SelectorError::NoRelayMatch);
        }
        Ok(weighted_pick_scored(&scored, rng))
    }

    /// Selects a relay for a given retry attempt. The attempt seeds the RNG so
    /// the same attempt is idempotent and successive attempts explore the space.
    ///
    /// # Errors
    ///
    /// See [`Self::select_with_rng`].
    pub fn select_for_attempt(
        &self,
        query: &ExitQuery,
        retry_attempt: u32,
    ) -> Result<&Relay, SelectorError> {
        let mut rng = StdRng::seed_from_u64(u64::from(retry_attempt));
        self.select_with_rng(query, &mut rng)
    }
}

/// Weighted random pick over a non-empty candidate slice.
fn weighted_pick<'a, R: Rng + ?Sized>(candidates: &[&'a Relay], rng: &mut R) -> &'a Relay {
    // Saturating sum: the weights come from a signed-but-server-controlled list,
    // so a hostile (yet validly signed) list with enormous weights must not
    // overflow the total (a debug panic, or a release wrap that corrupts the
    // roll). Saturating at u64::MAX keeps the pick well-defined.
    let total: u64 = candidates
        .iter()
        .fold(0u64, |acc, r| acc.saturating_add(r.weight()));
    if total == 0 {
        // All weights zero: there is nothing to weight by, so pick the first
        // deterministically rather than panicking in `gen_range(0..0)`.
        return candidates[0];
    }
    let mut roll = rng.gen_range(0..total);
    for relay in candidates {
        let w = relay.weight();
        if roll < w {
            return relay;
        }
        roll -= w;
    }
    // Statically unreachable: roll < total = sum(weights).
    candidates[candidates.len() - 1]
}

/// Weighted random pick over `(relay, score)` pairs. Same saturating-sum +
/// roll as [`weighted_pick`], but over precomputed scores (proximity).
fn weighted_pick_scored<'a, R: Rng + ?Sized>(
    candidates: &[(&'a Relay, u64)],
    rng: &mut R,
) -> &'a Relay {
    let total: u64 = candidates
        .iter()
        .fold(0u64, |acc, (_, score)| acc.saturating_add(*score));
    if total == 0 {
        return candidates[0].0;
    }
    let mut roll = rng.gen_range(0..total);
    for (relay, score) in candidates {
        if roll < *score {
            return relay;
        }
        roll -= *score;
    }
    candidates[candidates.len() - 1].0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit_id::ExitId;
    use crate::query::LocationConstraint;
    use crate::relay::Location;

    #[test]
    fn weighted_pick_saturates_instead_of_overflowing_on_huge_weights() {
        // Two near-u64::MAX weights sum past u64; the pick must not panic
        // (debug overflow) and must still return a candidate.
        let a = relay("FR", "Paris", u64::MAX, true);
        let b = relay("DE", "Berlin", u64::MAX, true);
        let cands = [&a, &b];
        let mut rng = StdRng::seed_from_u64(1);
        let picked = weighted_pick(&cands, &mut rng);
        assert!(std::ptr::eq(picked, &a) || std::ptr::eq(picked, &b));
    }

    #[test]
    fn weighted_pick_handles_all_zero_weights_without_panicking() {
        // A degenerate all-zero-weight slice must not hit gen_range(0..0).
        let a = relay("FR", "Paris", 0, true);
        let b = relay("DE", "Berlin", 0, true);
        let cands = [&a, &b];
        let mut rng = StdRng::seed_from_u64(1);
        assert!(std::ptr::eq(weighted_pick(&cands, &mut rng), &a));
    }

    fn relay(country: &str, city: &str, weight: u64, active: bool) -> Relay {
        Relay::new(
            [0u8; 32],
            ExitId::from_bytes([0xaa; 16]),
            vec!["127.0.0.1:7000".parse().unwrap()],
            Location::new(country, city),
            weight,
            active,
        )
    }

    #[test]
    fn select_returns_first_matching() {
        let list = RelayList::new(vec![relay("RO", "Bucharest", 100, true)]);
        let sel = ExitSelector::new(list);
        let got = sel.select(&ExitQuery::country("ro")).expect("match");
        assert_eq!(got.location().country_code(), "RO");
    }

    #[test]
    fn select_rejects_inactive() {
        let list = RelayList::new(vec![relay("RO", "Bucharest", 100, false)]);
        let sel = ExitSelector::new(list);
        assert_eq!(
            sel.select(&ExitQuery::country("RO")).unwrap_err(),
            SelectorError::NoRelayMatch
        );
    }

    fn tagged(tag: u8, weight: u64) -> Relay {
        Relay::new(
            [tag; 32],
            ExitId::from_bytes([tag; 16]),
            vec!["127.0.0.1:7000".parse().unwrap()],
            Location::new("RO", "Bucharest"),
            weight,
            true,
        )
    }

    fn in_country(tag: u8, weight: u64, country: &str) -> Relay {
        Relay::new(
            [tag; 32],
            ExitId::from_bytes([tag; 16]),
            vec!["127.0.0.1:7000".parse().unwrap()],
            Location::new(country, "_"),
            weight,
            true,
        )
    }

    /// One dead exit in DE, one live in FR.
    fn dead_de_live_fr() -> RelayList {
        RelayList::new(vec![
            in_country(1, 100, "DE").with_stale(true),
            in_country(2, 1, "FR"),
        ])
    }

    #[test]
    fn a_young_list_never_selects_the_exit_it_marks_stale() {
        let sel = ExitSelector::read_at(dead_de_live_fr(), crate::ListRead::now());

        assert!(sel.select(&ExitQuery::country("de")).is_err());
    }

    #[test]
    fn a_selector_that_does_not_know_when_its_list_was_read_believes_no_stale_mark() {
        let sel = ExitSelector::new(dead_de_live_fr());

        assert_eq!(
            sel.select(&ExitQuery::country("de"))
                .expect("an unknown exit may be dialled")
                .endpoint_id()[0],
            1
        );
    }

    #[test]
    fn a_list_where_every_exit_is_stale_still_selects() {
        let list = RelayList::new(vec![tagged(1, 100).with_stale(true)]);

        assert!(
            ExitSelector::read_at(list, crate::ListRead::now())
                .select(&ExitQuery::any())
                .is_ok()
        );
    }

    #[test]
    fn a_stale_mark_past_the_apis_stale_window_withdraws_nothing() {
        let long_ago = crate::ListRead::at(std::time::Instant::now(), 0);
        let old = ExitSelector::read_at(dead_de_live_fr(), long_ago);

        assert!(old.select(&ExitQuery::country("de")).is_ok());
    }

    #[test]
    fn a_selector_given_the_directory_judges_the_list_over_the_same_fleet() {
        // The directory names two more exits the list dropped: most of the
        // fleet is gone, so the stale mark is not believed there, while the
        // list alone would believe it.
        let directory = vec![[1; 32], [2; 32], [3; 32], [4; 32]];

        let list_only = ExitSelector::read_at(dead_de_live_fr(), crate::ListRead::now());
        let over_directory =
            ExitSelector::read_with_directory(dead_de_live_fr(), directory, crate::ListRead::now());

        assert!(list_only.select(&ExitQuery::country("de")).is_err());
        assert!(over_directory.select(&ExitQuery::country("de")).is_ok());
    }

    #[test]
    fn a_known_fresh_exit_is_tried_before_one_whose_mark_is_not_believed() {
        let sel = ExitSelector::new(dead_de_live_fr());

        assert_eq!(
            sel.select(&ExitQuery::any()).expect("a pick").endpoint_id()[0],
            2
        );
        for seed in 0..32 {
            let mut rng = StdRng::seed_from_u64(seed);
            let got = sel
                .select_with_rng(&ExitQuery::any(), &mut rng)
                .expect("a pick");
            assert_eq!(got.endpoint_id()[0], 2);
        }
    }

    #[test]
    fn select_never_returns_a_parked_exit() {
        let list = RelayList::new(vec![tagged(1, 0), tagged(2, 1)]);

        assert_eq!(
            ExitSelector::new(list)
                .select(&ExitQuery::any())
                .expect("a pick")
                .endpoint_id()[0],
            2
        );
    }

    #[test]
    fn weighted_pick_excludes_zero_weight() {
        let list = RelayList::new(vec![relay("RO", "A", 0, true)]);
        let sel = ExitSelector::new(list);
        let mut rng = StdRng::seed_from_u64(1);
        assert_eq!(
            sel.select_with_rng(&ExitQuery::any(), &mut rng)
                .unwrap_err(),
            SelectorError::NoRelayMatch
        );
    }

    #[test]
    fn select_weighted_excludes_zero_weight_and_matches_query() {
        let list = RelayList::new(vec![
            relay("RO", "Zero", 0, true),
            relay("DE", "Other", 100, true),
            relay("RO", "Good", 100, true),
        ]);
        let sel = ExitSelector::new(list);
        let got = sel
            .select_weighted(&ExitQuery::country("RO"))
            .expect("match");
        assert_eq!(got.location().city(), "Good");
    }

    #[test]
    fn weighted_pick_honors_weights() {
        // One relay with weight 1, one with weight 1_000_000. Over many draws
        // the heavy one dominates; the light one is still reachable.
        let list = RelayList::new(vec![
            relay("RO", "Light", 1, true),
            relay("RO", "Heavy", 1_000_000, true),
        ]);
        let sel = ExitSelector::new(list);
        let mut rng = StdRng::seed_from_u64(42);
        let mut heavy = 0;
        for _ in 0..1000 {
            let r = sel.select_with_rng(&ExitQuery::any(), &mut rng).unwrap();
            if r.location().city() == "Heavy" {
                heavy += 1;
            }
        }
        assert!(heavy > 950, "heavy relay should dominate, got {heavy}/1000");
    }

    #[test]
    fn select_for_attempt_is_deterministic() {
        let list = RelayList::new(vec![
            relay("RO", "A", 100, true),
            relay("RO", "B", 100, true),
        ]);
        let sel = ExitSelector::new(list);
        let q = ExitQuery::any();
        let a = sel
            .select_for_attempt(&q, 7)
            .unwrap()
            .location()
            .city()
            .to_owned();
        let b = sel
            .select_for_attempt(&q, 7)
            .unwrap()
            .location()
            .city()
            .to_owned();
        assert_eq!(a, b, "same attempt must be idempotent");
    }

    fn relay_id(country: &str, city: &str, weight: u64, id: u8) -> Relay {
        // Distinct endpoint_id per relay so the RTT cache keys them apart.
        Relay::new(
            [id; 32],
            ExitId::from_bytes([id; 16]),
            vec!["127.0.0.1:7000".parse().unwrap()],
            Location::new(country, city),
            weight,
            true,
        )
    }

    #[test]
    fn proximity_prefers_the_nearer_exit_at_equal_weight() {
        // Two equal-weight exits; only their measured RTT differs. Over many
        // draws the low-RTT one must dominate.
        let near = relay_id("FR", "Near", 100, 1);
        let far = relay_id("FR", "Far", 100, 2);
        let sel = ExitSelector::new(RelayList::new(vec![near, far]));

        let mut cache = RttCache::new();
        cache.record([1; 32], 8, 1_000); // near: 8 ms
        cache.record([2; 32], 220, 1_000); // far: 220 ms

        let mut rng = StdRng::seed_from_u64(7);
        let mut near_hits = 0;
        for _ in 0..1000 {
            let r = sel
                .select_by_proximity_with_rng(&ExitQuery::any(), &cache, 1_000, &mut rng)
                .unwrap();
            if r.location().city() == "Near" {
                near_hits += 1;
            }
        }
        assert!(
            near_hits > 700,
            "near exit should dominate at equal weight, got {near_hits}/1000"
        );
    }

    #[test]
    fn proximity_with_empty_cache_matches_weight_only_distribution() {
        // No RTT data anywhere: proximity selection must reduce to the
        // weight-only distribution (heavy dominates, light still reachable),
        // i.e. zero behavioural change before any probing has happened.
        let light = relay_id("RO", "Light", 1, 1);
        let heavy = relay_id("RO", "Heavy", 1_000_000, 2);
        let sel = ExitSelector::new(RelayList::new(vec![light, heavy]));
        let cache = RttCache::new();

        let mut rng = StdRng::seed_from_u64(42);
        let mut heavy_hits = 0;
        for _ in 0..1000 {
            let r = sel
                .select_by_proximity_with_rng(&ExitQuery::any(), &cache, 0, &mut rng)
                .unwrap();
            if r.location().city() == "Heavy" {
                heavy_hits += 1;
            }
        }
        assert!(
            heavy_hits > 950,
            "with no RTT data the weight must still govern, got {heavy_hits}/1000"
        );
    }

    #[test]
    fn proximity_excludes_zero_weight_and_respects_query() {
        let sel = ExitSelector::new(RelayList::new(vec![
            relay_id("RO", "Zero", 0, 1),
            relay_id("DE", "Other", 100, 2),
            relay_id("RO", "Good", 100, 3),
        ]));
        let cache = RttCache::new();
        let mut rng = StdRng::seed_from_u64(1);
        let got = sel
            .select_by_proximity_with_rng(&ExitQuery::country("RO"), &cache, 0, &mut rng)
            .expect("match");
        assert_eq!(got.location().city(), "Good");
    }

    #[test]
    fn city_constraint_is_case_insensitive() {
        let list = RelayList::new(vec![relay("DE", "Kassel", 100, true)]);
        let sel = ExitSelector::new(list);
        let q = ExitQuery::any().with_location(LocationConstraint::City {
            country_code: "de".to_owned(),
            city: "kassel".to_owned(),
        });
        assert!(sel.select(&q).is_ok());
    }

    #[test]
    fn an_exit_the_signed_list_names_as_evicted_is_never_selected() {
        let list = RelayList::new(vec![in_country(1, 100, "DE"), in_country(2, 100, "FR")])
            .with_evicted(vec![warrenguard_wire::WarrenPubkey::from_bytes([1; 32])]);
        let sel = ExitSelector::read_at(list, crate::ListRead::now());

        assert!(sel.select(&ExitQuery::country("de")).is_err());
        assert!(sel.select(&ExitQuery::country("fr")).is_ok());
    }
}
