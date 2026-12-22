use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use warren_discovery::{ExitId, Location};

use super::*;
use warren_discovery::STALE_MARK_MAX_AGE_SECS;

fn exit(tag: u8, country: &str) -> VerifiedExit {
    VerifiedExit {
        exit_id: [tag; 16],
        exit_ed25519_pubkey: [tag; 32],
        exit_x25519_multihop_pubkey: [tag; 32],
        endpoint: std::net::SocketAddr::from(([192, 0, 2, tag], 443)),
        endpoint_v6: None,
        country: country.to_owned(),
        asn: u32::from(tag),
        city: "City".to_owned(),
        weight: 100,
        dns_disabled: false,
        cover_domain: None,
        tcp_fallback: false,
        edge_cert_sha256: None,
        exit_mlkem768_pubkey: None,
    }
}

fn listed(tag: u8, active: bool) -> Relay {
    Relay::new(
        [tag; 32],
        ExitId::from_bytes([tag; 16]),
        vec![std::net::SocketAddr::from(([192, 0, 2, tag], 443))],
        Location::new("zz", "City"),
        100,
        active,
    )
}

/// The list `relays` judged over `directory`, just read, past its signed
/// expiry or not.
fn judged(directory: &[VerifiedExit], relays: &[Relay], expired: bool) -> ListJudge {
    ListJudge::new(
        directory.iter().map(|e| e.exit_ed25519_pubkey),
        relays.iter().map(|r| (r.endpoint_id(), r.marks())),
        0,
        expired,
    )
}

fn nl() -> ExitPin {
    ExitPin::Location {
        country: "nl".to_owned(),
        city: None,
    }
}

/// What the API serves: NL (tag 1) and DE (tag 2), NL withdrawn or not,
/// marked stale or not; `failing` makes every read fail.
struct Served {
    nl_active: Mutex<bool>,
    nl_stale: Mutex<bool>,
    de_stale: Mutex<bool>,
    de_active: Mutex<bool>,
    fetches: AtomicUsize,
    failing: Mutex<bool>,
}

impl Served {
    fn new(nl_active: bool) -> Arc<Self> {
        Arc::new(Self {
            nl_active: Mutex::new(nl_active),
            nl_stale: Mutex::new(false),
            de_stale: Mutex::new(false),
            de_active: Mutex::new(true),
            fetches: AtomicUsize::new(0),
            failing: Mutex::new(false),
        })
    }

    fn set_nl_active(&self, active: bool) {
        *self.nl_active.lock().unwrap() = active;
    }

    /// The API's mark for an exit that stopped reporting: still listed
    /// active, past its heartbeat window.
    fn set_nl_stale(&self, stale: bool) {
        *self.nl_stale.lock().unwrap() = stale;
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }

    fn fetch(self: &Arc<Self>) -> RosterFetch {
        let served = Arc::clone(self);
        Arc::new(move || {
            served.fetches.fetch_add(1, Ordering::SeqCst);
            let nl_active = *served.nl_active.lock().unwrap();
            let nl_stale = *served.nl_stale.lock().unwrap();
            let de_stale = *served.de_stale.lock().unwrap();
            let de_active = *served.de_active.lock().unwrap();
            let failing = *served.failing.lock().unwrap();
            Box::pin(async move {
                if failing {
                    return Err(SdkError::NoMultihopExit);
                }
                Ok(Roster {
                    expires_at: u64::MAX,
                    signed_at: crate::pin::next_signed_at(),
                    generation: 1,
                    directory_generation: 1,
                    evicted: Vec::new(),
                    directory: vec![exit(1, "NL"), exit(2, "DE")],
                    relays: vec![
                        listed(1, nl_active).with_stale(nl_stale),
                        listed(2, de_active).with_stale(de_stale),
                    ],
                })
            })
        })
    }
}

fn connector(policy: PinPolicy, served: &Arc<Served>) -> Arc<PinnedConnector> {
    Arc::new(PinnedConnector::new(
        nl(),
        policy,
        false,
        warren_transport::KemSuite::Dhkem,
        served.fetch(),
    ))
}

async fn resolved_within<T>(task: &mut tokio::task::JoinHandle<T>, within: Duration) -> Option<T> {
    tokio::time::timeout(within, task)
        .await
        .ok()
        .map(|r| r.expect("task"))
}

#[test]
fn only_exits_the_signed_list_keeps_active_are_servable_within_the_pin() {
    let directory = vec![exit(1, "NL"), exit(2, "NL"), exit(3, "DE"), exit(4, "NL")];
    // 1 withdrawn by a rollout, 2 live, 3 outside the pin, 4 not vouched for.
    let relays = vec![listed(1, false), listed(2, true), listed(3, true)];

    let picked = servable(
        &directory,
        Some(&nl()),
        &judged(&directory, &relays, false),
        Need::Dial,
    );

    assert_eq!(
        picked.iter().map(|e| e.exit_id[0]).collect::<Vec<_>>(),
        vec![2]
    );
}

#[test]
fn a_pin_by_exit_key_or_id_matches_that_exit_alone() {
    assert!(ExitPin::ExitKey([1; 32]).matches(&exit(1, "NL")));
    assert!(!ExitPin::ExitKey([1; 32]).matches(&exit(2, "NL")));
    assert!(ExitPin::ExitId([2; 16]).matches(&exit(2, "DE")));
}

/// What `served` answers now, as a client that has just read it holds it.
async fn just_read(served: &Arc<Served>) -> HeldRoster {
    let mut held = None;
    let roster = served.fetch()().await.expect("served");
    assert!(HeldRoster::take(&mut held, roster, ListRead::now()));
    held.expect("held")
}

fn seeded(served: &Arc<Served>, held: HeldRoster) -> PinnedConnector {
    PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        served.fetch(),
    )
    .starting_from(Some(held))
}

#[tokio::test(start_paused = true)]
async fn a_connector_given_a_list_just_read_picks_on_it_without_reading_again() {
    let served = Served::new(true);
    let held = just_read(&served).await;
    let read = served.fetches();
    let pinned = seeded(&served, held);

    assert_eq!(pinned.next_exit().await.country, "NL");

    assert_eq!(served.fetches(), read);
}

#[tokio::test(start_paused = true)]
async fn a_connector_given_a_list_reads_again_once_its_dial_failed() {
    let served = Served::new(true);
    let held = just_read(&served).await;
    let read = served.fetches();
    let pinned = seeded(&served, held);
    let picked = pinned.next_exit().await;

    pinned.dial_failed(picked.exit_id);
    pinned.next_exit().await;

    assert_eq!(served.fetches(), read + 1);
}

#[tokio::test(start_paused = true)]
async fn a_connector_given_a_list_read_too_long_ago_reads_again_before_it_picks() {
    let served = Served::new(true);
    let mut held = just_read(&served).await;
    held.last_read = ListRead::from_saved_wall(now_unix_secs() - ASKED_READ_INTERVAL.as_secs());
    let read = served.fetches();
    let pinned = seeded(&served, held);

    pinned.next_exit().await;

    assert_eq!(served.fetches(), read + 1);
}

#[tokio::test(start_paused = true)]
async fn strict_waits_while_the_pin_is_withdrawn_and_dials_it_once_it_is_served_again() {
    let served = Served::new(false);
    let pinned = connector(PinPolicy::Strict, &served);
    let state = pinned.watch_state();
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.next_exit().await }
    });

    assert!(
        resolved_within(&mut pick, Duration::from_secs(20))
            .await
            .is_none(),
        "a strict pin never dials a withdrawn exit nor leaves its location"
    );
    assert_eq!(*state.borrow(), PinState::PinnedLocationUnavailable);

    served.set_nl_active(true);
    let exit = resolved_within(&mut pick, Duration::from_secs(60))
        .await
        .expect("the pin is dialled once the list serves it again");

    assert_eq!(exit.country, "NL");
    assert_eq!(*state.borrow(), PinState::Connecting);
}

#[tokio::test(start_paused = true)]
async fn prefer_leaves_a_withdrawn_pin_and_returns_once_it_held_servable() {
    let served = Served::new(false);
    let pinned = connector(PinPolicy::Prefer, &served);
    let state = pinned.watch_state();

    let elsewhere = pinned.next_exit().await;
    assert_eq!(elsewhere.country, "DE");
    assert_eq!(*state.borrow(), PinState::PinnedLocationUnavailable);
    pinned.session_up();
    assert_eq!(*state.borrow(), PinState::OutsidePin);

    served.set_nl_active(true);
    let mut back = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.return_due().await }
    });
    assert!(
        resolved_within(&mut back, Duration::from_secs(55))
            .await
            .is_none(),
        "the return waits for the pin to stay servable through the hold"
    );
    assert!(
        resolved_within(&mut back, Duration::from_secs(4 * 60))
            .await
            .is_some(),
        "the datapath is told to go back once the hold is over"
    );

    pinned.session_down();
    assert_eq!(pinned.next_exit().await.country, "NL");
    pinned.session_up();
    assert_eq!(*state.borrow(), PinState::OnPin);
}

#[tokio::test(start_paused = true)]
async fn a_reconnect_during_the_hold_dials_the_servable_pin_at_once() {
    // The fallback dropped mid-hold: there is no session left to keep, so
    // holding it would only keep the host without a tunnel while the pin
    // can serve.
    let served = Served::new(false);
    let pinned = connector(PinPolicy::Prefer, &served);
    assert_eq!(pinned.next_exit().await.country, "DE");
    pinned.session_up();

    served.set_nl_active(true);
    pinned.roster_due();
    pinned.session_down();

    assert_eq!(pinned.next_exit().await.country, "NL");
    pinned.session_up();
    assert_eq!(*pinned.watch_state().borrow(), PinState::OnPin);
}

#[tokio::test(start_paused = true)]
async fn the_return_waits_for_a_read_that_succeeded() {
    let served = Served::new(false);
    let pinned = connector(PinPolicy::Prefer, &served);
    assert_eq!(pinned.next_exit().await.country, "DE");
    pinned.session_up();
    served.set_nl_active(true);
    let mut back = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.return_due().await }
    });
    // The first re-read sees the pin servable and starts the hold.
    tokio::time::sleep(Duration::from_secs(40)).await;
    *served.failing.lock().unwrap() = true;

    assert!(
        resolved_within(&mut back, Duration::from_secs(4 * 60))
            .await
            .is_none(),
        "no return on a list that could not be read again"
    );
    *served.failing.lock().unwrap() = false;
    assert!(
        resolved_within(&mut back, Duration::from_secs(60))
            .await
            .is_some()
    );
}

#[test]
fn a_list_past_its_signed_expiry_withdraws_nothing() {
    let directory = vec![exit(1, "NL")];
    let relays = vec![listed(1, false)];

    assert!(
        servable(
            &directory,
            Some(&nl()),
            &judged(&directory, &relays, false),
            Need::Dial
        )
        .is_empty()
    );
    assert_eq!(
        servable(
            &directory,
            Some(&nl()),
            &judged(&directory, &relays, true),
            Need::Dial
        )
        .len(),
        1
    );
}

#[tokio::test(start_paused = true)]
async fn a_strict_pin_is_dialled_when_the_list_withdrawing_it_has_expired() {
    let fetch: RosterFetch = Arc::new(|| {
        Box::pin(async {
            Ok(Roster {
                directory: vec![exit(1, "NL")],
                relays: vec![listed(1, false)],
                expires_at: 1,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    });
    let pinned = PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    );

    let exit = tokio::time::timeout(Duration::from_secs(5), pinned.next_exit())
        .await
        .expect("an expired withdrawal does not hold the pin back");
    assert_eq!(exit.exit_id, [1; 16]);
}

#[tokio::test(start_paused = true)]
async fn a_drain_makes_the_next_pick_decide_on_a_fresh_list() {
    let served = Served::new(true);
    let pinned = connector(PinPolicy::Prefer, &served);
    assert_eq!(pinned.next_exit().await.country, "NL");
    assert_eq!(pinned.next_exit().await.country, "NL");
    assert_eq!(
        served.fetches(),
        1,
        "a pick on the pin reuses the list it holds"
    );

    served.set_nl_active(false);
    pinned.roster_due();

    assert_eq!(pinned.next_exit().await.country, "DE");
    assert_eq!(served.fetches(), 2);
}

#[tokio::test(start_paused = true)]
async fn prefer_with_nothing_servable_anywhere_waits_like_strict() {
    let served = Arc::new(Served {
        nl_active: Mutex::new(false),
        nl_stale: Mutex::new(false),
        de_stale: Mutex::new(false),
        de_active: Mutex::new(true),
        fetches: AtomicUsize::new(0),
        failing: Mutex::new(false),
    });
    let only_nl: RosterFetch = {
        let served = Arc::clone(&served);
        Arc::new(move || {
            served.fetches.fetch_add(1, Ordering::SeqCst);
            let nl_active = *served.nl_active.lock().unwrap();
            Box::pin(async move {
                Ok(Roster {
                    expires_at: u64::MAX,
                    signed_at: crate::pin::next_signed_at(),
                    generation: 1,
                    directory_generation: 1,
                    evicted: Vec::new(),
                    directory: vec![exit(1, "NL")],
                    relays: vec![listed(1, nl_active)],
                })
            })
        })
    };
    let pinned = Arc::new(PinnedConnector::new(
        nl(),
        PinPolicy::Prefer,
        false,
        warren_transport::KemSuite::Dhkem,
        only_nl,
    ));
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.next_exit().await }
    });

    assert!(
        resolved_within(&mut pick, Duration::from_secs(20))
            .await
            .is_none()
    );
    assert_eq!(
        *pinned.watch_state().borrow(),
        PinState::PinnedLocationUnavailable
    );
}

#[tokio::test(start_paused = true)]
async fn an_exit_that_cannot_resolve_names_is_skipped_without_a_host_resolver() {
    let fetch: RosterFetch = Arc::new(|| {
        Box::pin(async {
            let mut no_dns = exit(1, "NL");
            no_dns.dns_disabled = true;
            Ok(Roster {
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
                directory: vec![no_dns, exit(2, "NL")],
                relays: vec![listed(1, true), listed(2, true)],
            })
        })
    });
    let pinned = PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        true,
        warren_transport::KemSuite::Dhkem,
        fetch,
    );

    assert_eq!(pinned.next_exit().await.exit_id, [2; 16]);
}

/// Counts the rebuilds a return loop asks for, and runs each one's pick the
/// way the supervisor does.
fn counting_rebuilds(
    pinned: &Arc<PinnedConnector>,
    before_pick: impl Fn() + Send + Sync + 'static,
) -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let rebuilds = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&rebuilds);
    let picker = Arc::clone(pinned);
    let before_pick = Arc::new(before_pick);
    let task = tokio::spawn(return_loop(Arc::clone(pinned), move || {
        counted.fetch_add(1, Ordering::SeqCst);
        let picker = Arc::clone(&picker);
        let before_pick = Arc::clone(&before_pick);
        tokio::spawn(async move {
            picker.session_down();
            before_pick();
            picker.roster_due();
            picker.next_exit().await;
            picker.session_up();
        });
    }));
    (rebuilds, task)
}

#[tokio::test(start_paused = true)]
async fn a_return_rebuild_lands_back_on_the_pin() {
    let served = Served::new(false);
    let pinned = connector(PinPolicy::Prefer, &served);
    assert_eq!(pinned.next_exit().await.country, "DE");
    pinned.session_up();
    let (rebuilds, _task) = counting_rebuilds(&pinned, || {});

    served.set_nl_active(true);
    tokio::time::sleep(Duration::from_secs(4 * 60)).await;

    assert_eq!(rebuilds.load(Ordering::SeqCst), 1);
    assert_eq!(*pinned.watch_state().borrow(), PinState::OnPin);
}

#[tokio::test(start_paused = true)]
async fn a_return_whose_rebuild_finds_the_pin_withdrawn_again_is_watched_for_again() {
    // Drain, reboot, restart: the pin is withdrawn again just as the rebuild
    // re-reads the list. The state stays outside the pin, and the way back
    // must still be watched, or nothing ever polls again.
    let served = Served::new(false);
    let pinned = connector(PinPolicy::Prefer, &served);
    assert_eq!(pinned.next_exit().await.country, "DE");
    pinned.session_up();
    let flapped = Arc::new(AtomicUsize::new(0));
    let (rebuilds, _task) = {
        let (served, flapped) = (Arc::clone(&served), Arc::clone(&flapped));
        counting_rebuilds(&pinned, move || {
            if flapped.fetch_add(1, Ordering::SeqCst) == 0 {
                served.set_nl_active(false);
            }
        })
    };

    served.set_nl_active(true);
    tokio::time::sleep(Duration::from_secs(4 * 60)).await;
    assert_eq!(rebuilds.load(Ordering::SeqCst), 1);
    assert_eq!(*pinned.watch_state().borrow(), PinState::OutsidePin);

    served.set_nl_active(true);
    tokio::time::sleep(Duration::from_secs(10 * 60)).await;

    assert_eq!(
        rebuilds.load(Ordering::SeqCst),
        2,
        "the second return is asked for"
    );
    assert_eq!(*pinned.watch_state().borrow(), PinState::OnPin);
}

#[tokio::test(start_paused = true)]
async fn a_failed_exit_goes_behind_a_live_one_of_the_pin_until_its_avoid_window_ends() {
    let fetch: RosterFetch = Arc::new(|| {
        Box::pin(async {
            Ok(Roster {
                directory: vec![exit(1, "NL"), exit(3, "NL")],
                relays: vec![listed(1, true), listed(3, true)],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    });
    let pinned = PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    );
    assert_eq!(
        pinned.next_exit().await.exit_id,
        [1; 16],
        "the shared pick: smallest id"
    );

    pinned.dial_failed([1; 16]);
    assert_eq!(pinned.next_exit().await.exit_id, [3; 16]);

    tokio::time::sleep(FAILED_EXIT_AVOID).await;
    assert_eq!(pinned.next_exit().await.exit_id, [1; 16]);
}

#[tokio::test(start_paused = true)]
async fn prefer_leaves_a_pinned_exit_for_its_own_country_first() {
    let fetch: RosterFetch = Arc::new(|| {
        Box::pin(async {
            let mut heavy = exit(2, "DE");
            heavy.weight = 500;
            let mut light = exit(3, "NL");
            light.weight = 10;
            Ok(Roster {
                directory: vec![exit(1, "NL"), heavy, light],
                relays: vec![listed(1, false), listed(2, true), listed(3, true)],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    });
    let pinned = PinnedConnector::new(
        ExitPin::ExitId([1; 16]),
        PinPolicy::Prefer,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    );

    assert_eq!(pinned.next_exit().await.exit_id, [3; 16]);
}

#[tokio::test(start_paused = true)]
async fn a_list_never_read_is_not_reported_as_maintenance() {
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let fetch: RosterFetch = Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err(SdkError::NoMultihopExit) })
    });
    let pinned = Arc::new(PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    ));
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.next_exit().await }
    });

    assert!(
        resolved_within(&mut pick, Duration::from_secs(70))
            .await
            .is_none()
    );
    assert_eq!(*pinned.watch_state().borrow(), PinState::Connecting);
    assert!(reads.load(Ordering::SeqCst) >= 3, "the read is tried again");
}

#[tokio::test(start_paused = true)]
async fn a_read_that_times_out_is_tried_again_without_claiming_maintenance() {
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let fetch: RosterFetch = Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    });
    let pinned = Arc::new(PinnedConnector::new(
        nl(),
        PinPolicy::Prefer,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    ));
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.next_exit().await }
    });

    assert!(
        resolved_within(
            &mut pick,
            ROSTER_FETCH_WAIT + FIRST_READ_RETRY + Duration::from_secs(1)
        )
        .await
        .is_none()
    );
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    assert_eq!(*pinned.watch_state().borrow(), PinState::Connecting);
}

#[tokio::test(start_paused = true)]
async fn an_unchanged_pin_state_wakes_no_watcher() {
    let served = Served::new(true);
    let pinned = connector(PinPolicy::Strict, &served);
    let mut state = pinned.watch_state();
    state.borrow_and_update();

    pinned.next_exit().await;
    pinned.roster_due();
    pinned.next_exit().await;

    assert!(!state.has_changed().unwrap());
}

static WALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1_000);

fn wall() -> u64 {
    WALL.load(Ordering::SeqCst)
}

#[tokio::test(start_paused = true)]
async fn blocked_rereads_cannot_keep_a_prefer_client_off_its_pin_past_the_lists_expiry() {
    // Whoever can drop the client's API traffic keeps the re-reads failing;
    // the list it holds then withdraws the pin only until its signature ends.
    let failing = Arc::new(Mutex::new(false));
    let fetch: RosterFetch = {
        let failing = Arc::clone(&failing);
        Arc::new(move || {
            let failing = *failing.lock().unwrap();
            Box::pin(async move {
                if failing {
                    return Err(SdkError::NoMultihopExit);
                }
                Ok(Roster {
                    directory: vec![exit(1, "NL"), exit(2, "DE")],
                    relays: vec![listed(1, false), listed(2, true)],
                    expires_at: 2_000,
                    signed_at: crate::pin::next_signed_at(),
                    generation: 1,
                    directory_generation: 1,
                    evicted: Vec::new(),
                })
            })
        })
    };
    let pinned = Arc::new(
        PinnedConnector::new(
            nl(),
            PinPolicy::Prefer,
            false,
            warren_transport::KemSuite::Dhkem,
            fetch,
        )
        .with_clock(wall),
    );
    assert_eq!(pinned.next_exit().await.country, "DE");
    pinned.session_up();
    *failing.lock().unwrap() = true;
    let mut back = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.return_due().await }
    });
    assert!(
        resolved_within(&mut back, Duration::from_secs(5 * 60))
            .await
            .is_none()
    );

    WALL.store(2_000, Ordering::SeqCst);

    assert!(
        resolved_within(&mut back, Duration::from_secs(5 * 60))
            .await
            .is_some(),
        "the expired withdrawal no longer holds the client off its pin"
    );
}

#[tokio::test(start_paused = true)]
async fn an_exit_convicted_of_forwarding_nothing_goes_behind_a_live_one() {
    let fetch: RosterFetch = Arc::new(|| {
        Box::pin(async {
            Ok(Roster {
                directory: vec![exit(1, "NL"), exit(3, "NL")],
                relays: vec![listed(1, true), listed(3, true)],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    });
    let pinned = PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    );
    assert_eq!(pinned.next_exit().await.exit_id, [1; 16]);

    pinned.epoch_ended(&crate::EpochEnd::new(
        crate::EpochEndCause::SessionClosed,
        Some("app_closed"),
        60,
    ));
    assert_eq!(
        pinned.next_exit().await.exit_id,
        [1; 16],
        "a session that closed says nothing against its exit"
    );

    pinned.epoch_ended(&crate::EpochEnd::new(
        crate::EpochEndCause::EgressDead,
        None,
        60,
    ));
    assert_eq!(pinned.next_exit().await.exit_id, [3; 16]);
}

/// A list that counts its reads, on one NL exit listed live.
fn counted_list() -> (RosterFetch, Arc<AtomicUsize>) {
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let fetch: RosterFetch = Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(Roster {
                directory: vec![exit(1, "NL")],
                relays: vec![listed(1, true)],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    });
    (fetch, reads)
}

#[tokio::test(start_paused = true)]
async fn a_dial_result_reads_the_list_again_at_most_once_per_interval() {
    // Every client of a failing exit is asked at its backoff rate, and the
    // reads those dial results ask for land on the API during the rollout.
    let (fetch, reads) = counted_list();
    let pinned = PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    );
    pinned.next_exit().await;

    pinned.dial_failed([1; 16]);
    pinned.next_exit().await;
    assert_eq!(reads.load(Ordering::SeqCst), 2, "a failed dial reads");

    pinned.read_asked("a node refused the dial for a drain");
    pinned.next_exit().await;
    assert_eq!(
        reads.load(Ordering::SeqCst),
        2,
        "a second ask within the floor does not, whatever asks"
    );

    tokio::time::advance(ASKED_READ_INTERVAL).await;
    pinned.dial_failed([1; 16]);
    pinned.next_exit().await;
    assert_eq!(reads.load(Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn a_list_held_past_its_age_is_read_again_before_a_pick() {
    // The API deactivates an exit that stopped reporting, with no drain a
    // client would hear of: only a read shows it.
    let (fetch, reads) = counted_list();
    let pinned = PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    );
    pinned.next_exit().await;
    pinned.next_exit().await;
    assert_eq!(reads.load(Ordering::SeqCst), 1, "a fresh list is reused");

    tokio::time::advance(LIST_MAX_AGE).await;
    pinned.next_exit().await;
    assert_eq!(reads.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn a_session_the_exit_closed_for_a_drain_reads_the_list_before_the_redial() {
    let (fetch, reads) = counted_list();
    let pinned = PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    );
    pinned.next_exit().await;

    pinned.epoch_ended(&crate::EpochEnd::new(
        crate::EpochEndCause::SessionClosed,
        Some(warren_transport::DRAIN_CLOSE_LABEL),
        60,
    ));
    pinned.next_exit().await;

    assert_eq!(reads.load(Ordering::SeqCst), 2);
}

#[test]
fn an_exit_the_list_names_as_evicted_is_not_servable_even_past_its_expiry() {
    let roster = Roster {
        expires_at: 0,
        signed_at: 1,
        generation: 1,
        directory_generation: 1,
        directory: vec![exit(1, "NL"), exit(2, "NL")],
        relays: vec![listed(1, true), listed(2, true)],
        evicted: vec![warrenguard_wire::WarrenPubkey::from_bytes([1; 32])],
    };

    let picked = servable(
        &roster.directory,
        Some(&nl()),
        &roster.judge(0, true),
        Need::Dial,
    );

    assert_eq!(
        picked.iter().map(|e| e.exit_id[0]).collect::<Vec<_>>(),
        vec![2],
        "an evicted exit must never be dialled, whatever the list's age"
    );
}

#[test]
fn an_exit_the_list_marks_stale_is_not_servable() {
    let directory = vec![exit(1, "NL"), exit(2, "NL")];
    let relays = vec![listed(1, true).with_stale(true), listed(2, true)];

    let picked = servable(
        &directory,
        Some(&nl()),
        &judged(&directory, &relays, false),
        Need::Dial,
    );

    assert_eq!(
        picked.iter().map(|e| e.exit_id[0]).collect::<Vec<_>>(),
        vec![2]
    );
}

#[tokio::test(start_paused = true)]
async fn prefer_leaves_a_pin_the_list_marks_stale_on_the_first_dial() {
    // Real exit, 2026-12-02: the pinned exit's process was stopped before the
    // first dial, and the client dialled it for three minutes with no egress,
    // never leaving, whatever the list said of it.
    let served = Served::new(true);
    served.set_nl_stale(true);
    let pinned = connector(PinPolicy::Prefer, &served);

    assert_eq!(pinned.next_exit().await.country, "DE");
    assert_eq!(
        *pinned.watch_state().borrow(),
        PinState::PinnedLocationUnavailable
    );
}

#[tokio::test(start_paused = true)]
async fn prefer_leaves_a_pin_the_list_marks_stale_on_a_redial() {
    let served = Served::new(true);
    let pinned = connector(PinPolicy::Prefer, &served);
    assert_eq!(pinned.next_exit().await.country, "NL");

    served.set_nl_stale(true);
    pinned.dial_failed([1; 16]);

    assert_eq!(pinned.next_exit().await.country, "DE");
}

/// Ten minutes of a strict pick on a pin the list marks stale: no exit, the
/// state says why, and the list is read on the pacing alone.
async fn strict_waits_ten_stale_minutes(served: &Arc<Served>, pinned: &Arc<PinnedConnector>) {
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(pinned);
        async move { pinned.next_exit().await }
    });
    let before = served.fetches();

    assert!(
        resolved_within(&mut pick, Duration::from_secs(10 * 60))
            .await
            .is_none(),
        "a strict pin neither dials a stale exit nor leaves its location"
    );
    assert_eq!(
        *pinned.watch_state().borrow(),
        PinState::PinnedLocationUnavailable
    );
    // The pacing: 24 to 36 s, then 48 to 72 s, then 96 to 144 s apart.
    let reads = served.fetches() - before;
    assert!(
        (5..=8).contains(&reads),
        "the list is read on the pacing, not at the dial rate: {reads} reads"
    );
}

#[tokio::test(start_paused = true)]
async fn strict_waits_on_a_pin_the_list_marks_stale_on_the_first_dial() {
    let served = Served::new(true);
    served.set_nl_stale(true);
    let pinned = connector(PinPolicy::Strict, &served);

    strict_waits_ten_stale_minutes(&served, &pinned).await;
}

#[tokio::test(start_paused = true)]
async fn strict_waits_on_a_pin_the_list_marks_stale_on_a_redial() {
    let served = Served::new(true);
    let pinned = connector(PinPolicy::Strict, &served);
    assert_eq!(pinned.next_exit().await.country, "NL");

    served.set_nl_stale(true);
    pinned.dial_failed([1; 16]);

    strict_waits_ten_stale_minutes(&served, &pinned).await;
}

#[tokio::test(start_paused = true)]
async fn failed_dials_on_a_pin_the_list_still_serves_never_move_either_policy() {
    // Whoever blocks the pinned country's exits on the path makes every dial
    // fail; only the signed list may move a client to another country.
    for policy in [PinPolicy::Strict, PinPolicy::Prefer] {
        let served = Served::new(true);
        let pinned = connector(policy, &served);

        for _ in 0..20 {
            let exit = tokio::time::timeout(Duration::from_secs(60), pinned.next_exit())
                .await
                .expect("a pin the list serves is dialled again");
            assert_eq!(exit.country, "NL", "{policy:?}");
            pinned.dial_failed(exit.exit_id);
            tokio::time::advance(Duration::from_secs(15)).await;
        }
        assert_eq!(*pinned.watch_state().borrow(), PinState::Connecting);
    }
}

#[tokio::test(start_paused = true)]
async fn the_state_says_on_the_pin_only_while_a_session_there_is_up() {
    let served = Served::new(true);
    let pinned = connector(PinPolicy::Prefer, &served);
    let state = pinned.watch_state();
    assert_eq!(*state.borrow(), PinState::Connecting, "nothing dialled yet");

    pinned.next_exit().await;
    assert_eq!(
        *state.borrow(),
        PinState::Connecting,
        "a pick is not a session"
    );
    pinned.session_up();
    assert_eq!(*state.borrow(), PinState::OnPin);
    pinned.session_down();
    assert_eq!(*state.borrow(), PinState::Connecting);

    served.set_nl_active(false);
    pinned.roster_due();
    pinned.next_exit().await;
    pinned.session_up();
    assert_eq!(*state.borrow(), PinState::OutsidePin);
    pinned.session_down();
    assert_eq!(
        *state.borrow(),
        PinState::PinnedLocationUnavailable,
        "no session, and the list withdraws the pin"
    );
}

#[tokio::test(start_paused = true)]
async fn a_preferring_pin_leaves_a_dead_exit_within_one_read_floor_of_its_stale_mark() {
    // The bound the docs state: once the list marks the dead exit stale, the
    // failed dials' asked reads see it within one read floor and one dial
    // cycle. A cycle here is the redial backoff's 15 s ceiling; on a real
    // path it also holds the handshake into silence, and the bound is the
    // same in cycles.
    const DIAL_EVERY: Duration = Duration::from_secs(15);
    let served = Served::new(true);
    let pinned = connector(PinPolicy::Prefer, &served);
    for _ in 0..4 {
        let exit = pinned.next_exit().await;
        assert_eq!(exit.country, "NL");
        pinned.dial_failed(exit.exit_id);
        tokio::time::advance(DIAL_EVERY).await;
    }

    served.set_nl_stale(true);
    let marked = Instant::now();
    let mut left = false;
    for _ in 0..10 {
        let exit = pinned.next_exit().await;
        if exit.country == "DE" {
            left = true;
            break;
        }
        pinned.dial_failed(exit.exit_id);
        tokio::time::advance(DIAL_EVERY).await;
    }

    assert!(left, "the stale mark never moved the client");
    assert!(Instant::now() - marked <= ASKED_READ_INTERVAL + DIAL_EVERY);
}

#[tokio::test(start_paused = true)]
async fn an_api_that_stopped_recording_heartbeats_moves_no_pinned_client() {
    // 2026-08-29 class: the API stalls, and 90 s later the list it signs
    // marks every exit stale. That says nothing about the exits.
    for policy in [PinPolicy::Strict, PinPolicy::Prefer] {
        let served = Served::new(true);
        served.set_nl_stale(true);
        *served.de_stale.lock().unwrap() = true;
        let pinned = connector(policy, &served);

        let exit = tokio::time::timeout(Duration::from_secs(60), pinned.next_exit())
            .await
            .expect("the pin is dialled");

        assert_eq!(exit.country, "NL", "{policy:?}");
        assert_eq!(*pinned.watch_state().borrow(), PinState::Connecting);
    }
}

#[tokio::test(start_paused = true)]
async fn a_strict_client_dials_its_pin_again_once_an_unrefreshed_stale_mark_has_aged_out() {
    // Whoever blocks the API right after a list marked the pin stale keeps
    // that list in hand: the mark lapses with the API's own stale window.
    let served = Served::new(true);
    served.set_nl_stale(true);
    let pinned = connector(PinPolicy::Strict, &served);
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.next_exit().await }
    });
    assert!(
        resolved_within(&mut pick, Duration::from_secs(5))
            .await
            .is_none()
    );
    *served.failing.lock().unwrap() = true;

    assert!(
        resolved_within(&mut pick, Duration::from_secs(STALE_MARK_MAX_AGE_SECS - 10))
            .await
            .is_none(),
        "a young mark is believed"
    );
    let exit = resolved_within(&mut pick, Duration::from_secs(150))
        .await
        .expect("an aged mark is unknown, and unknown lets the pin be dialled");
    assert_eq!(exit.country, "NL");
}

#[tokio::test(start_paused = true)]
async fn a_preferring_client_stays_on_its_fallback_while_the_api_marks_every_exit_stale() {
    // Unknown never moves a client: a list whose marks say nothing about the
    // exits does not say the pin is served again.
    let served = Served::new(true);
    served.set_nl_stale(true);
    let pinned = connector(PinPolicy::Prefer, &served);
    assert_eq!(pinned.next_exit().await.country, "DE");
    pinned.session_up();
    *served.de_stale.lock().unwrap() = true;
    let mut back = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.return_due().await }
    });

    assert!(
        resolved_within(&mut back, Duration::from_secs(30 * 60))
            .await
            .is_none()
    );
    *served.de_stale.lock().unwrap() = false;
    served.set_nl_stale(false);
    assert!(
        resolved_within(&mut back, Duration::from_secs(10 * 60))
            .await
            .is_some(),
        "a list read that serves the pin brings it back"
    );
}

#[tokio::test(start_paused = true)]
async fn the_way_back_to_the_pin_reads_connecting_and_never_unavailable() {
    // A return ends the fallback's session on purpose: nothing was
    // withdrawn, and a host must not show maintenance for it.
    let served = Served::new(false);
    let pinned = connector(PinPolicy::Prefer, &served);
    assert_eq!(pinned.next_exit().await.country, "DE");
    pinned.session_up();
    let at_rebuild = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&at_rebuild);
    let state = pinned.watch_state();
    let _task = tokio::spawn(return_loop(Arc::clone(&pinned), move || {
        seen.lock().unwrap().push(*state.borrow());
    }));

    served.set_nl_active(true);
    tokio::time::sleep(Duration::from_secs(4 * 60)).await;

    assert_eq!(*at_rebuild.lock().unwrap(), vec![PinState::Connecting]);
}

#[tokio::test(start_paused = true)]
async fn prefer_says_it_waits_once_nothing_is_left_to_run_through() {
    // Running through another exit already set "unavailable": the wait that
    // follows when that exit goes too must still be said, once.
    let served = Served::new(false);
    let pinned = connector(PinPolicy::Prefer, &served);
    assert_eq!(pinned.next_exit().await.country, "DE");
    *served.de_active.lock().unwrap() = false;
    pinned.roster_due();
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.next_exit().await }
    });

    assert!(
        resolved_within(&mut pick, Duration::from_secs(5 * 60))
            .await
            .is_none()
    );
    assert_eq!(pinned.waits_said.load(Ordering::SeqCst), 1);
}

/// A list that marks NL stale beside a live DE, signed once at `signed_at`
/// and served again as is on every read.
fn the_same_stale_list(signed_at: u64) -> RosterFetch {
    Arc::new(move || {
        Box::pin(async move {
            Ok(Roster {
                directory: vec![exit(1, "NL"), exit(2, "DE")],
                relays: vec![listed(1, true).with_stale(true), listed(2, true)],
                expires_at: u64::MAX,
                signed_at,
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    })
}

#[tokio::test(start_paused = true)]
async fn a_list_served_again_unchanged_does_not_renew_its_stale_mark() {
    // Whoever can answer the API can re-serve one stale-marked list; the
    // mark ages from the first read of that signature, whatever is read
    // since.
    let pinned = Arc::new(PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        the_same_stale_list(1_000),
    ));
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.next_exit().await }
    });

    let exit = resolved_within(
        &mut pick,
        Duration::from_secs(STALE_MARK_MAX_AGE_SECS + 150),
    )
    .await
    .expect("the mark aged out although the list was read again");
    assert_eq!(exit.country, "NL");
}

static SLEPT_WALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1_000);

fn slept_wall() -> u64 {
    SLEPT_WALL.load(Ordering::SeqCst)
}

#[tokio::test(start_paused = true)]
async fn a_device_sleep_ages_the_list_held() {
    // The monotonic clock does not count a sleep: an hour asleep must still
    // age the list read before it.
    let served = Served::new(true);
    served.set_nl_stale(true);
    let pinned = Arc::new(
        PinnedConnector::new(
            nl(),
            PinPolicy::Strict,
            false,
            warren_transport::KemSuite::Dhkem,
            served.fetch(),
        )
        .with_clock(slept_wall),
    );
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.next_exit().await }
    });
    assert!(
        resolved_within(&mut pick, Duration::from_secs(5))
            .await
            .is_none()
    );
    *served.failing.lock().unwrap() = true;

    SLEPT_WALL.store(1_000 + 3_600, Ordering::SeqCst);

    let exit = resolved_within(&mut pick, Duration::from_secs(150))
        .await
        .expect("the sleep aged the list");
    assert_eq!(exit.country, "NL");
}

#[tokio::test(start_paused = true)]
async fn a_known_fresh_exit_of_the_pin_is_dialled_before_one_whose_mark_is_not_believed() {
    // Too few fresh exits for the marks to be believed: the stale ones are
    // unknown, and a live one of the pin goes first.
    let fetch: RosterFetch = Arc::new(|| {
        Box::pin(async {
            Ok(Roster {
                directory: vec![exit(1, "NL"), exit(2, "DE"), exit(3, "NL"), exit(4, "DE")],
                relays: vec![
                    listed(1, true).with_stale(true),
                    listed(2, true).with_stale(true),
                    listed(3, true),
                    listed(4, true).with_stale(true),
                ],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    });
    let pinned = PinnedConnector::new(
        nl(),
        PinPolicy::Prefer,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    );

    assert_eq!(pinned.next_exit().await.exit_id, [3; 16]);
}

#[tokio::test(start_paused = true)]
async fn two_signatures_served_in_turn_do_not_renew_a_stale_mark() {
    // Two validly signed lists of one generation, both marking the pin
    // stale, served in turn: the older one read again must not make the
    // newer one look new on the read after.
    let reads = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&reads);
    let fetch: RosterFetch = Arc::new(move || {
        let signed_at = if counted.fetch_add(1, Ordering::SeqCst).is_multiple_of(2) {
            1_000
        } else {
            2_000
        };
        Box::pin(async move {
            Ok(Roster {
                directory: vec![exit(1, "NL"), exit(2, "DE")],
                relays: vec![listed(1, true).with_stale(true), listed(2, true)],
                expires_at: u64::MAX,
                signed_at,
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    });
    let pinned = Arc::new(PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    ));
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.next_exit().await }
    });

    let exit = resolved_within(
        &mut pick,
        Duration::from_secs(STALE_MARK_MAX_AGE_SECS + 300),
    )
    .await
    .expect("the mark aged out although two signatures were served in turn");
    assert_eq!(exit.country, "NL");
    assert!(
        reads.load(Ordering::SeqCst) >= 4,
        "both lists were read again"
    );
}

/// A pin on NL, read first as `first` and then, on every read after, as
/// `later`: each is (NL active, generation, signed at).
fn nl_read_as(first: (bool, u64, u64), later: (bool, u64, u64)) -> RosterFetch {
    let reads = Arc::new(AtomicUsize::new(0));
    Arc::new(move || {
        let (nl_active, generation, signed_at) = if reads.fetch_add(1, Ordering::SeqCst) == 0 {
            first
        } else {
            later
        };
        Box::pin(async move {
            Ok(Roster {
                directory: vec![exit(1, "NL"), exit(2, "DE")],
                relays: vec![listed(1, nl_active), listed(2, true)],
                expires_at: u64::MAX,
                signed_at,
                generation,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    })
}

#[tokio::test(start_paused = true)]
async fn a_drain_signed_in_the_same_second_as_the_list_held_is_honoured() {
    // The API signs again on every request, to the second: a drain lands in
    // a higher generation, possibly within the second of the list held.
    let pinned = Arc::new(PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        nl_read_as((true, 1, 1_000), (false, 2, 1_000)),
    ));
    assert_eq!(pinned.next_exit().await.country, "NL");
    pinned.roster_due();
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.next_exit().await }
    });

    assert!(
        resolved_within(&mut pick, Duration::from_secs(20))
            .await
            .is_none(),
        "the drain read is honoured, not the list held"
    );
    assert_eq!(
        *pinned.watch_state().borrow(),
        PinState::PinnedLocationUnavailable
    );
}

#[tokio::test(start_paused = true)]
async fn a_newer_generation_signed_by_a_clock_stepped_back_is_accepted() {
    // The API host's clock stepped back: its next list carries an older
    // signing time but a higher generation, and ends the drain.
    let pinned = Arc::new(PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        nl_read_as((false, 1, 2_000), (true, 2, 1_000)),
    ));

    let exit = tokio::time::timeout(Duration::from_secs(5 * 60), pinned.next_exit())
        .await
        .expect("the undrain in the newer generation is read");
    assert_eq!(exit.country, "NL");
}

/// The directory names NL and DE; the list carries `listed` of them, live.
fn list_carrying(listed: &'static [u8], failing_after_first: bool) -> RosterFetch {
    let reads = Arc::new(AtomicUsize::new(0));
    Arc::new(move || {
        let first = reads.fetch_add(1, Ordering::SeqCst) == 0;
        Box::pin(async move {
            if failing_after_first && !first {
                return Err(SdkError::NoMultihopExit);
            }
            Ok(Roster {
                directory: vec![exit(1, "NL"), exit(2, "DE")],
                relays: listed.iter().map(|&tag| listed_exit(tag)).collect(),
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    })
}

fn listed_exit(tag: u8) -> Relay {
    listed(tag, true)
}

#[tokio::test(start_paused = true)]
async fn an_api_stall_that_dropped_every_exit_from_the_list_moves_no_pinned_client() {
    // Past 690 s of stall the list carries nothing the directory names: an
    // absence of everything says the API stalled (2026-08-29), not that the
    // exits are gone.
    for policy in [PinPolicy::Strict, PinPolicy::Prefer] {
        let pinned = PinnedConnector::new(
            nl(),
            policy,
            false,
            warren_transport::KemSuite::Dhkem,
            list_carrying(&[], false),
        );

        let exit = tokio::time::timeout(Duration::from_secs(60), pinned.next_exit())
            .await
            .expect("the pin is dialled");

        assert_eq!(exit.country, "NL", "{policy:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn prefer_leaves_a_pin_a_young_list_dropped_among_live_exits() {
    // Dead past 690 s, or evicted: the list no longer carries it, the
    // directory still names it.
    let pinned = PinnedConnector::new(
        nl(),
        PinPolicy::Prefer,
        false,
        warren_transport::KemSuite::Dhkem,
        list_carrying(&[2], false),
    );

    assert_eq!(pinned.next_exit().await.country, "DE");
}

#[tokio::test(start_paused = true)]
async fn a_strict_client_never_dials_an_evicted_pin_while_the_api_is_blocked() {
    // An operator evicted the pinned exit: the list dropped it at once, the
    // directory still names it. Whoever blocks the API then keeps the client
    // on that list: the absence must not age into a dial.
    let pinned = Arc::new(PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        list_carrying(&[2], true),
    ));
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.next_exit().await }
    });

    assert!(
        resolved_within(&mut pick, Duration::from_secs(2 * 3_600))
            .await
            .is_none(),
        "the evicted pin was dialled once the list held had aged"
    );
}

#[tokio::test(start_paused = true)]
async fn a_held_list_past_its_expiry_still_withdraws_an_exit_it_dropped() {
    let fetch: RosterFetch = Arc::new(|| {
        Box::pin(async {
            Ok(Roster {
                directory: vec![exit(1, "NL"), exit(2, "DE")],
                relays: vec![listed(2, true)],
                expires_at: 1,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    });
    let pinned = Arc::new(PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    ));
    let mut pick = tokio::spawn({
        let pinned = Arc::clone(&pinned);
        async move { pinned.next_exit().await }
    });

    assert!(
        resolved_within(&mut pick, Duration::from_secs(10 * 60))
            .await
            .is_none(),
        "an expired list withdraws nothing it lists, and still what it dropped"
    );
}

#[tokio::test(start_paused = true)]
async fn a_republished_directory_is_adopted_though_the_list_is_not_newer() {
    // The lasting eviction: the operator republishes the directory with a
    // new NL exit in place of the evicted one. The list beside it has not
    // moved; the directory must be adopted on its own generation.
    let reads = Arc::new(AtomicUsize::new(0));
    let fetch: RosterFetch = Arc::new(move || {
        let first = reads.fetch_add(1, Ordering::SeqCst) == 0;
        Box::pin(async move {
            let (directory, directory_generation) = if first {
                (vec![exit(1, "NL"), exit(2, "DE")], 1)
            } else {
                (vec![exit(3, "NL"), exit(2, "DE")], 2)
            };
            Ok(Roster {
                directory,
                relays: vec![listed(2, true), listed(3, true)],
                expires_at: u64::MAX,
                signed_at: 1_000,
                generation: 1,
                directory_generation,
                evicted: Vec::new(),
            })
        })
    });
    let pinned = Arc::new(PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    ));

    let exit = tokio::time::timeout(Duration::from_secs(5 * 60), pinned.next_exit())
        .await
        .expect("the republished directory's NL exit is dialled");
    assert_eq!(exit.exit_id, [3; 16]);
}

/// The ML-KEM-768 encapsulation key length a signed seal key carries.
const MLKEM768_KEY_LEN: usize = 1184;

/// `exit` with a seal key of the length the operational signature covers.
fn sealed(tag: u8, country: &str) -> VerifiedExit {
    VerifiedExit {
        exit_mlkem768_pubkey: Some(vec![7; MLKEM768_KEY_LEN]),
        ..exit(tag, country)
    }
}

#[cfg(feature = "pq-hpke")]
#[tokio::test(start_paused = true)]
async fn automatic_selection_leaves_out_an_exit_without_a_suite_at_or_above_the_floor() {
    // NL 1 is the heavier exit of the pinned country and offers the classical
    // seal alone; NL 3 offers the post-quantum one.
    let fetch: RosterFetch = Arc::new(|| {
        Box::pin(async {
            let heavy = VerifiedExit {
                weight: 200,
                ..exit(1, "NL")
            };
            Ok(Roster {
                directory: vec![heavy, sealed(3, "NL")],
                relays: vec![listed(1, true), listed(3, true)],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    });
    let floor = warren_transport::KemSuite::DEFAULT_FLOOR;
    let in_country =
        PinnedConnector::new(nl(), PinPolicy::Strict, false, floor, Arc::clone(&fetch));
    let one_exit = PinnedConnector::new(
        ExitPin::ExitId([1; 16]),
        PinPolicy::Prefer,
        false,
        floor,
        fetch,
    );

    assert_eq!(in_country.next_exit().await.exit_id, [3; 16]);
    assert_eq!(
        one_exit.next_exit().await.exit_id,
        [1; 16],
        "a pinned exit is never replaced"
    );
}

#[cfg(feature = "pq-hpke")]
#[tokio::test(start_paused = true)]
async fn a_signed_seal_floor_raised_after_the_connector_is_built_reaches_its_next_choice() {
    // Same fleet: NL 1 is heavier and classical only, NL 3 post-quantum.
    let fetch: RosterFetch = Arc::new(|| {
        Box::pin(async {
            let heavy = VerifiedExit {
                weight: 200,
                ..exit(1, "NL")
            };
            Ok(Roster {
                directory: vec![heavy, sealed(3, "NL")],
                relays: vec![listed(1, true), listed(3, true)],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            })
        })
    });
    let signed =
        warren_transport::SharedClientFloors::new(warren_transport::ClientFloors::compiled(
            warren_transport::KemSuite::Dhkem,
            warren_transport::KxFloor::Classical,
        ));
    let connector = PinnedConnector::new(
        nl(),
        PinPolicy::Strict,
        false,
        warren_transport::KemSuite::Dhkem,
        fetch,
    )
    .with_signed_floors(signed.clone());
    assert_eq!(connector.next_exit().await.exit_id, [1; 16]);

    let raised = signed.apply_signed(Some(warren_transport::KemSuite::XWing768.id()), None);
    assert!(raised.raised());
    connector
        .roster_due
        .store(true, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        connector.next_exit().await.exit_id,
        [3; 16],
        "the classical-only exit is left out once a signed floor raised the seal"
    );
}
