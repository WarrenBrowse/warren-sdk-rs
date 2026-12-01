use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

use warren_discovery::{ExitId, Location};

use super::*;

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

fn nl() -> ExitPin {
    ExitPin::Location {
        country: "nl".to_owned(),
        city: None,
    }
}

/// What the API serves: NL (tag 1) and DE (tag 2), NL withdrawn or not;
/// `failing` makes every read fail.
struct Served {
    nl_active: Mutex<bool>,
    fetches: AtomicUsize,
    failing: Mutex<bool>,
}

impl Served {
    fn new(nl_active: bool) -> Arc<Self> {
        Arc::new(Self {
            nl_active: Mutex::new(nl_active),
            fetches: AtomicUsize::new(0),
            failing: Mutex::new(false),
        })
    }

    fn set_nl_active(&self, active: bool) {
        *self.nl_active.lock().unwrap() = active;
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }

    fn fetch(self: &Arc<Self>) -> RosterFetch {
        let served = Arc::clone(self);
        Arc::new(move || {
            served.fetches.fetch_add(1, Ordering::SeqCst);
            let nl_active = *served.nl_active.lock().unwrap();
            let failing = *served.failing.lock().unwrap();
            Box::pin(async move {
                if failing {
                    return Err(SdkError::NoMultihopExit);
                }
                Ok(Roster {
                    expires_at: u64::MAX,
                    directory: vec![exit(1, "NL"), exit(2, "DE")],
                    relays: vec![listed(1, nl_active), listed(2, true)],
                })
            })
        })
    }
}

fn connector(policy: PinPolicy, served: &Arc<Served>) -> Arc<PinnedConnector> {
    Arc::new(PinnedConnector::new(nl(), policy, false, served.fetch()))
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

    let picked = servable(&directory, &relays, Some(&nl()), true);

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
    assert_eq!(*state.borrow(), PinState::OnPin);
}

#[tokio::test(start_paused = true)]
async fn prefer_leaves_a_withdrawn_pin_and_returns_once_it_held_servable() {
    let served = Served::new(false);
    let pinned = connector(PinPolicy::Prefer, &served);
    let state = pinned.watch_state();

    let elsewhere = pinned.next_exit().await;
    assert_eq!(elsewhere.country, "DE");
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

    assert_eq!(pinned.next_exit().await.country, "NL");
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

    served.set_nl_active(true);
    pinned.roster_due();

    assert_eq!(pinned.next_exit().await.country, "NL");
    assert_eq!(*pinned.watch_state().borrow(), PinState::OnPin);
}

#[tokio::test(start_paused = true)]
async fn the_return_waits_for_a_read_that_succeeded() {
    let served = Served::new(false);
    let pinned = connector(PinPolicy::Prefer, &served);
    assert_eq!(pinned.next_exit().await.country, "DE");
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

    assert!(servable(&directory, &relays, Some(&nl()), true).is_empty());
    assert_eq!(servable(&directory, &relays, Some(&nl()), false).len(), 1);
}

#[tokio::test(start_paused = true)]
async fn a_strict_pin_is_dialled_when_the_list_withdrawing_it_has_expired() {
    let fetch: RosterFetch = Arc::new(|| {
        Box::pin(async {
            Ok(Roster {
                directory: vec![exit(1, "NL")],
                relays: vec![listed(1, false)],
                expires_at: 1,
            })
        })
    });
    let pinned = PinnedConnector::new(nl(), PinPolicy::Strict, false, fetch);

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
                directory: vec![no_dns, exit(2, "NL")],
                relays: vec![listed(1, true), listed(2, true)],
            })
        })
    });
    let pinned = PinnedConnector::new(nl(), PinPolicy::Strict, true, fetch);

    assert_eq!(pinned.next_exit().await.exit_id, [2; 16]);
}
