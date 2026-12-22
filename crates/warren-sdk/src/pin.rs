//! Where a pinned datapath may leave the network, and what it does while the
//! signed exit list withdraws its pinned exit or location.
//!
//! A rollout drains an exit by flipping it inactive in the signed exit list;
//! the exit stays listed and refuses every new session until the drain ends.
//! An exit that stopped reporting to the API (its process died, its host is
//! down) stays listed active and is marked stale once its last heartbeat is
//! more than 90 s old. Either mark withdraws the exit. A datapath pinned to
//! that exit, or to a country whose only exit it is, then has two choices,
//! and the host picks one with [`PinPolicy`]:
//!
//! - [`PinPolicy::Strict`] keeps the pin: no service while it is withdrawn.
//!   The datapath re-reads the signed list on the pacing below and dials the
//!   moment the pin is servable again, instead of redialling a node that
//!   refuses. A host pins this way for a stable egress address.
//! - [`PinPolicy::Prefer`] leaves for any servable exit while the pin is
//!   withdrawn and comes back once it has stayed servable for the hold.
//!
//! Either way [`PinState`] says what is happening, for a host to show.
//!
//! The signed list is the only thing that moves a datapath off its pin, on
//! its first dial as on every redial. Failed dials never do: whoever drops
//! the pinned country's exits on the path would otherwise choose the client's
//! country. So a pinned exit that died and that the list has not marked stale
//! yet leaves a datapath with no session under either policy
//! ([`PinState::Connecting`]): until the API marks it stale, once its last
//! heartbeat is more than 90 s old on the API's clock (heartbeats are 30 s
//! apart, so 61 to 91 s after the exit died), then until the datapath's next
//! read of the list, which a failed dial asks for at most once
//! per [`ASKED_READ_INTERVAL`] and the next dial takes: up to one read floor
//! and one dial cycle after the mark, a cycle being the handshake into
//! silence failing and then the redial backoff, up to 15 s. Strict then waits
//! without dialling, re-reading the list on the pacing below; Prefer runs
//! through another exit.
//!
//! A stale mark is believed only under the contract's list rule
//! ([`warren_discovery::stale_marks`]): while the list carrying it is younger
//! than the API's 600 s stale window, and only while at least half the
//! active, weighted fleet it lists is fresh. A list where most exits are
//! stale says the API stopped recording heartbeats, or that someone on the
//! heartbeat path drops most of them; a mark held past the window says
//! nothing any more. The age runs from the first read of a signature (the
//! same list read again does not renew it) and is the larger of the
//! monotonic and the wall-clock time since, so a device's sleep ages it. An
//! unbelieved mark is unknown, and unknown never moves a datapath: one with
//! no session dials its pin, after the exits of it known to serve, and one on
//! a fallback stays there until a list read again serves the pin.
//!
//! An exit the signed directory names and the list no longer carries (dead
//! past the API's 690 s window, or evicted) is withdrawn while the list held
//! shows at least half the directory's fleet fresh, whatever its age and past
//! its expiry, so blocking the API never makes an evicted exit dialable; it is
//! unknown only in the stall shape, a list where most of the fleet is absent
//! or stale, so an API stall long enough to drop every exit walls no client.
//! Both are the contract's [`ListJudge`]. Residual: during a genuine API
//! stall an evicted exit the directory still names can be dialled; the
//! lasting eviction is a republished directory, which is adopted on its own
//! generation, and a signed eviction marker distinct from silence is not
//! built. The other side of an absence that does not age: a pinned exit that
//! died, was dropped from the list and has since recovered stays withdrawn
//! for as long as this client cannot reach the API, past the list's expiry
//! too, so a strict datapath stays without service the whole time; one
//! successful read of a newer list ends it.
//!
//! Assumption: a shared cache in front of the API (`public, max-age=60`) can
//! hand out a list up to 60 s after it was signed, so the age is undercounted
//! by up to that much.
//!
//! The pacing and the return rule are the shared ones of
//! [`warren_pin_return`], which the Warren desktop daemon runs too:
//!
//! - While off the pin, the list is re-read 30 s after leaving, then 60 s
//!   later, then every 120 s, each period jittered by +/-20 % so the clients a
//!   rollout moved together do not poll in step: 24 to 36 s, then 48 to 72 s,
//!   then 96 to 144 s apart. After an hour of awake time off the pin, every
//!   30 min.
//! - A [`PinPolicy::Prefer`] datapath that is up returns once the list has
//!   shown the pin servable continuously for the hold, confirmed by a read that
//!   succeeded at its end (a failed one extends the hold by one poll). The
//!   hold is 60 s and doubles, up to 16 min, each time the pin is lost again
//!   within 30 min of a return: a rollout can drain a node, reboot it, then
//!   restart it once more, and each cycle would otherwise cost two moves. A
//!   reconnect, which has no session to keep, dials a servable pin at once.
//! - A list past its signed expiry withdraws nothing: re-reads that keep
//!   failing must not keep the datapath off its pin on an outdated word. This
//!   is the chosen behaviour, the pin winning over a list nobody can refresh:
//!   while the API cannot be reached (blocked, or down), an exit the last
//!   list marked inactive may be dialled again once that list expires, and
//!   the held directory, which carries the exits' keys and endpoints and not
//!   their service status, is used as long as it is held. A drained exit
//!   still refuses that dial with its drain code, and a client that cannot
//!   reach the API has no fresher word to act on: keeping it off its pin for
//!   good would trade a refused dial for a datapath that never comes back.
//!
//! The list is read again before a dial whenever the one held is older than
//! [`LIST_MAX_AGE`], and when a dial result asks for it (a failed dial, a drain
//! refusal or drain close, an egress-dead conviction, a reselect verdict), at
//! most once per [`ASKED_READ_INTERVAL`]: the API withdraws an exit that
//! stopped serving whether or not it was drained, and only a read says so.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::time::Instant;
use warren_discovery::{ListJudge, ListRead, ListVersion, Relay, VerifiedExit};

use crate::SdkError;

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// What a pinned datapath does while the signed exit list withdraws every
/// exit of its pin.
///
/// Deliberately exhaustive: a host maps every variant to its own words, and a
/// new one must break that mapping at compile time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PinPolicy {
    /// Only the pinned exit or location, ever: no service while it is
    /// withdrawn, a dial as soon as it is servable again. The default, so a
    /// host that pins for a stable egress address never sees it change.
    #[default]
    Strict,
    /// The pinned exit or location while it is servable, any servable exit
    /// while it is withdrawn, and back to the pin once it has stayed servable
    /// through the hold.
    Prefer,
}

/// The exit or location a datapath is pinned to.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExitPin {
    /// One exit, by its directory id.
    ExitId([u8; 16]),
    /// One exit, by its Ed25519 identity.
    ExitKey([u8; 32]),
    /// Any exit of a country (ISO 3166-1 alpha-2, any case), optionally of
    /// one city.
    Location {
        /// The country code.
        country: String,
        /// The city, when the pin narrows to one.
        city: Option<String>,
    },
}

impl ExitPin {
    /// Whether `exit` is one this pin allows.
    #[must_use]
    pub fn matches(&self, exit: &VerifiedExit) -> bool {
        match self {
            ExitPin::ExitId(id) => exit.exit_id == *id,
            ExitPin::ExitKey(key) => exit.exit_ed25519_pubkey == *key,
            ExitPin::Location { country, city } => {
                exit.country.eq_ignore_ascii_case(country)
                    && city
                        .as_deref()
                        .is_none_or(|c| exit.city.eq_ignore_ascii_case(c))
            }
        }
    }
}

/// Where a pinned datapath stands. Carries nothing about the exits
/// themselves, so a host may show or log it as is. Exhaustive for the same
/// reason as [`PinPolicy`].
///
/// [`Self::OnPin`] and [`Self::OutsidePin`] say a session is up; the two
/// others say there is none, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinState {
    /// A session on an exit of the pin is up.
    OnPin,
    /// No session yet: the datapath is dialling within the pin, which the
    /// signed exit list still serves. The first dial, a redial after a
    /// session ended, and a pinned exit that does not answer all read so.
    /// Failed dials alone never move a datapath off its pin, under either
    /// policy: whoever blocks the pinned country's exits on the path would
    /// otherwise choose the client's country. A pinned exit that died stays
    /// here until the API marks it stale, which it does once its last
    /// heartbeat is more than 90 s old (heartbeats are 30 s apart, so 61 to
    /// 91 s after it died), and the datapath reads that at its next read of
    /// the list, asked by the failed dial at most once per 30 s.
    Connecting,
    /// No session: the signed exit list withdraws every exit of the pinned
    /// location (drained, or stale). Under [`PinPolicy::Strict`], or with
    /// nothing servable anywhere, the datapath waits for it; under
    /// [`PinPolicy::Prefer`] it is dialling another exit.
    PinnedLocationUnavailable,
    /// The signed exit list withdraws the pinned location and, under
    /// [`PinPolicy::Prefer`], a session through another exit is up until the
    /// pin is back.
    OutsidePin,
}

/// Where a live session leaves the fleet, as the signed directory places its
/// exit: what a host shows as "connected through". Carries no key and no
/// address, so a host may show it as is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitPlace {
    /// ISO 3166-1 alpha-2 country code, as the directory spells it.
    pub country: String,
    /// City, as the directory spells it.
    pub city: String,
}

impl ExitPlace {
    fn of(exit: &VerifiedExit) -> Self {
        Self {
            country: exit.country.clone(),
            city: exit.city.clone(),
        }
    }
}

/// What a pick asks of the signed exit list about an exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Need {
    /// A datapath with no session may dial it: not withdrawn. An exit whose
    /// stale mark is not believed is unknown, and unknown may be dialled.
    Dial,
    /// A datapath on its fallback may go back to it: a candidate. Unknown
    /// never moves a client off a session that works.
    Served,
}

/// The exits of the signed `directory` a pick may go to under the contract's
/// judge of the signed exit list ([`ListJudge`]), within `pin` when given,
/// highest weight first: `need` asks the judge's question for a datapath with
/// no session ([`warren_discovery::Candidacy::may_dial`]) or for a return from a working
/// fallback ([`warren_discovery::Candidacy::serves_a_return`]). An exit the list dropped is
/// withdrawn while the list held shows most of the fleet fresh, whatever its
/// age and past its expiry (an evicted exit must not become dialable to whoever
/// blocks the API), and unknown only in the stall shape; a stale mark lapses
/// with the API's 600 s window.
#[must_use]
pub(crate) fn servable(
    directory: &[VerifiedExit],
    pin: Option<&ExitPin>,
    judge: &ListJudge,
    need: Need,
) -> Vec<VerifiedExit> {
    let mut exits: Vec<VerifiedExit> = directory
        .iter()
        .filter(|e| {
            let candidacy = judge.candidacy(&e.exit_ed25519_pubkey);
            match need {
                Need::Dial => candidacy.may_dial(),
                Need::Served => candidacy.serves_a_return(),
            }
        })
        .filter(|e| pin.is_none_or(|p| p.matches(e)))
        .cloned()
        .collect();
    exits.sort_by(|a, b| b.weight.cmp(&a.weight));
    exits
}

/// One read of what the network serves: the verified directory and the
/// signed exit list.
#[derive(Debug, Clone)]
pub(crate) struct Roster {
    pub directory: Vec<VerifiedExit>,
    pub relays: Vec<Relay>,
    /// The signed exit list's expiry, unix seconds.
    pub expires_at: u64,
    /// When the API signed the list, unix seconds on its clock: a list read
    /// again with no newer signature is the same word, and does not renew
    /// the age of its stale marks.
    pub signed_at: u64,
    /// The list's generation, which the fetch never lets go below the
    /// highest one seen: with `signed_at`, the order in which lists are newer.
    pub generation: u64,
    /// The signed directory's own generation: a directory republished
    /// without an evicted exit is adopted by it, whatever the list's version.
    pub directory_generation: u64,
    /// The exits the signed list names as evicted: withdrawn in every shape
    /// of the list, its expiry included.
    pub evicted: Vec<warrenguard_wire::WarrenPubkey>,
}

impl Roster {
    /// The list's version, for the contract's newer-than order.
    fn version(&self) -> ListVersion {
        ListVersion {
            generation: self.generation,
            signed_at: self.signed_at,
        }
    }

    /// This roster's list judged over its directory, read `list_age` seconds
    /// ago, past its signed expiry or not.
    fn judge(&self, list_age: u64, expired: bool) -> ListJudge {
        ListJudge::new(
            self.directory.iter().map(|e| e.exit_ed25519_pubkey),
            self.relays.iter().map(|r| (r.endpoint_id(), r.marks())),
            list_age,
            expired,
        )
        .with_evicted(&self.evicted)
    }
}

/// The newest signed list and directory a reader has seen, and when.
#[derive(Debug, Clone)]
pub(crate) struct HeldRoster {
    roster: Roster,
    /// When the list held was first read under its signature: the age its
    /// stale marks are judged at, on both clocks.
    first_read: ListRead,
    /// When the API last answered, with the list held or one no newer.
    last_read: ListRead,
}

impl HeldRoster {
    /// Whether both documents are still the newest the client took: a floor
    /// above either means another read has since brought a newer one, which
    /// may drain or evict what this one serves.
    pub(crate) fn is_at_the_floors(&self, list: u64, directory: u64) -> bool {
        self.roster.generation >= list && self.roster.directory_generation >= directory
    }

    /// Takes `roster`, read at `read`; `true` when it brought a newer signed
    /// list.
    ///
    /// Only a newer list is a newer word, newer by generation first (a drain
    /// bumps it, and the fetch never lets it go below the highest seen), then
    /// by signing time (one-second resolution, and the API's clock can step
    /// back). A list no newer than the one held is kept out, so the held list
    /// is always the newest seen and its age only renews above it: whoever
    /// can answer the API could otherwise re-serve one stale-marked list, or
    /// two in turn, and keep the marks young until they expire. Being older,
    /// such a list would also carry older drains. It counts as no fresh read.
    pub(crate) fn take(held: &mut Option<Self>, roster: Roster, read: ListRead) -> bool {
        match held {
            Some(held) if !roster.version().is_newer_than(Some(held.roster.version())) => {
                held.last_read = read;
                // The directory beside it has its own signature and
                // generation: a republished one (the eviction that lasts) is
                // adopted whatever the list's version.
                if roster.directory_generation > held.roster.directory_generation {
                    held.roster.directory = roster.directory;
                    held.roster.directory_generation = roster.directory_generation;
                }
                false
            }
            _ => {
                *held = Some(Self {
                    roster,
                    first_read: read,
                    last_read: read,
                });
                true
            }
        }
    }
}

/// A signing time later than every one handed out before, for test lists.
#[cfg(test)]
pub(crate) fn next_signed_at() -> u64 {
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    LAST.fetch_add(1, Ordering::SeqCst) + 1
}

/// Fetches and verifies a fresh [`Roster`].
pub(crate) type RosterFetch = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = Result<Roster, SdkError>> + Send>>
        + Send
        + Sync,
>;

pub(crate) use warren_pin_return as pacing;

use pacing::{Pace, PinReturn};

/// Picks the exit each (re)connect of a pinned datapath dials, from a signed
/// exit list it re-reads on the pacing of [`pacing`].
pub(crate) struct PinnedConnector {
    pin: ExitPin,
    policy: PinPolicy,
    fetch: RosterFetch,
    /// Exits that cannot resolve names are left out when the host has no
    /// resolver of its own.
    needs_exit_dns: bool,
    /// The seal floor of the client's sessions: an exit below it is left out
    /// of every choice but a pin naming that one exit, which is never
    /// replaced.
    floor: warren_transport::KemSuite,
    /// The client's shared floors, raised by verified signed directories:
    /// each choice leaves out the exits below the higher of it and `floor`.
    signed_floors: Option<warren_transport::SharedClientFloors>,
    /// Raised by a drain (an advisory, or a refused dial): the next pick
    /// re-reads the list first.
    roster_due: AtomicBool,
    inner: tokio::sync::Mutex<Inner>,
    state_tx: tokio::sync::watch::Sender<PinState>,
    /// Bumped by every pick, whatever it decided: what a requested rebuild
    /// waits on before the way back is watched again.
    picks_tx: tokio::sync::watch::Sender<u64>,
    /// Unix seconds, for the list's signed expiry.
    unix_now: fn() -> u64,
    /// The exit the last pick returned, which the epoch now ending ran on.
    last_picked: std::sync::Mutex<Option<[u8; 16]>>,
    /// Where that exit is: what a session up on it leaves through.
    last_place: std::sync::Mutex<Option<ExitPlace>>,
    /// Where the live session leaves through, `None` with no session.
    exit_tx: tokio::sync::watch::Sender<Option<ExitPlace>>,
    /// Whether that exit is within the pin: what a session up on it is.
    last_on_pin: AtomicBool,
    /// Exits whose dial failed or whose session was convicted, with when:
    /// tried after the others until the entry lapses, so an exit listed live
    /// but failing is not redialled for ever while another exit could serve.
    /// Outside [`Inner`], which a pick holds through its re-read of the list:
    /// a conviction recorded behind that lock would reach the pick too late.
    failed: std::sync::Mutex<Vec<([u8; 16], Instant)>>,
    /// When a dial result last asked for a read of the list.
    asked_read_at: std::sync::Mutex<Option<Instant>>,
    /// Divides every wait of the pacing, so a test sees a return in seconds.
    #[cfg(test)]
    pace_divisor: u32,
    /// How many times a wait was said, for a test.
    #[cfg(test)]
    pub(crate) waits_said: std::sync::atomic::AtomicUsize,
}

struct Inner {
    held: Option<HeldRoster>,
    pacing: PinReturn<()>,
    poll_at: Option<Instant>,
    /// When the list was last read, or tried: past [`LIST_MAX_AGE`] a pick
    /// tries again, and an API that cannot answer costs one wait per age.
    read_at: Option<Instant>,
    /// The last pick found nothing to dial and waits: said once per wait,
    /// whatever the state said before (a preferring datapath that ran
    /// through another exit is already "unavailable" when it starts to wait).
    waiting: bool,
}

/// How long an exit whose dial failed goes to the back of the picks: the
/// engine's drained-exit avoid window.
pub(crate) const FAILED_EXIT_AVOID: Duration = crate::portfollow::DEFAULT_AVOID_TTL;

/// Floor between two reads of the list a dial result asks for (a failed dial,
/// a drain refusal or close, an egress-dead conviction, a reselect verdict),
/// the desktop daemon's: every client of a failing exit asks at its backoff
/// rate, and those reads land on the API during the rollout itself.
pub(crate) const ASKED_READ_INTERVAL: Duration = pacing::ROSTER_POLL_MIN;

/// Age past which a pick reads the list again before deciding: the API
/// deactivates an exit that stopped reporting without any drain a client
/// would hear of.
pub(crate) const LIST_MAX_AGE: Duration = pacing::ROSTER_POLL_MAX;

/// How long a pick waits before trying again to read a list it never held.
const FIRST_READ_RETRY: Duration = pacing::ROSTER_POLL_MIN;

impl PinnedConnector {
    pub(crate) fn new(
        pin: ExitPin,
        policy: PinPolicy,
        needs_exit_dns: bool,
        floor: warren_transport::KemSuite,
        fetch: RosterFetch,
    ) -> Self {
        Self {
            pin,
            policy,
            fetch,
            needs_exit_dns,
            floor,
            signed_floors: None,
            roster_due: AtomicBool::new(true),
            inner: tokio::sync::Mutex::new(Inner {
                held: None,
                pacing: PinReturn::default(),
                poll_at: None,
                read_at: None,
                waiting: false,
            }),
            state_tx: tokio::sync::watch::channel(PinState::Connecting).0,
            picks_tx: tokio::sync::watch::channel(0).0,
            unix_now: now_unix_secs,
            last_picked: std::sync::Mutex::new(None),
            last_place: std::sync::Mutex::new(None),
            exit_tx: tokio::sync::watch::channel(None).0,
            last_on_pin: AtomicBool::new(true),
            failed: std::sync::Mutex::new(Vec::new()),
            asked_read_at: std::sync::Mutex::new(None),
            #[cfg(test)]
            pace_divisor: 1,
            #[cfg(test)]
            waits_said: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Choose under the client's shared floors as well: a seal floor a
    /// verified directory raises later reaches the next choice.
    #[must_use]
    pub(crate) fn with_signed_floors(
        mut self,
        floors: warren_transport::SharedClientFloors,
    ) -> Self {
        self.signed_floors = Some(floors);
        self
    }

    /// Picks on `held`, what the client that starts this datapath last read,
    /// without reading it again, when the API answered it less than
    /// [`ASKED_READ_INTERVAL`] ago: the least time this connector leaves
    /// between two reads it asks for itself. Everything after the first pick
    /// reads as it would have.
    #[must_use]
    pub(crate) fn starting_from(mut self, held: Option<HeldRoster>) -> Self {
        let Some(held) = held else {
            return self;
        };
        let age = Duration::from_secs(held.last_read.age_secs_at(self.read_now()));
        if age >= ASKED_READ_INTERVAL {
            return self;
        }
        let inner = self.inner.get_mut();
        inner.read_at = Instant::now().checked_sub(age);
        inner.held = Some(held);
        self.roster_due = AtomicBool::new(false);
        self
    }

    /// The seal floor a choice is made under now.
    fn seal_floor(&self) -> warren_transport::KemSuite {
        warren_transport::ClientFloors::compiled(self.floor, warren_transport::KxFloor::Classical)
            .raised_by(self.signed_floors.as_ref())
            .seal()
    }

    /// [`Self::new`] returning to its pin within seconds: a one-second hold,
    /// and every wait of the pacing divided by sixty.
    #[cfg(test)]
    pub(crate) fn with_quick_return(mut self) -> Self {
        self.inner.get_mut().pacing = PinReturn::with_hold(Duration::from_secs(1));
        self.pace_divisor = 60;
        self
    }

    /// `at`, a deadline of the pacing set at `now`, as this connector waits
    /// for it.
    fn paced(&self, now: Instant, at: Instant) -> Instant {
        #[cfg(test)]
        let at = now + at.saturating_duration_since(now) / self.pace_divisor;
        let _ = now;
        at
    }

    /// [`Self::new`] on another wall clock.
    #[cfg(test)]
    pub(crate) fn with_clock(mut self, unix_now: fn() -> u64) -> Self {
        self.unix_now = unix_now;
        self
    }

    /// Publishes `state`; `true` when it changed. An unchanged state wakes
    /// no watcher, so a host journals each change once.
    fn set_state(&self, state: PinState) -> bool {
        self.state_tx.send_if_modified(|current| {
            let changed = *current != state;
            *current = state;
            changed
        })
    }

    /// The dial to `exit_id` failed: it goes to the back of the picks for
    /// [`FAILED_EXIT_AVOID`], and the list is read again before the next
    /// dial, which then decides on its word: the API withdraws an exit that
    /// stopped serving, drained or not.
    pub(crate) fn dial_failed(&self, exit_id: [u8; 16]) {
        let now = Instant::now();
        {
            let mut failed = lock(&self.failed);
            failed.retain(|&(id, at)| {
                id != exit_id && now.saturating_duration_since(at) < FAILED_EXIT_AVOID
            });
            failed.push((exit_id, now));
        }
        self.read_asked("a dial failed");
    }

    /// `exits` in the order a pick tries them: the exits whose dial did not
    /// fail lately first, then those of the pin's country, then by the shared
    /// exit pick (highest weight, smallest id), the one the desktop daemon
    /// and the other clients replay.
    fn ordered(
        &self,
        (mut exits, fresh): (Vec<VerifiedExit>, Vec<[u8; 16]>),
        inner: &Inner,
        now: Instant,
    ) -> Vec<VerifiedExit> {
        let failed: Vec<[u8; 16]> = lock(&self.failed)
            .iter()
            .filter(|(_, at)| now.saturating_duration_since(*at) < FAILED_EXIT_AVOID)
            .map(|(id, _)| *id)
            .collect();
        let country = self.pin_country(inner);
        exits.sort_by_key(|e| {
            (
                failed.contains(&e.exit_id),
                // An exit known to serve before one whose stale mark is
                // merely not believed.
                !fresh.contains(&e.exit_id),
                country
                    .as_deref()
                    .is_some_and(|c| !e.country.eq_ignore_ascii_case(c)),
                std::cmp::Reverse(e.weight),
                e.exit_id,
            )
        });
        exits
    }

    /// The country of the pin: the one it names, or that of the exit it
    /// names, as the directory places it.
    fn pin_country(&self, inner: &Inner) -> Option<String> {
        match &self.pin {
            ExitPin::Location { country, .. } => Some(country.clone()),
            pin => inner
                .held
                .as_ref()?
                .roster
                .directory
                .iter()
                .find(|e| pin.matches(e))
                .map(|e| e.country.clone()),
        }
    }

    /// Bumps the pick counter; see [`Self::picks_tx`].
    fn picked(&self) {
        self.picks_tx.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// The epoch running on the last pick ended as `end` says. Called by the
    /// next dial before it picks, so the pick already knows. An egress-dead
    /// conviction (the exit stopped forwarding over a session the transport
    /// still held) sends that exit behind the others like a failed dial. A
    /// session the exit closed with the drain code, with no advisory first,
    /// asks for the list like a drain refusal, instead of a dial wasted on
    /// the draining exit.
    pub(crate) fn epoch_ended(&self, end: &crate::EpochEnd) {
        if end.cause == crate::EpochEndCause::EgressDead {
            let last = *lock(&self.last_picked);
            if let Some(exit_id) = last {
                self.dial_failed(exit_id);
            }
        } else if end.closed_for_drain() {
            self.read_asked("the exit closed the session for a drain");
        }
    }

    /// A session on the exit the last pick returned is up.
    pub(crate) fn session_up(&self) {
        let place = lock(&self.last_place).clone();
        self.exit_tx.send_if_modified(|current| {
            let changed = *current != place;
            *current = place;
            changed
        });
        self.set_state(if self.last_on_pin.load(Ordering::SeqCst) {
            PinState::OnPin
        } else {
            PinState::OutsidePin
        });
    }

    /// The session is gone. A state that says why there is none (set by a
    /// pick) is kept; one that says a session is up is not true any more.
    pub(crate) fn session_down(&self) {
        self.exit_tx
            .send_if_modified(|current| current.take().is_some());
        self.state_tx.send_if_modified(|current| {
            let down = match *current {
                PinState::OnPin => PinState::Connecting,
                PinState::OutsidePin => PinState::PinnedLocationUnavailable,
                other => other,
            };
            let changed = *current != down;
            *current = down;
            changed
        });
    }

    /// Where the datapath stands, for the host.
    pub(crate) fn watch_state(&self) -> tokio::sync::watch::Receiver<PinState> {
        self.state_tx.subscribe()
    }

    /// Where the live session leaves through, for the host.
    pub(crate) fn watch_exit(&self) -> tokio::sync::watch::Receiver<Option<ExitPlace>> {
        self.exit_tx.subscribe()
    }

    /// A drain advisory or a drain refusal: re-read the list before the next
    /// dial, which then decides on its word.
    pub(crate) fn roster_due(&self) {
        self.roster_due.store(true, Ordering::SeqCst);
    }

    /// A dial result asks for the list `why`: the next pick reads it again,
    /// at most once per [`ASKED_READ_INTERVAL`]. The line says which path ran,
    /// and names nothing.
    pub(crate) fn read_asked(&self, why: &'static str) {
        let now = Instant::now();
        let mut last = lock(&self.asked_read_at);
        if last.is_some_and(|at| now.saturating_duration_since(at) < ASKED_READ_INTERVAL) {
            return;
        }
        *last = Some(now);
        drop(last);
        tracing::info!(
            "pinned datapath: {why}; reading the signed exit list again before the next dial"
        );
        self.roster_due();
    }

    /// Now, on both clocks: the monotonic one the pacing runs on, and the
    /// wall clock that counts a device's sleep.
    fn read_now(&self) -> ListRead {
        ListRead::at(Instant::now().into_std(), (self.unix_now)())
    }

    /// The list held judged over its directory, aged from its first read,
    /// past its expiry or not.
    fn judge(&self, inner: &Inner) -> Option<ListJudge> {
        let held = inner.held.as_ref()?;
        let list_age = held.first_read.age_secs_at(self.read_now());
        let expired = (self.unix_now)() >= held.roster.expires_at;
        Some(held.roster.judge(list_age, expired))
    }

    /// The exits of `pin` (any when `None`) that meet `need` under `judge`,
    /// with the ids of those known to serve.
    fn candidates(
        &self,
        inner: &Inner,
        judge: &ListJudge,
        pin: Option<&ExitPin>,
        need: Need,
    ) -> (Vec<VerifiedExit>, Vec<[u8; 16]>) {
        let Some(HeldRoster { roster, .. }) = inner.held.as_ref() else {
            return (Vec::new(), Vec::new());
        };
        let exits = servable(&roster.directory, pin, judge, need);
        let fresh = roster
            .directory
            .iter()
            .filter(|e| judge.candidacy(&e.exit_ed25519_pubkey).serves_a_return())
            .map(|e| e.exit_id)
            .collect();
        // A pin naming one exit is never replaced, so its exit is left for the
        // dial to refuse; every other choice leaves out the exits below the
        // floor.
        let exits = if matches!(pin, Some(ExitPin::ExitId(_) | ExitPin::ExitKey(_))) {
            exits
        } else {
            crate::client::seal_capable_candidates(&exits, self.seal_floor())
        };
        (
            crate::client::dns_capable_candidates(&exits, !self.needs_exit_dns),
            fresh,
        )
    }

    /// Re-reads the list; `true` when it brought a newer signed list.
    async fn refresh(&self, inner: &mut Inner) -> bool {
        self.roster_due.store(false, Ordering::SeqCst);
        inner.read_at = Some(Instant::now());
        match tokio::time::timeout(ROSTER_FETCH_WAIT, (self.fetch)()).await {
            Ok(Ok(roster)) => HeldRoster::take(&mut inner.held, roster, self.read_now()),
            Ok(Err(e)) => {
                tracing::warn!(
                    error = %e,
                    "pinned datapath: the signed exit list re-read failed; deciding on the one held"
                );
                false
            }
            Err(_) => {
                tracing::warn!(
                    "pinned datapath: the signed exit list re-read timed out; deciding on the one \
                     held"
                );
                false
            }
        }
    }

    /// The exit the next dial goes to. While the pin is withdrawn, a strict
    /// datapath waits here, re-reading the list on the pacing, and so does a
    /// preferring one with nothing servable anywhere.
    pub(crate) async fn next_exit(&self) -> VerifiedExit {
        loop {
            let mut inner = self.inner.lock().await;
            let stale = inner
                .read_at
                .is_none_or(|at| Instant::now().saturating_duration_since(at) >= LIST_MAX_AGE);
            if inner.held.is_none() || stale || self.roster_due.load(Ordering::SeqCst) {
                let _ = self.refresh(&mut inner).await;
            }
            let now = Instant::now();
            if inner.held.is_none() {
                // Nothing was ever read: nothing is known about the pin, so
                // the state says nothing about it either.
                tracing::warn!(
                    "pinned datapath: the signed exit list could not be read; trying again"
                );
                drop(inner);
                tokio::time::sleep(FIRST_READ_RETRY).await;
                self.roster_due();
                continue;
            }
            // One judge per pick, read at one instant for both questions.
            let Some(judge) = self.judge(&inner) else {
                continue;
            };
            let pinned = self.candidates(&inner, &judge, Some(&self.pin), Need::Dial);
            let (everywhere, fresh) = self.candidates(&inner, &judge, None, Need::Dial);
            let outside: Vec<VerifiedExit> = everywhere
                .into_iter()
                .filter(|e| !self.pin.matches(e))
                .collect();
            let outside = (outside, fresh);
            // A reconnect has no session to keep on the fallback, so the hold
            // buys nothing here: a servable pin is dialled at once.
            if let Some(on_pin) = self.ordered(pinned, &inner, now).into_iter().next() {
                if inner.pacing.is_off_pin() {
                    inner.pacing.returned(now);
                    tracing::info!("pinned datapath: back on the pinned location");
                }
                inner.poll_at = None;
                inner.waiting = false;
                self.set_state(PinState::Connecting);
                *lock(&self.last_picked) = Some(on_pin.exit_id);
                *lock(&self.last_place) = Some(ExitPlace::of(&on_pin));
                self.last_on_pin.store(true, Ordering::SeqCst);
                self.picked();
                return on_pin;
            }
            inner.pacing.left_pin((), now);
            inner.pacing.decide(&(), false, true, now);
            if self.policy == PinPolicy::Prefer
                && let Some(elsewhere) = self.ordered(outside, &inner, now).into_iter().next()
            {
                if self.set_state(PinState::PinnedLocationUnavailable) {
                    tracing::warn!(
                        "pinned datapath: the signed exit list withdraws the pinned location; \
                         running through another exit until it is back"
                    );
                }
                inner.waiting = false;
                *lock(&self.last_picked) = Some(elsewhere.exit_id);
                *lock(&self.last_place) = Some(ExitPlace::of(&elsewhere));
                self.last_on_pin.store(false, Ordering::SeqCst);
                self.picked();
                return elsewhere;
            }
            let changed = self.set_state(PinState::PinnedLocationUnavailable);
            if changed || !inner.waiting {
                tracing::warn!(
                    "pinned datapath: the signed exit list withdraws the pinned location; \
                     waiting for it to be served again"
                );
                #[cfg(test)]
                self.waits_said.fetch_add(1, Ordering::SeqCst);
            }
            inner.waiting = true;
            let armed = inner.poll_at;
            let at = inner
                .pacing
                .poll_deadline(armed, now, rand::random::<f64>())
                .unwrap_or(now + pacing::ROSTER_POLL_MIN);
            let at = self.paced(now, at);
            inner.poll_at = Some(at);
            drop(inner);
            tokio::time::sleep_until(at).await;
            self.inner.lock().await.poll_at = None;
            self.roster_due();
        }
    }

    /// Resolves once a preferring datapath running outside its pin may go
    /// back: the list, re-read on the pacing, has shown the pin servable
    /// through the hold. The caller then rebuilds the tunnel, and
    /// [`Self::next_exit`] dials the pin. Never resolves under
    /// [`PinPolicy::Strict`].
    pub(crate) async fn return_due(&self) {
        if self.policy != PinPolicy::Prefer {
            return std::future::pending().await;
        }
        let mut state = self.state_tx.subscribe();
        loop {
            while *state.borrow_and_update() != PinState::OutsidePin {
                if state.changed().await.is_err() {
                    return std::future::pending().await;
                }
            }
            let at = {
                let mut inner = self.inner.lock().await;
                let now = Instant::now();
                let armed = inner.poll_at;
                let at = inner
                    .pacing
                    .poll_deadline(armed, now, rand::random::<f64>())
                    .unwrap_or(now + pacing::ROSTER_POLL_MIN);
                let at = self.paced(now, at);
                inner.poll_at = Some(at);
                at
            };
            tokio::time::sleep_until(at).await;
            let mut inner = self.inner.lock().await;
            inner.poll_at = None;
            // A list past its signed expiry withdraws nothing any more: the pin
            // is the user's choice again without a read, so blocking the
            // re-reads cannot keep the datapath off it past that expiry.
            let read = self.refresh(&mut inner).await;
            let fresh = read
                || inner
                    .held
                    .as_ref()
                    .is_some_and(|held| (self.unix_now)() >= held.roster.expires_at);
            let servable = self.judge(&inner).is_some_and(|judge| {
                !self
                    .candidates(&inner, &judge, Some(&self.pin), Need::Served)
                    .0
                    .is_empty()
            });
            let now = Instant::now();
            match inner.pacing.decide(&(), servable, fresh, now) {
                Pace::Return => return,
                Pace::Hold(left) => tracing::info!(
                    "pinned datapath: the pinned location can be served again; returning to it \
                     in {}s if the signed exit list still says so",
                    left.as_secs()
                ),
                Pace::Stay | Pace::Free => {}
            }
        }
    }
}

/// How the last epoch of a pinned datapath ended, read by its next dial
/// before it picks: the supervisor publishes it before it redials, so the
/// pick already knows an exit it convicted. Filled once the supervisor is
/// spawned, before any epoch can have ended.
pub(crate) type EpochEnds = Arc<
    std::sync::OnceLock<std::sync::Mutex<tokio::sync::watch::Receiver<Option<crate::EpochEnd>>>>,
>;

/// The (re)connect closure of a pinned supervised datapath, whatever rides
/// it: every call picks the exit from the signed list (after telling the
/// connector how the last epoch ended), dials it with `dial`, and tells the
/// connector of a failed dial. The proxy and the privileged TUN datapath
/// share it; only `dial` differs (the TUN's carrier carries its escape).
pub(crate) fn pinned_dials<D, Fut, T>(
    picker: Arc<PinnedConnector>,
    ended: EpochEnds,
    dial: D,
) -> impl FnMut() -> std::pin::Pin<Box<dyn Future<Output = Result<T, SdkError>> + Send>> + Send + 'static
where
    D: Fn(VerifiedExit) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<T, SdkError>> + Send + 'static,
    T: Send + 'static,
{
    let dial = Arc::new(dial);
    move || {
        let picker = Arc::clone(&picker);
        let dial = Arc::clone(&dial);
        let last_end = ended.get().and_then(|ends| {
            let mut ends = lock(ends);
            if ends.has_changed().unwrap_or(false) {
                *ends.borrow_and_update()
            } else {
                None
            }
        });
        if let Some(end) = last_end {
            picker.epoch_ended(&end);
        }
        Box::pin(async move {
            let exit = picker.next_exit().await;
            let exit_id = exit.exit_id;
            let dialled = dial(exit).await;
            if let Err(error) = &dialled {
                if error.is_drain_refusal() {
                    picker.read_asked("a node refused the dial for a drain");
                }
                picker.dial_failed(exit_id);
            }
            dialled
        })
    }
}

/// The tasks that keep a pinned datapath's pin state true to its sessions
/// and ask it back onto its pin (`reconnect`) when a preferring policy may
/// return, until the connector is gone.
pub(crate) fn spawn_pin_followers(
    connector: Arc<PinnedConnector>,
    states: tokio::sync::watch::Receiver<crate::ConnectionState>,
    reconnect: impl Fn() + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    let sessions = follow_sessions(Arc::clone(&connector), states);
    let returns = return_loop(connector, reconnect);
    tokio::spawn(async move {
        tokio::join!(sessions, returns);
    })
}

/// Asks for a rebuild each time a preferring datapath may go back to its pin,
/// until the connector is gone.
pub(crate) async fn return_loop(connector: Arc<PinnedConnector>, reconnect: impl Fn()) {
    let mut picks = connector.picks_tx.subscribe();
    loop {
        connector.return_due().await;
        picks.borrow_and_update();
        // The way back is a dial to the pin, not a withdrawal: the session on
        // the fallback ends on purpose, so the state skips "unavailable".
        connector.set_state(PinState::Connecting);
        reconnect();
        // One rebuild per return, then watch again whatever its pick found:
        // a pin withdrawn again by then leaves the state outside the pin,
        // unchanged, and only a new watch polls for the next return.
        if picks.changed().await.is_err() {
            return;
        }
    }
}

/// Keeps the pin state true to the datapath: a session up reads as on or
/// outside the pin, any other connection state as no session, until the
/// supervisor is gone. Only the latest connection state counts, so a late
/// wake-up cannot leave a session state behind a session that ended.
pub(crate) async fn follow_sessions(
    connector: Arc<PinnedConnector>,
    mut states: tokio::sync::watch::Receiver<crate::ConnectionState>,
) {
    loop {
        if *states.borrow_and_update() == crate::ConnectionState::Connected {
            connector.session_up();
        } else {
            connector.session_down();
        }
        if states.changed().await.is_err() {
            return;
        }
    }
}

/// The pin state of a datapath that is not pinned through the signed list:
/// it may exit anywhere, so it is on its pin while a session is up and
/// connecting otherwise. Returns the state to hand out and the task that keeps
/// it, which ends with the supervisor.
pub(crate) fn follow_unpinned(
    mut states: tokio::sync::watch::Receiver<crate::ConnectionState>,
) -> (
    tokio::sync::watch::Receiver<PinState>,
    impl Future<Output = ()> + Send + 'static,
) {
    let (pin_tx, pin_rx) = tokio::sync::watch::channel(PinState::Connecting);
    let follow = async move {
        loop {
            let up = *states.borrow_and_update() == crate::ConnectionState::Connected;
            let state = if up {
                PinState::OnPin
            } else {
                PinState::Connecting
            };
            pin_tx.send_if_modified(|current| {
                let changed = *current != state;
                *current = state;
                changed
            });
            if states.changed().await.is_err() {
                return;
            }
        }
    };
    (pin_rx, follow)
}

/// `mutex`, whatever a panicked holder left: its data is plain values, never
/// half-written across an await.
fn lock<T>(mutex: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How long a pick waits for a list re-read before deciding without it.
pub(crate) const ROSTER_FETCH_WAIT: Duration = Duration::from_secs(20);

#[cfg(test)]
mod tests;
