//! The anchors a client verifies the `/v3` signed documents under, followed
//! along their succession chains and shared by every reader of one API
//! client ([`crate::WarrenApiClient::with_followed_anchors`]).
//!
//! The rules are the contract's (`warren_contract::v3_read`): a follower
//! starts from the anchor the build ships, replays what it kept, and never
//! moves to a lower generation. This module only holds the followers of one
//! client together, so the relay list, the issuer directories and the
//! multi-hop directory all verify under the generation reached once, and
//! hands what they reached to an [`AnchorStore`]. Beside the anchors it
//! keeps the `/v3` routes a document was verified from, whose later `404`
//! is a refusal (`warren_contract::v3_read::read_v3_sticky`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use warren_contract::envelope::EnvelopeTrust;
use warren_contract::product::{Anchor, AnchorSuccessionChain, Environment};
use warren_contract::v3_read::{Followed, FollowedAnchor, V3Seen};
use warren_discovery_core::DirectoryTrustV3;
use warrenguard_suite::signature::{KeyPurpose, SignedSuccession, SuccessionStatement};

/// Keeps the succession statements a client followed an anchor along, so a
/// restarted client verifies under the generation it reached rather than
/// the one its build shipped, without asking the network first.
///
/// What it keeps is public: each statement is signed by the generation it
/// replaces, holds no secret, and a damaged copy only fails its replay. The
/// default ([`InMemoryAnchorStore`]) lives for the process; the SDK ships a
/// file-backed one beside its other stores.
pub trait AnchorStore: Send + Sync {
    /// The statements kept for the anchor named `subject`, if any.
    fn load(&self, subject: &str) -> Option<AnchorSuccessionChain>;
    /// Keeps `reached` for its subject, in place of what was kept before
    /// only when `reached` goes further, never for a fork of it, and with
    /// the kept statements below it that lead up to it ([`keep_reached`]). A store that cannot write keeps the process
    /// going: the anchor then starts from its shipped generation at the
    /// next start and follows the served chain again. Called only when an
    /// anchor advanced, with the anchors released, so two calls of one
    /// subject may come in either order: the rule above keeps the further
    /// chain. Called on the thread of the read that advanced the anchor: a
    /// store that waits (for another process, for the disk) holds that
    /// thread, and on a current-thread runtime every task with it.
    fn store(&self, reached: &AnchorSuccessionChain);

    /// The `/v3` routes this client verified a document from
    /// (`warren_contract::v3_read::V3Seen::persisted`), kept for the API
    /// whose server anchor is named `scope`: one set per environment. A
    /// `404` on one of them is a refusal, never a read of the legacy route.
    /// A set that cannot be read is no set. No default: a store that keeps
    /// nothing gives a restarted client its legacy reads back, so every
    /// store says how long its marks live.
    fn load_seen(&self, scope: &str) -> Vec<String>;

    /// Keeps `routes`, the sorted route paths of `scope`, which only ever
    /// grow: a store adds them to what it kept and drops none, unknown
    /// paths included ([`keep_seen`]), also against another process
    /// writing the same set. Public, no secret.
    fn store_seen(&self, scope: &str, routes: &[String]);
}

/// Adds `routes` to the routes kept for `scope` in `kept`, dropping none.
/// `true` when `kept` changed. The rule of every [`AnchorStore`] of this
/// crate and of the SDK for [`AnchorStore::store_seen`].
pub fn keep_seen(
    kept: &mut std::collections::BTreeMap<String, Vec<String>>,
    scope: &str,
    routes: &[String],
) -> bool {
    let mut seen = V3Seen::new();
    if let Some(routes) = kept.get(scope) {
        seen.restore(routes);
    }
    seen.restore(routes);
    let merged = seen.persisted();
    if kept.get(scope) == Some(&merged) {
        return false;
    }
    kept.insert(scope.to_owned(), merged);
    true
}

/// Keeps in `kept` the chain of the subject of `reached` when `reached`
/// goes further than the chain kept for that subject (the first one kept
/// for it). `reached` is a chain a follower verified
/// (`FollowedAnchor::persisted`), or a copy a store merges back in, which
/// may be damaged. `true` when `kept` changed. The rule of every
/// [`AnchorStore`] of this crate and of the SDK.
///
/// What a chain claims. An entry claims the generation its statement
/// establishes, with the statement bytes its signatures cover. An entry
/// claims nothing when it is not hex (either case), when it does not
/// decode as a signed succession statement whose statement decodes too, or
/// when that statement's subject is not the UTF-8 bytes of the chain's
/// subject. A chain claims the run of
/// its entries from the first one, each claiming the generation after the
/// one before it. The run stops at the first entry that claims nothing or
/// breaks that sequence, and a chain with entries past its run is damaged.
/// A follower's own chain is never damaged; a copy read back from a file
/// may be.
///
/// When `reached` goes further. Its run is not empty, every generation
/// both runs claim carries the same statement bytes (signatures aside, so
/// the same statement under other signatures agrees), and one of these
/// holds:
///
/// - the kept run is empty;
/// - the run of `reached` ends at a higher generation than the kept run;
/// - both runs end at the same generation, and the run of `reached`
///   starts at a lower one, or the kept chain is damaged.
///
/// What is kept then: the run of `reached`, preceded by the entries of the
/// kept run below its first generation when they lead up to it with no
/// gap. A follower keeps only the statements above the generation its
/// build ships, so builds that ship different generations keep different
/// starts of one chain, and one store serves them all this way. A subject
/// with no chain kept takes `reached` as it is.
///
/// Anything else leaves the kept chain as it is: a chain behind the kept
/// generation, one at it that starts no lower while the kept chain is
/// undamaged, and a fork (another statement at a generation both runs
/// claim), however far it goes. A chain that shares no generation with the
/// kept run is taken when it goes higher, with nothing to compare: a build
/// that ships a generation above the kept one. So a store only ever moves
/// an anchor forward, also when a follower whose kept copy could not be
/// read is served a fork, and two followers of one subject sharing a
/// store never move it back.
///
/// A kept entry whose signatures are damaged while its statement decodes
/// intact, or whose statement was damaged into another one of the same
/// generation, still claims that generation: at every start a follower
/// holds the generation before it, and follows the served chain again,
/// until a chain ending above the kept one is stored.
pub fn keep_reached(
    kept: &mut Vec<AnchorSuccessionChain>,
    reached: &AnchorSuccessionChain,
) -> bool {
    let further = match kept.iter().find(|chain| chain.subject == reached.subject) {
        None => Some(reached.clone()),
        Some(chain) => further_chain(chain, reached).filter(|further| further != chain),
    };
    let Some(further) = further else {
        return false;
    };
    kept.retain(|chain| chain.subject != reached.subject);
    kept.push(further);
    true
}

/// The run of claims of a chain ([`keep_reached`]): each claim's
/// generation, signed statement bytes and entry, and whether entries lie
/// past the run.
struct Run<'a> {
    claims: Vec<(u64, Vec<u8>, &'a String)>,
    damaged: bool,
}

impl<'a> Run<'a> {
    /// Unverified: the store keeps what followers verified, and only
    /// compares it.
    fn of(chain: &'a AnchorSuccessionChain) -> Self {
        let claim = |entry: &String| {
            let signed = SignedSuccession::decode(&hex::decode(entry).ok()?).ok()?;
            let statement = SuccessionStatement::decode(signed.statement_bytes()).ok()?;
            (statement.subject == chain.subject.as_bytes())
                .then(|| (statement.generation, signed.statement_bytes().to_vec()))
        };
        let mut run = Self {
            claims: Vec::new(),
            damaged: false,
        };
        for entry in &chain.statements_hex {
            let next = run
                .claims
                .last()
                .map(|(generation, _, _)| generation.checked_add(1));
            match claim(entry) {
                Some((generation, statement))
                    if !run.damaged && next.is_none_or(|next| next == Some(generation)) =>
                {
                    run.claims.push((generation, statement, entry));
                }
                _ => run.damaged = true,
            }
        }
        run
    }

    fn lowest(&self) -> Option<u64> {
        self.claims.first().map(|(generation, _, _)| *generation)
    }

    fn highest(&self) -> Option<u64> {
        self.claims.last().map(|(generation, _, _)| *generation)
    }
}

/// The chain a store keeps in place of `kept` for `reached`, a chain of the
/// same subject, `None` when `reached` does not go further
/// ([`keep_reached`]).
fn further_chain(
    kept: &AnchorSuccessionChain,
    reached: &AnchorSuccessionChain,
) -> Option<AnchorSuccessionChain> {
    let (kept_run, reached_run) = (Run::of(kept), Run::of(reached));
    let (reached_lowest, reached_highest) = (reached_run.lowest()?, reached_run.highest()?);
    let further = match (kept_run.lowest(), kept_run.highest()) {
        (Some(kept_lowest), Some(kept_highest)) => {
            reached_highest > kept_highest
                || (reached_highest == kept_highest
                    && (reached_lowest < kept_lowest || kept_run.damaged))
        }
        _ => true,
    };
    let agrees = kept_run.claims.iter().all(|(generation, statement, _)| {
        reached_run
            .claims
            .iter()
            .filter(|(named, _, _)| named == generation)
            .all(|(_, other, _)| other == statement)
    });
    if !further || !agrees {
        return None;
    }
    let below: Vec<_> = kept_run
        .claims
        .iter()
        .take_while(|(generation, _, _)| *generation < reached_lowest)
        .collect();
    let leads_up = below
        .last()
        .is_some_and(|(generation, _, _)| generation.checked_add(1) == Some(reached_lowest));
    let below = if leads_up { below } else { Vec::new() };
    Some(AnchorSuccessionChain {
        subject: reached.subject.clone(),
        statements_hex: below
            .into_iter()
            .chain(&reached_run.claims)
            .map(|(_, _, entry)| (*entry).clone())
            .collect(),
    })
}

/// Process-memory [`AnchorStore`]: a restart starts from the shipped
/// generation and follows the served chain again.
#[derive(Debug, Default)]
pub struct InMemoryAnchorStore {
    chains: Mutex<Vec<AnchorSuccessionChain>>,
    seen: Mutex<std::collections::BTreeMap<String, Vec<String>>>,
}

impl AnchorStore for InMemoryAnchorStore {
    fn load(&self, subject: &str) -> Option<AnchorSuccessionChain> {
        self.chains
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|kept| kept.subject == subject)
            .cloned()
    }

    fn store(&self, reached: &AnchorSuccessionChain) {
        keep_reached(
            &mut self.chains.lock().unwrap_or_else(PoisonError::into_inner),
            reached,
        );
    }

    fn load_seen(&self, scope: &str) -> Vec<String> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(scope)
            .cloned()
            .unwrap_or_default()
    }

    fn store_seen(&self, scope: &str, routes: &[String]) {
        keep_seen(
            &mut self.seen.lock().unwrap_or_else(PoisonError::into_inner),
            scope,
            routes,
        );
    }
}

/// The server anchor, and the multi-hop root anchor when the client holds
/// one, as one client follows them. Clones share one state: an anchor one
/// reader followed is the anchor every other reader verifies under.
#[derive(Clone)]
pub struct FollowedAnchors(Arc<Inner>);

struct Inner {
    held: Mutex<Held>,
    store: Arc<dyn AnchorStore>,
    /// `false` for a trust handed as is ([`FollowedAnchors::held`]): its
    /// succession is never fetched.
    follows: bool,
    /// Set once the chains were asked for at start.
    started: AtomicBool,
    /// Held while the chains are asked for at start, so reads that start
    /// together ask once.
    start: tokio::sync::Mutex<()>,
    /// The `/v3` routes a document was verified from: a `404` there is a
    /// refusal (`warren_contract::v3_read::read_v3_sticky`).
    seen: Mutex<V3Seen>,
    /// What the marks are kept under in the store: the server anchor's
    /// subject, which names the environment, so prod and beta never share
    /// a set.
    seen_scope: String,
}

struct Held {
    server: FollowedAnchor,
    root: Option<FollowedAnchor>,
}

impl std::fmt::Debug for FollowedAnchors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let held = self.lock();
        f.debug_struct("FollowedAnchors")
            .field("server_generation", &held.server.generation())
            .field(
                "root_generation",
                &held.root.as_ref().map(FollowedAnchor::generation),
            )
            .field("follows", &self.0.follows)
            .finish_non_exhaustive()
    }
}

impl FollowedAnchors {
    /// The anchors a build ships for `environment`, each restored from what
    /// `store` kept. `None` when the environment's server anchor holds no
    /// current key signing documents: no `/v3` document can verify under
    /// it, and the client reads the legacy routes. The root anchor is held
    /// under the same condition; without it the multi-hop directory is read
    /// from its legacy route.
    #[must_use]
    pub fn shipped(environment: Environment, store: Arc<dyn AnchorStore>) -> Option<Self> {
        let follower = |anchor: Anchor| {
            let table = environment.anchor_table(anchor).ok()?;
            let followed = FollowedAnchor::shipped(&table).ok()?;
            followed
                .anchor()
                .keys()
                .iter()
                .any(|key| key.purpose == KeyPurpose::Objects)
                .then_some(followed)
        };
        let server = follower(Anchor::ServerKey)?;
        Some(Self::new(server, follower(Anchor::MultihopRoot), store))
    }

    /// `server` and `root` as given (an anchor whose rows were narrowed at
    /// run time, or a test anchor), each restored from what `store` kept.
    #[must_use]
    pub fn new(
        mut server: FollowedAnchor,
        mut root: Option<FollowedAnchor>,
        store: Arc<dyn AnchorStore>,
    ) -> Self {
        for followed in std::iter::once(&mut server).chain(root.as_mut()) {
            // A kept copy that fails its replay keeps the generations
            // verified before the refused statement, and the next fetch of
            // the chain brings the rest.
            if let Some(kept) = store.load(&followed.persisted().subject) {
                let _ = followed.restore(&kept);
            }
        }
        let seen_scope = server.persisted().subject;
        let mut seen = V3Seen::new();
        seen.restore(&store.load_seen(&seen_scope));
        Self(Arc::new(Inner {
            held: Mutex::new(Held { server, root }),
            store,
            follows: true,
            started: AtomicBool::new(false),
            start: tokio::sync::Mutex::new(()),
            seen: Mutex::new(seen),
            seen_scope,
        }))
    }

    /// `trust` held as it is handed, never followed: a caller that pins its
    /// own composite anchors rather than the ones a build ships. Its `/v3`
    /// marks live for the process ([`Self::held_with_store`] keeps them).
    #[must_use]
    pub fn held(trust: DirectoryTrustV3) -> Self {
        Self::held_with_store(trust, Arc::new(InMemoryAnchorStore::default()))
    }

    /// [`Self::held`], its `/v3` marks restored from `store` and kept there
    /// (no chain is ever stored: the trust is never followed).
    #[must_use]
    pub fn held_with_store(trust: DirectoryTrustV3, store: Arc<dyn AnchorStore>) -> Self {
        let unfollowed =
            |trust: EnvelopeTrust| FollowedAnchor::new(trust.anchor, trust.row.clone(), trust.row);
        let server = unfollowed(trust.server);
        let seen_scope = server.persisted().subject;
        let mut seen = V3Seen::new();
        seen.restore(&store.load_seen(&seen_scope));
        Self(Arc::new(Inner {
            held: Mutex::new(Held {
                server,
                root: Some(unfollowed(trust.root)),
            }),
            store,
            follows: false,
            started: AtomicBool::new(true),
            start: tokio::sync::Mutex::new(()),
            seen: Mutex::new(seen),
            seen_scope,
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.0.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the server-signed `/v3` documents (relay list, issuer
    /// directories, notices) verify under now.
    #[must_use]
    pub fn server_trust(&self) -> EnvelopeTrust {
        self.lock().server.trust()
    }

    /// What the operational certificate of the `/v3` multi-hop directory
    /// verifies under now, `None` without a root anchor.
    #[must_use]
    pub fn root_trust(&self) -> Option<EnvelopeTrust> {
        self.lock().root.as_ref().map(FollowedAnchor::trust)
    }

    /// What the `/v3` multi-hop directory verifies under now, `None`
    /// without a root anchor.
    #[must_use]
    pub fn directory_trust(&self) -> Option<DirectoryTrustV3> {
        let held = self.lock();
        Some(DirectoryTrustV3 {
            server: held.server.trust(),
            root: held.root.as_ref()?.trust(),
        })
    }

    /// The generation held for `anchor`, `None` for an anchor not held.
    #[must_use]
    pub fn generation(&self, anchor: Anchor) -> Option<u64> {
        let held = self.lock();
        match anchor {
            Anchor::ServerKey => Some(held.server.generation()),
            Anchor::MultihopRoot => held.root.as_ref().map(FollowedAnchor::generation),
            _ => None,
        }
    }

    /// The anchors held, the server first.
    #[must_use]
    pub fn anchors(&self) -> Vec<Anchor> {
        let held = self.lock();
        std::iter::once(Anchor::ServerKey)
            .chain(held.root.as_ref().map(|_| Anchor::MultihopRoot))
            .collect()
    }

    /// Whether the anchors are followed along their succession chains:
    /// `false` for [`Self::held`].
    #[must_use]
    pub fn follows(&self) -> bool {
        self.0.follows
    }

    /// Follow `anchor` along `chain`, the body of its succession route, and
    /// keep what it reached in the store when it advanced. An anchor not
    /// held, or held by [`Self::held`], moves nothing.
    pub fn apply_chain(&self, anchor: Anchor, chain: &AnchorSuccessionChain) -> Followed {
        let unchanged = Followed {
            advanced: false,
            refusal: None,
        };
        if !self.0.follows {
            return unchanged;
        }
        let (followed, reached) = {
            let mut held = self.lock();
            let follower = match anchor {
                Anchor::ServerKey => &mut held.server,
                Anchor::MultihopRoot => match held.root.as_mut() {
                    Some(root) => root,
                    None => return unchanged,
                },
                _ => return unchanged,
            };
            let followed = follower.apply_chain(chain);
            let reached = followed.advanced.then(|| follower.persisted());
            (followed, reached)
        };
        // With the anchors released: a store waiting on another process
        // holds up no reader here. Two readers advancing at once may hand
        // the store their chains in either order; a store only trades a
        // chain for one that goes further along it (`keep_reached`), so
        // the further stays.
        if let Some(reached) = reached {
            self.0.store.store(&reached);
        }
        followed
    }

    /// The `/v3` routes this client verified a document from, as they stand
    /// now: a `404` on one of them is
    /// [`crate::ClientError::DocumentWithdrawn`].
    #[must_use]
    pub fn v3_seen(&self) -> V3Seen {
        self.0
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Marks `route` seen for every reader, and hands the set to the store
    /// when the mark is new: two readers that both read the route unmarked
    /// store it once. The store is called with the marks released, so a
    /// store waiting on another process never holds up the readers here; a
    /// store only ever adds, so two writes racing lose nothing.
    pub(crate) fn mark_seen(&self, route: &str) {
        let routes = {
            let mut seen = self.0.seen.lock().unwrap_or_else(PoisonError::into_inner);
            if seen.is_seen(route) {
                return;
            }
            seen.restore(&[route]);
            seen.persisted()
        };
        self.0.store.store_seen(&self.0.seen_scope, &routes);
    }

    /// Whether `route` is marked among the marks held here, restored from
    /// the store when these anchors were built. Reads no store.
    pub(crate) fn holds_mark(&self, route: &str) -> bool {
        self.0
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_seen(route)
    }

    /// Whether `route` is marked, here or in the store: another process on
    /// the same store may have marked it since these anchors were built.
    /// What the store holds joins the marks here.
    pub(crate) fn is_marked(&self, route: &str) -> bool {
        let mut seen = self.0.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if !seen.is_seen(route) {
            seen.restore(&self.0.store.load_seen(&self.0.seen_scope));
        }
        seen.is_seen(route)
    }

    /// The generations held, the server's and the root's: a read compares
    /// them across its refusal to tell whether another reader advanced.
    pub(crate) fn generations(&self) -> (u64, Option<u64>) {
        let held = self.lock();
        (
            held.server.generation(),
            held.root.as_ref().map(FollowedAnchor::generation),
        )
    }

    /// Whether the chains were asked for since this client started.
    pub(crate) fn started(&self) -> bool {
        self.0.started.load(Ordering::Acquire)
    }

    pub(crate) fn mark_started(&self) {
        self.0.started.store(true, Ordering::Release);
    }

    /// Held by the read that asks for the chains at start.
    pub(crate) async fn starting(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.0.start.lock().await
    }
}
