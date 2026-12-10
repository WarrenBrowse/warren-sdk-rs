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

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use warren_contract::envelope::{EnvelopeTrust, MAX_ENVELOPE_LEN};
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
    /// Joins `reached`, the chain a follower verified, to what was kept
    /// for its subject: every generation either one claims, the entries of
    /// `reached` at the generations both claim, and nothing for a fork of
    /// the kept chain ([`keep_reached`]). A store that cannot write keeps
    /// the process going: the anchor then starts from its shipped
    /// generation at the next start and follows the served chain again.
    /// Called only when an anchor advanced, with the anchors released, so
    /// two calls of one subject may come in either order: the join keeps
    /// both. Called on the thread of the read that advanced the anchor: a
    /// store that waits (for another process, for the disk) holds that
    /// thread, and on a current-thread runtime every task with it.
    fn store(&self, reached: &AnchorSuccessionChain);

    /// [`Self::store`], with `verifies` to tell a kept entry that conflicts
    /// with `reached` and verifies (a fork, refused) from one that was
    /// damaged (which yields to `reached`): [`keep_verified`].
    /// [`FollowedAnchors`] calls this one, answering with the follower that
    /// verified `reached`. The default ignores `verifies` and calls
    /// [`Self::store`]: a store whose `store` follows [`keep_reached`] then
    /// refuses both as a fork.
    fn store_verified(
        &self,
        reached: &AnchorSuccessionChain,
        verifies: &dyn Fn(&AnchorSuccessionChain) -> bool,
    ) {
        let _ = verifies;
        self.store(reached);
    }

    /// The `/v3` routes this client verified a document from, kept for the
    /// API whose server anchor is named `scope`: one [`V3Seen`] per
    /// environment. A `404` on one of them is a refusal, never a read of the
    /// legacy route. A store whose marks cannot be read (damaged, of another
    /// shape, empty, unreadable) gives [`V3Seen::all`], every document route
    /// marked, and rewrites them in that form: read as no mark, they would
    /// give the legacy reads back. Its persisted form, and why it is the one
    /// a reader of the route lists alone refuses, is [`V3Seen`]'s. No
    /// default: a store that keeps nothing gives a restarted client its
    /// legacy reads back, so every store says how long its marks live.
    fn load_seen(&self, scope: &str) -> V3Seen;

    /// Keeps `seen`, the marks of `scope`, which only ever grow: a store
    /// joins them to what it kept and drops none, unknown paths included
    /// ([`keep_seen`]), also against another process writing the same set.
    /// Public, no secret.
    fn store_seen(&self, scope: &str, seen: &V3Seen);
}

/// Joins `seen` to the marks kept for `scope` in `kept`, dropping none
/// ([`V3Seen::join`]). `true` when `kept` changed. The rule of every
/// [`AnchorStore`] of this crate and of the SDK for
/// [`AnchorStore::store_seen`].
pub fn keep_seen(
    kept: &mut std::collections::BTreeMap<String, V3Seen>,
    scope: &str,
    seen: &V3Seen,
) -> bool {
    match kept.get_mut(scope) {
        Some(held) => held.join(seen),
        None if *seen == V3Seen::new() => false,
        None => {
            kept.insert(scope.to_owned(), seen.clone());
            true
        }
    }
}

/// Joins `reached`, a chain a follower verified
/// (`FollowedAnchor::persisted`), to the chain `kept` holds for its
/// subject. `true` when `kept` changed. The rule of every [`AnchorStore`]
/// of this crate and of the SDK. A store handed a way to verify a kept
/// entry joins with [`keep_verified`]; one that merges back a copy it read
/// and could not verify joins it with [`keep_read_back`].
///
/// What a chain claims. An entry claims the generation its statement
/// establishes, with the statement bytes its signatures cover. An entry
/// claims nothing when it is not hex (either case), when it does not
/// decode as a signed succession statement whose statement decodes too, or
/// when that statement's subject is not the UTF-8 bytes of the chain's
/// subject. A chain claims its entries from the first one, each at a
/// generation above the one before it, next to it or past a gap. The
/// claims stop at the first entry that claims nothing or does not rise,
/// and at the first entry that takes the hex read past
/// `MAX_ENVELOPE_LEN`, the most a succession route serves: the entries
/// from there on are damage, dropped by the next join of that subject that
/// is not refused, which then returns `true` even when it adds no claim.
/// Claims are looked up by generation, so a forged chain costs one pass
/// over that much hex at most.
///
/// The join. When both chains carry the same statement bytes at every
/// generation they both claim, the kept chain becomes every generation
/// either one claims, in rising order, so a store drops no generation it
/// held. At a generation both claim, the entry of `reached` takes the
/// place of the kept one: the same statement, under signatures a follower
/// verified. A kept entry whose signatures were damaged stops each restart
/// one generation below it only until a follower verifies that generation
/// again. A chain that starts lower, or one past a gap, adds its
/// generations to the kept ones: a follower keeps only the statements
/// above the generation its build ships, so builds that ship different
/// generations keep different parts of one chain, and one store serves
/// them all. A follower replays a kept chain up to its first gap, and
/// follows the served chain from there. Chains that share no generation
/// are joined with nothing to compare. A subject with no chain kept takes
/// `reached` as it is.
///
/// Another statement at a generation both claim. The kept entry there
/// either verifies or was damaged: its signatures cover its statement, so
/// a statement damaged into another one verifies under no key. A kept
/// entry verifies when the follower that verified `reached` replays it
/// after the entries of `reached` below its generation. That follower
/// judges it only when the kept chain holds the generation before it with
/// the statement `reached` holds there, or when it is the first generation
/// of `reached` (the one after the generation the follower's build ships).
/// Otherwise the kept entry may come from a build whose history the
/// follower does not hold, or be damage past a gap: the follower cannot
/// tell the two apart, and the entry counts as verified. [`keep_verified`] asks its
/// caller, once per join at most, at the first such generation;
/// `keep_reached` has no follower to ask, and counts every kept entry as
/// verified.
///
/// - A kept entry that was damaged yields: from its generation on, the
///   entry of `reached` takes the place of the kept one at every
///   generation both claim, and the kept entries above `reached` stay. A
///   restart stops one generation below it only until a follower that can
///   judge it verifies that generation again. A statement damaged into a
///   later generation, past a gap, waits for a build that ships the
///   generation before it.
/// - A kept entry that verifies, or that the follower cannot judge, makes
///   a fork, refused by choice: the kept chain stays as it is, however far
///   `reached` goes. Two statements of one generation that both verify
///   need the key of the generation before it to sign both, so a judged
///   kept entry that verifies means a retired key was compromised, and a
///   store cannot tell which side the API follows: it keeps the chain it
///   held first. An entry the follower cannot judge is kept for the same
///   reason, whether another build verified it or it is damage. A follower
///   served the other side holds it for its process, and replays the kept
///   chain at its next start. The way out of a fork is a build that ships
///   a generation above it, whose followers keep only statements past the
///   fork, or the removal of the store's file while no process holds a
///   copy of it, after which the next chain a follower verifies is kept.
pub fn keep_reached(
    kept: &mut Vec<AnchorSuccessionChain>,
    reached: &AnchorSuccessionChain,
) -> bool {
    join_kept(kept, reached, Tie::Joined, None)
}

/// [`keep_reached`], with `verifies` telling a kept entry that verifies
/// from one that was damaged: `verifies(candidate)` is whether the
/// follower that verified `reached` replays every entry of `candidate`,
/// which holds the entries of `reached` below the first generation where
/// the kept chain carries another statement, then the kept entry there.
/// `true` when `kept` changed.
pub fn keep_verified(
    kept: &mut Vec<AnchorSuccessionChain>,
    reached: &AnchorSuccessionChain,
    verifies: &dyn Fn(&AnchorSuccessionChain) -> bool,
) -> bool {
    join_kept(kept, reached, Tie::Joined, Some(verifies))
}

/// Joins `copy`, a chain a store read back and could not verify (its file
/// as another process left it, the chains it holds in memory), to the
/// chain `kept` holds for its subject, under the rule of [`keep_reached`]
/// but one: at a generation both claim with the same statement, the kept
/// entry stays, so a copy never replaces signatures a follower verified.
/// Another statement there is refused, as a fork. `true` when `kept`
/// changed.
pub fn keep_read_back(kept: &mut Vec<AnchorSuccessionChain>, copy: &AnchorSuccessionChain) -> bool {
    join_kept(kept, copy, Tie::Kept, None)
}

/// The entry a generation both chains claim with one statement keeps
/// ([`keep_reached`], [`keep_read_back`]).
#[derive(Clone, Copy)]
enum Tie {
    Kept,
    Joined,
}

/// Whether a follower replays every entry of a chain ([`keep_verified`]).
type Verifies<'a> = &'a dyn Fn(&AnchorSuccessionChain) -> bool;

fn join_kept(
    kept: &mut Vec<AnchorSuccessionChain>,
    joined: &AnchorSuccessionChain,
    tie: Tie,
    verifies: Option<Verifies<'_>>,
) -> bool {
    let changed = match kept.iter().find(|chain| chain.subject == joined.subject) {
        None => Some(joined.clone()),
        Some(chain) => join(chain, joined, tie, verifies).filter(|changed| changed != chain),
    };
    let Some(changed) = changed else {
        return false;
    };
    kept.retain(|chain| chain.subject != joined.subject);
    kept.push(changed);
    true
}

/// What one entry of a chain claims ([`keep_reached`]): the signed
/// statement bytes of its generation, and the entry.
#[derive(Clone)]
struct Claim<'a> {
    statement: Vec<u8>,
    entry: &'a String,
}

/// The claims of `chain` by generation ([`keep_reached`]). Unverified: the
/// store keeps what followers verified, and only compares it.
fn claims_of(chain: &AnchorSuccessionChain) -> BTreeMap<u64, Claim<'_>> {
    let claim = |entry: &String| {
        let signed = SignedSuccession::decode(&hex::decode(entry).ok()?).ok()?;
        let statement = SuccessionStatement::decode(signed.statement_bytes()).ok()?;
        (statement.subject == chain.subject.as_bytes())
            .then(|| (statement.generation, signed.statement_bytes().to_vec()))
    };
    let mut claims = BTreeMap::new();
    let mut read = 0_usize;
    for entry in &chain.statements_hex {
        read = read.saturating_add(entry.len());
        if read > MAX_ENVELOPE_LEN {
            break;
        }
        let Some((generation, statement)) = claim(entry) else {
            break;
        };
        if claims
            .last_key_value()
            .is_some_and(|(before, _)| *before >= generation)
        {
            break;
        }
        claims.insert(generation, Claim { statement, entry });
    }
    claims
}

/// The chain a store keeps in place of `kept` once `joined`, a chain of
/// the same subject, is joined to it; `None` for a fork
/// ([`keep_reached`]).
fn join(
    kept: &AnchorSuccessionChain,
    joined: &AnchorSuccessionChain,
    tie: Tie,
    verifies: Option<Verifies<'_>>,
) -> Option<AnchorSuccessionChain> {
    let kept_claims = claims_of(kept);
    let mut claims = kept_claims.clone();
    let joined_claims = claims_of(joined);
    let joined_lowest = joined_claims.first_key_value().map(|(lowest, _)| *lowest);
    // Set at the first kept entry found damaged: from there on, the joined
    // chain is the record.
    let mut damaged = false;
    for (generation, claim) in &joined_claims {
        match claims.entry(*generation) {
            Entry::Vacant(slot) => {
                slot.insert(claim.clone());
            }
            Entry::Occupied(mut slot) => {
                let other = slot.get().statement != claim.statement;
                if other && !damaged {
                    // The follower judges the kept entry from its own
                    // history: the kept chain must hold the generation
                    // before it as the joined chain does, or that
                    // generation must be the one the follower's build
                    // ships. Otherwise the kept entry came from a build
                    // whose history the follower does not hold, and counts
                    // as verified.
                    let before = generation.checked_sub(1);
                    let judged = joined_lowest == Some(*generation)
                        || before.is_some_and(|before| {
                            kept_claims.get(&before).is_some_and(|kept| {
                                joined_claims
                                    .get(&before)
                                    .is_some_and(|joined| joined.statement == kept.statement)
                            })
                        });
                    if !judged {
                        return None;
                    }
                    let candidate = AnchorSuccessionChain {
                        subject: joined.subject.clone(),
                        statements_hex: joined_claims
                            .range(..*generation)
                            .map(|(_, below)| below.entry.clone())
                            .chain(std::iter::once(slot.get().entry.clone()))
                            .collect(),
                    };
                    if verifies.is_none_or(|verifies| verifies(&candidate)) {
                        return None;
                    }
                    damaged = true;
                }
                if other || matches!(tie, Tie::Joined) {
                    slot.insert(claim.clone());
                }
            }
        }
    }
    Some(AnchorSuccessionChain {
        subject: kept.subject.clone(),
        statements_hex: claims
            .into_values()
            .map(|claim| claim.entry.clone())
            .collect(),
    })
}

/// Process-memory [`AnchorStore`]: a restart starts from the shipped
/// generation and follows the served chain again.
#[derive(Debug, Default)]
pub struct InMemoryAnchorStore {
    chains: Mutex<Vec<AnchorSuccessionChain>>,
    seen: Mutex<std::collections::BTreeMap<String, V3Seen>>,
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

    fn store_verified(
        &self,
        reached: &AnchorSuccessionChain,
        verifies: &dyn Fn(&AnchorSuccessionChain) -> bool,
    ) {
        keep_verified(
            &mut self.chains.lock().unwrap_or_else(PoisonError::into_inner),
            reached,
            verifies,
        );
    }

    fn load_seen(&self, scope: &str) -> V3Seen {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(scope)
            .cloned()
            .unwrap_or_default()
    }

    fn store_seen(&self, scope: &str, seen: &V3Seen) {
        keep_seen(
            &mut self.seen.lock().unwrap_or_else(PoisonError::into_inner),
            scope,
            seen,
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
    /// The anchors as the build ships them, before anything kept was
    /// replayed: what tells the store a kept entry that verifies from one
    /// that was damaged ([`AnchorStore::store_verified`]).
    shipped: Held,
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
        let shipped = Held {
            server: server.clone(),
            root: root.clone(),
        };
        for followed in std::iter::once(&mut server).chain(root.as_mut()) {
            // A kept copy that fails its replay keeps the generations
            // verified before the refused statement, and the next fetch of
            // the chain brings the rest.
            if let Some(kept) = store.load(&followed.persisted().subject) {
                let _ = followed.restore(&kept);
            }
        }
        let seen_scope = server.persisted().subject;
        let seen = store.load_seen(&seen_scope);
        Self(Arc::new(Inner {
            held: Mutex::new(Held { server, root }),
            shipped,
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
        let held = Held {
            server: unfollowed(trust.server),
            root: Some(unfollowed(trust.root)),
        };
        let seen_scope = held.server.persisted().subject;
        let seen = store.load_seen(&seen_scope);
        Self(Arc::new(Inner {
            shipped: Held {
                server: held.server.clone(),
                root: held.root.clone(),
            },
            held: Mutex::new(held),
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
        // the store their chains in either order; a store joins them and
        // drops no generation it holds (`keep_reached`), so the further
        // stays. A kept entry that conflicts with the chain reached is
        // replayed from the shipped anchor, after the chain reached below
        // it: one that verifies is a fork, one that does not was damaged.
        let shipped = match anchor {
            Anchor::ServerKey => Some(&self.0.shipped.server),
            Anchor::MultihopRoot => self.0.shipped.root.as_ref(),
            _ => None,
        };
        if let (Some(reached), Some(shipped)) = (reached, shipped) {
            let verifies = |candidate: &AnchorSuccessionChain| {
                let mut probe = shipped.clone();
                let _ = probe.restore(candidate);
                probe.persisted().statements_hex.len() == candidate.statements_hex.len()
            };
            self.0.store.store_verified(&reached, &verifies);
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
        let marked = {
            let mut seen = self.0.seen.lock().unwrap_or_else(PoisonError::into_inner);
            if seen.is_seen(route) {
                return;
            }
            seen.restore(&[route]);
            seen.clone()
        };
        self.0.store.store_seen(&self.0.seen_scope, &marked);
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
    /// What the store holds joins the marks here. The store is asked with
    /// the marks released, as [`Self::mark_seen`] hands it a set: a store
    /// waiting on another process, or healing its file, holds up no reader.
    pub(crate) fn is_marked(&self, route: &str) -> bool {
        if self.holds_mark(route) {
            return true;
        }
        let stored = self.0.store.load_seen(&self.0.seen_scope);
        let mut seen = self.0.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.join(&stored);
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
