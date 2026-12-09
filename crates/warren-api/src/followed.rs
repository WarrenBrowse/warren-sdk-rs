//! The anchors a client verifies the `/v3` signed documents under, followed
//! along their succession chains and shared by every reader of one API
//! client ([`crate::WarrenApiClient::with_followed_anchors`]).
//!
//! The rules are the contract's (`warren_contract::v3_read`): a follower
//! starts from the anchor the build ships, replays what it kept, and never
//! moves to a lower generation. This module only holds the followers of one
//! client together, so the relay list, the issuer directories and the
//! multi-hop directory all verify under the generation reached once, and
//! hands what they reached to an [`AnchorStore`].

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use warren_contract::envelope::EnvelopeTrust;
use warren_contract::product::{Anchor, AnchorSuccessionChain, Environment};
use warren_contract::v3_read::{Followed, FollowedAnchor};
use warren_discovery_core::DirectoryTrustV3;
use warrenguard_suite::signature::KeyPurpose;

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
    /// Keeps `reached` for its subject, replacing what was kept before
    /// unless that already extends `reached` ([`keep_reached`]). A store
    /// that cannot write keeps the process going: the anchor then starts
    /// from its shipped generation at the next start and follows the served
    /// chain again. Called under the lock every reader of the anchors
    /// takes, so it stays short; it runs only when an anchor advanced.
    fn store(&self, reached: &AnchorSuccessionChain);
}

/// Puts `reached` in `kept` in place of the chain kept for its subject,
/// unless the kept chain extends it: a chain is only ever traded for a
/// longer one, so two followers of one subject sharing a store never move
/// it back. `true` when `kept` changed. The rule of every [`AnchorStore`]
/// of this crate and of the SDK.
pub fn keep_reached(
    kept: &mut Vec<AnchorSuccessionChain>,
    reached: &AnchorSuccessionChain,
) -> bool {
    if kept.iter().any(|chain| {
        chain.subject == reached.subject
            && chain.statements_hex.starts_with(&reached.statements_hex)
    }) {
        return false;
    }
    kept.retain(|chain| chain.subject != reached.subject);
    kept.push(reached.clone());
    true
}

/// Process-memory [`AnchorStore`]: a restart starts from the shipped
/// generation and follows the served chain again.
#[derive(Debug, Default)]
pub struct InMemoryAnchorStore(Mutex<Vec<AnchorSuccessionChain>>);

impl AnchorStore for InMemoryAnchorStore {
    fn load(&self, subject: &str) -> Option<AnchorSuccessionChain> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|kept| kept.subject == subject)
            .cloned()
    }

    fn store(&self, reached: &AnchorSuccessionChain) {
        keep_reached(
            &mut self.0.lock().unwrap_or_else(PoisonError::into_inner),
            reached,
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
        Self(Arc::new(Inner {
            held: Mutex::new(Held { server, root }),
            store,
            follows: true,
            started: AtomicBool::new(false),
            start: tokio::sync::Mutex::new(()),
        }))
    }

    /// `trust` held as it is handed, never followed: a caller that pins its
    /// own composite anchors rather than the ones a build ships.
    #[must_use]
    pub fn held(trust: DirectoryTrustV3) -> Self {
        let unfollowed =
            |trust: EnvelopeTrust| FollowedAnchor::new(trust.anchor, trust.row.clone(), trust.row);
        Self(Arc::new(Inner {
            held: Mutex::new(Held {
                server: unfollowed(trust.server),
                root: Some(unfollowed(trust.root)),
            }),
            store: Arc::new(InMemoryAnchorStore::default()),
            follows: false,
            started: AtomicBool::new(true),
            start: tokio::sync::Mutex::new(()),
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
        if followed.advanced {
            // Under the lock: two readers advancing in turn hand the store
            // their chains in the order they reached them.
            self.0.store.store(&follower.persisted());
        }
        followed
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
