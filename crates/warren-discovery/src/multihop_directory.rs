//! Multi-hop directory verification, delegated to the neutral
//! `warren-discovery-core` crate (the single cryptographic verifier, shared with
//! the backend). This module keeps the SDK-facing `VerifiedDirectory` wrapper
//! (the freshness metadata the caller enforces) over the neutral verifier's flat
//! exit view, so the SDK's public API is unchanged.

use warren_discovery_core::suite_types::{
    AnchorKey, KeyPurpose, NodeDescriptorV3, PublicKey, SigAlg,
};
use warren_discovery_core::warren_types::WarrenPubkey;
pub use warren_discovery_core::{
    CircuitPolicy, DirectoryError, DirectoryTrustV3, DirectoryV3Error, VerifiedEntry, VerifiedExit,
};

/// The identity key set a verified `/v3` directory names for one node: what
/// a dial to that node requires it to prove in band, with the node proof
/// `/v2`, when the set holds more than the key its TLS presents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeIdentityKeys {
    /// The key the node's TLS presents: the one a dial to the node pins, the
    /// dialed hop's `exit_ed25519_pubkey` in a [`VerifiedExit`].
    pub tls_key: WarrenPubkey,
    /// The identity keys the directory names for the node, each signing
    /// objects. A key of a suite this build does not know is left out: it
    /// could verify nothing.
    pub keys: Vec<AnchorKey>,
    /// The directory names a key beyond the TLS one, known to this build or
    /// not: the node then proves its identity in band, and a node whose
    /// composite key this build cannot read is refused rather than trusted
    /// on its TLS key alone.
    pub composite: bool,
}

impl NodeIdentityKeys {
    /// The identity `descriptor` names, or `None` for a node without the key
    /// its TLS presents (no dial can pin it).
    fn of(descriptor: &NodeDescriptorV3) -> Option<Self> {
        let tls_key = WarrenPubkey::from_bytes(descriptor.legacy_identity().ok()?);
        let tls_suite = SigAlg::FROZEN_FORMATS.id();
        let composite = descriptor.identity_keys.iter().any(|k| k.id != tls_suite);
        let keys = descriptor
            .identity_keys
            .iter()
            .filter_map(|typed| {
                let suite = SigAlg::try_from(typed.id).ok()?;
                let key = PublicKey::decode(suite, &typed.public_key).ok()?;
                Some(AnchorKey {
                    key,
                    purpose: KeyPurpose::Objects,
                })
            })
            .collect();
        Some(Self {
            tls_key,
            keys,
            composite,
        })
    }
}

/// Verified directory: trusted exits plus the freshness metadata the caller
/// enforces (`generation` anti-rollback, `expires_at`).
#[derive(Debug, Clone)]
pub struct VerifiedDirectory {
    /// The trusted exits (flat client dial view).
    pub exits: Vec<VerifiedExit>,
    /// The same trusted nodes projected as entry hops; pair one with an exit
    /// via [`VerifiedExit::via_entry`] under [`Self::policy`] for an
    /// entry-selected circuit.
    pub entries: Vec<VerifiedEntry>,
    /// The fleet-wide circuit diversity policy (country + AS + distinct node),
    /// gating every entry-selected circuit so an SDK client cannot build a
    /// topology the app's security rule forbids.
    pub policy: CircuitPolicy,
    /// Monotonic generation; the caller pins a rollback floor.
    pub generation: u64,
    /// Unix seconds the directory was signed.
    pub signed_at: u64,
    /// Unix seconds the directory expires; the caller refuses a stale one.
    pub expires_at: u64,
    /// Nodes dropped during verification (unvouched or anti-downgrade).
    pub dropped: usize,
    /// The identity key set of each node, as a `/v3` directory names it.
    /// Empty for a directory read under `/v2`, which names none: its nodes
    /// are dialed on their TLS key alone, as before.
    pub node_identities: Vec<NodeIdentityKeys>,
    /// The floors a `/v3` directory asks clients to dial at, under its server
    /// envelope; `None` for a `/v2` directory and a `/v3` one without them.
    pub client_floor: Option<warren_discovery_core::ClientFloorV3>,
}

impl VerifiedDirectory {
    /// True once `now_unix_secs` reaches `expires_at`.
    #[must_use]
    pub fn is_expired(&self, now_unix_secs: u64) -> bool {
        now_unix_secs >= self.expires_at
    }

    /// The identity the directory names for the node whose TLS presents
    /// `tls_key` (the dialed hop's `exit_ed25519_pubkey`), if any.
    #[must_use]
    pub fn node_identity(&self, tls_key: &WarrenPubkey) -> Option<&NodeIdentityKeys> {
        self.node_identities
            .iter()
            .find(|node| node.tls_key == *tls_key)
    }
}

/// Verifies the multi-hop directory and returns the trusted exits plus freshness.
///
/// Delegates the full cryptographic verification (server envelope, operational
/// cert, per-node relay + exit descriptors, geo attestation, and the
/// anti-downgrade DNS-attestation policy) to the neutral crate; the exit set is
/// the neutral verifier's flat projection.
///
/// # Errors
///
/// [`DirectoryError`] on any verification failure.
pub fn verify_multihop_directory(
    json: &str,
    expected_server_pubkeys: &[&str],
    expected_root_pubkeys: &[&str],
) -> Result<VerifiedDirectory, DirectoryError> {
    let v = warren_discovery_core::verify_multihop_directory_any(
        json,
        expected_server_pubkeys,
        expected_root_pubkeys,
    )?;
    Ok(project(&v))
}

/// Verifies the `/v3` multi-hop directory under the composite anchors of
/// `trust` (the server envelope, the root's certificate of the operational
/// key set, the operational signature over the node list, then each node's
/// `/v2` descriptors) and returns the same view as
/// [`verify_multihop_directory`].
///
/// # Errors
///
/// [`DirectoryV3Error`] on any verification failure.
pub fn verify_multihop_directory_v3(
    json: &str,
    trust: &DirectoryTrustV3,
) -> Result<VerifiedDirectory, DirectoryV3Error> {
    let verified = warren_discovery_core::verify_multihop_directory_v3(json, trust)?;
    let mut directory = project(&verified.directory);
    directory.node_identities = verified
        .descriptors
        .iter()
        .filter_map(NodeIdentityKeys::of)
        .collect();
    Ok(directory)
}

fn project(v: &warren_discovery_core::VerifiedMultiHopDirectory) -> VerifiedDirectory {
    VerifiedDirectory {
        exits: v.exits(),
        entries: v.entries(),
        policy: CircuitPolicy::for_directory(v),
        generation: v.generation,
        signed_at: v.signed_at,
        expires_at: v.expires_at,
        dropped: v.dropped,
        node_identities: Vec::new(),
        client_floor: v.client_floor.clone(),
    }
}

/// Directory-minting fixtures, re-exported from the neutral crate for other
/// crates' tests (the SDK facade). Gated behind `test-helpers`.
#[cfg(feature = "test-helpers")]
pub mod test_helpers {
    pub use warren_discovery_core::test_helpers::{
        DirectoryV3Signers, mint_directory_json, mint_directory_v3_json,
    };
}
