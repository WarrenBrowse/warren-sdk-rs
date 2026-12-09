//! Route admission by anchor, as the session token directory announces it
//! (warren-core doc 107, sections 8.1 and 10.2).
//!
//! The directory's `route_admission` block tells a client which key to seal
//! its route anchor to, how many routes one anchor admits, and which exits
//! admit routes that way. [`RouteAdmission`] is that block once validated:
//! a version this build implements, a KEM key signed by a server key the
//! client pins (doc 107 section 6.5), a usable X25519 point under a
//! non-reserved key id, a non-zero route limit. The engine takes the key as
//! is (`RouteAnchorConfig { kem }`); nothing here carries the anchor secret,
//! which the engine draws and keeps.
//!
//! The document travels over TLS only, and whoever could serve a key of its
//! own would open every anchor and locator sealed to it, linking the device's
//! main session to its routes across exits. So the key is used only under the
//! signature of the API server key, the one the client already pins for the
//! signed relay list and the multi-hop directory; an unsigned or badly signed
//! block reads as no route admission. Every route the block cannot admit
//! falls back to a token route, so validation never fails the directory,
//! whose tokens every main session needs.

use std::collections::BTreeSet;

#[cfg(feature = "pq-hpke")]
use warren_contract::dto::ROUTE_ADMISSION_VERSION_V2;
use warren_contract::dto::{ROUTE_ADMISSION_VERSION, RouteAdmissionInfo, TokenIssuerDirectory};
use warren_contract::envelope::EnvelopeTrust;
use warren_contract::route_kem::{self, RouteKemSignatureError};
use warren_contract::route_kem_v2;
use warrenguard_multihop::{RouteKem, RouteKemPublicKey, RouteSealError};

/// Why a directory's route admission block cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RouteAdmissionError {
    /// The block has a version this build does not implement.
    #[error("route admission block version {version} is not supported")]
    UnsupportedVersion {
        /// The version the block announces.
        version: u32,
    },
    /// No pinned server key vouches for the route KEM key (unsigned, badly
    /// signed, expired, or no key pinned).
    #[error("route admission key is not vouched for by a pinned server key")]
    Unauthenticated(#[source] RouteKemSignatureError),
    /// The route KEM key uses the reserved key id, or is not a usable
    /// X25519 point.
    #[error("route admission key is unusable")]
    UnusableKey(#[source] RouteSealError),
    /// The block admits no route per anchor.
    #[error("route admission block admits no route")]
    NoRoutes,
    /// The stack signs under its composite server anchor ([`CompositeServer`])
    /// and the block carries no `route-kem-key/v2` envelope that anchor
    /// vouches for: missing, refused, naming another key, or expired.
    #[error("route admission key is not vouched for by the composite server anchor")]
    Unenveloped,
}

/// The composite server anchor of the stack, once the client has learned that
/// the stack signs under it: a `/v3` document verified under that anchor.
///
/// The transition rule is the one of the `/v3` directory. A client whose
/// stack serves no `/v3` copy (a `404`, or a copy that does not verify) reads
/// the frozen routes, and takes a route KEM key under the frozen Ed25519
/// signature alone. Once it has read a `/v3` copy under the anchor, it holds
/// the route KEM key to the envelope of the same anchor as well, and refuses
/// a block without it. Whoever can make `/v3` fail can still hold a client to
/// the frozen rule, as for the directory; the refusal of the frozen rule comes
/// with the removal of the `/v2` routes. A refused block costs only route
/// admission: every route falls back to a token route.
///
/// The value is shared: clones observe the same anchor.
#[derive(Clone, Debug, Default)]
pub struct CompositeServer(std::sync::Arc<std::sync::RwLock<Option<Learned>>>);

/// The composite server anchor once learned.
#[derive(Clone, Debug)]
enum Learned {
    /// As it was handed ([`CompositeServer::learned`]).
    Fixed(EnvelopeTrust),
    /// The server anchor of [`crate::FollowedAnchors`], at whatever
    /// generation they reached ([`CompositeServer::learned_followed`]).
    Followed(crate::FollowedAnchors),
}

impl CompositeServer {
    /// The process-wide value, for a client whose directory reader and token
    /// manager are built apart (one stack per process).
    #[must_use]
    pub fn process() -> Self {
        static PROCESS: std::sync::OnceLock<CompositeServer> = std::sync::OnceLock::new();
        PROCESS.get_or_init(Self::default).clone()
    }

    /// Records that a `/v3` document verified under `server`, the stack's
    /// composite server anchor.
    pub fn learned(&self, server: EnvelopeTrust) {
        self.learn(Learned::Fixed(server));
    }

    /// Records that a `/v3` document verified under the server anchor
    /// `anchors` follow. [`Self::required`] then answers that anchor at the
    /// generation they hold at each call, so a route KEM key envelope
    /// signed after a rotation verifies under the generation followed.
    pub fn learned_followed(&self, anchors: crate::FollowedAnchors) {
        self.learn(Learned::Followed(anchors));
    }

    fn learn(&self, learned: Learned) {
        *self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(learned);
    }

    /// The anchor a route KEM key envelope must verify under, `None` while
    /// the stack has not shown that it signs under one.
    #[must_use]
    pub fn required(&self) -> Option<EnvelopeTrust> {
        let learned = self
            .0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        match learned? {
            Learned::Fixed(server) => Some(server),
            Learned::Followed(anchors) => Some(anchors.server_trust()),
        }
    }
}

/// A validated route admission block: the key route anchors and locators
/// are sealed to, the most routes one anchor holds, and the exits that admit
/// routes by anchor.
#[derive(Clone)]
pub struct RouteAdmission {
    kem: RouteKemPublicKey,
    /// The route admission `v2` key, taken only from an entry of
    /// `kem_keys` the composite server anchor vouches for.
    #[cfg(feature = "pq-hpke")]
    kem_v2: Option<warrenguard_multihop::RouteKemPublicKeyV2>,
    max_routes_per_anchor: u32,
    exits: BTreeSet<[u8; 16]>,
    info: RouteAdmissionInfo,
}

impl RouteAdmission {
    /// The directory's block, validated. `Ok(None)` when the directory
    /// carries none (the server has route admission off, or predates it).
    ///
    /// # Errors
    ///
    /// See [`Self::from_info`].
    pub fn from_directory(
        directory: &TokenIssuerDirectory,
        pinned_server_keys: &[&str],
        now_unix_secs: u64,
    ) -> Result<Option<Self>, RouteAdmissionError> {
        Self::from_directory_under(directory, pinned_server_keys, None, now_unix_secs)
    }

    /// [`Self::from_directory`], the block also held to `composite` when the
    /// stack signs under it ([`Self::from_info_under`]).
    ///
    /// # Errors
    ///
    /// See [`Self::from_info_under`].
    pub fn from_directory_under(
        directory: &TokenIssuerDirectory,
        pinned_server_keys: &[&str],
        composite: Option<&EnvelopeTrust>,
        now_unix_secs: u64,
    ) -> Result<Option<Self>, RouteAdmissionError> {
        directory
            .route_admission
            .as_ref()
            .map(|info| Self::from_info_under(info, pinned_server_keys, composite, now_unix_secs))
            .transpose()
    }

    /// [`Self::from_info`], and with `composite` (the stack's composite
    /// server anchor, [`CompositeServer::required`]) the block's
    /// `route-kem-key/v2` envelope must verify under it too.
    ///
    /// # Errors
    ///
    /// See [`Self::from_info`]; [`RouteAdmissionError::Unenveloped`] for a
    /// block whose envelope is missing or refused under `composite`.
    pub fn from_info_under(
        info: &RouteAdmissionInfo,
        pinned_server_keys: &[&str],
        composite: Option<&EnvelopeTrust>,
        now_unix_secs: u64,
    ) -> Result<Self, RouteAdmissionError> {
        #[cfg_attr(not(feature = "pq-hpke"), allow(unused_mut))]
        let mut admission = Self::from_info(info, pinned_server_keys, now_unix_secs)?;
        if let Some(trust) = composite {
            route_kem_v2::verify(info, trust, now_unix_secs)
                .map_err(|_| RouteAdmissionError::Unenveloped)?;
            #[cfg(feature = "pq-hpke")]
            {
                admission.kem_v2 = post_quantum_key(info, trust, now_unix_secs);
            }
        }
        Ok(admission)
    }

    /// Validates one block, its KEM key signed by one of
    /// `pinned_server_keys` (64-char hex Ed25519 keys) and still valid at
    /// `now_unix_secs`.
    ///
    /// # Errors
    ///
    /// [`RouteAdmissionError::UnsupportedVersion`] for a version other than
    /// [`ROUTE_ADMISSION_VERSION`], [`RouteAdmissionError::Unauthenticated`]
    /// for a key no pinned server key vouches for,
    /// [`RouteAdmissionError::UnusableKey`] for a key that cannot seal,
    /// [`RouteAdmissionError::NoRoutes`] for a zero route limit.
    pub fn from_info(
        info: &RouteAdmissionInfo,
        pinned_server_keys: &[&str],
        now_unix_secs: u64,
    ) -> Result<Self, RouteAdmissionError> {
        if info.version != ROUTE_ADMISSION_VERSION {
            return Err(RouteAdmissionError::UnsupportedVersion {
                version: info.version,
            });
        }
        route_kem::verify(info, pinned_server_keys, now_unix_secs)
            .map_err(RouteAdmissionError::Unauthenticated)?;
        if info.max_routes_per_anchor == 0 {
            return Err(RouteAdmissionError::NoRoutes);
        }
        // `PubkeyHex` already holds 64 lowercase hex characters.
        let bytes: [u8; 32] = hex::decode(info.kem_pubkey_hex.as_str())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(RouteAdmissionError::UnusableKey(
                RouteSealError::InvalidPublicKey,
            ))?;
        let kem = RouteKemPublicKey::new(info.kem_key_id, bytes)
            .map_err(RouteAdmissionError::UnusableKey)?;
        Ok(Self {
            kem,
            #[cfg(feature = "pq-hpke")]
            kem_v2: None,
            max_routes_per_anchor: info.max_routes_per_anchor,
            exits: info
                .exit_ids_hex
                .iter()
                .map(|exit| *exit.as_bytes())
                .collect(),
            info: info.clone(),
        })
    }

    /// Unix seconds from which the server's signature no longer vouches for
    /// the key (exclusive): past it, the key must not be sealed to.
    #[must_use]
    pub fn valid_until(&self) -> u64 {
        // `from_info` only builds a value whose signature verified.
        self.info
            .kem_signature
            .as_ref()
            .map_or(0, |signature| signature.valid_until)
    }

    /// The signed block this was validated from, for a client that keeps it
    /// across a restart: a kept copy is trusted again only through
    /// [`Self::from_info`], its signature and validity checked anew.
    #[must_use]
    pub fn info(&self) -> &RouteAdmissionInfo {
        &self.info
    }

    /// The frozen `v1` key of the block.
    #[must_use]
    pub fn kem(&self) -> &RouteKemPublicKey {
        &self.kem
    }

    /// The key the engine seals the anchor and each route locator to
    /// (`RouteAnchorConfig { kem }`): the post-quantum `v2` key when the
    /// block serves one under the composite server anchor and this build
    /// seals `v2`, the `v1` key otherwise.
    #[must_use]
    pub fn route_kem(&self) -> RouteKem {
        #[cfg(feature = "pq-hpke")]
        if let Some(v2) = &self.kem_v2 {
            return v2.clone().into();
        }
        self.kem.clone().into()
    }

    /// The most route sessions one anchor admits at once.
    #[must_use]
    pub fn max_routes_per_anchor(&self) -> u32 {
        self.max_routes_per_anchor
    }

    /// Whether the exit with this multihop id admits routes by anchor.
    #[must_use]
    pub fn offers_routes(&self, exit_id: &[u8; 16]) -> bool {
        self.exits.contains(exit_id)
    }
}

/// The `v2` key of `info.kem_keys` that `trust` vouches for at
/// `now_unix_secs` and that parses as an X-Wing key, if any. A refused entry
/// costs only the upgrade: the block's `v1` key stays in use.
#[cfg(feature = "pq-hpke")]
fn post_quantum_key(
    info: &RouteAdmissionInfo,
    trust: &EnvelopeTrust,
    now_unix_secs: u64,
) -> Option<warrenguard_multihop::RouteKemPublicKeyV2> {
    info.kem_keys
        .iter()
        .filter(|key| key.version == ROUTE_ADMISSION_VERSION_V2)
        .filter(|key| route_kem_v2::verify_key(key, trust, now_unix_secs).is_ok())
        .find_map(|key| {
            let bytes = hex::decode(&key.kem_pubkey_hex).ok()?;
            warrenguard_multihop::RouteKemPublicKeyV2::new(key.kem_key_id, &bytes).ok()
        })
}

// Exit ids name the fleet's exits: render counts only.
impl std::fmt::Debug for RouteAdmission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteAdmission")
            .field("kem", &self.route_kem().version())
            .field("max_routes_per_anchor", &self.max_routes_per_anchor)
            .field("exits", &self.exits.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use warren_contract::dto::{ExitId, PubkeyHex};
    use warrenguard_multihop::RouteKemSecretKey;

    use super::*;

    const SERVER_SEED: [u8; 32] = [0x71; 32];
    const NOW: u64 = 1_800_000_000;

    fn published_key() -> RouteKemPublicKey {
        RouteKemSecretKey::derive(&SERVER_SEED, 1)
            .expect("key id 1")
            .public_key()
            .clone()
    }

    fn server_pin() -> String {
        hex::encode(
            SigningKey::from_bytes(&SERVER_SEED)
                .verifying_key()
                .as_bytes(),
        )
    }

    /// `info` as the server signs it, after any change a test makes.
    fn signed(mut info: RouteAdmissionInfo) -> RouteAdmissionInfo {
        info.kem_signature = Some(warren_contract::route_kem::sign(
            &info,
            &SigningKey::from_bytes(&SERVER_SEED),
            NOW + 86_400,
        ));
        info
    }

    fn unsigned() -> RouteAdmissionInfo {
        RouteAdmissionInfo {
            version: ROUTE_ADMISSION_VERSION,
            kem_key_id: 1,
            kem_pubkey_hex: PubkeyHex::try_from(hex::encode(published_key().to_bytes()).as_str())
                .expect("64 hex"),
            max_routes_per_anchor: 32,
            exit_ids_hex: vec![ExitId::from_bytes([3; 16]), ExitId::from_bytes([4; 16])],
            kem_signature: None,
            kem_key_envelope: None,
            kem_keys: Vec::new(),
        }
    }

    fn info() -> RouteAdmissionInfo {
        signed(unsigned())
    }

    fn check(info: &RouteAdmissionInfo) -> Result<RouteAdmission, RouteAdmissionError> {
        RouteAdmission::from_info(info, &[server_pin().as_str()], NOW)
    }

    #[test]
    fn a_valid_block_carries_the_published_key_limit_and_exits() {
        let admission = check(&info()).expect("valid");

        assert_eq!(admission.kem().to_bytes(), published_key().to_bytes());
        assert_eq!(admission.kem().key_id(), 1);
        assert_eq!(admission.max_routes_per_anchor(), 32);
        assert!(admission.offers_routes(&[3; 16]));
        assert!(admission.offers_routes(&[4; 16]));
        assert!(!admission.offers_routes(&[5; 16]));
    }

    #[test]
    fn a_valid_block_keeps_the_signed_block_it_was_read_from() {
        let signed = info();

        let admission = check(&signed).expect("valid");

        assert_eq!(admission.info(), &signed);
        assert!(
            check(admission.info()).is_ok(),
            "the kept block verifies again, so a copy of it can be trusted only as far as its signature"
        );
    }

    #[test]
    fn a_validated_block_is_valid_until_its_signature_ends() {
        let admission = check(&info()).expect("valid");

        assert_eq!(admission.valid_until(), NOW + 86_400);
    }

    #[test]
    fn an_unsigned_key_is_never_used() {
        assert_eq!(
            check(&unsigned()).err(),
            Some(RouteAdmissionError::Unauthenticated(
                RouteKemSignatureError::Unsigned
            ))
        );
    }

    #[test]
    fn a_key_substituted_under_the_servers_signature_is_refused() {
        let mut forged = info();
        let other = RouteKemSecretKey::derive(&[0x72; 32], 1).expect("key id 1");
        forged.kem_pubkey_hex =
            PubkeyHex::try_from(hex::encode(other.public_key().to_bytes()).as_str())
                .expect("64 hex");

        assert_eq!(
            check(&forged).err(),
            Some(RouteAdmissionError::Unauthenticated(
                RouteKemSignatureError::BadSignature
            ))
        );
    }

    #[test]
    fn a_key_signed_by_an_unpinned_server_is_refused() {
        let other_pin = hex::encode(
            SigningKey::from_bytes(&[0x09; 32])
                .verifying_key()
                .as_bytes(),
        );

        assert_eq!(
            RouteAdmission::from_info(&info(), &[other_pin.as_str()], NOW).err(),
            Some(RouteAdmissionError::Unauthenticated(
                RouteKemSignatureError::BadSignature
            ))
        );
    }

    #[test]
    fn an_expired_signature_is_refused() {
        assert_eq!(
            RouteAdmission::from_info(&info(), &[server_pin().as_str()], NOW + 86_400).err(),
            Some(RouteAdmissionError::Unauthenticated(
                RouteKemSignatureError::Expired
            ))
        );
    }

    #[test]
    fn a_later_block_version_is_not_used() {
        let mut later = unsigned();
        later.version = ROUTE_ADMISSION_VERSION + 1;

        assert_eq!(
            check(&signed(later)).err(),
            Some(RouteAdmissionError::UnsupportedVersion {
                version: ROUTE_ADMISSION_VERSION + 1
            })
        );
    }

    #[test]
    fn a_small_order_point_is_refused() {
        let mut weak = unsigned();
        weak.kem_pubkey_hex = PubkeyHex::try_from("00".repeat(32).as_str()).expect("64 hex");

        assert_eq!(
            check(&signed(weak)).err(),
            Some(RouteAdmissionError::UnusableKey(
                RouteSealError::InvalidPublicKey
            ))
        );
    }

    #[test]
    fn the_reserved_key_id_is_refused() {
        let mut reserved = unsigned();
        reserved.kem_key_id = 0;

        assert_eq!(
            check(&signed(reserved)).err(),
            Some(RouteAdmissionError::UnusableKey(
                RouteSealError::ReservedKeyId
            ))
        );
    }

    #[test]
    fn a_block_admitting_no_route_is_not_used() {
        let mut none = info();
        none.max_routes_per_anchor = 0;

        assert_eq!(check(&none).err(), Some(RouteAdmissionError::NoRoutes));
    }

    #[test]
    fn debug_names_no_exit() {
        let rendered = format!("{:?}", check(&info()).unwrap());

        assert!(
            !rendered.contains("[3, 3") && !rendered.contains("0303"),
            "{rendered}"
        );
        assert!(rendered.contains("exits: 2"), "{rendered}");
    }

    /// The stack's composite server key, as the API derives it.
    fn composite_server_key(seed: u8) -> warrenguard_suite::signature::SigningKey {
        warrenguard_suite::signature::SigningKey::derive(
            &warrenguard_suite::signature::HolderSeed::from_bytes([seed; 32]),
            warrenguard_suite::signature::KeyClass::new("server").expect("a class"),
            warrenguard_suite::SigAlg::ANCHOR,
            warrenguard_suite::signature::KeyPurpose::Objects,
        )
        .expect("a composite key")
    }

    fn composite_trust(key: &warrenguard_suite::signature::SigningKey) -> EnvelopeTrust {
        use warrenguard_suite::signature::{AnchorKey, TrustAnchor};
        use warrenguard_suite::{PolicyRow, SigAlg, SigPolicy};
        EnvelopeTrust {
            anchor: TrustAnchor::new(
                b"warren/test/server".to_vec(),
                1,
                vec![AnchorKey {
                    key: key.public_key().clone(),
                    purpose: key.purpose(),
                }],
            ),
            row: PolicyRow::new(
                SigPolicy::Hybrid,
                vec![SigAlg::ANCHOR],
                vec![SigAlg::ANCHOR],
                Vec::new(),
            )
            .expect("a hybrid row"),
        }
    }

    /// [`info`] with the envelope of `key` beside its Ed25519 signature.
    fn enveloped(key: &warrenguard_suite::signature::SigningKey) -> RouteAdmissionInfo {
        let mut info = info();
        info.kem_key_envelope =
            Some(route_kem_v2::sign(&info, &[(key, [9; 32])], NOW + 86_400).expect("signs"));
        info
    }

    fn check_under(
        info: &RouteAdmissionInfo,
        composite: &CompositeServer,
    ) -> Result<RouteAdmission, RouteAdmissionError> {
        RouteAdmission::from_info_under(
            info,
            &[server_pin().as_str()],
            composite.required().as_ref(),
            NOW,
        )
    }

    #[test]
    fn a_block_without_envelope_is_taken_until_the_stack_shows_its_composite_anchor() {
        let key = composite_server_key(0x31);
        let composite = CompositeServer::default();

        check_under(&info(), &composite).expect("the frozen rule while /v3 is not served");

        composite.clone().learned(composite_trust(&key));

        assert_eq!(
            check_under(&info(), &composite).err(),
            Some(RouteAdmissionError::Unenveloped),
            "a stack that signs under its composite anchor vouches for its key under it too"
        );
        check_under(&enveloped(&key), &composite).expect("the envelope of the anchor");
    }

    #[test]
    fn an_envelope_by_another_composite_key_is_refused() {
        let composite = CompositeServer::default();
        composite.learned(composite_trust(&composite_server_key(0x31)));

        assert_eq!(
            check_under(&enveloped(&composite_server_key(0x41)), &composite).err(),
            Some(RouteAdmissionError::Unenveloped)
        );
    }

    #[test]
    fn an_envelope_vouching_for_another_key_is_refused_beside_a_valid_frozen_signature() {
        let key = composite_server_key(0x31);
        let composite = CompositeServer::default();
        composite.learned(composite_trust(&key));
        let mut elsewhere = unsigned();
        elsewhere.kem_pubkey_hex = PubkeyHex::try_from("5a".repeat(32).as_str()).expect("64 hex");
        let mut info = info();
        info.kem_key_envelope =
            Some(route_kem_v2::sign(&elsewhere, &[(&key, [9; 32])], NOW + 86_400).expect("signs"));

        check(&info).expect("the frozen signature alone still holds");
        assert_eq!(
            check_under(&info, &composite).err(),
            Some(RouteAdmissionError::Unenveloped)
        );
    }

    /// [`enveloped`] serving the `v2` key derived from the server seed,
    /// its entry signed by `entry_signer`.
    #[cfg(feature = "pq-hpke")]
    fn with_v2_key(
        key: &warrenguard_suite::signature::SigningKey,
        entry_signer: &warrenguard_suite::signature::SigningKey,
    ) -> RouteAdmissionInfo {
        let v2 = warrenguard_multihop::RouteKemSecretKeyV2::derive(&SERVER_SEED, 1).expect("v2");
        let mut entry = warren_contract::dto::RouteKemKey {
            version: ROUTE_ADMISSION_VERSION_V2,
            kem_key_id: 1,
            kem_pubkey_hex: hex::encode(v2.public_key().to_bytes()),
            kem_key_envelope: None,
        };
        entry.kem_key_envelope = Some(
            route_kem_v2::sign_key(&entry, &[(entry_signer, [9; 32])], NOW + 86_400)
                .expect("signs"),
        );
        let mut info = enveloped(key);
        info.kem_keys.push(entry);
        info
    }

    #[cfg(feature = "pq-hpke")]
    #[test]
    fn the_v2_key_is_sealed_to_only_under_the_composite_anchor_that_vouches_for_it() {
        let key = composite_server_key(0x31);
        let composite = CompositeServer::default();
        let served = with_v2_key(&key, &key);

        assert_eq!(
            check_under(&served, &composite)
                .expect("frozen rule")
                .route_kem()
                .version(),
            1,
            "before the stack shows its composite anchor, the v1 key"
        );
        composite.learned(composite_trust(&key));
        let admission = check_under(&served, &composite).expect("valid");
        assert_eq!(admission.route_kem().version(), 2);
        assert_eq!(
            admission.route_kem(),
            warrenguard_multihop::RouteKemSecretKeyV2::derive(&SERVER_SEED, 1)
                .expect("v2")
                .public_key()
                .clone()
                .into()
        );

        let stranger = with_v2_key(&key, &composite_server_key(0x41));
        assert_eq!(
            check_under(&stranger, &composite)
                .expect("the v1 key stays usable")
                .route_kem()
                .version(),
            1,
            "an entry another key signed is ignored"
        );
        let mut swapped = with_v2_key(&key, &key);
        swapped.kem_keys[0].kem_pubkey_hex = hex::encode(
            warrenguard_multihop::RouteKemSecretKeyV2::derive(&[0x72; 32], 1)
                .expect("v2")
                .public_key()
                .to_bytes(),
        );
        assert_eq!(
            check_under(&swapped, &composite)
                .expect("v1")
                .route_kem()
                .version(),
            1,
            "a key substituted under a valid envelope is ignored"
        );
    }
}
