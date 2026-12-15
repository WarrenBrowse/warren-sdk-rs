//! The seal keys a dial takes, read at that dial.
//!
//! An exit draws its seal keys at random, certifies each set with its node
//! key for a bounded window and erases it at the deadline; the signed `/v3`
//! relay list carries the statements. A supervised datapath redials the exit
//! it was handed for as long as it runs, so each dial seals to the keys the
//! statements the client verified last certify at that moment: the keys the
//! exit carried when the datapath started are erased once their window ends.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use warren_discovery::VerifiedExit;

/// The seal rotation statements of the relay list a client verified last,
/// and the exits of the multihop directory it verified last. Shared by every
/// clone, so a supervisor dialing on its own copy reads what the client
/// verified since it started.
#[derive(Clone, Default)]
pub(crate) struct SealKeyBook(Arc<RwLock<Held>>);

#[derive(Default)]
struct Held {
    statements: Arc<[Vec<u8>]>,
    /// Each exit as its directory names it: the node key a statement is
    /// verified against, and the keys it is sealed to without a statement.
    directory: Arc<HashMap<[u8; 16], VerifiedExit>>,
}

impl SealKeyBook {
    /// Hold the statements of a newly verified relay list in place of the
    /// previous list's: a list that drops an exit's statement returns it to
    /// its directory keys.
    pub(crate) fn hold_statements(&self, statements: &[Vec<u8>]) {
        self.write().statements = statements.into();
    }

    /// Hold the exits of a newly verified directory, then seal each to the
    /// keys a held statement certifies for it at `now_unix_secs`. Call it
    /// before any `via_entry`, which replaces the node key a statement is
    /// verified against.
    pub(crate) fn hold_directory(&self, exits: &mut [VerifiedExit], now_unix_secs: u64) {
        let directory = exits
            .iter()
            .map(|exit| (exit.exit_id, exit.clone()))
            .collect();
        let statements = {
            let mut held = self.write();
            held.directory = Arc::new(directory);
            Arc::clone(&held.statements)
        };
        warren_discovery::apply_seal_rotations(exits, &statements, now_unix_secs);
    }

    /// `exit` sealed to the keys a held statement certifies for its exit at
    /// `now_unix_secs`, under the node key the held directory names, else to
    /// the keys that directory names. An exit the held directory does not
    /// name keeps the keys it carries.
    pub(crate) fn sealed(&self, exit: &VerifiedExit, now_unix_secs: u64) -> VerifiedExit {
        let (statements, directory) = {
            let held = self.read();
            (Arc::clone(&held.statements), Arc::clone(&held.directory))
        };
        let mut sealed = exit.clone();
        let Some(named) = directory.get(&exit.exit_id) else {
            return sealed;
        };
        let mut view = [named.clone()];
        warren_discovery::apply_seal_rotations(&mut view, &statements, now_unix_secs);
        let [view] = view;
        sealed.exit_x25519_multihop_pubkey = view.exit_x25519_multihop_pubkey;
        sealed.exit_mlkem768_pubkey = view.exit_mlkem768_pubkey;
        sealed
    }

    fn read(&self) -> RwLockReadGuard<'_, Held> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Held> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use warrenguard_multihop::KemSuite;
    use warrenguard_multihop::directory_chain_v3::TypedKey;
    use warrenguard_multihop::seal_rotation::{SealRotationStatement, SignedSealRotation};

    use super::*;

    const NOW: u64 = 1_800_000_000;
    const EXIT: [u8; 16] = [0x3e; 16];
    const DIRECTORY_KEY: [u8; 32] = [0x0d; 32];
    const ROTATED: [u8; 32] = [0x71; 32];

    fn node_key() -> SigningKey {
        SigningKey::from_bytes(&[0x19; 32])
    }

    fn exit(exit_id: [u8; 16]) -> VerifiedExit {
        VerifiedExit {
            exit_id,
            exit_ed25519_pubkey: node_key().verifying_key().to_bytes(),
            exit_x25519_multihop_pubkey: DIRECTORY_KEY,
            endpoint: "198.51.100.7:443".parse().unwrap(),
            endpoint_v6: None,
            country: "RO".to_owned(),
            asn: 0,
            city: String::new(),
            weight: 1,
            dns_disabled: false,
            cover_domain: None,
            tcp_fallback: false,
            edge_cert_sha256: None,
            exit_mlkem768_pubkey: None,
        }
    }

    fn certifying(rotated: [u8; 32]) -> Vec<u8> {
        SignedSealRotation::sign(
            SealRotationStatement {
                node_id: EXIT,
                seal_keys: vec![TypedKey {
                    id: KemSuite::FROZEN_CLASSICAL.id(),
                    public_key: rotated.to_vec(),
                }],
                not_before: NOW - 60,
                not_after: NOW + 3_600,
            },
            &node_key(),
        )
        .to_bytes()
    }

    #[test]
    fn a_circuit_through_an_entry_seals_to_the_key_its_exit_certified() {
        let book = SealKeyBook::default();
        book.hold_statements(&[certifying(ROTATED)]);
        book.hold_directory(&mut [exit(EXIT)], NOW);
        // The dialed descriptor of an entry-composed circuit names the
        // entry's key, which the exit's statement does not verify against.
        let mut dialed = exit(EXIT);
        dialed.exit_ed25519_pubkey = SigningKey::from_bytes(&[0x55; 32])
            .verifying_key()
            .to_bytes();

        let sealed = book.sealed(&dialed, NOW);

        assert_eq!(sealed.exit_x25519_multihop_pubkey, ROTATED);
        assert_eq!(
            sealed.exit_ed25519_pubkey, dialed.exit_ed25519_pubkey,
            "the dial still authenticates the hop it reaches"
        );
    }

    #[test]
    fn an_exit_the_held_directory_does_not_name_keeps_the_keys_it_carries() {
        let book = SealKeyBook::default();
        book.hold_statements(&[certifying(ROTATED)]);
        book.hold_directory(&mut [exit([0x01; 16])], NOW);
        let mut handed = exit(EXIT);
        handed.exit_x25519_multihop_pubkey = [0x44; 32];

        let sealed = book.sealed(&handed, NOW);

        assert_eq!(sealed.exit_x25519_multihop_pubkey, [0x44; 32]);
    }
}
