//! The account's post-quantum keys (plan section 4.3, frozen by
//! `vectors/key_derivation_v1.json`).
//!
//! The wallet seed that derives the `wb…` address key also derives, under
//! labels of its own, the account's login key (the wallet composite of
//! the contract's [`KeyHolder::Account`]) and its account anchor (the
//! hash-based key that signs the successions of the account's key set).
//! A registration names both; a login, a device revocation and every other
//! object of the account are signed by the login key alone.

use warren_contract::account_keys::{HolderKeys, KeyHolder};
use warrenguard_suite::signature::{HolderSeed, KeyError, PublicKey};

/// The login key of an account and the public half of its anchor, both
/// derived from the wallet seed. The login key's material is zeroized on
/// drop; the anchor's secret half is never kept.
pub struct AccountKeys {
    login: HolderKeys,
    anchor: PublicKey,
}

impl AccountKeys {
    /// Derive the account keys of the wallet seed.
    ///
    /// # Errors
    ///
    /// As [`HolderKeys::derive`], which the account's fixed labels never
    /// meet.
    pub fn derive(wallet_seed: &HolderSeed) -> Result<Self, KeyError> {
        let login = HolderKeys::derive(KeyHolder::Account, wallet_seed)?;
        // The anchor signs only successions, which this client does not
        // sign: its secret half is dropped, and zeroized, here.
        let anchor = HolderKeys::derive_account_anchor(wallet_seed)?
            .public_key()
            .clone();
        Ok(Self { login, anchor })
    }

    /// The login key, as the contract signs with it.
    #[must_use]
    pub const fn holder_keys(&self) -> &HolderKeys {
        &self.login
    }

    /// The public half of the login key.
    #[must_use]
    pub fn login_public_key(&self) -> &PublicKey {
        self.login.login().public_key()
    }

    /// The public half of the account anchor.
    #[must_use]
    pub const fn anchor_public_key(&self) -> &PublicKey {
        &self.anchor
    }
}

impl core::fmt::Debug for AccountKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AccountKeys").finish_non_exhaustive()
    }
}
