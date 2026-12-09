//! Product/deployment anchors, resolved for the release channel this build
//! targets.
//!
//! Everything that is identical across channels (canonical override env
//! names, the product `User-Agent`) comes straight from the neutral contract
//! crate. The API base and the trust anchors differ per channel, so they are
//! resolved here from the compile-time `WARREN_PRODUCT_ENV` selector (`prod` |
//! `beta`, unset meaning prod): consumers read `warren_sdk::product::API_URL`
//! for their channel's host and
//! [`TrustAnchors::resolve`](crate::product::TrustAnchors::resolve) for its
//! keys, never the contract's single-key constants, which name beta's keys.
//!
//! The runtime override chain (`WARREN_API_URL`, an explicit
//! `WarrenClient::builder().api_base(..)`) still applies on top: this module
//! only supplies the compiled default those chains fall back to.

pub use warren_contract::product::*;

/// Release channel a build targets. Each channel is a fully separate Warren
/// deployment, so a beta client must never reach the prod host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// Production deployment, the default for any build with the selector
    /// unset.
    Prod,
    /// Beta deployment, a fully separate stack reached only by an explicit
    /// `WARREN_PRODUCT_ENV=beta` build.
    Beta,
}

impl Channel {
    /// Stable lowercase name, matching the `WARREN_PRODUCT_ENV` spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Channel::Prod => "prod",
            Channel::Beta => "beta",
        }
    }

    /// Base URL of the channel's warren-api deployment (the `/v1` control
    /// plane).
    #[must_use]
    pub const fn api_url(self) -> &'static str {
        match self {
            Channel::Prod => warren_contract::product::API_URL,
            Channel::Beta => "https://api.beta.warrenbrowse.com",
        }
    }

    /// The deployment whose trust anchors a build for this channel pins, in the
    /// contract's per-environment table.
    #[must_use]
    pub const fn environment(self) -> Environment {
        match self {
            Channel::Prod => Environment::Prod,
            Channel::Beta => Environment::Beta,
        }
    }
}

/// The keys a client hands to [`crate::WarrenClientBuilder::trust_anchors`]:
/// every server signing key and every multi-hop root its environment accepts.
/// A set holds two keys during a rotation, and a signature by any of them
/// verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchors {
    /// Server signing keys (64-char hex) for the exit list and the directory
    /// envelope.
    pub server_pubkeys_hex: Vec<String>,
    /// Offline multi-hop directory roots (64-char hex).
    pub multihop_root_pubkeys_hex: Vec<String>,
    /// The environment whose composite anchors verify the `/v3` directory,
    /// `None` when an override replaces a pinned key: that stack signs with
    /// no anchor of this build, so its directory is read from `/v2` alone.
    pub composite_environment: Option<Environment>,
}

impl TrustAnchors {
    /// The `/v3` directory trust of [`Self::composite_environment`], `None`
    /// while that environment's table holds no composite key.
    #[must_use]
    pub fn directory_trust_v3(&self) -> Option<warren_discovery::DirectoryTrustV3> {
        warren_discovery::DirectoryTrustV3::shipped(self.composite_environment?).ok()
    }

    /// Resolves the anchors of `channel` from the contract's table. A
    /// non-blank override (the development escape of
    /// [`SERVER_PUBKEY_HEX_ENV`] and [`MULTIHOP_ROOT_PUBKEY_ENV`]) replaces
    /// the set of its own anchor and nothing else.
    ///
    /// # Errors
    ///
    /// [`UnprovisionedAnchor`] when the table has no key for an anchor that no
    /// override supplies. The caller then trusts nothing: an empty pin list
    /// would make the client accept any self-consistent signature, and
    /// another environment's key is never a substitute.
    pub fn resolve(
        channel: Channel,
        server_override: Option<&str>,
        root_override: Option<&str>,
    ) -> Result<Self, UnprovisionedAnchor> {
        let environment = channel.environment();
        let overridden = |over: Option<&str>| over.is_some_and(|key| !key.trim().is_empty());
        Ok(Self {
            server_pubkeys_hex: pins(server_override, environment.server_pubkeys_hex())?,
            multihop_root_pubkeys_hex: pins(
                root_override,
                environment.multihop_root_pubkeys_hex(),
            )?,
            composite_environment: (!overridden(server_override) && !overridden(root_override))
                .then_some(environment),
        })
    }
}

fn pins(
    over: Option<&str>,
    table: Result<&'static [&'static str], UnprovisionedAnchor>,
) -> Result<Vec<String>, UnprovisionedAnchor> {
    match over.map(str::trim).filter(|v| !v.is_empty()) {
        Some(key) => Ok(vec![key.to_owned()]),
        None => Ok(table?.iter().map(|k| (*k).to_owned()).collect()),
    }
}

const fn parse(name: &str) -> Channel {
    // Byte match because `str` comparison is not const; build.rs already
    // rejected every value outside this set.
    match name.as_bytes() {
        b"beta" => Channel::Beta,
        _ => Channel::Prod,
    }
}

/// The channel this build targets.
pub const CHANNEL: Channel = parse(env!("WARREN_PRODUCT_ENV_RESOLVED"));

/// Stable lowercase name of [`CHANNEL`].
pub const CHANNEL_NAME: &str = CHANNEL.name();

/// Compiled default warren-api base URL for [`CHANNEL`]. Shadows the
/// contract crate's prod-only constant re-exported above.
pub const API_URL: &str = CHANNEL.api_url();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_v3_directory_trust_follows_the_composite_anchors_of_the_channel() {
        let resolve = |server: Option<&str>, root: Option<&str>| {
            TrustAnchors::resolve(Channel::Beta, server, root)
                .expect("beta is provisioned")
                .directory_trust_v3()
        };
        assert!(resolve(None, None).is_some());
        assert!(resolve(Some("  "), None).is_some());
        let other = "ab".repeat(32);
        assert!(
            resolve(Some(&other), None).is_none(),
            "an overridden stack signs with no anchor of this build"
        );
        assert!(resolve(None, Some(&other)).is_none());
    }

    #[test]
    fn per_channel_api_bases() {
        assert_eq!(Channel::Prod.name(), "prod");
        assert_eq!(Channel::Beta.name(), "beta");
        assert_eq!(Channel::Prod.api_url(), "https://api.warrenbrowse.com");
        assert_eq!(Channel::Beta.api_url(), "https://api.beta.warrenbrowse.com");
    }

    #[test]
    fn beta_never_resolves_to_the_prod_host() {
        // api.beta and api.warrenbrowse.com resolve to the same box today, so a
        // wrong binding stays invisible until production splits off.
        assert_ne!(Channel::Beta.api_url(), Channel::Prod.api_url());
    }

    #[test]
    fn compiled_consts_match_the_selected_channel() {
        assert_eq!(CHANNEL_NAME, CHANNEL.name());
        assert_eq!(API_URL, CHANNEL.api_url());
    }

    #[test]
    fn unset_selector_is_prod() {
        assert_eq!(parse(""), Channel::Prod);
        assert_eq!(parse("prod"), Channel::Prod);
        assert_eq!(parse("beta"), Channel::Beta);
    }

    const BETA_KEY: &str = "4c2c9253c426ae4db4cc88703f9ac802a020420c7fea6479c87af530ada72c3e";
    const BETA_ROOT: &str = "33cd9279ad06d1ee884235e763b876fa70598094944bdcfb82375bd9aaa67b08";

    #[test]
    fn each_channel_reads_the_anchors_of_its_own_environment() {
        assert_eq!(Channel::Prod.environment(), Environment::Prod);
        assert_eq!(Channel::Beta.environment(), Environment::Beta);
        assert_eq!(
            Channel::Prod.environment().api_url(),
            Channel::Prod.api_url()
        );
        assert_eq!(
            Channel::Beta.environment().api_url(),
            Channel::Beta.api_url()
        );
    }

    #[test]
    fn a_beta_build_pins_the_beta_sets_of_the_table() {
        let anchors =
            TrustAnchors::resolve(Channel::Beta, None, None).expect("beta is provisioned");

        assert_eq!(anchors.server_pubkeys_hex, vec![BETA_KEY.to_owned()]);
        assert_eq!(
            anchors.multihop_root_pubkeys_hex,
            vec![BETA_ROOT.to_owned()]
        );
    }

    #[test]
    fn a_prod_build_trusts_no_server_key_until_the_table_holds_one() {
        let refusal = TrustAnchors::resolve(Channel::Prod, None, None)
            .expect_err("prod has no server key in the table");

        assert_eq!(refusal.environment, Environment::Prod);
        assert_eq!(refusal.anchor, Anchor::ServerKey);
    }

    #[test]
    fn a_server_key_override_does_not_stand_in_for_a_missing_root() {
        let refusal = TrustAnchors::resolve(Channel::Prod, Some(BETA_KEY), None)
            .expect_err("prod has no multi-hop root in the table");

        assert_eq!(refusal.anchor, Anchor::MultihopRoot);
    }

    #[test]
    fn an_override_replaces_the_set_of_its_anchor_only() {
        let other = "ab".repeat(32);

        let anchors = TrustAnchors::resolve(Channel::Beta, Some(&other), None).expect("resolved");

        assert_eq!(anchors.server_pubkeys_hex, vec![other.clone()]);
        assert_eq!(
            anchors.multihop_root_pubkeys_hex,
            vec![BETA_ROOT.to_owned()]
        );
        let anchors =
            TrustAnchors::resolve(Channel::Prod, Some(&other), Some(&other)).expect("resolved");
        assert_eq!(anchors.multihop_root_pubkeys_hex, vec![other]);
    }

    #[test]
    fn a_blank_override_is_no_override() {
        let anchors = TrustAnchors::resolve(Channel::Beta, Some(" "), Some("")).expect("resolved");

        assert_eq!(anchors.server_pubkeys_hex, vec![BETA_KEY.to_owned()]);
        assert_eq!(
            anchors.multihop_root_pubkeys_hex,
            vec![BETA_ROOT.to_owned()]
        );
        assert!(TrustAnchors::resolve(Channel::Prod, Some(""), None).is_err());
    }
}
