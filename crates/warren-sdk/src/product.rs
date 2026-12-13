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
/// every server signing key and every multi-hop root its environment accepts
/// ([`Self::resolve`]), or the keys a client pinned itself
/// ([`Self::from_pins`]). A set holds two keys during a rotation, and a
/// signature by any of them verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchors {
    /// Server signing keys (64-char hex) for the exit list and the directory
    /// envelope.
    pub server_pubkeys_hex: Vec<String>,
    /// Offline multi-hop directory roots (64-char hex).
    pub multihop_root_pubkeys_hex: Vec<String>,
    /// The environment whose composite anchors verify the `/v3` directory.
    /// `None` when an override replaces a pinned key ([`Self::resolve`]):
    /// that stack signs with no anchor of this build, so its directory is
    /// read from `/v2` alone. `None` too when the pins of
    /// [`Self::from_pins`] name no environment, or more than one.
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

    /// The anchors of a client that pins its keys itself (a binding, a
    /// daemon, a native host): `server_pubkeys_hex` and
    /// `multihop_root_pubkeys_hex` pinned as given, and the composite
    /// anchors of the one environment those pins name.
    ///
    /// The environment is the one whose table holds every server key
    /// pinned, and every multi-hop root pinned when one is. Keys compare
    /// trimmed and case-insensitive; a blank key counts as not pinned. No
    /// server key pinned, no environment matching, or more than one, gives
    /// no environment: the client then reads every document from its
    /// legacy route. An environment whose table holds no key for an anchor
    /// matches no pin of that anchor.
    #[must_use]
    pub fn from_pins<S: AsRef<str>, R: AsRef<str>>(
        server_pubkeys_hex: &[S],
        multihop_root_pubkeys_hex: &[R],
    ) -> Self {
        let tables = Environment::ALL.map(|environment| {
            (
                environment,
                environment.server_pubkeys_hex().ok(),
                environment.multihop_root_pubkeys_hex().ok(),
            )
        });
        Self {
            server_pubkeys_hex: owned(server_pubkeys_hex),
            multihop_root_pubkeys_hex: owned(multihop_root_pubkeys_hex),
            composite_environment: environment_among(
                &tables,
                server_pubkeys_hex,
                multihop_root_pubkeys_hex,
            ),
        }
    }
}

fn owned<K: AsRef<str>>(keys: &[K]) -> Vec<String> {
    keys.iter().map(|key| key.as_ref().to_owned()).collect()
}

/// A table row: an environment, its server keys and its multi-hop roots,
/// `None` for an anchor the table holds no key for.
type PinTable<'a> = (Environment, Option<&'a [&'a str]>, Option<&'a [&'a str]>);

/// The one environment of `tables` the pins name
/// ([`TrustAnchors::from_pins`]).
fn environment_among<S: AsRef<str>, R: AsRef<str>>(
    tables: &[PinTable<'_>],
    server_pubkeys_hex: &[S],
    multihop_root_pubkeys_hex: &[R],
) -> Option<Environment> {
    fn pinned<K: AsRef<str>>(keys: &[K]) -> Vec<&str> {
        keys.iter()
            .map(|key| key.as_ref().trim())
            .filter(|key| !key.is_empty())
            .collect()
    }
    fn holds(table: Option<&[&str]>, pins: &[&str]) -> bool {
        table.is_some_and(|table| {
            pins.iter()
                .all(|pin| table.iter().any(|key| key.eq_ignore_ascii_case(pin)))
        })
    }
    let (servers, roots) = (
        pinned(server_pubkeys_hex),
        pinned(multihop_root_pubkeys_hex),
    );
    if servers.is_empty() {
        return None;
    }
    let mut named = tables.iter().filter(|(_, server_keys, root_keys)| {
        holds(*server_keys, &servers) && (roots.is_empty() || holds(*root_keys, &roots))
    });
    let (environment, _, _) = named.next()?;
    named.next().is_none().then_some(*environment)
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
    const PROD_KEY: &str = "f8712a9b80a663ba2a1f2fe37520346930745e4c4bcb69151d577f652e3cfc78";
    const PROD_ROOT: &str = "b615ca773fef303678955afb2f92ea3aacbc0a6181a04a2eccea1c1759e7d0d1";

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
    fn a_prod_build_pins_the_prod_sets_of_the_table() {
        let anchors =
            TrustAnchors::resolve(Channel::Prod, None, None).expect("prod is provisioned");

        assert_eq!(anchors.server_pubkeys_hex, vec![PROD_KEY.to_owned()]);
        assert_eq!(
            anchors.multihop_root_pubkeys_hex,
            vec![PROD_ROOT.to_owned()]
        );
        assert_eq!(anchors.composite_environment, Some(Environment::Prod));
    }

    #[test]
    fn an_unprovisioned_anchor_is_refused_unless_an_override_supplies_it() {
        let missing = UnprovisionedAnchor {
            environment: Environment::Prod,
            anchor: Anchor::MultihopRoot,
        };

        assert_eq!(pins(None, Err(missing)), Err(missing));
        assert_eq!(pins(Some(" "), Err(missing)), Err(missing));
        assert_eq!(
            pins(Some(BETA_ROOT), Err(missing)),
            Ok(vec![BETA_ROOT.to_owned()])
        );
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
    fn the_pins_of_one_environment_follow_its_composite_anchors() {
        let upper = format!(" {} ", BETA_KEY.to_ascii_uppercase());
        let no_root: [&str; 0] = [];

        let anchors = TrustAnchors::from_pins(&[BETA_KEY], &[BETA_ROOT]);
        assert_eq!(anchors.composite_environment, Some(Environment::Beta));
        assert_eq!(anchors.server_pubkeys_hex, vec![BETA_KEY.to_owned()]);
        assert_eq!(
            anchors.multihop_root_pubkeys_hex,
            vec![BETA_ROOT.to_owned()]
        );
        for (servers, roots) in [
            (vec![upper.as_str()], vec![BETA_ROOT]),
            (vec![BETA_KEY], vec![" "]),
            (vec![BETA_KEY, ""], no_root.to_vec()),
        ] {
            assert_eq!(
                TrustAnchors::from_pins(&servers[..], &roots[..]).composite_environment,
                Some(Environment::Beta),
                "{servers:?} {roots:?}"
            );
        }
        assert_eq!(
            TrustAnchors::from_pins(&[upper.as_str()], &no_root).server_pubkeys_hex,
            vec![upper.clone()],
            "pinned as given"
        );
    }

    #[test]
    fn pins_naming_no_environment_follow_no_composite_anchor() {
        let other = "ab".repeat(32);
        let no_key: [&str; 0] = [];

        for (servers, roots) in [
            (vec![other.as_str()], vec![]),
            (vec![BETA_KEY], vec![other.as_str()]),
            (vec![BETA_KEY, other.as_str()], vec![BETA_ROOT]),
            (vec![" "], vec![BETA_ROOT]),
        ] {
            assert_eq!(
                TrustAnchors::from_pins(&servers[..], &roots[..]).composite_environment,
                None,
                "{servers:?} {roots:?}"
            );
        }
        assert_eq!(
            TrustAnchors::from_pins(&no_key, &[BETA_ROOT]).composite_environment,
            None
        );
    }

    #[test]
    fn pins_naming_several_environments_follow_no_composite_anchor() {
        let keys: &[&str] = &[BETA_KEY];
        let roots: &[&str] = &[BETA_ROOT];
        let tables = [
            (Environment::Beta, Some(keys), Some(roots)),
            (Environment::Staging, Some(keys), None),
            (Environment::Prod, None, None),
        ];

        assert_eq!(environment_among(&tables, &[BETA_KEY], &[" "]), None);
        assert_eq!(
            environment_among(&tables, &[BETA_KEY], &[BETA_ROOT]),
            Some(Environment::Beta),
            "a table with no root matches no root pinned"
        );
    }

    #[test]
    fn a_blank_override_is_no_override() {
        let anchors = TrustAnchors::resolve(Channel::Beta, Some(" "), Some("")).expect("resolved");

        assert_eq!(anchors.server_pubkeys_hex, vec![BETA_KEY.to_owned()]);
        assert_eq!(
            anchors.multihop_root_pubkeys_hex,
            vec![BETA_ROOT.to_owned()]
        );
        assert_eq!(
            TrustAnchors::resolve(Channel::Prod, Some(""), None)
                .expect("resolved")
                .server_pubkeys_hex,
            vec![PROD_KEY.to_owned()]
        );
    }
}
