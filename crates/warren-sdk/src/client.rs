#[cfg(all(unix, feature = "experimental-tun"))]
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use warren_api::{DeviceId, DeviceListResponse, HttpTransport, V3Document, WarrenApiClient};
use warren_discovery::{
    CircuitPolicy, DEFAULT_RTT_TTL_SECS, ExitQuery, ExitSelector, PATH_QUALITY_VERSION,
    PathAwareParams, PathQualityAdvisory, Relay, RttCache, SelectorError, VerifiedEntry,
    VerifiedExit, entry_rtt_from, select_entry_path_aware, verify_multihop_directory,
    verify_signed_relay_list_any,
};
use warren_identity::WarrenIdentity;
use warren_net::MultihopPacketSink;
use warren_transport::{ConnectionState, MultihopSession, SessionAdmission, SocketBypass};

#[cfg(feature = "reqwest-transport")]
use warren_api::ReqwestTransport;

#[cfg(all(unix, feature = "experimental-tun"))]
use warrenguard_config::TUNNEL_GATEWAY_IP;

use crate::error::{BuildError, SdkError};
use crate::fleet::Fleet;
use crate::proxy::{ProxyHandle, addressing_from_session, serve_proxy_over_sink};
use crate::supervisor::{
    EstablishedTunnel, SupervisedPacketHandle, SupervisedProxyHandle, establish_multihop,
    establish_multihop_with_bypass, supervise_proxy,
};

/// A dial target, labeled by hop count. Both variants run the same supervised
/// datapath (the HPKE multihop transport); the label records how many nodes the
/// traffic crosses, and is the named home of the single-hop vs multi-hop
/// distinction. Single-hop dials the exit directly; multi-hop dials an
/// entry-composed exit built with [`WarrenClient::select_multihop_entry`], whose
/// result already folds the entry edge over the exit's HPKE anchor (so the
/// composition lives in exactly one place, not here).
pub enum Circuit {
    /// One exit, dialed directly: the client and the exit are the only nodes.
    SingleHop(VerifiedExit),
    /// An entry relay then the exit: the dialed descriptor carries the entry
    /// edge (endpoint and identity) over the exit's HPKE anchor.
    MultiHop(VerifiedExit),
}

impl Circuit {
    /// The exit descriptor to dial for this circuit.
    pub(crate) fn dialed_exit(&self) -> &VerifiedExit {
        match self {
            Circuit::SingleHop(exit) | Circuit::MultiHop(exit) => exit,
        }
    }
}

/// Persists the highest trusted signed-list `generation`, the anti-rollback
/// floor.
///
/// The default store ([`InMemoryGenerationStore`]) lives only for the process,
/// so anti-rollback resets on every restart: an attacker who can serve HTTP can
/// replay an older but validly signed (and not yet expired) list to a freshly
/// launched client. Supply a persistent implementation (disk, keychain) to make
/// anti-rollback survive restarts.
pub trait GenerationStore: Send + Sync {
    /// Returns the highest generation trusted so far (`0` if none yet).
    fn load_floor(&self) -> u64;
    /// Records `generation` as trusted; implementations keep the maximum seen.
    fn store_floor(&self, generation: u64);
}

/// Persists the trusted server pubkey for trust-on-first-use (TOFU) pinning.
///
/// Supplying a store (with [`allow_any_server_key`] or on its own) makes the
/// client accept any self-consistent signature on the *first* fetch, remember
/// that server pubkey, and pin every later fetch to it. This upgrades the
/// unpinned default from trust-on-every-use to trust-on-first-use.
///
/// [`allow_any_server_key`]: WarrenClientBuilder::allow_any_server_key
pub trait ServerKeyStore: Send + Sync {
    /// The pinned server pubkey hex, if one has been stored.
    fn load_pin(&self) -> Option<String>;
    /// Records the server pubkey hex trusted on first use.
    fn store_pin(&self, server_pubkey_hex: &str);
}

/// Process-memory [`GenerationStore`]; anti-rollback holds only within one run.
#[derive(Debug, Default)]
pub struct InMemoryGenerationStore(AtomicU64);

impl GenerationStore for InMemoryGenerationStore {
    fn load_floor(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    fn store_floor(&self, generation: u64) {
        self.0.fetch_max(generation, Ordering::AcqRel);
    }
}

/// Builder for a [`WarrenClient`].
///
/// Start from [`WarrenClient::builder`], set an identity and a pinned server
/// key, then [`build`](Self::build).
///
/// # Examples
///
/// ```no_run
/// # async fn run() -> Result<(), warren_sdk::SdkError> {
/// use warren_sdk::{WarrenClient, identity::WarrenIdentity};
///
/// let (identity, _mnemonic) = WarrenIdentity::generate();
/// let client = WarrenClient::builder()
///     .identity(identity)
///     .api_base("https://api.warrenbrowse.com")
///     .server_pubkey_pin("0000000000000000000000000000000000000000000000000000000000000000")
///     .daita() // optional: traffic-analysis defense on the uplink
///     .build()?;
/// let _ = client.fetch_multihop_directory().await?;
/// # Ok(())
/// # }
/// ```
pub struct WarrenClientBuilder {
    pub(crate) identity: Option<WarrenIdentity>,
    pub(crate) api_base: String,
    pub(crate) api_alternative_hosts: Vec<String>,
    pub(crate) server_pubkey_pins: Vec<String>,
    pub(crate) multihop_root_pubkey_pins: Vec<String>,
    pub(crate) directory_trust_v3: Option<warren_discovery::DirectoryTrustV3>,
    pub(crate) composite_environment: Option<crate::product::Environment>,
    pub(crate) followed_anchors: Option<warren_api::FollowedAnchors>,
    pub(crate) anchor_store: Arc<dyn warren_api::AnchorStore>,
    pub(crate) allow_any_server_key: bool,
    pub(crate) auto_local_ip: bool,
    pub(crate) wants_ipv6: bool,
    pub(crate) daita: bool,
    pub(crate) daita_machine: Option<String>,
    pub(crate) transport_config: Option<Arc<warren_transport::TransportConfig>>,
    pub(crate) generation_store: Arc<dyn GenerationStore>,
    pub(crate) multihop_generation_store: Arc<dyn GenerationStore>,
    pub(crate) server_key_store: Option<Arc<dyn ServerKeyStore>>,
    pub(crate) session_admission: SessionAdmission,
    pub(crate) session_blinding_key: Option<warren_api::BlindingKey>,
    pub(crate) port_entitlement_blinding_key: Option<warren_api::BlindingKey>,
    pub(crate) stand_aside: bool,
    pub(crate) token_rotation: Option<u64>,
    pub(crate) session_placement: Option<std::path::PathBuf>,
    pub(crate) device: Option<(std::path::PathBuf, warren_api::DevicePlatform, String)>,
    pub(crate) min_suite: warren_transport::KemSuite,
    pub(crate) client_label: Option<String>,
}

impl WarrenClientBuilder {
    /// Names the embedding app and its version, `<name>/<semver>` (for
    /// instance `warren-app/1.4.0`), in the client's logins and in the
    /// `X-Warren-Client` header of its `/v1` calls: the API counts `/v1`
    /// authentications per client version, an aggregate, to know when `/v1`
    /// may be refused. Unset, or not of that shape, the SDK names itself
    /// ([`warren_api::DEFAULT_CLIENT_LABEL`]).
    #[must_use]
    pub fn client_label(mut self, label: impl Into<String>) -> Self {
        self.client_label = Some(label.into());
        self
    }

    /// Sets the weakest suite a multihop session is sealed with (the seal
    /// floor). The default, [`KemSuite::DEFAULT_FLOOR`](warren_transport::KemSuite::DEFAULT_FLOOR),
    /// seals every session with the post-quantum hybrid seal and refuses an
    /// exit whose verified descriptor carries no ML-KEM key
    /// ([`MultihopError::PostQuantumUnavailable`](warren_transport::MultihopError::PostQuantumUnavailable)),
    /// rather than sealing it classically. Lower it to
    /// [`KemSuite::Dhkem`](warren_transport::KemSuite::Dhkem) only to reach an
    /// exit that publishes no ML-KEM key, such as a self-hosted one.
    #[must_use]
    pub fn min_suite(mut self, min_suite: warren_transport::KemSuite) -> Self {
        self.min_suite = min_suite;
        self
    }

    /// Registers this install as a device of the account (warren-core doc
    /// 115), on `platform`, running `app_version`. Its identity, a random
    /// identifier and a generated name, is kept at `path`
    /// ([`crate::kept_device_identity`]), next to the token rotation in the
    /// install's state directory, and read when the client is built.
    ///
    /// The wallet's credential managers then register the device at every
    /// refresh and name it on every issue request, which is what lets the
    /// account list it, revoke it, and supersede an older client of the
    /// wallet that holds the tokens. Read [`WarrenClient::device_revoked`]
    /// on the refresh timer: a revoked device disconnects and calls
    /// [`WarrenClient::forget_device`].
    #[must_use]
    pub fn device(
        mut self,
        path: impl Into<std::path::PathBuf>,
        platform: warren_api::DevicePlatform,
        app_version: impl Into<String>,
    ) -> Self {
        self.device = Some((path.into(), platform, app_version.into()));
        self
    }

    /// Starts every session token stack of the wallet at `rotation`, a value
    /// the client keeps across restarts ([`crate::kept_token_rotation`]).
    /// Without it each process draws its own start, so a restarted client
    /// leads with another serial and the exit gives it a new inner address,
    /// and with it none of the ports its predecessor had forwarded.
    #[must_use]
    pub fn token_rotation(mut self, rotation: u64) -> Self {
        self.token_rotation = Some(rotation);
        self
    }

    /// Keeps where this client's sessions were placed in the file at `path`,
    /// so a restarted process names its predecessor's address to the exit
    /// that assigned it. With the predecessor's serial (a kept
    /// [`Self::token_rotation`]) the exit places it there, with the forwarded
    /// ports bound to it: the same public ports, at once, instead of a minute
    /// with none while the predecessor's session times out. Keep it next to
    /// the token rotation, in the install's own state directory.
    ///
    /// The file is locked for the life of the process: a second process
    /// using the same file names nothing, since naming a live session's
    /// address would place two processes on one downlink. Without it the
    /// memory is the process's own, which still keeps an address across the
    /// redials of one run.
    #[must_use]
    pub fn session_placement(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.session_placement = Some(path.into());
        self
    }

    /// Sets the wallet identity (required).
    #[must_use]
    pub fn identity(mut self, identity: WarrenIdentity) -> Self {
        self.identity = Some(identity);
        self
    }

    /// Sets the API base URL (no trailing slash).
    #[must_use]
    pub fn api_base(mut self, base: impl Into<String>) -> Self {
        self.api_base = base.into();
        self
    }

    /// Sets alternative API hostnames (bare DNS names) tried in order when the
    /// primary host fails to connect (anti-censorship fallback).
    #[must_use]
    pub fn api_alternative_hosts(mut self, hosts: Vec<String>) -> Self {
        self.api_alternative_hosts = hosts;
        self
    }

    /// Pins the API server's Ed25519 pubkey (64-char hex) used to verify the
    /// signed exit list and the multihop directory's envelope. Call more than
    /// once to trust several keys: a list signed by any of them verifies,
    /// which is how a rotation runs (the next key joins the set in a release,
    /// the stack switches, the old key leaves later).
    ///
    /// Production MUST set this. When unset, verification accepts any
    /// self-consistent signature on every fetch (no trust-on-first-use
    /// persistence), so an attacker who can serve a self-signed list is trusted.
    #[must_use]
    pub fn server_pubkey_pin(mut self, hex: impl Into<String>) -> Self {
        self.server_pubkey_pins.push(hex.into());
        self
    }

    /// Pins an offline multihop-directory ROOT Ed25519 pubkey (64-char hex). Call
    /// more than once to trust several roots (key rotation).
    ///
    /// The root is the anchor a compromised online server cannot outrun: when at
    /// least one root is pinned, the directory's operational certificate must be
    /// signed by a pinned root, so a holder of the online server key alone cannot
    /// mint exits the client accepts. When NONE is set the operational cert is
    /// accepted on trust-on-first-use terms (the server pin still authenticates the
    /// envelope, and each exit's Ed25519 identity should be cross-checked against
    /// [`WarrenClient::fetch_exits`]). Production using multihop SHOULD pin a root.
    #[must_use]
    pub fn multihop_root_pubkey_pin(mut self, hex: impl Into<String>) -> Self {
        self.multihop_root_pubkey_pins.push(hex.into());
        self
    }

    /// Reads every signed document from `/v3` under the composite anchors
    /// of `trust`, held as given and never followed along a succession
    /// chain: for a stack signing under anchors no build ships. A build
    /// reads the anchors it ships with [`Self::trust_anchors`], which
    /// follows them; this one takes precedence over those. The legacy route
    /// is read only when a `/v3` route answers `404`, so the `/v2` pins stay
    /// required for it.
    #[must_use]
    pub fn directory_trust_v3(mut self, trust: warren_discovery::DirectoryTrustV3) -> Self {
        self.directory_trust_v3 = Some(trust);
        self
    }

    /// Reads every signed document from `/v3` under `anchors`, followed
    /// along their succession chains (an anchor whose rows were narrowed at
    /// run time, or a test anchor). Takes precedence over
    /// [`Self::trust_anchors`] and [`Self::directory_trust_v3`]; the store
    /// is the one `anchors` was built with.
    #[must_use]
    pub fn followed_anchors(mut self, anchors: warren_api::FollowedAnchors) -> Self {
        self.followed_anchors = Some(anchors);
        self
    }

    /// Keeps the succession statements the client's anchors were followed
    /// along in `store` ([`crate::FileAnchorStore`] beside the other state
    /// files), so a restarted client verifies under the generation it
    /// reached, and the `/v3` routes it verified a document from, so a
    /// restarted client still refuses their `404` (for the anchors of
    /// [`Self::trust_anchors`] and of [`Self::directory_trust_v3`]).
    /// Defaults to [`warren_api::InMemoryAnchorStore`]: a restart starts
    /// from the shipped generation, follows the served chain again, and
    /// takes a `/v3` route's `404` as a reason to read its legacy route
    /// until a document verifies there once more. A client that outlives
    /// its process needs a persistent store for that rule to hold.
    #[must_use]
    pub fn anchor_store(mut self, store: Arc<dyn warren_api::AnchorStore>) -> Self {
        self.anchor_store = store;
        self
    }

    /// Pins every server key and every multi-hop root of `anchors`, the sets
    /// a build resolves for its channel with
    /// [`TrustAnchors::resolve`](crate::product::TrustAnchors::resolve), and
    /// follows the composite anchors of its environment when the table
    /// holds them: every signed document is then read from `/v3` under
    /// them ([`warren_api::WarrenApiClient::read_v3`]), the legacy route
    /// only on a `404`.
    #[must_use]
    pub fn trust_anchors(mut self, anchors: &crate::product::TrustAnchors) -> Self {
        self.server_pubkey_pins
            .extend(anchors.server_pubkeys_hex.iter().cloned());
        self.multihop_root_pubkey_pins
            .extend(anchors.multihop_root_pubkeys_hex.iter().cloned());
        if let Some(environment) = anchors.composite_environment {
            self.composite_environment = Some(environment);
        }
        self
    }

    /// Pins the QUIC endpoint to the default-route source IP for each exit
    /// (multi-NIC determinism). Off by default (the OS chooses the source); falls
    /// back to an unspecified bind if detection fails.
    #[must_use]
    pub fn auto_local_ip(mut self) -> Self {
        self.auto_local_ip = true;
        self
    }

    /// Makes every supervised proxy stand aside while the host's own route exits
    /// through Warren (the Warren app connected): its listeners are then served
    /// through that route, every flow bound to the route's source address so it
    /// can never leave by another one, instead of by a second tunnel stacked on
    /// the first, which the app's kill switch walls. Its own tunnel resumes once
    /// the host route stops exiting through Warren. Off by default: for a proxy
    /// that shares its host with the Warren app, such as the browser extension's
    /// helper. Needs the `reqwest-transport` feature, without which it does
    /// nothing.
    #[must_use]
    pub fn stand_aside_behind_system_warren(mut self) -> Self {
        self.stand_aside = true;
        self
    }

    /// Requests a dual-stack IPv6 address from the exit on multihop tunnels.
    ///
    /// Off by default. When enabled the client asks the exit for an IPv6
    /// allocation; an exit that serves no v6 simply echoes none and the tunnel
    /// stays v4-only, so this is always safe to enable. When the exit does grant
    /// v6, the datapath routes IPv6 egress through the tunnel.
    #[must_use]
    pub fn request_ipv6(mut self) -> Self {
        self.wants_ipv6 = true;
        self
    }

    /// Overrides the QUIC transport config for every tunnel (advanced). The
    /// default already applies the SDK's obfuscated config (Initial padding plus
    /// CRYPTO fragmentation on the warren-quinn fork), so out of the box the
    /// SDK's QUIC-Initial handshake matches warren-app's anti-DPI behaviour.
    /// Pass a custom `warren_transport::TransportConfig` only to deviate from
    /// that default. See ARCHITECTURE.md "QUIC handshake obfuscation".
    #[must_use]
    pub fn transport_config(mut self, cfg: Arc<warren_transport::TransportConfig>) -> Self {
        self.transport_config = Some(cfg);
        self
    }

    /// Enables DAITA on multihop tunnels, negotiated with the exit (the
    /// production model): the client advertises support, the exit samples the
    /// machine and returns it in the assignment, and the client drives that
    /// spec on its uplink while the exit pads the downlink. If the exit
    /// declines, the defense is NOT running (no blind padding). Off by
    /// default. Only affects multihop connects.
    #[must_use]
    pub fn daita(mut self) -> Self {
        self.daita = true;
        self
    }

    /// Explicit override of [`daita`](Self::daita): pins the uplink defense to
    /// a named curated machine (`netflow`, `tamaraw`, `front`,
    /// `interspace_server`, `scrambler_server`) picked CLIENT-side, unilateral
    /// (nothing is negotiated with the exit, whose downlink stays unpadded).
    /// Useful for deterministic behaviour in tests and ops debugging.
    #[must_use]
    pub fn daita_machine(mut self, name: impl Into<String>) -> Self {
        self.daita = true;
        self.daita_machine = Some(name.into());
        self
    }

    /// Waives server-key pinning: accept any self-consistent signature on the
    /// signed exit list.
    ///
    /// INSECURE. Only for tests or a transport you already trust end to end.
    /// Without it, [`build`](Self::build) refuses to construct an unpinned
    /// client rather than silently trusting any self-signed list.
    #[must_use]
    pub fn allow_any_server_key(mut self) -> Self {
        self.allow_any_server_key = true;
        self
    }

    /// Sets the anti-rollback [`GenerationStore`]. Defaults to
    /// [`InMemoryGenerationStore`] (process-scoped); supply a persistent store
    /// to keep anti-rollback across restarts.
    #[must_use]
    pub fn generation_store(mut self, store: Arc<dyn GenerationStore>) -> Self {
        self.generation_store = store;
        self
    }

    /// Sets the anti-rollback [`GenerationStore`] for the multihop directory
    /// (a separate generation sequence from the signed exit list). Defaults to a
    /// distinct [`InMemoryGenerationStore`]; supply a persistent store to keep
    /// directory anti-rollback across restarts.
    #[must_use]
    pub fn multihop_generation_store(mut self, store: Arc<dyn GenerationStore>) -> Self {
        self.multihop_generation_store = store;
        self
    }

    /// How the client's tunnels are admitted at the exit.
    ///
    /// A client whose identity was built from a mnemonic or a seed (or that was
    /// handed [`Self::session_blinding_key`]) presents the wallet's anonymous
    /// session tokens (warren-core doc 64), so the exit admits the session
    /// without learning the wallet.
    ///
    /// The default, [`SessionAdmission::TokensOnly`], never sends a request
    /// naming the wallet. A dial with no token contacts no exit at all: it
    /// fails with [`ClientError::NotSubscribed`](warren_api::ClientError::NotSubscribed)
    /// when the issuer found the account without a subscription (fatal, see
    /// [`WarrenClient::not_subscribed`]), with
    /// [`ClientError::DeviceRevoked`](warren_api::ClientError::DeviceRevoked),
    /// [`ClientError::DeviceLimitReached`](warren_api::ClientError::DeviceLimitReached),
    /// [`ClientError::Banned`](warren_api::ClientError::Banned)
    /// or [`ClientError::ClockSkew`](warren_api::ClientError::ClockSkew) when
    /// the issuer refused for those, with
    /// [`ClientError::DocumentRefused`](warren_api::ClientError::DocumentRefused)
    /// or [`ClientError::DocumentWithdrawn`](warren_api::ClientError::DocumentWithdrawn)
    /// when the refresh stopped on the issuer directory, and otherwise with
    /// [`MultihopError::NoSessionToken`](warren_transport::MultihopError::NoSessionToken),
    /// which a supervised datapath retries. A client with no token source at
    /// all (an identity without a seed and no blinding key) never sets up a
    /// session under it.
    ///
    /// [`SessionAdmission::TokensOrWallet`] is an explicit opt-in: when no
    /// token is admitted it sends the v6 wallet-signed `IpRequest`, which names
    /// the wallet to the exit (on one hop the exit also sees this device's
    /// address), and the exit then tells the API which exit that wallet is on.
    /// The exits refuse that request since 2026-10-14 except for accounts the
    /// API still admits in the wallet shape (an admin device limit), so it is
    /// for operator tooling, never for a user's client.
    #[must_use]
    pub fn session_admission(mut self, admission: SessionAdmission) -> Self {
        self.session_admission = admission;
        self
    }

    /// Hands the client the wallet's session blinding key
    /// ([`BlindingKey::session`](warren_api::BlindingKey::session)), for an
    /// identity built from a bare signing key, which carries no seed to derive
    /// it from (an FFI wallet handle keeps only the derived keys). Without it,
    /// such a client dials on the wallet-signed request. An identity built from
    /// a mnemonic or a seed needs none.
    #[must_use]
    pub fn session_blinding_key(mut self, key: warren_api::BlindingKey) -> Self {
        self.session_blinding_key = Some(key);
        self
    }

    /// Hands the client the wallet's port-entitlement blinding key
    /// ([`BlindingKey::port_entitlement`](warren_api::BlindingKey::port_entitlement)),
    /// for an identity built from a bare signing key. Without it, such a
    /// client's forwards present no entitlement, and an exit enforcing
    /// warren-core doc 105 refuses them. An identity built from a mnemonic or
    /// a seed needs none.
    #[must_use]
    pub fn port_entitlement_blinding_key(mut self, key: warren_api::BlindingKey) -> Self {
        self.port_entitlement_blinding_key = Some(key);
        self
    }

    /// Sets a [`ServerKeyStore`] to enable trust-on-first-use pinning of the
    /// signed-exit-list server key. A TOFU store is itself a valid pinning
    /// strategy, so setting it satisfies the build-time pin requirement.
    #[must_use]
    pub fn server_key_store(mut self, store: Arc<dyn ServerKeyStore>) -> Self {
        self.server_key_store = Some(store);
        self
    }

    /// Builds the client with the bundled reqwest transport.
    ///
    /// # Errors
    ///
    /// [`BuildError::MissingIdentity`] if no identity was set,
    /// [`BuildError::UnpinnedServerKey`] if neither a pin nor
    /// [`allow_any_server_key`](Self::allow_any_server_key) was set,
    /// [`BuildError::NotASessionBlindingKey`] if the key handed to
    /// [`session_blinding_key`](Self::session_blinding_key) mints another
    /// class, [`BuildError::NotAPortEntitlementBlindingKey`] likewise for
    /// [`port_entitlement_blinding_key`](Self::port_entitlement_blinding_key),
    /// or [`BuildError::TransportInit`] if the bundled HTTP transport cannot
    /// initialize (a broken TLS backend).
    #[cfg(feature = "reqwest-transport")]
    pub fn build(self) -> Result<WarrenClient<ReqwestTransport>, BuildError> {
        // Fallible construction (no panic across the FFI boundary): a broken TLS
        // stack surfaces as BuildError::TransportInit instead of unwinding.
        let transport = ReqwestTransport::try_new().map_err(|_| BuildError::TransportInit)?;
        self.build_with_transport(transport)
    }

    /// Builds the client with a caller-provided transport.
    ///
    /// # Errors
    ///
    /// [`BuildError::MissingIdentity`] if no identity was set,
    /// [`BuildError::UnpinnedServerKey`] if neither a pin nor
    /// [`allow_any_server_key`](Self::allow_any_server_key) was set,
    /// [`BuildError::NotASessionBlindingKey`] if the key handed to
    /// [`session_blinding_key`](Self::session_blinding_key) mints another
    /// class, or [`BuildError::NotAPortEntitlementBlindingKey`] likewise for
    /// [`port_entitlement_blinding_key`](Self::port_entitlement_blinding_key).
    pub fn build_with_transport<T: HttpTransport + 'static>(
        self,
        transport: T,
    ) -> Result<WarrenClient<T>, BuildError> {
        let mut identity = self.identity.ok_or(BuildError::MissingIdentity)?;
        // A TOFU store is a deliberate pinning strategy, so it also satisfies
        // the requirement that an unpinned client be an explicit choice.
        if self.server_pubkey_pins.is_empty()
            && !self.allow_any_server_key
            && self.server_key_store.is_none()
        {
            return Err(BuildError::UnpinnedServerKey);
        }
        let pins = self.server_pubkey_pins.clone();
        // The wallet key doubles as the QUIC tunnel client identity, so keep a
        // copy before the identity moves into the API client.
        let signing = identity.signing_key();
        // Taken here so the API client, which lives as long as the process
        // keeps this wallet's batches, never holds the seed.
        let seed = identity.take_seed();
        let session_blinding = seed
            .as_ref()
            .map(|seed| warren_api::BlindingKey::session(seed))
            .or(self.session_blinding_key);
        let entitlement_blinding = seed
            .as_ref()
            .map(|seed| warren_api::BlindingKey::port_entitlement(seed))
            .or_else(|| self.port_entitlement_blinding_key.clone());
        drop(seed);
        if session_blinding
            .as_ref()
            .is_some_and(|key| key.class() != warren_api::CredentialClass::Session)
        {
            return Err(BuildError::NotASessionBlindingKey);
        }
        // The handed key is checked even when the seed makes it unused: a
        // caller wiring the wrong class would find out only on a seedless
        // identity.
        if self
            .port_entitlement_blinding_key
            .as_ref()
            .is_some_and(|key| key.class() != warren_api::CredentialClass::PortEntitlement)
        {
            return Err(BuildError::NotAPortEntitlementBlindingKey);
        }
        let device = self.device.map(|(path, platform, app_version)| {
            let registration =
                crate::store::kept_device_identity(&path).registration(platform, app_version);
            Arc::new(crate::device::Device::new(path, registration))
        });
        let stand_aside_api_base = self.stand_aside.then(|| self.api_base.clone());
        let entitlements_key = format!("{}\n{}", self.api_base, identity.address());
        // Authentication `/v2` from the first signed call: the account
        // registers its key set and logs in, silently, and stays on `/v1`
        // against an API that has no `/v2` yet.
        let mut api = WarrenApiClient::new_with_fallback(
            self.api_base,
            self.api_alternative_hosts,
            identity,
            transport,
        )
        .with_auth_v2();
        if let Some(label) = self.client_label {
            api = api.with_client_label(label);
        }
        if let Some(device) = &device {
            api = api.with_login_device(device.id());
        }
        // The anchors handed explicitly win over the ones the channel
        // ships, whatever order the builder was called in.
        let anchor_store = self.anchor_store;
        let followed = self
            .followed_anchors
            .or_else(|| {
                self.directory_trust_v3.map(|trust| {
                    warren_api::FollowedAnchors::held_with_store(trust, anchor_store.clone())
                })
            })
            .or_else(|| {
                self.composite_environment.and_then(|environment| {
                    warren_api::FollowedAnchors::shipped(environment, anchor_store)
                })
            });
        if let Some(followed) = followed {
            api = api.with_followed_anchors(followed);
        }
        let api = Arc::new(api);
        let composite_server = warren_api::CompositeServer::default();
        let session_tokens = session_blinding.map(|key| {
            crate::session_tokens::SessionTokens::for_wallet(
                entitlements_key.clone(),
                &api,
                key,
                self.token_rotation,
                device.clone(),
                composite_server.clone(),
            )
        });
        let port_entitlements = entitlement_blinding.map(|key| {
            crate::entitlements::PortEntitlements::for_wallet(
                entitlements_key,
                &api,
                key,
                device.clone(),
            )
        });
        let setup_clock = setup_clock_of(&api);
        Ok(WarrenClient {
            api,
            device,
            port_entitlements,
            revoked_here: std::sync::atomic::AtomicBool::new(false),
            auth: crate::session_tokens::DialAuth {
                signing,
                tokens: session_tokens,
                admission: self.session_admission,
                setup_clock: Some(setup_clock),
                placement: std::sync::Arc::new(
                    self.session_placement
                        .as_deref()
                        .map(crate::placement::SessionPlacement::kept_at)
                        .unwrap_or_default(),
                ),
                floors: crate::session_tokens::compiled_floors(self.min_suite),
                node_identities: warren_transport::NodeIdentityBook::default(),
                seal_keys: crate::seal_keys::SealKeyBook::default(),
            },
            server_pubkey_pins: pins,
            multihop_root_pubkey_pins: self.multihop_root_pubkey_pins,
            composite_server,
            auto_local_ip: self.auto_local_ip,
            wants_ipv6: self.wants_ipv6,
            daita: self.daita,
            daita_machine: self.daita_machine,
            transport_config: self.transport_config,
            generation_store: self.generation_store,
            multihop_generation_store: self.multihop_generation_store,
            server_key_store: self.server_key_store,
            rtt_cache: Arc::new(Mutex::new(RttCache::new())),
            held_fleet: Mutex::new(None),
            stand_aside_api_base,
            #[cfg(test)]
            drain_fraction: None,
        })
    }
}

/// What a dated tunnel setup is stamped with: the clock `api` corrects its
/// signed calls with, read at each setup.
fn setup_clock_of<T: HttpTransport>(api: &WarrenApiClient<T>) -> warren_transport::SetupClock {
    let clock = Arc::clone(api.server_clock());
    Arc::new(move || clock.now())
}

/// A signed exit list this client has taken.
struct TakenList {
    exits: ExitSelector,
    /// Unix seconds, past which its withdrawals no longer speak for the
    /// fleet.
    expires_at: u64,
    signed_at: u64,
    generation: u64,
}

/// The Warren client over the bundled reqwest transport: the type most apps use.
/// `WarrenClient::builder()...build()` yields one.
#[cfg(feature = "reqwest-transport")]
pub type DefaultClient = WarrenClient<ReqwestTransport>;

/// The high-level Warren client.
pub struct WarrenClient<T> {
    pub(crate) api: Arc<WarrenApiClient<T>>,
    /// The install's device in the account's registry, when the builder was
    /// given one ([`WarrenClientBuilder::device`]).
    pub(crate) device: Option<Arc<crate::device::Device>>,
    /// The wallet's port entitlements, shared with every client of the same
    /// wallet and API in the process: every forward of every datapath this
    /// client starts presents one (warren-core doc 105). `None` for an
    /// identity that carries no seed and was handed no entitlement key.
    pub(crate) port_entitlements: Option<crate::entitlements::PortEntitlements>,
    /// Set once this client revoked its own device, a logout asked for on
    /// this install: its revocation needs no proof from the API.
    pub(crate) revoked_here: std::sync::atomic::AtomicBool,
    /// The wallet key, the wallet's session tokens and the admission policy
    /// every tunnel of this client dials with.
    pub(crate) auth: crate::session_tokens::DialAuth,
    /// Pinned server keys, any of which may sign (empty = TOFU or any).
    pub(crate) server_pubkey_pins: Vec<String>,
    /// Pinned offline multihop-directory root keys (empty = root TOFU).
    pub(crate) multihop_root_pubkey_pins: Vec<String>,
    /// The composite server anchor, learned from the first `/v3` directory
    /// this client verifies; from then on the wallet's token manager refuses
    /// a route KEM key without its `route-kem-key/v2` envelope.
    pub(crate) composite_server: warren_api::CompositeServer,
    /// Pin the QUIC endpoint to the default-route source IP for each exit.
    pub(crate) auto_local_ip: bool,
    /// Request a dual-stack IPv6 allocation from the exit on multihop tunnels.
    pub(crate) wants_ipv6: bool,
    /// Enable DAITA uplink cover traffic on multihop tunnels.
    pub(crate) daita: bool,
    /// Pin DAITA to a named curated machine (else a random pool pick).
    pub(crate) daita_machine: Option<String>,
    /// Optional QUIC transport config override applied to every tunnel (the
    /// system-VPN obfuscation injection seam). `None` = SDK upstream default.
    pub(crate) transport_config: Option<Arc<warren_transport::TransportConfig>>,
    /// Anti-rollback floor: highest signed-list `generation` trusted so far.
    pub(crate) generation_store: Arc<dyn GenerationStore>,
    /// Anti-rollback floor for the multihop directory (separate sequence).
    pub(crate) multihop_generation_store: Arc<dyn GenerationStore>,
    /// Trust-on-first-use pin store, when enabled.
    pub(crate) server_key_store: Option<Arc<dyn ServerKeyStore>>,
    /// Client-side RTT proximity cache (doc 52 §6.2 client): every successful
    /// single-hop connect records the measured path RTT keyed by exit, and
    /// [`Self::select_exit_by_proximity`] biases selection toward nearer
    /// exits at equal weight. Shared behind a mutex so `&self` connects can
    /// populate it. Empty until the first connect, so selection is
    /// weight-only until real measurements accumulate.
    pub(crate) rtt_cache: Arc<Mutex<RttCache>>,
    /// The newest signed list and directory read together, which a pinned
    /// datapath starts from while the read is recent.
    pub(crate) held_fleet: Mutex<Option<crate::pin::HeldRoster>>,
    /// The API base a supervised proxy checks the host route against, when it
    /// was built to stand aside behind a system Warren tunnel.
    pub(crate) stand_aside_api_base: Option<String>,
    /// Pins the drain spread's draw, for a test that must see the spread.
    #[cfg(test)]
    pub(crate) drain_fraction: Option<fn() -> f64>,
}

impl WarrenClient<()> {
    /// Starts building a client.
    #[must_use]
    pub fn builder() -> WarrenClientBuilder {
        WarrenClientBuilder {
            identity: None,
            api_base: warren_api_default_base(),
            api_alternative_hosts: Vec::new(),
            server_pubkey_pins: Vec::new(),
            multihop_root_pubkey_pins: Vec::new(),
            directory_trust_v3: None,
            composite_environment: None,
            followed_anchors: None,
            anchor_store: Arc::new(warren_api::InMemoryAnchorStore::default()),
            allow_any_server_key: false,
            auto_local_ip: false,
            wants_ipv6: false,
            daita: false,
            daita_machine: None,
            transport_config: None,
            generation_store: Arc::new(InMemoryGenerationStore::default()),
            multihop_generation_store: Arc::new(InMemoryGenerationStore::default()),
            server_key_store: None,
            // Never the engine's default: it falls back to the request that
            // names the wallet.
            session_admission: SessionAdmission::TokensOnly,
            stand_aside: false,
            token_rotation: None,
            session_placement: None,
            device: None,
            session_blinding_key: None,
            port_entitlement_blinding_key: None,
            min_suite: warren_transport::KemSuite::DEFAULT_FLOOR,
            client_label: None,
        }
    }
}

impl<T: HttpTransport> WarrenClient<T> {
    /// The account API client (subscription, register, sessions, ...).
    #[must_use]
    pub fn api(&self) -> &WarrenApiClient<T> {
        &self.api
    }

    /// This install's device identifier, when the client registers one
    /// ([`WarrenClientBuilder::device`]). It names the install to its own
    /// account only: keep it out of every log.
    #[must_use]
    pub fn device_id(&self) -> Option<DeviceId> {
        self.device.as_ref().map(|d| d.id())
    }

    /// Whether this install's device was revoked from another device of the
    /// account, as the wallet's last credential refresh learned (warren-core
    /// doc 115). Sticky: the credential managers ask nothing more. The app
    /// disconnects. When [`Self::device_revocation_verified`] reads `true`
    /// it says "This device was disconnected from another device of your
    /// account" and calls [`Self::forget_device`], and coming back takes the
    /// recovery phrase; otherwise it keeps the identity and says the
    /// disconnection could not be confirmed.
    #[must_use]
    pub fn device_revoked(&self) -> bool {
        self.auth
            .tokens
            .as_ref()
            .is_some_and(crate::session_tokens::SessionTokens::device_revoked)
            || self
                .port_entitlements
                .as_ref()
                .is_some_and(crate::entitlements::PortEntitlements::device_revoked)
    }

    /// Whether the revocation [`Self::device_revoked`] reports may erase this
    /// install's identity: the wallet key signed it for this device, or this
    /// client revoked its own device ([`Self::revoke_device`], a logout). A
    /// revocation the API reports without that proof reads `false`: whoever
    /// answers for the API could otherwise make every device erase itself.
    #[must_use]
    pub fn device_revocation_verified(&self) -> bool {
        if !self.device_revoked() {
            return false;
        }
        self.revoked_here.load(std::sync::atomic::Ordering::SeqCst)
            || self
                .auth
                .tokens
                .as_ref()
                .is_some_and(crate::session_tokens::SessionTokens::device_revocation_verified)
            || self
                .port_entitlements
                .as_ref()
                .is_some_and(crate::entitlements::PortEntitlements::device_revocation_verified)
    }

    /// Whether the wallet's last credential refresh found the account's
    /// device cap reached: this install is not registered and is issued no
    /// session token until another device of the account is revoked. The app
    /// opens the device list. Not sticky: the next refresh registers again.
    #[must_use]
    pub fn device_limit_reached(&self) -> bool {
        self.auth
            .tokens
            .as_ref()
            .is_some_and(crate::session_tokens::SessionTokens::device_limit_reached)
    }

    /// Whether the wallet's last session-token refresh found the account
    /// without an active subscription: the issuer refused the current epoch's
    /// tokens `not_subscribed`. A dial with no token then fails at once with
    /// [`ClientError::NotSubscribed`](warren_api::ClientError::NotSubscribed),
    /// which a supervisor stops on as
    /// [`FatalCause::NotAuthorized`](warren_transport::FatalCause::NotAuthorized),
    /// and no exit is contacted. The app says "this account has no active
    /// subscription". Not sticky: a later refresh that mints (the user
    /// subscribed) or that cannot reach the issuer clears it.
    #[must_use]
    pub fn not_subscribed(&self) -> bool {
        self.auth
            .tokens
            .as_ref()
            .is_some_and(crate::session_tokens::SessionTokens::not_subscribed)
    }

    /// How this client's tunnels are admitted at the exit
    /// ([`WarrenClientBuilder::session_admission`]).
    #[must_use]
    pub fn session_admission(&self) -> &SessionAdmission {
        &self.auth.admission
    }

    /// The account's devices, this install's marked `this_device`, and the
    /// last day an older client of the account was superseded.
    ///
    /// # Errors
    ///
    /// [`SdkError::Api`] when the call fails.
    pub async fn list_devices(&self) -> Result<DeviceListResponse, SdkError> {
        Ok(self.api.list_devices(self.device_id()).await?)
    }

    /// Renames a device of the account. Renaming this install's device also
    /// keeps the name in its identity file and for its later registrations.
    /// The registry keeps a known device's name, so these matter once it
    /// deleted the row (a device unseen for 90 days) and the device
    /// registers anew. A file that cannot keep the name is written again
    /// from the next registration's answer, which carries it.
    ///
    /// # Errors
    ///
    /// [`SdkError::Api`] when the account refuses the rename.
    pub async fn rename_device(&self, id: DeviceId, name: &str) -> Result<(), SdkError> {
        self.api.rename_device(id, name).await?;
        let Some(device) = self.device.as_ref().filter(|d| d.id() == id) else {
            return Ok(());
        };
        if let Some(tokens) = &self.auth.tokens {
            tokens.set_device_name(name);
        }
        if let Some(entitlements) = &self.port_entitlements {
            entitlements.set_device_name(name);
        }
        device.adopt(name);
        Ok(())
    }

    /// Revokes a device of the account. Revoking this install's own device is
    /// a logout: the next refresh reads it revoked.
    ///
    /// # Errors
    ///
    /// [`SdkError::Api`] when the call fails.
    pub async fn revoke_device(&self, id: DeviceId) -> Result<(), SdkError> {
        self.api.revoke_device(id).await?;
        if self.device_id() == Some(id) {
            self.revoked_here
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Ok(())
    }

    /// Erases this install's kept device identity, once it was revoked or
    /// logged out: the next client built over the same path draws a new one,
    /// which the account lists as a new device. Does nothing for a client
    /// without a device.
    ///
    /// # Errors
    ///
    /// The error of the removal.
    pub fn forget_device(&self) -> std::io::Result<()> {
        self.device.as_ref().map_or(Ok(()), |d| d.forget())
    }

    /// Fetches the signed exit list, verifies it against the pinned server
    /// pubkey, enforces freshness and anti-rollback, and returns a selector over
    /// the resolved exits.
    ///
    /// On the live-fetch path the caller must enforce the signed `expires_at`
    /// (anti-freeze) and a monotonic `generation` (anti-rollback): a valid but
    /// stale or replayed list is otherwise accepted. This method does both,
    /// tracking the highest trusted `generation` for the client's lifetime.
    ///
    /// # Errors
    ///
    /// [`SdkError::Api`] on fetch failure, [`SdkError::Discovery`] on bad
    /// signature/version, [`SdkError::StaleRelayList`] if expired, and
    /// [`SdkError::RolledBackRelayList`] if the generation regressed.
    pub async fn fetch_exits(&self) -> Result<ExitSelector, SdkError> {
        let read = self.read_relay_list().await?;
        Ok(self.take_relay_list(read)?.exits)
    }

    /// What the network serves now: [`Self::fetch_exits`] and
    /// [`Self::fetch_multihop_directory_full`] in the time of the slower of
    /// the two. Both are asked for at once, then taken in that order, so the
    /// directory's exits carry the seal keys this very list certifies.
    ///
    /// A pinned datapath started within half a minute of this read
    /// ([`Self::start_proxy_supervised_pinned`], or
    /// `start_tun_supervised_pinned` with the `experimental-tun` feature)
    /// dials from it instead of reading both again.
    ///
    /// # Errors
    ///
    /// Those of [`Self::fetch_exits`], then those of
    /// [`Self::fetch_multihop_directory_full`]. The list is taken even when
    /// the directory is refused.
    pub async fn fetch_fleet(&self) -> Result<Fleet, SdkError> {
        Ok(self.read_fleet().await?.0)
    }

    /// [`Self::fetch_fleet`], and the same read as a pinned datapath picks on
    /// it.
    async fn read_fleet(&self) -> Result<(Fleet, crate::pin::Roster), SdkError> {
        let (list, directory) =
            tokio::join!(self.read_relay_list(), self.read_multihop_directory());
        let list = self.take_relay_list(list?)?;
        let directory = self.take_multihop_directory(directory?)?;
        let roster = crate::pin::Roster {
            directory: directory.exits.clone(),
            directory_generation: directory.generation,
            relays: list.exits.relays().to_vec(),
            evicted: list.exits.evicted().to_vec(),
            expires_at: list.expires_at,
            signed_at: list.signed_at,
            generation: list.generation,
        };
        crate::pin::HeldRoster::take(
            &mut self
                .held_fleet
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            roster.clone(),
            warren_discovery::ListRead::now(),
        );
        let fleet = Fleet {
            exits: list.exits,
            directory,
        };
        Ok((fleet, roster))
    }

    /// The newest fleet [`Self::fetch_fleet`] or a pinned datapath of this
    /// client read, for the next one to start from. `None` once
    /// [`Self::fetch_exits`] or [`Self::fetch_multihop_directory_full`] took
    /// a newer document alone.
    pub(crate) fn held_fleet(&self) -> Option<crate::pin::HeldRoster> {
        let held = self
            .held_fleet
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()?;
        held.is_at_the_floors(
            self.generation_store.load_floor(),
            self.multihop_generation_store.load_floor(),
        )
        .then_some(held)
    }

    /// Asks the API for the signed exit list and verifies it; whether it
    /// came from the legacy route. Changes nothing of this client.
    async fn read_relay_list(
        &self,
    ) -> Result<(warren_discovery::VerifiedRelayList, bool), SdkError> {
        // A client following composite anchors reads `/v3/exits` under its
        // server anchor; `/v2/exits` only when that route answers `404` and
        // never served this client a list it took. The policy runs inside
        // the `/v3` read, so a stale or rolled back list leaves the route
        // unmarked.
        let floor = self.generation_store.load_floor();
        match self
            .api
            .relay_list_v3(|list| accept_relay_list(list.expires_at, list.generation, floor))
            .await?
        {
            V3Document::Accepted(verified) => Ok((verified.into(), false)),
            V3Document::NotAccepted(refusal) => Err(refusal),
            V3Document::Legacy => Ok((self.verify_relay_list_v2().await?, true)),
        }
    }

    /// Takes a list [`Self::read_relay_list`] verified: raises the floor, and
    /// holds the seal keys and the server key it speaks for.
    fn take_relay_list(
        &self,
        (verified, legacy): (warren_discovery::VerifiedRelayList, bool),
    ) -> Result<TakenList, SdkError> {
        // The policy once more, on the list either route gave: the `/v2`
        // list has not met it yet, and another reader may have raised the
        // floor since the `/v3` read loaded it.
        let floor = self.generation_store.load_floor();
        accept_relay_list(verified.expires_at, verified.generation, floor)?;
        self.generation_store.store_floor(verified.generation);
        self.auth
            .seal_keys
            .hold_statements(verified.relays.seal_rotations());
        if !legacy && let Some(anchors) = self.api.followed_anchors() {
            // The stack signs under the composite server anchor: its route
            // KEM key is held to that anchor's envelope from now on.
            self.composite_server.learned_followed(anchors.clone());
        }

        // Trust-on-first-use: with no explicit pin, remember the verified server
        // key the first time so later fetches are pinned to it. A `/v3` list
        // names its signer by a key id, which is no Ed25519 key to pin.
        if legacy
            && self.server_pubkey_pins.is_empty()
            && let Some(store) = &self.server_key_store
            && store.load_pin().is_none()
        {
            store.store_pin(&verified.server_pubkey_hex);
        }

        Ok(TakenList {
            exits: ExitSelector::read_at(verified.relays, warren_discovery::ListRead::now()),
            expires_at: verified.expires_at,
            signed_at: verified.signed_at,
            generation: verified.generation,
        })
    }

    /// `/v2/exits`, verified under the pinned (or first-use) server keys.
    async fn verify_relay_list_v2(&self) -> Result<warren_discovery::VerifiedRelayList, SdkError> {
        let json = self.api.list_exits().await?;

        // Effective pins: the explicit set wins; otherwise a TOFU store's
        // remembered key; otherwise none (first use, accept any self-consistent
        // signature and remember it below).
        let tofu_pin = self
            .server_pubkey_pins
            .is_empty()
            .then(|| self.server_key_store.as_ref().and_then(|s| s.load_pin()))
            .flatten();
        let effective: Vec<&str> = if self.server_pubkey_pins.is_empty() {
            tofu_pin.as_deref().into_iter().collect()
        } else {
            self.server_pubkey_pins.iter().map(String::as_str).collect()
        };

        Ok(verify_signed_relay_list_any(&json, &effective)?)
    }

    /// Record a measured path RTT for the exit identified by its Ed25519
    /// endpoint pubkey into the proximity cache. Best effort: a poisoned
    /// lock is silently skipped (proximity is an optimisation, never
    /// load-bearing).
    fn record_rtt(&self, endpoint_id: [u8; 32], rtt: std::time::Duration) {
        record_rtt_in(&self.rtt_cache, endpoint_id, rtt);
    }

    fn close_rtt_recorder(&self, endpoint_id: [u8; 32]) -> warren_net::CloseRttObserver {
        close_rtt_recorder_for(&self.rtt_cache, endpoint_id)
    }

    /// Selects an exit from `selector` weighted by `weight * f(rtt)` using
    /// the RTT measurements gathered on prior connects (doc 52 §6.2 client).
    /// At equal weight a nearer exit is preferred; before any measurement it
    /// is exactly [`ExitSelector::select_weighted`]. Returns an owned
    /// [`Relay`].
    ///
    /// # Errors
    ///
    /// [`SelectorError::NoRelayMatch`] if no active, positive-weight relay
    /// matches, or if the cache lock is poisoned (falls back to an error
    /// rather than an unweighted pick).
    pub fn select_exit_by_proximity(
        &self,
        selector: &ExitSelector,
        query: &ExitQuery,
    ) -> Result<Relay, SelectorError> {
        let now = now_unix_secs();
        let cache = self
            .rtt_cache
            .lock()
            .map_err(|_| SelectorError::NoRelayMatch)?;
        selector
            .select_weighted_by_proximity(query, &cache, now)
            .cloned()
    }

    /// Snapshot of the current RTT proximity cache (doc 52 §6.2 client),
    /// e.g. for an app to surface measured latencies in its UI.
    #[must_use]
    pub fn rtt_cache_snapshot(&self) -> RttCache {
        self.rtt_cache.lock().map(|c| c.clone()).unwrap_or_default()
    }

    /// Fetches and verifies the signed multihop directory, returning the trusted
    /// exits. Enforces the version and the `expires_at` freshness bound; the full
    /// PKI trust chain (server envelope, operational cert, exit descriptor) is
    /// verified inside [`verify_multihop_directory`].
    ///
    /// The configured server pubkey pin, when set, authenticates which server
    /// signed the directory; otherwise the chain is accepted on trust-on-first-
    /// use terms. Any root pins set via
    /// [`multihop_root_pubkey_pin`](WarrenClientBuilder::multihop_root_pubkey_pin)
    /// additionally anchor the operational certificate to the offline root. Each
    /// exit's Ed25519 identity should additionally be cross-checked against
    /// [`Self::fetch_exits`] before use.
    ///
    /// An exit carries the seal keys it certified with its node key when the
    /// latest relay list [`Self::fetch_exits`] verified serves a valid
    /// statement for it, and the keys the directory names otherwise.
    ///
    /// # Errors
    ///
    /// [`SdkError::Api`] on fetch failure, [`SdkError::NoMultihopDirectory`] if
    /// none is published, [`SdkError::MultihopDirectory`] on a bad signature or
    /// version, and [`SdkError::StaleMultihopDirectory`] if expired.
    pub async fn fetch_multihop_directory(&self) -> Result<Vec<VerifiedExit>, SdkError> {
        Ok(self.fetch_multihop_directory_full().await?.exits)
    }

    /// `true` once this client has verified a fresh `/v3` relay list or
    /// directory under the composite anchors, held at the generation they
    /// follow: its route admission then refuses a route KEM key
    /// that arrives without a valid `route-kem-key/v2` envelope. Before
    /// that, the frozen Ed25519 signature alone admits the key, as a stack
    /// that serves no `/v3` routes requires.
    #[must_use]
    pub fn requires_route_kem_envelope(&self) -> bool {
        self.composite_server.required().is_some()
    }

    /// Like [`Self::fetch_multihop_directory`] but returns the whole verified
    /// directory, including the [`VerifiedEntry`](warren_discovery::VerifiedEntry)
    /// view used to compose entry-selected circuits with
    /// [`VerifiedExit::via_entry`]. Same trust, freshness and anti-rollback
    /// enforcement.
    ///
    /// # Errors
    ///
    /// Same as [`Self::fetch_multihop_directory`].
    pub async fn fetch_multihop_directory_full(
        &self,
    ) -> Result<warren_discovery::VerifiedDirectory, SdkError> {
        let read = self.read_multihop_directory().await?;
        self.take_multihop_directory(read)
    }

    /// Asks the API for the signed directory and verifies it; whether it
    /// came from the legacy route. Changes nothing of this client.
    async fn read_multihop_directory(
        &self,
    ) -> Result<(warren_discovery::VerifiedDirectory, bool), SdkError> {
        Ok(match self.fetch_multihop_directory_v3().await? {
            Some(verified) => (verified, false),
            None => (self.fetch_multihop_directory_v2().await?, true),
        })
    }

    /// Takes a directory [`Self::read_multihop_directory`] verified: raises
    /// the floors, holds the node identities, and gives its exits the seal
    /// keys the list taken last certifies.
    fn take_multihop_directory(
        &self,
        (mut verified, legacy): (warren_discovery::VerifiedDirectory, bool),
    ) -> Result<warren_discovery::VerifiedDirectory, SdkError> {
        // Freshness, and anti-rollback on the directory's own generation
        // sequence (separate from the signed exit list): reject a replayed
        // older-but-signed directory. The `/v3` read ran it already; this
        // one covers the `/v2` copy, and a floor another reader raised
        // since.
        let floor = self.multihop_generation_store.load_floor();
        accept_multihop_directory(verified.expires_at, verified.generation, floor)?;
        self.multihop_generation_store
            .store_floor(verified.generation);
        self.auth.apply_client_floor(verified.client_floor.as_ref());
        if !legacy && let Some(anchors) = self.api.followed_anchors() {
            // The stack signs under the composite server anchor: its route
            // KEM key is held to that anchor's envelope from now on.
            self.composite_server.learned_followed(anchors.clone());
        }
        // Every dial of this client, the supervised ones included, requires a
        // node this directory names with a composite identity to prove it in
        // band. A directory that names none (`/v2`) empties the book.
        let node_row = warren_contract::account_keys::KeyHolder::Node.login_row();
        self.auth.node_identities.replace(
            verified
                .node_identities
                .iter()
                .filter(|node| node.composite)
                .map(|node| {
                    (
                        node.tls_key,
                        warren_transport::NodeIdentity::new(node.keys.clone(), node_row.clone()),
                    )
                }),
        );
        // The window is judged on the API-corrected clock, the time the exit
        // erases its keys by.
        self.auth
            .seal_keys
            .hold_directory(&mut verified.exits, self.api.server_clock().now());
        Ok(verified)
    }

    /// The `/v3` directory under the composite anchors this client follows,
    /// or `None` to read `/v2`: no anchors (or no root anchor), or a `404`
    /// on a route that never served this client a directory it took. A copy
    /// the anchors refuse, a `404` after a directory was taken, or another
    /// status, is an error and never a read of `/v2`, which would hand
    /// whoever spoils the `/v3` answer the route the client is leaving. A
    /// stale or rolled back copy is its policy error, and marks nothing.
    ///
    /// # Errors
    ///
    /// As [`WarrenApiClient::read_v3`], and the policy's
    /// [`SdkError::StaleMultihopDirectory`] or
    /// [`SdkError::RolledBackMultihopDirectory`].
    async fn fetch_multihop_directory_v3(
        &self,
    ) -> Result<Option<warren_discovery::VerifiedDirectory>, SdkError> {
        let floor = self.multihop_generation_store.load_floor();
        match self
            .api
            .multihop_directory_v3(
                warren_discovery::verify_multihop_directory_v3,
                |directory: &warren_discovery::VerifiedDirectory| {
                    accept_multihop_directory(directory.expires_at, directory.generation, floor)
                },
            )
            .await?
        {
            V3Document::Accepted(directory) => Ok(Some(directory)),
            V3Document::NotAccepted(refusal) => Err(refusal),
            V3Document::Legacy => Ok(None),
        }
    }

    async fn fetch_multihop_directory_v2(
        &self,
    ) -> Result<warren_discovery::VerifiedDirectory, SdkError> {
        let json = self
            .api
            .fetch_multihop_directory()
            .await?
            .ok_or(SdkError::NoMultihopDirectory)?;

        // The configured relay-list pin doubles as the directory server pin when
        // present; with no pin, accept the self-consistent chain (TOFU).
        let pins: Vec<&str> = self.server_pubkey_pins.iter().map(String::as_str).collect();
        // Anchor the operational cert to the pinned offline root(s) when set, so a
        // holder of the online server key alone cannot mint accepted exits. Empty =
        // root TOFU (documented on `multihop_root_pubkey_pin`).
        let roots: Vec<&str> = self
            .multihop_root_pubkey_pins
            .iter()
            .map(String::as_str)
            .collect();
        Ok(verify_multihop_directory(&json, &pins, &roots)?)
    }

    /// Best-effort fetch of the UNSIGNED path-quality advisory
    /// (`GET /v1/multihop/path-quality`). `None` on ANY failure: a missing
    /// endpoint (older API), a transport error, a garbage body, or an
    /// unknown advisory version all mean "no advisory", and selection then
    /// keeps today's weight-ordered behavior. The advisory can only bias
    /// ordering among directory-verified circuits, never admit a node, so
    /// nothing here is trusted.
    pub async fn fetch_path_quality(&self) -> Option<PathQualityAdvisory> {
        let body = self.api.fetch_path_quality().await.ok().flatten()?;
        let advisory: PathQualityAdvisory = serde_json::from_str(&body).ok()?;
        (advisory.version == PATH_QUALITY_VERSION).then_some(advisory)
    }

    /// Path-aware ENTRY pick for `exit` over a verified `dir`: prefers
    /// measured-healthy, low-RTT entries (client-measured RTT from this
    /// client's own connection history plus the advisory's relay->exit leg)
    /// over any advertised location, with switch hysteresis so a transient
    /// blip cannot flap circuits. Every candidate is gated by the shared
    /// [`warren_discovery::CircuitPolicy`], and the returned circuit view
    /// comes from [`VerifiedExit::via_entry`], so no signal can produce a
    /// topology the diversity rule forbids.
    ///
    /// With `advisory: None` and no RTT history this reduces to the
    /// deterministic highest-weight pick (today's behavior).
    /// `prev_entry_node_id` is the currently-flying entry's node id (its
    /// `exit_id` field), for hysteresis. `None` when no policy-legal entry
    /// exists for this exit.
    #[must_use]
    pub fn select_multihop_entry(
        &self,
        dir: &warren_discovery::VerifiedDirectory,
        exit: &VerifiedExit,
        advisory: Option<&PathQualityAdvisory>,
        prev_entry_node_id: Option<&[u8; 16]>,
    ) -> Option<VerifiedExit> {
        self.select_multihop_entry_among(
            &dir.entries,
            exit,
            &dir.policy,
            advisory,
            prev_entry_node_id,
        )
    }

    /// [`Self::select_multihop_entry`] over a caller-filtered subset of the
    /// directory's entries (e.g. a geographic pre-filter): the ONE wiring of
    /// the shared path-aware entry selection to this client's own RTT
    /// history, so no embedding (bindings included) re-implements the pick.
    /// `entries` and `policy` must come from the same verified directory.
    #[must_use]
    pub fn select_multihop_entry_among(
        &self,
        entries: &[VerifiedEntry],
        exit: &VerifiedExit,
        policy: &CircuitPolicy,
        advisory: Option<&PathQualityAdvisory>,
        prev_entry_node_id: Option<&[u8; 16]>,
    ) -> Option<VerifiedExit> {
        let now = now_unix_secs();
        let cache = self.rtt_cache_snapshot();
        let entry = select_entry_path_aware(
            entries,
            exit,
            policy,
            advisory,
            entry_rtt_from(&cache, now, DEFAULT_RTT_TTL_SECS),
            now,
            prev_entry_node_id,
            &PathAwareParams::default(),
        )?;
        exit.via_entry(entry, policy)
    }

    /// Establishes a multihop tunnel to `exit` (the handshake real exits require
    /// an HPKE-sealed setup frame) and returns the sealed
    /// packet plane.
    ///
    /// # Errors
    ///
    /// [`SdkError::Multihop`] if the handshake, policy gate, or datapath fails.
    /// When DAITA is enabled (see [`WarrenClientBuilder::daita`]):
    /// [`SdkError::UnknownDaitaMachine`] if a named machine is not in the pool,
    /// [`SdkError::EmptyDaitaPool`] if the pool is empty, or
    /// [`SdkError::DaitaConfig`] if the maybenot framework rejects the config.
    /// How the multihop DAITA defense is armed: negotiated with
    /// the exit by default (the production-proven model); a NAMED machine is
    /// the explicit client-side unilateral override.
    pub async fn connect_multihop(
        &self,
        exit: &VerifiedExit,
    ) -> Result<MultihopPacketSink, SdkError> {
        self.connect_multihop_carried(exit, userland_carrier(exit), None)
            .await
    }

    /// [`Self::connect_multihop`] with the carrier of its QUIC socket chosen by
    /// the caller. The privileged TUN datapath passes its own escape, so the
    /// socket is kept on the physical link (`SO_MARK` / `IP_BOUND_IF`) BEFORE its
    /// first send, which is what lets the split-default routing drop the
    /// `<exit_ip>/32` host route (Port Fail / TunnelCrack ServerIP fix); it is
    /// never nested, the system tunnel of its host being its own. A userland
    /// dial passes [`userland_carrier`].
    ///
    /// `join` bonds the dial onto that session (see
    /// [`MultihopClientTunnel::joining`](warren_transport::MultihopClientTunnel::joining)).
    async fn connect_multihop_carried(
        &self,
        exit: &VerifiedExit,
        carrier: crate::supervisor::DialCarrier,
        join: Option<&MultihopSession>,
    ) -> Result<MultihopPacketSink, SdkError> {
        // Resolve the coupled cover-defense switch from the engine knobs (idle
        // cover default ON, DAITA mutual exclusion), the single home shared with
        // the app. The SDK's DAITA is builder-driven (`self.daita`), so cover is
        // armed only on the non-DAITA path below.
        let cover = warrenguard_config::knobs::cover_defenses();
        let daita = daita_mode(self.daita, self.daita_machine.as_deref());
        let mut tunnel = match join {
            Some(session) => self.auth.tunnel().await.joining(session),
            None => self.auth.tunnel_to(exit.exit_id).await,
        };
        if daita == DaitaMode::Negotiated {
            tunnel = tunnel.with_daita(true);
        }
        tunnel = carrier.applied_to(tunnel, self.auto_local_ip);
        if self.wants_ipv6 {
            tunnel = tunnel.with_ipv6(true);
        }
        if let Some(cfg) = &self.transport_config {
            tunnel = tunnel.with_transport_config(cfg.clone());
        }
        // Thread the cover domain from the verified relay descriptor so the
        // tunnel dials in X.509 WebPKI mode when the relay roster advertises one,
        // and keeps the historical RPK path otherwise.
        if exit.cover_domain.is_some() {
            tunnel = tunnel.with_cover_domain(exit.cover_domain.clone());
        }
        // Arm the TLS-over-TCP anti-censorship carrier (roster v10) when the dialed
        // entry advertises it: a UDP-blocked handshake then retries over the
        // entry's :443/tcp. Dormant unless UDP fails, so no cost on an open path.
        if exit.tcp_fallback {
            tunnel = tunnel.with_tcp_fallback(true);
        }
        // The dialed hop's other address family, when the directory published
        // one: on a network with no IPv4 route it is the only address that can
        // work, and on every other network it is ignored.
        tunnel = tunnel.with_alt_endpoint(exit.endpoint_v6);
        // The ML-KEM key the verified directory bound to this exit, if any: the
        // dial seals X-Wing to it, and without it the client's seal floor
        // decides between a refusal and the classical seal.
        tunnel = tunnel.with_exit_mlkem768(exit.exit_mlkem768_pubkey.clone());
        if daita == DaitaMode::Off && cover.idle_cover {
            // Disable the fixed keep-alive PING; the armed cover driver replaces
            // it with a jittered, size-varied idle footprint. DAITA runs its own
            // cover, so this is the non-DAITA path only.
            tunnel = tunnel.with_idle_cover(true);
        }
        let session = tunnel
            .connect(
                exit.exit_ed25519_pubkey,
                exit.exit_x25519_multihop_pubkey,
                exit.exit_id,
                exit.endpoint,
            )
            .await
            .map_err(|e| self.auth.explain(e.into()))?;
        // No-log: whether the exit learned the wallet, never which token.
        tracing::debug!(
            anonymous = session.admission().is_anonymous(),
            "multihop session admitted"
        );
        if join.is_none() {
            self.auth
                .placement
                .placed(exit.exit_id, session.assigned_ipv4());
        }
        // Feed the RTT proximity cache (doc 52 §6.2 client): the first-hop path RTT is
        // available once the multihop handshake completes. Keyed by the exit's
        // Ed25519 endpoint pubkey, the same key the selector looks up.
        self.record_rtt(exit.exit_ed25519_pubkey, session.path_rtt());
        // DAITA on: resolve the uplink machine, build the driver over a shared
        // session, and spawn its padding loop. The loop self-terminates when the
        // tunnel closes (a cover send then errors), so no explicit stop is needed.
        let cfg = match &daita {
            DaitaMode::Off => {
                return Ok(MultihopPacketSink::new(session)
                    .arm_idle_cover(cover.idle_cover)
                    .with_close_rtt_observer(self.close_rtt_recorder(exit.exit_ed25519_pubkey)));
            }
            // Negotiated (the default): drive exactly what the exit granted.
            DaitaMode::Negotiated => match session.assignment().daita_spec.clone() {
                Some(cfg) => cfg,
                None => {
                    // The exit declined: the defense is NOT running; return the
                    // undefended sink instead of padding blindly (the lie the
                    // /v3 capability echo exists to prevent).
                    return Ok(MultihopPacketSink::new(session).with_close_rtt_observer(
                        self.close_rtt_recorder(exit.exit_ed25519_pubkey),
                    ));
                }
            },
            // Explicit override: client-side unilateral pick.
            DaitaMode::LocalPick(name) => warren_daita::DaitaPool::default_pool()
                .pick_named_os(name)
                .ok_or_else(|| SdkError::UnknownDaitaMachine { name: name.clone() })?,
        };
        let state = warren_daita::DaitaState::from_config(&cfg, std::time::Instant::now())
            .map_err(SdkError::DaitaConfig)?;
        let session = Arc::new(session);
        let driver = warren_transport::DaitaDriver::new(Arc::clone(&session), state);
        let handle = driver.handle();
        // The `stop` notify is intentionally never signaled here: the returned sink
        // and this clone hold the only `session` Arcs, so once the datapath drops
        // them the QUIC tunnel closes and the driver's next cover send errors,
        // ending the loop. The notify just satisfies `run`'s signature (the
        // explicit-stop path is for callers that hold their own handle).
        let stop = Arc::new(tokio::sync::Notify::new());
        tokio::spawn(driver.run(stop));
        Ok(MultihopPacketSink::from_arc(session, Some(handle))
            .with_close_rtt_observer(self.close_rtt_recorder(exit.exit_ed25519_pubkey)))
    }

    /// Starts the PRIVILEGED TUN datapath over a multihop tunnel to `exit`: opens
    /// a kernel TUN device named `tun_name` (an empty name lets macOS pick one,
    /// and opens `warrensdk0` on Linux), installs the split-default routing,
    /// the OS killswitch and the DNS push, and forwards raw IP packets between the
    /// device and the sealed tunnel. This is the one-call entry for full-OS
    /// capture, the privileged analogue of [`Self::start_proxy`].
    ///
    /// The routing (`warrenguard_route_split`), killswitch
    /// (`warrenguard_killswitch_os`) and DNS push are the single, real-exit-proven
    /// home shared with the app-scope system-VPN; this method composes
    /// their RAII guards plus the device bring-up and the per-OS carrier escape.
    /// It also reuses [`Self::connect_multihop`], `warren_tun::device::open_tun`,
    /// `warren_net::tun_channels` and `warren_net::forward_bidirectional`.
    ///
    /// The datapath is brought up and PROVEN to forward (an in-tunnel DNS probe to
    /// the exit resolver) BEFORE the fail-closed killswitch is armed and before this
    /// returns Ok: a datapath that never comes up fails OPEN (host left as found),
    /// never fail-closed on a dead tunnel.
    ///
    /// EXPERIMENTAL, Unix-only (Linux + macOS), requires root / `CAP_NET_ADMIN`.
    /// Behind the `experimental-tun` feature.
    ///
    /// # Errors
    ///
    /// [`SdkError::Multihop`] if the tunnel handshake fails, or [`SdkError::Tun`]
    /// if the device cannot be opened or the routing / killswitch / DNS cannot be
    /// applied (a v6-dialed exit is also rejected here). On any setup failure the
    /// guards installed so far revert on drop, so a partial setup never strands the
    /// host fail-closed or with a captured route.
    #[cfg(all(unix, feature = "experimental-tun"))]
    pub async fn start_tun_multihop(
        &self,
        exit: &VerifiedExit,
        tun_name: &str,
    ) -> Result<TunDatapathHandle, SdkError> {
        use std::net::IpAddr;
        use warrenguard_killswitch_os::KillswitchBackend;
        use warrenguard_route_split::platform_net::{PlatformNet, current_platform};

        let exit_ip = exit.endpoint.ip();
        // The split-default routing keys on the exit's IPv4 endpoint (macOS exits
        // are dialed over v4); a v6-dialed exit is not supported on this path.
        let IpAddr::V4(exit_ip_v4) = exit_ip else {
            return Err(SdkError::Tun(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "the privileged TUN datapath dials the exit over IPv4 only",
            )));
        };

        // Resolve the per-OS carrier escape BEFORE dialing (macOS resolves the
        // physical gateway now, while `route get default` still sees it and not
        // the split-default capture).
        //
        // Linux: tag the carrier's QUIC socket `SO_MARK = WARREN_TUNNEL_FWMARK`
        // (Port Fail / TunnelCrack ServerIP fix); the split installs the matching
        // `fwmark lookup main` rule so only the marked socket escapes.
        //
        // macOS: do NOT bind the carrier (`IP_BOUND_IF` black-holes egress on
        // multi-interface hosts); the unbound carrier escapes via a
        // `<exit>/32` physical host route instead,
        // matching the app's proven macOS model. The bind-preferred + egress-guard
        // revert (a live QUIC socket rebind) belongs to a separate datapath change:
        // it needs an engine endpoint-rebind seam and its own connection-migration
        // validation, so it is not wired here.
        #[cfg(target_os = "macos")]
        let (socket_bypass, phys_gateway): (Option<SocketBypass>, String) = (
            None,
            crate::tun_setup::discover_physical_gateway_macos().map_err(SdkError::Tun)?,
        );
        #[cfg(target_os = "linux")]
        let socket_bypass: Option<SocketBypass> = Some(socket_bypass_from_ifindex(0));
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let socket_bypass: Option<SocketBypass> = {
            return Err(SdkError::Tun(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "the privileged TUN datapath is implemented for Linux and macOS only",
            )));
        };

        let own_escape = crate::supervisor::DialCarrier {
            bypass: socket_bypass,
            in_system_tunnel: false,
        };
        let sink = self
            .connect_multihop_carried(exit, own_escape, None)
            .await?;
        let session = sink.session();
        let ipv4 = session.assigned_ipv4();
        let ipv6 = session.assigned_ipv6();
        let mtu = u16::try_from(session.max_inner_payload())
            .unwrap_or(warrenguard_config::TUNNEL_INITIAL_MTU);
        // Linux binds the device to the name asked for and never reads the
        // kernel's pick back, so an empty name opens the SDK's default one.
        #[cfg(target_os = "linux")]
        let tun_name = crate::tun_setup::linux_tun_name(tun_name);
        let device = warren_tun::device::open_tun(tun_name).map_err(SdkError::Tun)?;
        // The kernel assigns the interface name on macOS (the requested `tun_name`
        // may be empty), so read it back; on Linux the name is what we asked for.
        #[cfg(target_os = "macos")]
        let dev_name = device.name().map_err(SdkError::Tun)?;
        #[cfg(not(target_os = "macos"))]
        let dev_name = tun_name.to_owned();

        // Bring the device up + address it BEFORE routing (a fresh TUN is down).
        crate::tun_setup::configure_interface(&dev_name, ipv4, ipv6, mtu).map_err(SdkError::Tun)?;

        // Bring the datapath up and PROVE it forwards BEFORE arming the killswitch.
        // Arming fail-closed before the datapath is proven emits Connected on a
        // datapath that never came up and strands the whole host behind the pf
        // anchor with a dead tunnel. Order: split
        // capture -> carrier escape -> DNS -> forward -> verify egress -> only then
        // the killswitch. Every guard here is RAII: on any failure before the
        // killswitch, the guards installed so far revert on their drops and no
        // killswitch is left behind, so a broken setup fails OPEN (host left as
        // found) instead of fail-closed on a tunnel that carries no traffic.

        // Split-default capture, single-homed in the engine route-split.
        let route_guard = current_platform()
            .install_default_route_split(Some(exit_ip_v4), &dev_name)
            .await
            .map_err(|e| SdkError::Tun(std::io::Error::other(format!("route split: {e}"))))?;

        // macOS: the unbound carrier's escape from the `/1` capture. This MUST come
        // AFTER the split: the engine route-split is built for the socket-keyed
        // (IP_BOUND_IF) bypass and its install deletes any `<exit>` host route as a
        // stale destination-keyed leftover. This macOS path deliberately does not
        // bind the carrier (`IP_BOUND_IF` black-holes egress on multi-interface hosts),
        // so it needs the `<exit>/32` escape instead; adding it after the split lets
        // the more-specific host route win and keeps the QUIC carrier off the tunnel
        // (before the split deleted it, the carrier looped into its own tunnel and
        // downlink was zero).
        #[cfg(target_os = "macos")]
        let carrier_route = {
            crate::tun_setup::add_carrier_host_route_macos(exit_ip, &phys_gateway)
                .map_err(SdkError::Tun)?;
            CarrierHostRoute { exit_ip }
        };

        // DNS push: point the system resolver at the in-tunnel gateway so lookups
        // travel the tunnel, not a now-unreachable LAN resolver.
        let dns_guard = current_platform()
            .install_dns_push(&[TUNNEL_GATEWAY_IP])
            .await
            .map_err(|e| SdkError::Tun(std::io::Error::other(format!("dns push: {e}"))))?;

        #[cfg(target_os = "macos")]
        let migration_policy = crate::supervisor::MigrationPolicy {
            // The carrier is deliberately left unbound on macOS, so its escape
            // is the `<exit>/32` host route. The gateway resolved ABOVE is the
            // migration-time fallback: `ensure_route_escape` re-resolves the
            // current physical default through the engine's tunnel-resistant
            // discovery first, so a genuine interface hand-off migrates
            // instead of failing on a gateway that no longer exists.
            bypass: None,
            carrier_host_route: Some((exit_ip, phys_gateway.clone())),
            nest: None,
        };
        #[cfg(target_os = "linux")]
        let migration_policy = crate::supervisor::MigrationPolicy {
            // The fwmark rule follows the main table's updated default on its
            // own, so the fresh socket only has to carry the same mark.
            bypass: socket_bypass,
            carrier_host_route: None,
            nest: None,
        };
        // Unreachable (the bypass resolution above already returned Err on any
        // other target), but it keeps this datapath type-checking there.
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let migration_policy = crate::supervisor::MigrationPolicy::default();

        // Start forwarding so the device actually carries traffic, then verify.
        let mut datapath =
            TunDatapath::start(device, warren_tun::Framing::for_target_os(), mtu, sink);

        // Verify the tunnel forwards end to end, then (and only then) arm the
        // killswitch. On a dead verdict or a killswitch error the helper aborts the
        // forwarding tasks and returns Err; `route_guard`, `dns_guard` and the macOS
        // `carrier_route` revert on their drops here, so the host fails open.
        let killswitch = arm_killswitch_on_verified_egress(
            verify_tunnel_egress,
            move || async move {
                KsBackend::install_with(&build_killswitch_opts(exit_ip, &dev_name, socket_bypass))
                    .await
                    .map_err(|e| SdkError::Tun(std::io::Error::other(format!("killswitch: {e}"))))
            },
            || datapath.abort(),
        )
        .await?;

        // Arm the migration watchdog on the live datapath: a moved default path
        // now migrates this session (escape, rebind, probe) instead of leaving
        // it on a 4-tuple that no longer exists until the idle timeout notices.
        // Unlike the supervised proxy there is nothing here to redial, so a
        // migration that does not take ends with the session closed and the
        // caller rebuilding the datapath, which is what any tunnel loss already
        // asks of it. Armed after the killswitch so the host is fail-closed for
        // the whole window the watchdog can act in.
        datapath.watch(tokio::spawn(crate::supervisor::watch_datapath_migration(
            crate::supervisor::NetworkWatch::system(),
            datapath.session(),
            migration_policy,
        )));

        Ok(TunDatapathHandle {
            datapath,
            route_guard,
            dns_guard,
            #[cfg(target_os = "macos")]
            carrier_route,
            killswitch,
        })
    }

    /// Starts the non-root proxy datapath over a multihop tunnel to `exit`. Same
    /// shape as [`Self::start_proxy`] but every packet is HPKE-sealed, so it
    /// works against production exits.
    ///
    /// # Errors
    ///
    /// [`SdkError::ExitDnsDisabled`] if the exit runs no DNS forwarder and no
    /// resolver override is set, [`SdkError::Multihop`] from the tunnel, or
    /// [`SdkError::Proxy`] if the local listener cannot bind.
    pub async fn start_proxy(
        &self,
        circuit: &Circuit,
        cfg: &warren_net::ProxyConfig,
    ) -> Result<ProxyHandle, SdkError> {
        let exit = circuit.dialed_exit();
        ensure_dns_reachable(exit.dns_disabled, cfg)?;
        let sink = self.connect_multihop(exit).await?;
        // Capture the session's counters before the sink moves into the engine, so
        // the handle can expose live metrics for the datapath's lifetime.
        let metrics = sink.metrics();
        let (local_ip, prefix, gateway, ipv6) = addressing_from_session(sink.session());
        let mut handle = serve_proxy_over_sink(sink, local_ip, prefix, gateway, ipv6, cfg).await?;
        handle.metrics = Some(metrics);
        handle.entitlements = self.port_entitlements.clone();
        Ok(handle)
    }

    /// The `n` (>= 1) members of a bond to `exit`: the first dials as any
    /// session does, every other one joins what it was admitted on, so the
    /// exit resolves all of them to one serial (or one wallet) and one tunnel
    /// address.
    async fn connect_bonded_members(
        &self,
        exit: &VerifiedExit,
        n: usize,
    ) -> Result<Vec<MultihopPacketSink>, SdkError> {
        let first = self.connect_multihop(exit).await?;
        let mut joined = Vec::with_capacity(n.max(1));
        for _ in 1..n.max(1) {
            joined.push(
                self.connect_multihop_carried(exit, userland_carrier(exit), Some(first.session()))
                    .await?,
            );
        }
        joined.insert(0, first);
        Ok(joined)
    }

    /// Opens `n` (>= 1) multihop sessions to `exit` and bonds them into one
    /// [`warren_net::BondedPacketSink`]: outbound packets stripe across members,
    /// inbound packets merge. Every member uses this client's identity, so a real
    /// exit's sticky allocator assigns the bundle ONE tunnel IP. Lifts the single-
    /// connection bandwidth ceiling. Validate against a real exit before relying on
    /// the bundle's sticky-IP coherence.
    ///
    /// # Errors
    ///
    /// [`SdkError::Multihop`] if any member fails to establish.
    pub async fn connect_multihop_bonded(
        &self,
        exit: &VerifiedExit,
        n: usize,
    ) -> Result<warren_net::BondedPacketSink, SdkError> {
        Ok(warren_net::BondedPacketSink::new(
            self.connect_bonded_members(exit, n).await?,
        ))
    }

    /// Starts the non-root proxy datapath over a bonded set of `n` multihop
    /// sessions to `exit` (see [`Self::connect_multihop_bonded`]). Same shape as
    /// [`Self::start_proxy`] but traffic is striped across `n` tunnels.
    ///
    /// # Errors
    ///
    /// [`SdkError::Multihop`] from establishing a member, [`SdkError::ExitDnsDisabled`]
    /// per [`Self::start_proxy`], or [`SdkError::Proxy`] on a bind failure.
    pub async fn start_proxy_bonded(
        &self,
        circuit: &Circuit,
        n: usize,
        cfg: &warren_net::ProxyConfig,
    ) -> Result<ProxyHandle, SdkError> {
        let exit = circuit.dialed_exit();
        ensure_dns_reachable(exit.dns_disabled, cfg)?;
        let sinks = self.connect_bonded_members(exit, n).await?;
        // All members share the exit's sticky assignment; read it from the first,
        // and expose that member's metrics on the handle.
        let (local_ip, prefix, gateway, ipv6) = addressing_from_session(sinks[0].session());
        let metrics = sinks[0].metrics();
        let bond = warren_net::BondedPacketSink::new(sinks);
        let mut handle = serve_proxy_over_sink(bond, local_ip, prefix, gateway, ipv6, cfg).await?;
        handle.metrics = Some(metrics);
        handle.entitlements = self.port_entitlements.clone();
        Ok(handle)
    }

    /// Starts a *self-healing* multihop proxy datapath: it binds the local
    /// SOCKS5 (and optional HTTP CONNECT) listeners once, then keeps a sealed
    /// tunnel to `exit` up across drops, rebuilding the netstack from a freshly
    /// fetched `IpAssign` on each reconnect while the app-facing proxy address
    /// stays stable. Observe progress via [`SupervisedProxyHandle::watch_state`].
    ///
    /// Unlike [`Self::start_proxy`], the returned handle stays valid
    /// across reconnects: the app keeps pointing at the same proxy address and the
    /// datapath transparently re-establishes. Reconnection targets the same
    /// `exit`; the first attempt's failure is surfaced (the handle reports
    /// [`ConnectionState::Reconnecting`]) but does not error the call. For
    /// resilience to a permanently-unreachable exit, see
    /// [`Self::start_proxy_supervised_failover`].
    ///
    /// # Errors
    ///
    /// [`SdkError::ExitDnsDisabled`] if the exit runs no DNS forwarder and no
    /// resolver override is set, or [`SdkError::Proxy`] if a local listener cannot
    /// bind. Tunnel establishment happens in the background, so connect failures
    /// surface as state, not here.
    pub async fn start_proxy_supervised(
        &self,
        circuit: &Circuit,
        cfg: &warren_net::ProxyConfig,
    ) -> Result<SupervisedProxyHandle, SdkError> {
        ensure_dns_reachable(circuit.dialed_exit().dns_disabled, cfg)?;
        let listeners = crate::proxy::ProxyListeners::bind(cfg).await?;
        self.start_proxy_supervised_on(circuit, &listeners, cfg.dns_server)
            .await
    }

    /// [`Self::start_proxy_supervised`] over listeners the caller already
    /// holds. The caller keeps its clone of `listeners` across datapaths, so a
    /// full teardown and redial (a fresh client, a freshly resolved exit)
    /// never releases the ports or changes the credentials the clients were
    /// given. `dns_server` plays the role of [`warren_net::ProxyConfig::dns_server`].
    ///
    /// # Errors
    ///
    /// [`SdkError::ExitDnsDisabled`] if the exit runs no DNS forwarder and no
    /// resolver override is set. Tunnel establishment happens in the
    /// background, so connect failures surface as state, not here.
    pub async fn start_proxy_supervised_on(
        &self,
        circuit: &Circuit,
        listeners: &crate::proxy::ProxyListeners,
        dns_server: Option<std::net::Ipv4Addr>,
    ) -> Result<SupervisedProxyHandle, SdkError> {
        let exit = circuit.dialed_exit().clone();
        dns_reachable(exit.dns_disabled, dns_server.is_some())?;
        let auth = self.auth.clone();
        let auto_local_ip = self.auto_local_ip;
        let wants_ipv6 = self.wants_ipv6;
        let transport_config = self.transport_config.clone();
        let rtt_cache = Arc::clone(&self.rtt_cache);
        self.spawn_supervised(
            listeners.clone(),
            dns_server,
            move || {
                let auth = auth.clone();
                let exit = exit.clone();
                let transport_config = transport_config.clone();
                let rtt_cache = Arc::clone(&rtt_cache);
                async move {
                    establish_multihop(
                        auth,
                        &exit,
                        auto_local_ip,
                        wants_ipv6,
                        transport_config,
                        rtt_cache,
                    )
                    .await
                }
            },
            // One exit, fixed for the datapath's life: a drain has nowhere to
            // rotate, and every reconnect redials this exit, which refuses new
            // sessions for as long as it is drained. A host that wants the
            // signed exit list consulted pins through
            // `start_proxy_supervised_pinned` instead.
            || {},
            crate::supervisor::EgressProbeArm::Spawn,
        )
        .await
    }

    /// Self-healing multihop proxy with exit FAILOVER: same stable-listener,
    /// self-rebuilding datapath as [`Self::start_proxy_supervised`], but
    /// over a list of candidate `circuits` in priority order. It sticks with
    /// the first circuit that connects (stable egress), and moves to another
    /// only when that one fails to (re)establish or its exit is leaving. The
    /// app chooses the candidate set (for example every exit in the desired
    /// country), so egress stays within its constraints while a single broken
    /// or unreachable exit no longer wedges the datapath.
    ///
    /// Several circuits may leave by the same exit (the same exit through two
    /// entry relays). They are judged one by one, so a relay that does not
    /// answer costs its own circuit and no other, and a session that ends is
    /// rebuilt on the circuit that carried it. A drain takes every circuit of
    /// the draining exit out together, and they are dialed in turn from there.
    ///
    /// An exit that restarts keeps its session: the circuit that carried the
    /// last session is redialed for up to 5 s from its first redial, and only
    /// then does a failed redial send the datapath to the next circuit. A
    /// refusal that asks for another exit or carries the drain code moves on
    /// at once.
    ///
    /// # Errors
    ///
    /// [`SdkError::NoMultihopExit`] if `circuits` is empty; [`SdkError::Proxy`]
    /// if a local listener cannot bind. Connect failures surface as state, not
    /// here.
    pub async fn start_proxy_supervised_failover(
        &self,
        circuits: &[Circuit],
        cfg: &warren_net::ProxyConfig,
    ) -> Result<SupervisedProxyHandle, SdkError> {
        if circuits.is_empty() {
            return Err(SdkError::NoMultihopExit);
        }
        let exits: Vec<VerifiedExit> = circuits.iter().map(|c| c.dialed_exit().clone()).collect();
        // Without a DNS override, an exit that runs no in-tunnel forwarder
        // (`dns_disabled`) cannot resolve names, so drop such exits from the
        // rotation: otherwise failover could silently land on one and break name
        // resolution. With an override every exit can resolve, so keep them all.
        let exits = dns_capable_candidates(&exits, cfg.dns_server.is_some());
        if exits.is_empty() {
            return Err(SdkError::ExitDnsDisabled);
        }
        // An exit offering no seal at the client's floor is refused by every
        // dial, so the rotation never lands on one.
        let exits = seal_capable_candidates(&exits, self.auth.seal_floor());
        if exits.is_empty() {
            return Err(SdkError::Multihop(
                warren_transport::MultihopError::PostQuantumUnavailable,
            ));
        }
        let auth = self.auth.clone();
        let auto_local_ip = self.auto_local_ip;
        let wants_ipv6 = self.wants_ipv6;
        let transport_config = self.transport_config.clone();
        // The dial order: a candidate that connects is kept, one that fails is
        // set aside, and a drain advisory (ADR 36: the current exit is healthy
        // but leaving) sets every candidate of that exit aside at once, without
        // waiting for its hard-close to produce the `Err` that would.
        let rotation =
            crate::rotation::SharedRotation::new(exits.iter().map(|e| e.exit_id).collect());
        let leaving = rotation.clone();
        let rtt_cache = Arc::clone(&self.rtt_cache);
        let listeners = crate::proxy::ProxyListeners::bind(cfg).await?;
        self.spawn_supervised(
            listeners,
            cfg.dns_server,
            move || {
                let auth = auth.clone();
                let exits = exits.clone();
                let rotation = rotation.clone();
                let transport_config = transport_config.clone();
                let rtt_cache = Arc::clone(&rtt_cache);
                async move {
                    rotation
                        .dial(|idx| {
                            establish_multihop(
                                auth.clone(),
                                &exits[idx],
                                auto_local_ip,
                                wants_ipv6,
                                transport_config.clone(),
                                Arc::clone(&rtt_cache),
                            )
                        })
                        .await
                }
            },
            move || leaving.leave_exit(),
            crate::supervisor::EgressProbeArm::Spawn,
        )
        .await
    }

    /// Self-healing raw-IP datapath over one pinned circuit: `device` receives
    /// one epoch sink per (re)connect and is pumped against the tunnel, so it
    /// keeps serving its own clients while the supervisor rebuilds under it.
    ///
    /// The mirror of [`Self::start_proxy_supervised`] for a datapath that
    /// carries whole IP packets instead of terminating flows locally.
    ///
    /// # Errors
    ///
    /// [`SdkError::ExitDnsDisabled`] if the exit runs no DNS forwarder and the
    /// device's clients do not resolve elsewhere
    /// ([`PacketDatapathConfig::dns_override`]). Tunnel establishment happens in
    /// the background, so connect failures surface as state, not here.
    pub async fn start_packet_datapath_supervised<D: warren_net::EpochPacketDevice>(
        &self,
        circuit: &Circuit,
        device: D,
        cfg: &PacketDatapathConfig,
    ) -> Result<SupervisedPacketHandle, SdkError> {
        let exit = circuit.dialed_exit().clone();
        dns_reachable(exit.dns_disabled, cfg.dns_override)?;
        let auth = self.auth.clone();
        let auto_local_ip = self.auto_local_ip;
        let wants_ipv6 = self.wants_ipv6;
        let transport_config = self.transport_config.clone();
        let rtt_cache = Arc::clone(&self.rtt_cache);
        let socket_bypass = cfg.socket_bypass;
        self.spawn_supervised_packet(
            device,
            cfg,
            move || {
                let auth = auth.clone();
                let exit = exit.clone();
                let transport_config = transport_config.clone();
                let rtt_cache = Arc::clone(&rtt_cache);
                async move {
                    establish_multihop_with_bypass(
                        auth,
                        &exit,
                        auto_local_ip,
                        wants_ipv6,
                        transport_config,
                        rtt_cache,
                        socket_bypass,
                    )
                    .await
                }
            },
            // Single pinned exit: a drain has nowhere to rotate.
            || {},
        )
        .await
    }

    /// [`Self::start_packet_datapath_supervised`] with exit FAILOVER over a
    /// candidate list in priority order, with the dial order of
    /// [`Self::start_proxy_supervised_failover`]: it sticks with the first
    /// circuit that connects and moves to another only when that one fails to
    /// (re)establish or its exit is leaving.
    ///
    /// # Errors
    ///
    /// [`SdkError::NoMultihopExit`] if `circuits` is empty, or
    /// [`SdkError::ExitDnsDisabled`] if no candidate can resolve names and the
    /// device's clients do not resolve elsewhere.
    pub async fn start_packet_datapath_supervised_failover<D: warren_net::EpochPacketDevice>(
        &self,
        circuits: &[Circuit],
        device: D,
        cfg: &PacketDatapathConfig,
    ) -> Result<SupervisedPacketHandle, SdkError> {
        if circuits.is_empty() {
            return Err(SdkError::NoMultihopExit);
        }
        let exits: Vec<VerifiedExit> = circuits.iter().map(|c| c.dialed_exit().clone()).collect();
        // Same rule as the proxy rotation: without an override, an exit that
        // runs no in-tunnel forwarder cannot resolve names, so it is dropped
        // from the rotation rather than silently landed on.
        let exits = dns_capable_candidates(&exits, cfg.dns_override);
        if exits.is_empty() {
            return Err(SdkError::ExitDnsDisabled);
        }
        // An exit offering no seal at the client's floor is refused by every
        // dial, so the rotation never lands on one.
        let exits = seal_capable_candidates(&exits, self.auth.seal_floor());
        if exits.is_empty() {
            return Err(SdkError::Multihop(
                warren_transport::MultihopError::PostQuantumUnavailable,
            ));
        }
        let auth = self.auth.clone();
        let auto_local_ip = self.auto_local_ip;
        let wants_ipv6 = self.wants_ipv6;
        let transport_config = self.transport_config.clone();
        let socket_bypass = cfg.socket_bypass;
        let rotation =
            crate::rotation::SharedRotation::new(exits.iter().map(|e| e.exit_id).collect());
        let leaving = rotation.clone();
        let rtt_cache = Arc::clone(&self.rtt_cache);
        self.spawn_supervised_packet(
            device,
            cfg,
            move || {
                let auth = auth.clone();
                let exits = exits.clone();
                let rotation = rotation.clone();
                let transport_config = transport_config.clone();
                let rtt_cache = Arc::clone(&rtt_cache);
                async move {
                    rotation
                        .dial(|idx| {
                            establish_multihop_with_bypass(
                                auth.clone(),
                                &exits[idx],
                                auto_local_ip,
                                wants_ipv6,
                                transport_config.clone(),
                                Arc::clone(&rtt_cache),
                                socket_bypass,
                            )
                        })
                        .await
                }
            },
            move || leaving.leave_exit(),
        )
        .await
    }

    /// Spawns the supervisor over `device` and returns the
    /// [`SupervisedPacketHandle`]. Shared by the single-exit and failover
    /// packet datapaths; only the (re)connect closure differs.
    async fn spawn_supervised_packet<D, F, Fut, DR>(
        &self,
        device: D,
        cfg: &PacketDatapathConfig,
        connect: F,
        on_drain: DR,
    ) -> Result<SupervisedPacketHandle, SdkError>
    where
        D: warren_net::EpochPacketDevice,
        F: FnMut() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<EstablishedTunnel<MultihopPacketSink>, SdkError>>
            + Send,
        DR: Fn() + Send + 'static,
    {
        self.spawn_supervised_raw(
            |addressing_tx, stats, entitlements| {
                crate::supervisor::PacketDatapath::new(device, addressing_tx, stats, entitlements)
            },
            packet_migration_policy(cfg),
            connect,
            on_drain,
        )
        .await
    }

    /// Spawns the supervisor over the raw-IP datapath `make` builds from the
    /// handle's addressing sender, pump counters and port entitlements, and
    /// returns the [`SupervisedPacketHandle`]. Shared by the packet datapaths
    /// over a [`warren_net::EpochPacketDevice`] and the privileged TUN
    /// datapath; `migration` is the escape a network-change rebind reapplies.
    pub(crate) async fn spawn_supervised_raw<P, MK, F, Fut, DR>(
        &self,
        make: MK,
        migration: crate::supervisor::MigrationPolicy,
        connect: F,
        on_drain: DR,
    ) -> Result<SupervisedPacketHandle, SdkError>
    where
        P: crate::supervisor::EpochDatapath<
                MultihopPacketSink,
                Forwarder = crate::supervisor::PacketForwarder,
            > + 'static,
        MK: FnOnce(
            tokio::sync::watch::Sender<Option<warren_net::EpochAddressing>>,
            Arc<warren_net::PumpStats>,
            Option<crate::entitlements::PortEntitlements>,
        ) -> P,
        F: FnMut() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<EstablishedTunnel<MultihopPacketSink>, SdkError>>
            + Send,
        DR: Fn() + Send + 'static,
    {
        let pump_stats = std::sync::Arc::new(warren_net::PumpStats::default());
        let datapath_stats = std::sync::Arc::clone(&pump_stats);
        let (state_tx, state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
        let drain_fraction = self.drain_fraction();
        let (forwarder_tx, forwarder_rx) = tokio::sync::watch::channel(None);
        let (addressing_tx, addressing_rx) = tokio::sync::watch::channel(None);
        let (metrics_tx, metrics_rx) = tokio::sync::watch::channel(None);
        let (migration_tx, migration_rx) = tokio::sync::watch::channel(None);
        let (fatal_tx, fatal_rx) = tokio::sync::watch::channel(None);
        let (epoch_end_tx, epoch_end_rx) = tokio::sync::watch::channel(None);
        let reconnect_request = std::sync::Arc::new(tokio::sync::Notify::new());
        let supervisor_reconnect = std::sync::Arc::clone(&reconnect_request);
        let entitlements = self.port_entitlements.clone();
        let datapath = make(addressing_tx, datapath_stats, entitlements);
        let task = tokio::spawn(async move {
            crate::supervisor::supervise_datapath(
                datapath,
                crate::supervisor::SupervisorOutputs {
                    state_tx,
                    forwarder_tx,
                    metrics_tx,
                    migration_tx,
                    fatal_tx,
                    epoch_end_tx,
                    egress_probe: crate::supervisor::EgressProbeArm::Spawn,
                    reconnect_request: supervisor_reconnect,
                    wake: Default::default(),
                },
                crate::supervisor::EpochGuards {
                    // Reserve-then-switch is off by default, as on the proxy
                    // path: the candidate pre-flight it needs is not live yet.
                    pre_migrate: None,
                    // A moved default path migrates the live session and,
                    // failing that, redials at once.
                    network_watch: Some(crate::supervisor::NetworkWatch::system()),
                    migration,
                    drain_fraction,
                },
                connect,
                on_drain,
            )
            .await;
        });

        Ok(SupervisedPacketHandle {
            state_rx,
            forwarder_rx,
            addressing_rx,
            metrics_rx,
            migration_rx,
            fatal_rx,
            epoch_end_rx,
            reconnect_request,
            pump_stats,
            handed_out: crate::supervisor::HandedOut::default(),
            task,
        })
    }

    /// Spawns the supervisor over `connect` behind the stable `listeners`, and
    /// returns the [`SupervisedProxyHandle`]. Shared by the single-exit and
    /// failover supervised datapaths; only the (re)connect closure differs.
    async fn spawn_supervised<F, Fut, D>(
        &self,
        listeners: crate::proxy::ProxyListeners,
        dns_server: Option<std::net::Ipv4Addr>,
        connect: F,
        on_drain: D,
        egress_probe: crate::supervisor::EgressProbeArm,
    ) -> Result<SupervisedProxyHandle, SdkError>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<EstablishedTunnel<MultihopPacketSink>, SdkError>>
            + Send,
        D: Fn() + Send + 'static,
    {
        let local_addr = listeners.socks5_addr();
        let http_addr = listeners.http_addr();
        let credentials = listeners.credentials().clone();

        let (state_tx, state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
        let drain_fraction = self.drain_fraction();
        let (pin_state_rx, follow) = crate::pin::follow_unpinned(state_rx.clone());
        let pin_task = tokio::spawn(follow);
        let (forwarder_tx, forwarder_rx) = tokio::sync::watch::channel(None);
        let (metrics_tx, metrics_rx) = tokio::sync::watch::channel(None);
        let (migration_tx, migration_rx) = tokio::sync::watch::channel(None);
        let (fatal_tx, fatal_rx) = tokio::sync::watch::channel(None);
        let (epoch_end_tx, epoch_end_rx) = tokio::sync::watch::channel(None);
        let reconnect_request = std::sync::Arc::new(tokio::sync::Notify::new());
        let supervisor_reconnect = std::sync::Arc::clone(&reconnect_request);
        let entitlements = self.port_entitlements.clone();
        let stand_aside_api_base = self.stand_aside_api_base.clone();
        let (system_exit_tx, system_exit_rx) = tokio::sync::watch::channel(None);
        let task = tokio::spawn(async move {
            // The verdict stays `None` for a proxy not built to stand aside, which
            // lets every (re)connect through the gate untouched.
            let (verdict_tx, verdict_rx) = tokio::sync::watch::channel(None);
            let wake = Arc::new(tokio::sync::Notify::new());
            let _stand_aside = spawn_stand_aside(
                stand_aside_api_base.as_deref(),
                verdict_tx,
                system_exit_tx,
                &listeners,
                &verdict_rx,
                &wake,
            );
            let gate_state = state_tx.clone();
            let mut connect = connect;
            let connect = move || {
                let verdict = verdict_rx.clone();
                let state = gate_state.clone();
                let attempt = connect();
                async move {
                    crate::supervisor::stand_aside_while_host_route_is_warren(verdict, &state)
                        .await;
                    attempt.await
                }
            };
            supervise_proxy(
                listeners,
                dns_server,
                entitlements,
                crate::supervisor::SupervisorOutputs {
                    state_tx,
                    forwarder_tx,
                    metrics_tx,
                    migration_tx,
                    fatal_tx,
                    epoch_end_tx,
                    egress_probe,
                    reconnect_request: supervisor_reconnect,
                    wake,
                },
                crate::supervisor::EpochGuards::userland_proxy(
                    crate::supervisor::DialNesting::system(),
                    drain_fraction,
                ),
                connect,
                on_drain,
            )
            .await;
        });

        Ok(SupervisedProxyHandle {
            local_addr,
            http_addr,
            credentials,
            state_rx,
            forwarder_rx,
            metrics_rx,
            migration_rx,
            fatal_rx,
            epoch_end_rx,
            reconnect_request,
            system_exit_rx,
            pin_state_rx,
            exit_rx: tokio::sync::watch::channel(None).1,
            pin_task: Some(pin_task),
            handed_out: crate::supervisor::HandedOut::default(),
            task,
        })
    }
}

impl<T> WarrenClient<T> {
    /// The draw a supervised datapath spreads a drain reconnect with.
    fn drain_fraction(&self) -> crate::supervisor::DrainFraction {
        #[cfg(test)]
        if let Some(fraction) = self.drain_fraction {
            return crate::supervisor::DrainFraction(fraction);
        }
        crate::supervisor::DrainFraction::default()
    }

    /// This client spreading every drain reconnect with `fraction`.
    #[cfg(test)]
    pub(crate) fn with_drain_fraction(mut self, fraction: fn() -> f64) -> Self {
        self.drain_fraction = Some(fraction);
        self
    }
}

impl<T: HttpTransport + 'static> WarrenClient<T> {
    /// Self-healing multihop proxy pinned to an exit or a location, under an
    /// explicit [`PinPolicy`](crate::PinPolicy).
    ///
    /// Unlike [`Self::start_proxy_supervised_on`], which redials one exit
    /// chosen up front, every (re)connect picks its exit from the signed exit
    /// list, re-read when the one held is two minutes old, after a failed dial
    /// or a drain (an advisory, a refused dial, a drain close), and, while the
    /// pin is withdrawn, on the pacing described on
    /// [`PinPolicy`](crate::PinPolicy). An exit the list read last withdraws
    /// (inactive, or stale) is not dialled, until that list passes its signed
    /// expiry with no fresher one readable (the pin then wins; see the `pin`
    /// module). Failed dials alone never move the proxy off its pin.
    /// [`SupervisedProxyHandle::watch_pin_state`] says when the pinned
    /// location is under maintenance.
    ///
    /// # Errors
    ///
    /// [`SdkError::Proxy`] if a local listener cannot bind. Connect failures,
    /// and a pin with nothing servable, surface as state, not here.
    pub async fn start_proxy_supervised_pinned(
        self: Arc<Self>,
        pin: crate::ExitPin,
        policy: crate::PinPolicy,
        listeners: &crate::proxy::ProxyListeners,
        dns_server: Option<std::net::Ipv4Addr>,
    ) -> Result<SupervisedProxyHandle, SdkError> {
        let fetch = self.roster_fetch();
        self.start_pinned_with(pin, policy, listeners, dns_server, fetch)
            .await
    }

    /// How a pinned datapath reads the signed exit list and the multihop
    /// directory through this client.
    pub(crate) fn roster_fetch(self: &Arc<Self>) -> crate::pin::RosterFetch {
        let client = Arc::clone(self);
        Arc::new(move || {
            let client = Arc::clone(&client);
            Box::pin(async move { Ok(client.read_fleet().await?.1) })
        })
    }

    /// [`Self::start_proxy_supervised_pinned`] reading the list through
    /// `fetch`.
    pub(crate) async fn start_pinned_with(
        self: Arc<Self>,
        pin: crate::ExitPin,
        policy: crate::PinPolicy,
        listeners: &crate::proxy::ProxyListeners,
        dns_server: Option<std::net::Ipv4Addr>,
        fetch: crate::pin::RosterFetch,
    ) -> Result<SupervisedProxyHandle, SdkError> {
        self.start_pinned_probed(
            pin,
            policy,
            listeners,
            dns_server,
            fetch,
            crate::supervisor::EgressProbeArm::Spawn,
        )
        .await
    }

    /// [`Self::start_pinned_with`] arming the egress probe as `egress_probe`
    /// says.
    pub(crate) async fn start_pinned_probed(
        self: Arc<Self>,
        pin: crate::ExitPin,
        policy: crate::PinPolicy,
        listeners: &crate::proxy::ProxyListeners,
        dns_server: Option<std::net::Ipv4Addr>,
        fetch: crate::pin::RosterFetch,
        egress_probe: crate::supervisor::EgressProbeArm,
    ) -> Result<SupervisedProxyHandle, SdkError> {
        let connector = crate::pin::PinnedConnector::new(
            pin,
            policy,
            dns_server.is_none(),
            self.auth.seal_floor(),
            fetch,
        )
        .with_signed_floors(self.auth.floors.clone())
        .starting_from(self.held_fleet());
        self.start_pinned_on(connector, listeners, dns_server, egress_probe)
            .await
    }

    /// [`Self::start_pinned_probed`] over a connector built by the caller.
    pub(crate) async fn start_pinned_on(
        self: Arc<Self>,
        connector: crate::pin::PinnedConnector,
        listeners: &crate::proxy::ProxyListeners,
        dns_server: Option<std::net::Ipv4Addr>,
        egress_probe: crate::supervisor::EgressProbeArm,
    ) -> Result<SupervisedProxyHandle, SdkError> {
        let connector = Arc::new(connector);
        let auth = self.auth.clone();
        let auto_local_ip = self.auto_local_ip;
        let wants_ipv6 = self.wants_ipv6;
        let transport_config = self.transport_config.clone();
        let rtt_cache = Arc::clone(&self.rtt_cache);
        let drained = Arc::clone(&connector);
        let epoch_ends = crate::pin::EpochEnds::default();
        let connect = crate::pin::pinned_dials(
            Arc::clone(&connector),
            Arc::clone(&epoch_ends),
            move |exit: VerifiedExit| {
                let auth = auth.clone();
                let transport_config = transport_config.clone();
                let rtt_cache = Arc::clone(&rtt_cache);
                async move {
                    establish_multihop(
                        auth,
                        &exit,
                        auto_local_ip,
                        wants_ipv6,
                        transport_config,
                        rtt_cache,
                    )
                    .await
                }
            },
        );
        let mut handle = self
            .spawn_supervised(
                listeners.clone(),
                dns_server,
                connect,
                // A drain advisory, an egress-dead conviction or a reselect
                // verdict: the next pick decides on a freshly read list.
                move || drained.read_asked("the exit is being left"),
                egress_probe,
            )
            .await?;
        let _ = epoch_ends.set(std::sync::Mutex::new(handle.watch_epoch_end()));
        // The unpinned reading spawned with the handle gives way to the pin's.
        if let Some(unpinned) = handle.pin_task.take() {
            unpinned.abort();
        }
        handle.pin_state_rx = connector.watch_state();
        handle.exit_rx = connector.watch_exit();
        let reconnect = Arc::clone(&handle.reconnect_request);
        handle.pin_task = Some(crate::pin::spawn_pin_followers(
            connector,
            handle.watch_state(),
            move || reconnect.notify_one(),
        ));
        Ok(handle)
    }
}

/// Arms the stand-aside of a supervised proxy: the host-route watcher, and the
/// server that carries the listeners through that route while it exits through
/// Warren. `None` (not built to stand aside, or no transport to check with)
/// arms nothing and keeps `verdict_tx` alive, so the verdict stays `None`.
fn spawn_stand_aside(
    api_base: Option<&str>,
    verdict_tx: tokio::sync::watch::Sender<Option<crate::host_route::HostRoute>>,
    exit_tx: tokio::sync::watch::Sender<Option<crate::SystemExit>>,
    listeners: &crate::proxy::ProxyListeners,
    verdict_rx: &tokio::sync::watch::Receiver<Option<crate::host_route::HostRoute>>,
    wake: &Arc<tokio::sync::Notify>,
) -> StandAside {
    #[cfg(feature = "reqwest-transport")]
    if let Some(api_base) = api_base {
        let watcher = tokio::spawn(crate::host_route::watch_host_route(
            crate::host_route::SystemHostRoute::new(api_base),
            verdict_tx,
            exit_tx,
        ));
        let server = tokio::spawn(crate::supervisor::serve_through_host_route(
            listeners.clone(),
            verdict_rx.clone(),
            std::net::SocketAddr::new(
                std::net::IpAddr::V4(warrenguard_config::TUNNEL_GATEWAY_IP),
                53,
            ),
            Arc::clone(wake),
        ));
        return StandAside {
            _tasks: Some((
                crate::supervisor::AbortOnDrop(watcher),
                crate::supervisor::AbortOnDrop(server),
            )),
            _idle_verdict: None,
        };
    }
    let _ = (api_base, exit_tx, listeners, verdict_rx, wake);
    StandAside {
        _tasks: None,
        _idle_verdict: Some(verdict_tx),
    }
}

/// What [`spawn_stand_aside`] keeps alive for the life of the supervisor: the
/// watcher and the server when armed, else the verdict's sender, whose drop
/// would read as a verdict gone rather than one never given.
struct StandAside {
    _tasks: Option<(
        crate::supervisor::AbortOnDrop,
        crate::supervisor::AbortOnDrop,
    )>,
    _idle_verdict: Option<tokio::sync::watch::Sender<Option<crate::host_route::HostRoute>>>,
}

#[cfg(feature = "reqwest-transport")]
fn warren_api_default_base() -> String {
    crate::product::API_URL.to_owned()
}

#[cfg(not(feature = "reqwest-transport"))]
fn warren_api_default_base() -> String {
    String::new()
}

/// How a supervised raw-IP datapath is configured.
///
/// Deliberately smaller than [`ProxyConfig`](warren_net::ProxyConfig): a device
/// that carries whole packets binds no listener and needs no resolver of the
/// SDK's choosing.
#[derive(Debug, Clone, Copy, Default)]
pub struct PacketDatapathConfig {
    /// True when the device's clients resolve names somewhere other than the
    /// exit forwarder, which lets an exit that runs no forwarder stay in the
    /// rotation (the same rule as `ProxyConfig::dns_server`).
    pub dns_override: bool,
    /// Marks or binds the carrier socket so a client of this device, whose own
    /// default route points into it, cannot capture the datapath's own QUIC
    /// datagrams (`SO_MARK` on Linux, `IP_BOUND_IF` on macOS, `IP_UNICAST_IF`
    /// on Windows). `None` for a device whose clients capture no route: its
    /// carrier then goes where the host goes, inside the system Warren tunnel
    /// while the host routes through one, as a proxy's does.
    pub socket_bypass: Option<SocketBypass>,
}

/// The carrier of a userland dial to `exit`: it installs no OS tunnel, so its
/// QUIC socket has nothing to escape from and goes where the host goes, inside
/// the system Warren tunnel while the host routes through one
/// ([`DialNesting::carrier_for`](crate::supervisor::DialNesting::carrier_for)).
fn userland_carrier(exit: &VerifiedExit) -> crate::supervisor::DialCarrier {
    crate::supervisor::DialNesting::system().carrier_for(None, exit.endpoint.ip())
}

/// How a raw-IP datapath's migration rebind binds its fresh socket.
///
/// The initial dial marks its carrier socket from the same configuration
/// (`establish_multihop_with_bypass`); the rebind that follows a network change
/// binds a FRESH socket, and a device whose clients point their default route
/// into it captures anything unmarked, which is the hairpin
/// [`PacketDatapathConfig::socket_bypass`] exists to prevent. A device with no
/// bypass rebinds where its dial went, inside the system Warren tunnel while
/// the host routes through one. No `<exit>/32` escape: the SDK installs no
/// host route on this path, the device owns its own routing.
pub(crate) fn packet_migration_policy(
    cfg: &PacketDatapathConfig,
) -> crate::supervisor::MigrationPolicy {
    crate::supervisor::DialNesting::system().migration_policy(cfg.socket_bypass)
}

/// The candidates this client can seal at or above `floor`
/// ([`warren_transport::exit_offers_seal_at`]): an automatic choice never
/// lands on an exit the dial would refuse.
pub(crate) fn seal_capable_candidates(
    exits: &[VerifiedExit],
    floor: warren_transport::KemSuite,
) -> Vec<VerifiedExit> {
    exits
        .iter()
        .filter(|e| warren_transport::exit_offers_seal_at(floor, e.exit_mlkem768_pubkey.as_deref()))
        .cloned()
        .collect()
}

/// The failover candidates that can resolve DNS over the tunnel: with an
/// override every exit qualifies, otherwise only exits that run the in-tunnel
/// forwarder (`!dns_disabled`). Keeps failover from rotating onto an exit that
/// would silently break name resolution (the per-rotation analogue of
/// [`ensure_dns_reachable`]).
pub(crate) fn dns_capable_candidates(
    exits: &[VerifiedExit],
    has_dns_override: bool,
) -> Vec<VerifiedExit> {
    if has_dns_override {
        exits.to_vec()
    } else {
        exits.iter().filter(|e| !e.dns_disabled).cloned().collect()
    }
}

/// Fails closed when an exit runs no DNS forwarder and the caller supplied no
/// override resolver: starting the datapath anyway would leave every name-based
/// connection silently unresolvable. (In proxy mode lookups never touch the host
/// resolver, so this is a fail-fast usability guard, not a leak fix; the leak
/// concern is the privileged TUN backend's, which is deferred.)
pub(crate) fn ensure_dns_reachable(
    dns_disabled: bool,
    cfg: &warren_net::ProxyConfig,
) -> Result<(), SdkError> {
    dns_reachable(dns_disabled, cfg.dns_server.is_some())
}

/// The rule behind [`ensure_dns_reachable`], over the plain fact of an
/// override, so every datapath applies the same one whatever shape its config
/// has.
pub(crate) fn dns_reachable(dns_disabled: bool, has_override: bool) -> Result<(), SdkError> {
    if dns_disabled && !has_override {
        return Err(SdkError::ExitDnsDisabled);
    }
    Ok(())
}

/// Current Unix time in seconds; `0` if the clock is before the epoch (which
/// makes `is_expired` conservatively treat the list as not-yet-expired rather
/// than spuriously rejecting it).
/// How the multihop DAITA defense is armed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DaitaMode {
    /// No defense requested.
    Off,
    /// Default: advertise support, the exit samples and returns the machine
    /// (the production-proven negotiated model).
    Negotiated,
    /// Explicit override: client-side unilateral pick of a named machine.
    LocalPick(String),
}

/// Resolves the arming mode from the builder switches. A named machine
/// implies the override; plain `.daita()` negotiates.
pub(crate) fn daita_mode(daita: bool, machine: Option<&str>) -> DaitaMode {
    match (daita, machine) {
        (false, _) => DaitaMode::Off,
        (true, None) => DaitaMode::Negotiated,
        (true, Some(name)) => DaitaMode::LocalPick(name.to_owned()),
    }
}

pub(crate) fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The policy a relay list passes from either route: not past its signed
/// expiry, not below the generation floor the client reached.
fn accept_relay_list(expires_at: u64, generation: u64, floor: u64) -> Result<(), SdkError> {
    if now_unix_secs() >= expires_at {
        return Err(SdkError::StaleRelayList);
    }
    if generation < floor {
        return Err(SdkError::RolledBackRelayList {
            got: generation,
            floor,
        });
    }
    Ok(())
}

/// The policy a multi-hop directory passes from either route: not past its
/// signed expiry, not below the directory's own generation floor.
fn accept_multihop_directory(expires_at: u64, generation: u64, floor: u64) -> Result<(), SdkError> {
    if now_unix_secs() >= expires_at {
        return Err(SdkError::StaleMultihopDirectory);
    }
    if generation < floor {
        return Err(SdkError::RolledBackMultihopDirectory {
            got: generation,
            floor,
        });
    }
    Ok(())
}

/// The ONE wiring of a measured path RTT into the client store, shared by
/// every datapath (client connects and the supervised reconnect loop).
/// Best effort: a poisoned lock is silently skipped (the store is an
/// optimisation, never load-bearing).
pub(crate) fn record_rtt_in(
    cache: &Arc<Mutex<RttCache>>,
    endpoint_id: [u8; 32],
    rtt: std::time::Duration,
) {
    let rtt_ms = u32::try_from(rtt.as_millis()).unwrap_or(u32::MAX);
    if let Ok(mut cache) = cache.lock() {
        cache.record(endpoint_id, rtt_ms, now_unix_secs());
    }
}

/// Sink observer recording the session's parting RTT under `endpoint_id`
/// when the datapath drops, so a long session's final measurement reaches
/// the store, not just the connect-time one.
pub(crate) fn close_rtt_recorder_for(
    cache: &Arc<Mutex<RttCache>>,
    endpoint_id: [u8; 32],
) -> warren_net::CloseRttObserver {
    let cache = Arc::clone(cache);
    Box::new(move |rtt_ms| {
        if let Ok(mut cache) = cache.lock() {
            cache.record(endpoint_id, rtt_ms, now_unix_secs());
        }
    })
}

/// The Linux carrier-socket bypass given the physical interface index (unused on
/// Linux: the escape is keyed on the fwmark, not the interface), delegating to the
/// engine's single picker so the SDK never re-derives the `SO_MARK` mechanism.
/// macOS deliberately uses no socket bypass (the `IP_BOUND_IF` bind
/// black-holes egress on multi-interface hosts); its carrier
/// escapes via a `<exit>/32` host route instead (see [`crate::tun_setup`]).
#[cfg(all(feature = "experimental-tun", target_os = "linux"))]
pub(crate) fn socket_bypass_from_ifindex(ifindex: u32) -> SocketBypass {
    warrenguard_route_split::socket_bypass::tunnel_socket_bypass(ifindex)
}

/// Builds the killswitch options the privileged datapath installs (single-homed
/// in `warrenguard-killswitch-os`). The carrier accept keys on the Linux socket
/// mark when the carrier is bound (Port Fail / TunnelCrack ServerIP fix), and
/// falls back to the legacy destination accept when there is no bind (macOS,
/// where the unbound carrier escapes via the `<exit>/32` route). Shared with the
/// tests so they pin the rendered Home A ruleset against the real construction.
#[cfg(all(unix, feature = "experimental-tun"))]
pub(crate) fn build_killswitch_opts(
    exit_ip: std::net::IpAddr,
    dev: &str,
    socket_bypass: Option<SocketBypass>,
) -> warrenguard_killswitch_os::KillswitchOpts {
    warrenguard_killswitch_os::KillswitchOpts {
        exit_addrs: vec![exit_ip],
        tun_name: dev.to_owned(),
        allow_lan: false,
        allow_dhcp: false,
        socket_mark: socket_bypass.and_then(|b| b.fwmark()),
        // Both stay unset together: without an interface the macOS pass keeps
        // the destination-only shape, which a uid would not narrow.
        phys_iface: None,
        carrier_uid: None,
    }
}

/// Arms the fail-closed killswitch ONLY once `verify` has proven the datapath
/// forwards, and never otherwise. On a failed verification, or a killswitch
/// install error, it runs `abort` (tearing down the forwarding tasks) and returns
/// the error WITHOUT a killswitch, so a datapath that never comes up fails OPEN,
/// leaving the host as found rather than stranded behind a fail-closed anchor with
/// a dead tunnel (arming before egress is verified strands the host exactly that
/// way). Generic over the killswitch type so this ordering invariant is unit
/// tested with fakes: `start_tun_multihop` itself needs a real device + privilege.
#[cfg(all(unix, feature = "experimental-tun"))]
pub(crate) async fn arm_killswitch_on_verified_egress<K, VFut, AFut>(
    verify: impl FnOnce() -> VFut,
    arm: impl FnOnce() -> AFut,
    abort: impl FnOnce(),
) -> Result<K, SdkError>
where
    VFut: std::future::Future<Output = Result<(), SdkError>>,
    AFut: std::future::Future<Output = Result<K, SdkError>>,
{
    if let Err(e) = verify().await {
        abort();
        return Err(e);
    }
    match arm().await {
        Ok(killswitch) => Ok(killswitch),
        Err(e) => {
            abort();
            Err(e)
        }
    }
}

/// Total wall-clock budget for [`verify_tunnel_egress`]: a freshly dialled circuit
/// can take a beat to forward its first datagrams, so retry within this window.
#[cfg(all(unix, feature = "experimental-tun"))]
const TUN_EGRESS_VERIFY_BUDGET: std::time::Duration = std::time::Duration::from_secs(12);
/// Gap between egress-verification attempts within the budget.
#[cfg(all(unix, feature = "experimental-tun"))]
const TUN_EGRESS_VERIFY_RETRY_GAP: std::time::Duration = std::time::Duration::from_millis(500);
/// Per-attempt wait for an in-tunnel DNS answer (two sends inside).
#[cfg(all(unix, feature = "experimental-tun"))]
const TUN_EGRESS_VERIFY_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
/// Retransmit offset of the second datagram in one attempt, so a single lost UDP
/// packet does not fail the attempt.
#[cfg(all(unix, feature = "experimental-tun"))]
const TUN_EGRESS_VERIFY_RETRANSMIT: std::time::Duration = std::time::Duration::from_millis(1500);
/// Name the verification resolves: Warren infrastructure, queried against Warren's
/// own exit resolver, so no third party learns anything.
#[cfg(all(unix, feature = "experimental-tun"))]
const TUN_EGRESS_VERIFY_QNAME: &str = "warrenbrowse.com";

/// Proves the freshly brought-up TUN datapath actually forwards, by resolving a
/// name through the in-tunnel gateway resolver ([`TUNNEL_GATEWAY_IP`]). The
/// gateway is reachable only across the new device (its point-to-point peer, and
/// the `/1` split capture), so a genuine matching DNS answer proves the whole
/// chain: device up + addressed, routes captured, and the exit decapsulating and
/// forwarding. Retried over [`TUN_EGRESS_VERIFY_BUDGET`].
///
/// Strict on purpose, unlike the periodic liveness
/// [`warren_transport::egress_probe::probe_gateway_dns`] which reports inconclusive
/// local errors as alive: this gates arming the killswitch, so a bind/connect/send
/// failure or no answer is "not proven" and must fail open.
///
/// # Errors
///
/// [`SdkError::Tun`] if no in-tunnel DNS answer arrives within the budget.
#[cfg(all(unix, feature = "experimental-tun"))]
pub(crate) async fn verify_tunnel_egress() -> Result<(), SdkError> {
    let gateway = SocketAddr::new(std::net::IpAddr::V4(TUNNEL_GATEWAY_IP), 53);
    let deadline = tokio::time::Instant::now() + TUN_EGRESS_VERIFY_BUDGET;
    loop {
        if probe_gateway_dns_strict(gateway).await {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(SdkError::Tun(std::io::Error::other(
                "tunnel egress not verified: no in-tunnel DNS answer, the datapath \
                 is not forwarding",
            )));
        }
        tokio::time::sleep(TUN_EGRESS_VERIFY_RETRY_GAP).await;
    }
}

/// One strict in-tunnel DNS round trip to `gateway`: `true` only on a genuine
/// matching answer. A local socket error (bind/connect/send) or a timeout is
/// `false` (not proven), because a false positive here would arm the killswitch on
/// a dead datapath.
#[cfg(all(unix, feature = "experimental-tun"))]
async fn probe_gateway_dns_strict(gateway: SocketAddr) -> bool {
    use warren_transport::egress_probe::{build_dns_query, is_matching_response};

    let sock = match tokio::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).await {
        Ok(s) => s,
        Err(_) => return false,
    };
    if sock.connect(gateway).await.is_err() {
        return false;
    }
    let txid = next_probe_txid();
    let query = build_dns_query(txid, TUN_EGRESS_VERIFY_QNAME);
    if sock.send(&query).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    let deadline = tokio::time::Instant::now() + TUN_EGRESS_VERIFY_PROBE_TIMEOUT;
    let retransmit = tokio::time::sleep(TUN_EGRESS_VERIFY_RETRANSMIT);
    tokio::pin!(retransmit);
    let mut retransmitted = false;
    loop {
        tokio::select! {
            () = &mut retransmit, if !retransmitted => {
                retransmitted = true;
                let _ = sock.send(&query).await;
            }
            recv = sock.recv(&mut buf) => match recv {
                Ok(n) if is_matching_response(&buf[..n], txid) => return true,
                Ok(_) => {} // unrelated datagram, keep reading
                Err(_) => return false,
            },
            () = tokio::time::sleep_until(deadline) => return false,
        }
    }
}

/// A per-probe DNS transaction id. Seedless is fine: each probe uses a fresh
/// ephemeral source port, so a stale datagram from a prior probe never reaches
/// this socket; the id only guards against an unrelated in-flight answer within
/// one probe.
#[cfg(all(unix, feature = "experimental-tun"))]
fn next_probe_txid() -> u16 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed) as u16
}

/// macOS: RAII owner of the carrier host-route escape (`<exit>/32` via the
/// physical gateway). Its `Drop` removes the route, so it is torn down whether
/// `start_tun_multihop` returns early on a later setup failure or the datapath
/// handle is dropped.
#[cfg(all(unix, feature = "experimental-tun", target_os = "macos"))]
pub(crate) struct CarrierHostRoute {
    pub(crate) exit_ip: std::net::IpAddr,
}

#[cfg(all(unix, feature = "experimental-tun", target_os = "macos"))]
impl std::fmt::Debug for CarrierHostRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CarrierHostRoute").finish_non_exhaustive()
    }
}

#[cfg(all(unix, feature = "experimental-tun", target_os = "macos"))]
impl Drop for CarrierHostRoute {
    fn drop(&mut self) {
        crate::tun_setup::del_carrier_host_route_macos(self.exit_ip);
    }
}

/// The OS killswitch backend the datapath installs (pf sub-anchor on macOS, nft
/// table on Linux). Single-homed in `warrenguard-killswitch-os`.
#[cfg(all(unix, feature = "experimental-tun", target_os = "macos"))]
pub(crate) type KsBackend = warrenguard_killswitch_os::MacosKillswitch;
#[cfg(all(unix, feature = "experimental-tun", target_os = "linux"))]
pub(crate) type KsBackend = warrenguard_killswitch_os::LinuxKillswitch;

/// The running part of a privileged TUN datapath: the tasks that move its
/// packets (the migration watchdog, the pump between the device and the
/// tunnel, the device driver) and the session they carry. Its end is the
/// supervised handles' graceful end: the tasks stopped within the join bound,
/// then the session closed at its exit within the close budget. Dropped, it only aborts its tasks, and
/// the exit keeps the session (and its token serial) until its idle timeout.
#[cfg(all(unix, feature = "experimental-tun"))]
pub(crate) struct TunDatapath {
    /// Stopped in this order: the watchdog first, so nothing migrates the
    /// session while it closes.
    tasks: Vec<tokio::task::JoinHandle<()>>,
    /// Weak, so the datapath never keeps a torn-down tunnel alive.
    session: std::sync::Weak<MultihopSession>,
}

#[cfg(all(unix, feature = "experimental-tun"))]
impl TunDatapath {
    /// Starts moving packets between `device` and the tunnel `sink` carries.
    pub(crate) fn start<D>(
        device: D,
        framing: warren_tun::Framing,
        mtu: u16,
        sink: MultihopPacketSink,
    ) -> Self
    where
        D: warren_tun::RawTunDevice + std::os::fd::AsRawFd + Send + 'static,
    {
        let session = warren_net::PacketSink::multihop_session(&sink)
            .as_ref()
            .map(Arc::downgrade)
            .unwrap_or_default();
        let (tun_sink, bridge) = warren_net::tun_channels(device, framing, mtu);
        let driver = tokio::spawn(async move {
            let _ = bridge.run().await;
        });
        let pump = tokio::spawn(async move {
            let _ = warren_net::forward_bidirectional(tun_sink, sink).await;
        });
        Self {
            tasks: vec![pump, driver],
            session,
        }
    }

    /// The session the datapath carries, weakly.
    pub(crate) fn session(&self) -> std::sync::Weak<MultihopSession> {
        self.session.clone()
    }

    /// Adds the task that watches the session's path (the migration
    /// watchdog), stopped first at the end.
    pub(crate) fn watch(&mut self, watchdog: tokio::task::JoinHandle<()>) {
        self.tasks.insert(0, watchdog);
    }

    /// Aborts every task at once, closing the device and leaving the session
    /// to the exit's idle timeout.
    pub(crate) fn abort(&self) {
        for task in &self.tasks {
            task.abort();
        }
    }

    /// Stops the tasks and ends the session at its exit, bounded by the close
    /// budget. A second end has nothing left to stop or close.
    pub(crate) async fn end(&mut self) {
        self.take_end().await;
    }

    /// [`Self::end`] without an `.await`, run before this returns when the
    /// caller is on a multi-thread tokio runtime, in the background on another
    /// runtime, and the tasks aborted outside one.
    pub(crate) fn end_before_returning(&mut self) {
        let timing = crate::supervisor::EndTiming::BeforeReturning;
        if !crate::supervisor::run_end(timing, |_| self.take_end()) {
            self.abort();
        }
    }

    /// The supervised handles' end over this datapath's tasks and session,
    /// which it takes: no forward to release, the tasks stopped, the session
    /// closed.
    fn take_end(&mut self) -> impl std::future::Future<Output = ()> + Send + 'static {
        crate::supervisor::end_gracefully(
            Some(Vec::new()),
            std::mem::take(&mut self.tasks),
            std::mem::take(&mut self.session).upgrade(),
        )
    }
}

#[cfg(all(unix, feature = "experimental-tun"))]
impl Drop for TunDatapath {
    fn drop(&mut self) {
        self.abort();
    }
}

/// Handle to a running privileged TUN datapath (from
/// [`WarrenClient::start_tun_multihop`]).
///
/// [`Self::close`] (or [`Self::shutdown`] where the host cannot `.await`) is
/// the end a host owes the exit: the session is ended there within 1.25 s at
/// most, while the killswitch still holds, then the routing, DNS and
/// killswitch revert. A session left open holds its token serial at the exit
/// until the idle timeout, and the wallet's next sessions are refused as the
/// device limit while five of them do.
///
/// Dropping it stops the datapath without that end: its tasks are aborted
/// (closing the device and leaving the session to the exit's idle timeout) and
/// the routing / DNS / killswitch guards revert on their own field drops,
/// declared so the killswitch (fail-closed) is torn down last.
///
/// EXPERIMENTAL, Unix-only, behind the `experimental-tun` feature.
#[cfg(all(unix, feature = "experimental-tun"))]
// The routing / DNS / carrier-route / killswitch guards are held ONLY for their
// `Drop` teardown (never read by name), which the dead-code lint cannot see; the
// field order is the load-bearing teardown order, so they must stay owned fields.
#[allow(dead_code)]
pub struct TunDatapathHandle {
    // Declared first: its tasks stop (closing the device and the tunnel)
    // before any guard reverts.
    datapath: TunDatapath,
    // Reverts the split-default `/1` capture on drop (physical default resumes).
    route_guard: Option<warrenguard_route_split::platform_net::RouteSplitGuard>,
    // Restores the system resolvers on drop.
    dns_guard: Option<warrenguard_route_split::platform_net::DnsPushGuard>,
    // macOS carrier `<exit>/32` escape, removed on drop (dropped before the
    // killswitch so the host stays fail-closed until teardown finishes).
    #[cfg(target_os = "macos")]
    carrier_route: CarrierHostRoute,
    // Removes the OS killswitch LAST: fail-closed until every other guard is gone.
    killswitch: KsBackend,
}

// The routing / DNS guards are not `Debug`, so render only a stable name.
#[cfg(all(unix, feature = "experimental-tun"))]
impl std::fmt::Debug for TunDatapathHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunDatapathHandle").finish_non_exhaustive()
    }
}

#[cfg(all(unix, feature = "experimental-tun"))]
impl TunDatapathHandle {
    /// Ends the session at its exit, then stops the datapath and reverts the
    /// host: the tasks stopped (0.25 s at most), the session closed and its
    /// close sent (1 s at most when the exit does not answer, the killswitch
    /// holding all along, so the close leaves by the carrier and nothing else
    /// leaves),
    /// then the routing, DNS and killswitch reverted, the killswitch last.
    pub async fn close(mut self) {
        self.datapath.end().await;
    }

    /// [`Self::close`] without an `.await`: the end runs to completion before
    /// this returns when the caller is on a multi-thread tokio runtime, and
    /// the guards revert after it. On a current-thread runtime the end runs in
    /// the background while the guards revert at once, and a host that ends
    /// there owes its exit `close().await`.
    pub fn shutdown(mut self) {
        self.datapath.end_before_returning();
    }

    /// Ends the session at its exit and stops the datapath, as
    /// [`Self::close`] does, and leaves the routing, DNS and killswitch in
    /// place: the host stays fail-closed with nothing forwarding. Dropping
    /// the handle afterwards reverts them; forgetting it keeps the
    /// killswitch installed past the process, the held block of a lockdown
    /// stop, without leaving the session open at the exit.
    pub async fn end_session(&mut self) {
        self.datapath.end().await;
    }
}

// The privileged TUN datapath's Port Fail wiring: the SDK composes the single
// Home A stack (route-split picker + killswitch-os) rather than a private
// plan/apply. These pin that composition; the end-to-end datapath itself is
// validated rooted against a real device.
#[cfg(all(test, unix, feature = "experimental-tun"))]
mod portfail_tests {
    use super::*;
    use std::net::IpAddr;

    const EXIT: &str = "203.0.113.9";

    #[cfg(target_os = "linux")]
    #[test]
    fn socket_bypass_delegates_to_the_shared_route_split_picker() {
        // Anti-regrowth pin: the SDK must NOT re-derive its own Linux
        // carrier bypass; it delegates to the engine's single picker. If a future
        // change re-open-codes a private SDK picker that drifts from the engine's,
        // this equality breaks and this test goes red.
        for idx in [0_u32, 1, 7, 42, 65535] {
            assert_eq!(
                socket_bypass_from_ifindex(idx),
                warrenguard_route_split::socket_bypass::tunnel_socket_bypass(idx),
                "the SDK carrier bypass must stay identical to the shared \
                 warrenguard_route_split picker (no private re-derivation)"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn killswitch_opts_key_the_carrier_accept_on_the_socket_mark_on_linux() {
        // The SDK's own opts, rendered by the Home A killswitch: the
        // carrier accept must key on the socket mark, never the exit destination.
        // A regression to the destination accept (the Port Fail leak) puts
        // `ip daddr <exit>` back and drops the `meta mark` rule -> red.
        let exit: IpAddr = EXIT.parse().unwrap();
        let bypass = Some(socket_bypass_from_ifindex(0));
        let opts = build_killswitch_opts(exit, "warren0", bypass);
        let ruleset = warrenguard_killswitch_os::build_linux_ruleset(&opts);
        let mark = warrenguard_route_split::socket_bypass::tunnel_socket_bypass(0)
            .fwmark()
            .expect("the linux picker is a fwmark bypass");
        assert!(
            ruleset.contains(&format!("meta mark {mark:#x} accept")),
            "the SDK killswitch must accept the carrier socket mark (Port Fail \
             fix), got:\n{ruleset}"
        );
        assert!(
            !ruleset.contains(&format!("ip daddr {EXIT}")),
            "the per-exit destination accept (the leak) must NOT be present:\n{ruleset}"
        );
        assert!(ruleset.contains("policy drop;"), "fail-closed preserved");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn killswitch_opts_render_a_failclosed_pf_subanchor_on_macos() {
        // macOS composes the Home A pf sub-anchor killswitch (not a private plan):
        // the SDK's opts must render a valid, non-empty ruleset. With no carrier
        // bind, the accept stays destination-based (socket_mark None); the unbound
        // carrier's leak-free escape is the `<exit>/32` route pinned in tun_setup.
        let exit: IpAddr = EXIT.parse().unwrap();
        let opts = build_killswitch_opts(exit, "utun7", None);
        assert!(
            opts.socket_mark.is_none(),
            "macOS uses no carrier bind, so the killswitch keeps the destination accept"
        );
        let rules = warrenguard_killswitch_os::build_pf_rules(&opts)
            .expect("the SDK opts must render a valid pf ruleset");
        assert!(
            !rules.is_empty(),
            "the pf sub-anchor killswitch must install rules (fail-closed)"
        );
    }

    // A stand-in killswitch: the ordering invariant is exercised without a real
    // pf/nft install (which needs privilege and a device).
    #[derive(Debug, PartialEq)]
    struct FakeKs;

    #[tokio::test]
    async fn arms_the_killswitch_only_once_egress_is_verified() {
        let armed = std::cell::Cell::new(false);
        let aborted = std::cell::Cell::new(false);
        let ks: FakeKs = arm_killswitch_on_verified_egress(
            || async { Ok(()) },
            || async {
                armed.set(true);
                Ok(FakeKs)
            },
            || aborted.set(true),
        )
        .await
        .expect("a verified datapath must arm the killswitch and connect");
        assert_eq!(ks, FakeKs);
        assert!(
            armed.get(),
            "the killswitch must be armed once egress is proven"
        );
        assert!(
            !aborted.get(),
            "a healthy setup must not tear the forwarding datapath down"
        );
    }

    #[tokio::test]
    async fn never_arms_the_killswitch_when_egress_is_not_verified() {
        // Arming the killswitch on a datapath that never forwarded would strand
        // the host fail-closed with a dead tunnel. It must fail OPEN instead: NO
        // killswitch, and the forwarding tasks torn down.
        let armed = std::cell::Cell::new(false);
        let aborted = std::cell::Cell::new(false);
        let err = arm_killswitch_on_verified_egress::<FakeKs, _, _>(
            || async {
                Err(SdkError::Tun(std::io::Error::other(
                    "datapath not forwarding",
                )))
            },
            || async {
                armed.set(true);
                Ok(FakeKs)
            },
            || aborted.set(true),
        )
        .await
        .expect_err("an unverified datapath must not connect");
        assert!(matches!(err, SdkError::Tun(_)));
        assert!(
            !armed.get(),
            "the killswitch must NEVER engage on an unverified datapath (fail open)"
        );
        assert!(
            aborted.get(),
            "the forwarding datapath must be torn down when egress is not proven"
        );
    }

    #[tokio::test]
    async fn tears_down_and_fails_open_when_the_killswitch_install_fails() {
        // Egress is proven but the killswitch itself cannot install: still abort the
        // forwarding tasks and surface the error, leaving no killswitch behind.
        let aborted = std::cell::Cell::new(false);
        let err = arm_killswitch_on_verified_egress::<FakeKs, _, _>(
            || async { Ok(()) },
            || async { Err(SdkError::Tun(std::io::Error::other("pf busy"))) },
            || aborted.set(true),
        )
        .await
        .expect_err("a killswitch install failure must fail the connect");
        assert!(matches!(err, SdkError::Tun(_)));
        assert!(
            aborted.get(),
            "a failed killswitch install must tear the datapath down"
        );
    }
}
