//! FFI surface for the Warren SDK, exported via `uniffi`.
//!
//! Every function uses plain, owned, generic-free types and a serializable
//! [`FfiError`], the shape `uniffi` generates Swift/Kotlin/Python/Ruby bindings
//! from (and that `flutter_rust_bridge` can consume for Dart). The bindings are
//! produced by running the `uniffi-bindgen` binary in `src/bin/` against the
//! built `cdylib` (for example `cargo run --bin uniffi-bindgen -- generate
//! --library <cdylib> --language <swift|kotlin|python> --out-dir <dir>`).
//!
//! Two surfaces are exported: the pure, deterministic identity functions (shared
//! by every sibling-language SDK and validated against `vectors/`), and a
//! [`WarrenFfiClient`] object with async account/directory methods (redeem,
//! subscription, tunnel check, exit listing) plus `start_proxy`, which retries
//! with backoff, reports each [`FfiConnectionState`] to an optional
//! [`ConnectionObserver`], and returns a [`WarrenFfiProxy`] lifecycle handle.
//! [`WarrenFfiProxy::forward_port`] exposes NAT-PMP port forwarding, and
//! [`WarrenFfiClient::start_proxy_supervised`] returns a self-healing
//! [`WarrenFfiSupervisedProxy`] that keeps the tunnel up across drops behind a
//! stable address.

// FFI exports take owned arguments by value on purpose: uniffi marshals owned
// values across the language boundary, so a borrowed signature would not match
// the generated bindings.
#![allow(clippy::needless_pass_by_value)]
// FFI BOUNDARY EXCEPTION: this is the one crate where `unsafe_code` is not
// `forbid` (the workspace forbids it everywhere else). uniffi generates the
// C-ABI scaffolding, which is unavoidably `unsafe`; we hand-write zero unsafe.
// The manifest keeps the lint at `deny`, and this single documented `allow`
// admits only the generated boundary code.
#![allow(unsafe_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use warren_sdk::api::{
    BanReasonCode, BlindingKey, ClientError, DeviceId, DeviceListResponse, DevicePlatform,
    PubkeySs58, RegisterAccountRequest,
};
use warren_sdk::discovery::VerifiedExit;
use warren_sdk::identity::{WarrenIdentity, ss58};
use warren_sdk::net::{ForwardedPort, MapProto, ProxyConfig, ProxyCredentials};
use warren_sdk::transport::{Backoff, ConnectionState, FatalCause, RetryError, connect_with_state};
use warren_sdk::{
    Circuit, DefaultClient, FileAnchorStore, FileGenerationStore, FileServerKeyStore,
    ProxyForwarder, ProxyHandle, SdkError, SupervisedProxyHandle, WarrenClient,
};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

/// A serializable error for the FFI boundary.
#[derive(Debug, Clone, thiserror::Error, uniffi::Error)]
#[non_exhaustive]
pub enum FfiError {
    /// The mnemonic is not a valid BIP39 phrase.
    #[error("invalid mnemonic")]
    InvalidMnemonic,
    /// A hex argument was malformed or the wrong length.
    #[error("invalid hex: {0}")]
    InvalidHex(String),
    /// The SS58 address was malformed.
    #[error("invalid address")]
    InvalidAddress,
    /// The server returned a non-2xx status. The body is intentionally dropped
    /// (it is server-controlled and may be noisy); only the code crosses the FFI.
    #[error("server returned status {status}")]
    ServerStatus {
        /// HTTP status code.
        status: u16,
    },
    /// A transport, build, or other client-side failure. The message is derived
    /// from a no-log-safe `Display` (no pubkey/address/IP/secret).
    #[error("client error: {message}")]
    Client {
        /// Human-readable, redaction-safe summary.
        message: String,
    },
    /// The exit refused a port forward as not authorized (NAT-PMP result code
    /// 2): it presented no port entitlement, or one the exit would not spend
    /// (warren-core doc 105). `entitlement_presented` is `false` when the
    /// wallet held none for this epoch, which every live forward of the wallet
    /// beyond its batch meets.
    #[error("the exit refused the port forward: no port entitlement it would spend")]
    PortForwardRefused {
        /// Whether the refused request carried an entitlement envelope.
        entitlement_presented: bool,
    },
    /// The server refuses the wallet because it is banned: issuance (so no
    /// enforcing exit grants it a forwarded port until the ban lapses or is
    /// lifted) and every call that credits time, such as
    /// [`WarrenFfiClient::redeem_voucher`], which leaves the voucher
    /// unredeemed.
    #[error("the account is banned")]
    Banned {
        /// Why the account is banned.
        reason: FfiBanReason,
        /// When the ban lapses on its own, Unix seconds; `None` when it does
        /// not, or when the refusing endpoint does not say (a voucher
        /// redemption may omit it).
        lapses_at_unix_secs: Option<u64>,
    },
    /// The server refused a signed request's timestamp: this device's clock
    /// is further off than the SDK's correction may follow. What the user
    /// can do is set the clock right; the wallet key is not in question.
    #[error("the server refused the request's timestamp: this device's clock is off")]
    ClockSkew {
        /// The server's clock minus this device's, in seconds (positive when
        /// the device is behind); `None` when the refusal carried no `Date`.
        offset_secs: Option<i64>,
    },
    /// This install's device was revoked from another device of the account
    /// (warren-core doc 115): disconnect, show "This device was disconnected
    /// from another device of your account", and call
    /// [`WarrenFfiClient::forget_device`]. Coming back takes the recovery
    /// phrase.
    #[error("this device was disconnected from another device of the account")]
    DeviceRevoked,
    /// The account already holds as many devices as it may, so this install
    /// is not registered and is issued nothing until another device is
    /// revoked: open the device list.
    #[error("the account already has as many devices as it may")]
    DeviceLimitReached,
    /// The account has no active subscription: the issuer refused this
    /// epoch's session tokens, so no session was set up and no exit was
    /// contacted. Show "this account has no active subscription". A later
    /// call, once the user subscribed, mints again.
    #[error("the account has no active subscription")]
    NotSubscribed,
    /// A device identifier argument is not 16 bytes of base64url without
    /// padding.
    #[error("invalid device id")]
    InvalidDeviceId,
    /// This build cannot seal a session with a suite the exits accept: the
    /// host tells the user to update the app. Neither the account nor the
    /// network is at fault.
    #[error("this build cannot seal a session the exits accept; update the app")]
    UpdateRequired,
    /// The dialed exit and this client share no seal suite at the client's
    /// floor ([`FfiClientOptions::min_suite`]): the exit's verified descriptor
    /// carries no ML-KEM key, or the exit refused the suite the session was
    /// sealed with. Another exit may offer one.
    #[error("no seal suite shared with the exit at the required floor")]
    PostQuantumUnavailable,
    /// [`FfiClientOptions::min_suite`] names a number the seal suite registry
    /// of this build does not hold.
    #[error("unknown seal suite number {id}")]
    UnknownSealSuite {
        /// The number the host passed.
        id: u16,
    },
    /// The dialed exit does not negotiate the post-quantum key exchange this
    /// client requires: the host tells the user to update that exit (a custom
    /// exit is updated by its owner). Neither the app, the account nor the
    /// network is at fault. Declared last so every earlier variant keeps its
    /// position.
    #[error("the exit does not negotiate the required key exchange; update the exit")]
    ExitUpdateRequired,
    /// The account moved to another recovery phrase and is closed (decision
    /// D17): the client signs nothing more for it, and the host signs the
    /// user out and asks for the new phrase. Declared last so every earlier
    /// variant keeps its position.
    #[error("this account moved to another recovery phrase")]
    AccountClosed,
    /// A `/v3` route this client took a verified document from answered
    /// `404` (the sticky `/v3` rule): the client does not fall back to the
    /// legacy route. Either the API withdrew a document it served, or
    /// someone on the path answers for it; retrying later is the remedy,
    /// never a client without its anchors. Declared last so every earlier
    /// variant keeps its position.
    #[error("{route} answered 404 after a verified document")]
    DocumentWithdrawn {
        /// The `/v3` route, a public path.
        route: String,
    },
    /// A signed `/v3` document the anchors this client follows refuse (a
    /// signature that does not verify under them, another document's
    /// schema, or a marked route no anchor is held for). The legacy route
    /// is not read. Declared last so every earlier variant keeps its
    /// position.
    #[error("the signed document of {route} is refused")]
    DocumentRefused {
        /// The `/v3` route, a public path.
        route: String,
    },
}

/// Why an account is banned. Mirrors the contract's `BanReasonCode` across
/// the FFI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiBanReason {
    /// Three port-forward abuse strikes inside the sliding window.
    PortForwardingAbuse,
    /// Any other revocation, and any reason this build does not know.
    Other,
}

/// What a pinned proxy does while the signed exit list withdraws every exit
/// of its pin. Mirrors [`warren_sdk::PinPolicy`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPinPolicy {
    /// Only the pinned exit or country: no service while it is withdrawn, a
    /// dial as soon as it is served again. Keeps the egress address stable.
    #[default]
    Strict,
    /// Any servable exit while the pin is withdrawn, back to the pin once it
    /// has stayed servable through the hold.
    Prefer,
}

/// Where a pinned proxy stands. Mirrors [`warren_sdk::PinState`]; carries
/// nothing identifying, so a host may show it as is. `OnPin` and
/// `OutsidePin` say a session is up; the two others say there is none, and
/// why. New values are appended, so the ordinals bindings carry stay put.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiPinState {
    /// A session on an exit of the pin is up.
    OnPin,
    /// No session: the signed exit list withdraws the pinned location
    /// (drained, or stale). The proxy waits for it, or under `Prefer` dials
    /// another exit.
    PinnedLocationUnavailable,
    /// The pinned location is withdrawn and a session through another exit
    /// is up until it is back.
    OutsidePin,
    /// No session yet: the proxy dials within the pin, which the signed exit
    /// list still serves. A pinned exit that does not answer reads so until
    /// the list marks it stale; failed dials alone never move the proxy.
    Connecting,
}

fn map_pin_policy(policy: FfiPinPolicy) -> warren_sdk::PinPolicy {
    match policy {
        FfiPinPolicy::Strict => warren_sdk::PinPolicy::Strict,
        FfiPinPolicy::Prefer => warren_sdk::PinPolicy::Prefer,
    }
}

fn map_pin_state(state: warren_sdk::PinState) -> FfiPinState {
    match state {
        warren_sdk::PinState::OnPin => FfiPinState::OnPin,
        warren_sdk::PinState::PinnedLocationUnavailable => FfiPinState::PinnedLocationUnavailable,
        warren_sdk::PinState::OutsidePin => FfiPinState::OutsidePin,
        warren_sdk::PinState::Connecting => FfiPinState::Connecting,
    }
}

/// The exit, or the country, a pinned proxy keeps to.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiExitPin {
    /// One exit, by its directory id (32 hex characters).
    ExitId {
        /// The exit id, hex.
        hex: String,
    },
    /// Any exit of one country.
    Country {
        /// ISO 3166-1 alpha-2, two ASCII letters, any case.
        code: String,
    },
}

fn ffi_pin(pin: FfiExitPin) -> Result<warren_sdk::ExitPin, FfiError> {
    match pin {
        FfiExitPin::ExitId { hex } => Ok(warren_sdk::ExitPin::ExitId(hex16(&hex)?)),
        FfiExitPin::Country { code }
            if code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()) =>
        {
            Ok(warren_sdk::ExitPin::Location {
                country: code.to_ascii_lowercase(),
                city: None,
            })
        }
        FfiExitPin::Country { .. } => Err(FfiError::Client {
            message: "a pinned country is two ASCII letters".to_owned(),
        }),
    }
}

/// Receives where a pinned proxy stands (see
/// [`WarrenFfiClient::start_proxy_supervised_pinned`]), so a host shows
/// "your location is under maintenance" without polling.
#[uniffi::export(callback_interface)]
pub trait PinStateObserver: Send + Sync {
    /// Called with the current state, then with each change, in order.
    fn on_pin_state(&self, state: FfiPinState);
}

/// Connection lifecycle state reported to a [`ConnectionObserver`]. Mirrors
/// [`warren_sdk::transport::ConnectionState`] across the FFI boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiConnectionState {
    /// The initial connect attempt is in flight.
    Connecting,
    /// A connection is established.
    Connected,
    /// A previous attempt failed; a retry is in flight.
    Reconnecting,
    /// ADR 36: the exit is draining for maintenance; the SDK is proactively
    /// migrating to another server. Distinguished from `Reconnecting` so the
    /// host can show a "switching server for maintenance" UI. Followed by
    /// `Connected`.
    Draining,
    /// Every attempt failed; the supervisor gave up.
    Failed,
}

/// Why the supervisor gave up ([`FfiConnectionState::Failed`] with a definitive
/// cause), mirroring [`warren_sdk::transport::FatalCause`] across the FFI so the
/// host can distinguish an unauthorized account, a device-limit rejection and an
/// opaque policy refusal instead of collapsing them to one "tunnel failed" kind.
/// The engine owns this classification; the binding maps, it never re-decides.
///
/// Read via [`WarrenFfiSupervisedProxy::fatal_cause`]. `Failed` reached by mere
/// retry exhaustion (a transient failure that never resolved) carries NO fatal
/// cause, so the accessor returns `None` there: a present cause is precisely the
/// "no redial or other exit will help, tell the user" signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiFatalCause {
    /// The identity has no active subscription, or is not in the exit allowlist.
    /// The user must provision or renew; retrying reproduces it.
    NotAuthorized,
    /// The account already holds its maximum simultaneous devices.
    DeviceLimit,
    /// The exit closed with the opaque policy-rejection code and no sealed cause
    /// arrived: definitive, but the specific reason is unknown to the client.
    PolicyRefused,
    /// No entry relay is reachable on this network's address families (an
    /// IPv6-only network against IPv4-only entries). Neither the account nor
    /// the fleet is at fault: the user changes network, or unpins an entry
    /// country the network cannot reach.
    NoReachableEntry,
    /// Two different exits refused this device's time for the dated session
    /// setup: the device clock is wrong. The host tells the user to set the
    /// date and time to automatic, never to renew.
    ClockSkew,
    /// This build cannot seal a session with a suite the exits accept: the
    /// host tells the user to update the app, never to renew. Declared last
    /// so the position, which the bindings carry as the variant's wire code,
    /// of every earlier cause stays unchanged.
    UpdateRequired,
    /// The dialed exit, typically a custom one, does not negotiate the
    /// post-quantum key exchange this client requires: the host tells the
    /// user to update that exit, never the app. Declared last for the same
    /// reason as [`Self::UpdateRequired`].
    ExitUpdateRequired,
}

/// Receives connection-state transitions during [`WarrenFfiClient::start_proxy`].
/// Implemented on the foreign side (uniffi callback interface) to drive UI.
#[uniffi::export(callback_interface)]
pub trait ConnectionObserver: Send + Sync {
    /// Called for each state transition, in order.
    fn on_state(&self, state: FfiConnectionState);
}

/// Transport selector for a forwarded port. Mirrors
/// [`warren_sdk::net::MapProto`] across the FFI boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMapProto {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl From<FfiMapProto> for MapProto {
    fn from(p: FfiMapProto) -> Self {
        match p {
            FfiMapProto::Tcp => MapProto::Tcp,
            FfiMapProto::Udp => MapProto::Udp,
        }
    }
}

/// A Warren identity in FFI-friendly form.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiIdentity {
    /// The BIP39 mnemonic (secret), of the engine's new-wallet length.
    ///
    /// This is NOT zeroized: uniffi marshals it as a plain string that the
    /// foreign side copies out of Rust memory, so the secret's lifecycle is the
    /// embedder's responsibility (store it in the platform keystore and drop this
    /// record promptly; Rust cannot wipe the foreign copy).
    pub mnemonic: String,
    /// The canonical SS58 `wb…` address.
    pub address: String,
    /// The 32-byte Ed25519 public key as 64 hex chars.
    pub public_key_hex: String,
}

// Manual Debug: the mnemonic is seed material and must never reach a log, so it
// is redacted while the public address and pubkey stay visible for debugging.
impl std::fmt::Debug for FfiIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiIdentity")
            .field("mnemonic", &"<redacted>")
            .field("address", &self.address)
            .field("public_key_hex", &self.public_key_hex)
            .finish()
    }
}

/// An opaque wallet handle that owns the secret identity inside Rust.
///
/// Prefer this over the free `*_from_mnemonic` functions and the string-taking
/// client constructors: the seed never crosses the FFI boundary through the
/// handle. Address, public key and request signing are read by method off
/// derived, non-secret data, and building a client consumes the handle, not a
/// phrase. The single documented exception is
/// [`WarrenWallet::reveal_mnemonic_for_backup`], the one point at which the
/// backup phrase is handed to the host to store in the platform keystore. The
/// legacy string surface remains only for bindings not yet migrated; new
/// bindings should use this handle so a garbage-collected foreign copy of the
/// phrase never exists.
#[derive(uniffi::Object)]
pub struct WarrenWallet {
    identity: WarrenIdentity,
    /// The wallet's session-token blinding key, derived from the seed when
    /// the handle is built, so a client built from the handle presents
    /// anonymous tokens while the handle itself never keeps the seed.
    session_blinding: Option<BlindingKey>,
    /// The wallet's port-entitlement blinding key, for the same reason: a
    /// client built from the handle mints the batch every client of the
    /// wallet derives, and is served it after a restart.
    entitlement_blinding: Option<BlindingKey>,
    // Present only right after `generate`, so the host can read the phrase ONCE
    // for secure-store backup; `reveal_mnemonic_for_backup` takes it and it is
    // zeroized on drop. A wallet restored via `from_mnemonic` carries `None`
    // (the host already holds the phrase it imported), so a restored wallet
    // never re-emits a seed.
    backup: Mutex<Option<Zeroizing<String>>>,
}

#[uniffi::export]
impl WarrenWallet {
    /// Generates a fresh wallet. The backup phrase is deliberately NOT returned
    /// here: read it exactly once with
    /// [`reveal_mnemonic_for_backup`](Self::reveal_mnemonic_for_backup).
    #[uniffi::constructor]
    #[must_use]
    pub fn generate() -> Arc<Self> {
        let (identity, mnemonic) = WarrenIdentity::generate();
        Arc::new(Self::holding(
            identity,
            Mutex::new(Some(Zeroizing::new(mnemonic))),
        ))
    }

    /// Restores a wallet from a BIP39 mnemonic. The phrase crosses the boundary
    /// once here: the host MUST pass it straight from the platform secure store
    /// and drop its own copy immediately. Rust wipes its copy after derivation.
    /// The restored wallet exposes no backup phrase.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidMnemonic`] if the phrase is not valid BIP39.
    #[uniffi::constructor]
    pub fn from_mnemonic(mnemonic: String) -> Result<Arc<Self>, FfiError> {
        let phrase = Zeroizing::new(mnemonic);
        let identity =
            WarrenIdentity::from_mnemonic(&phrase).map_err(|_| FfiError::InvalidMnemonic)?;
        Ok(Arc::new(Self::holding(identity, Mutex::new(None))))
    }

    /// The canonical SS58 `wb…` address.
    #[must_use]
    pub fn address(&self) -> String {
        self.identity.address()
    }

    /// The 32-byte Ed25519 public key as 64 hex chars.
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.identity.public_key())
    }

    /// Signs a Warren API request, returning the four header values. The seed
    /// stays in Rust; only the derived signature crosses the boundary. See
    /// [`sign_request`] for the argument contract.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidHex`] if `nonce_hex` is not 16 bytes of hex.
    pub fn sign_request(
        &self,
        method: String,
        path: String,
        body_utf8: String,
        timestamp: u64,
        nonce_hex: String,
    ) -> Result<FfiSignedHeaders, FfiError> {
        let nonce = hex16(&nonce_hex)?;
        let sig =
            self.identity
                .sign_request(&method, &path, body_utf8.as_bytes(), timestamp, nonce);
        Ok(FfiSignedHeaders {
            pubkey_ss58: sig.pubkey_ss58,
            signature_hex: sig.signature_hex,
            timestamp: sig.timestamp,
            nonce_hex: sig.nonce_hex,
        })
    }

    /// Returns the backup phrase EXACTLY ONCE, for the host to store in the
    /// platform secure enclave/keychain. This is the SINGLE FFI surface on the
    /// handle that exposes the seed phrase. After the first call it returns
    /// `None` (a wallet restored via [`from_mnemonic`](Self::from_mnemonic)
    /// returns `None` from the start). The host MUST wipe its copy right after
    /// persisting it: Rust cannot wipe the foreign garbage-collected copy.
    #[must_use]
    pub fn reveal_mnemonic_for_backup(&self) -> Option<String> {
        self.backup
            .lock()
            .expect("wallet backup mutex is never poisoned")
            .take()
            .map(|phrase| phrase.to_string())
    }
}

impl WarrenWallet {
    /// A handle over `identity` that keeps the blinding keys and drops the
    /// seed.
    fn holding(mut identity: WarrenIdentity, backup: Mutex<Option<Zeroizing<String>>>) -> Self {
        let seed = identity.take_seed();
        Self {
            session_blinding: seed.as_ref().map(|seed| BlindingKey::session(seed)),
            entitlement_blinding: seed
                .as_ref()
                .map(|seed| BlindingKey::port_entitlement(seed)),
            identity,
            backup,
        }
    }
}

impl std::fmt::Debug for WarrenWallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render the seed or signing key; the address is the safe handle.
        f.debug_struct("WarrenWallet")
            .field("address", &self.identity.address())
            .finish()
    }
}

/// A verified multihop exit, as exposed to the FFI boundary. All fields are
/// public directory data (no secrets): safe to render in a server picker.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiExit {
    /// 16-byte exit id (cleartext routing key), as 32 hex chars.
    pub exit_id_hex: String,
    /// ISO 3166-1 alpha-2 country code.
    pub country: String,
    /// City label.
    pub city: String,
    /// QUIC endpoint to dial (`ip:port`).
    pub endpoint: String,
    /// The exit's Ed25519 identity (TLS RPK pin), as 64 hex chars.
    pub exit_ed25519_pubkey_hex: String,
}

/// The four `X-Warren-*` header values for a signed request.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSignedHeaders {
    /// `X-Warren-PubKey` (SS58 address).
    pub pubkey_ss58: String,
    /// `X-Warren-Sig` (128 hex chars).
    pub signature_hex: String,
    /// `X-Warren-Timestamp` (unix seconds).
    pub timestamp: u64,
    /// `X-Warren-Nonce` (32 hex chars).
    pub nonce_hex: String,
}

/// Generates a fresh identity.
#[uniffi::export]
#[must_use]
pub fn generate_identity() -> FfiIdentity {
    let (identity, mnemonic) = WarrenIdentity::generate();
    to_ffi(&identity, mnemonic)
}

/// Rebuilds an identity from a BIP39 mnemonic.
///
/// # Errors
///
/// [`FfiError::InvalidMnemonic`] if the phrase is not valid BIP39.
#[uniffi::export]
pub fn identity_from_mnemonic(mnemonic: String) -> Result<FfiIdentity, FfiError> {
    let identity =
        WarrenIdentity::from_mnemonic(&mnemonic).map_err(|_| FfiError::InvalidMnemonic)?;
    Ok(to_ffi(&identity, mnemonic))
}

/// Returns the SS58 `wb…` address for a mnemonic.
///
/// # Errors
///
/// [`FfiError::InvalidMnemonic`] if the phrase is not valid BIP39.
#[uniffi::export]
pub fn address_from_mnemonic(mnemonic: String) -> Result<String, FfiError> {
    Ok(WarrenIdentity::from_mnemonic(&mnemonic)
        .map_err(|_| FfiError::InvalidMnemonic)?
        .address())
}

/// The public keys of an account's post-quantum key set: what a
/// registration names, and nothing secret. No `Debug`: a public key stays
/// out of logs too.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiAccountPublicKeys {
    /// The login key (the contract's wallet composite), as hex.
    pub login_public_key_hex: String,
    /// The account anchor (the contract's hash-based anchor), as hex.
    pub anchor_public_key_hex: String,
}

/// The public keys of the account key set a mnemonic derives
/// (`vectors/key_derivation_v1.json`).
///
/// # Errors
///
/// [`FfiError::InvalidMnemonic`] if the phrase is not valid BIP39.
#[uniffi::export]
pub fn account_public_keys_from_mnemonic(
    mnemonic: String,
) -> Result<FfiAccountPublicKeys, FfiError> {
    let phrase = Zeroizing::new(mnemonic);
    let identity = WarrenIdentity::from_mnemonic(&phrase).map_err(|_| FfiError::InvalidMnemonic)?;
    let keys = identity.account_keys().ok_or(FfiError::InvalidMnemonic)?;
    Ok(FfiAccountPublicKeys {
        login_public_key_hex: hex::encode(keys.login_public_key().as_bytes()),
        anchor_public_key_hex: hex::encode(keys.anchor_public_key().as_bytes()),
    })
}

/// Encodes a 32-byte pubkey (64 hex chars) as a Warren SS58 address.
///
/// # Errors
///
/// [`FfiError::InvalidHex`] if the input is not 32 bytes of hex.
#[uniffi::export]
pub fn ss58_encode(public_key_hex: String) -> Result<String, FfiError> {
    let pk = hex32(&public_key_hex)?;
    Ok(ss58::encode(&pk))
}

/// Decodes a Warren SS58 address into the 32-byte pubkey (64 hex chars).
///
/// # Errors
///
/// [`FfiError::InvalidAddress`] if the address is malformed.
#[uniffi::export]
pub fn ss58_decode(address: String) -> Result<String, FfiError> {
    ss58::decode(&address)
        .map(hex::encode)
        .map_err(|_| FfiError::InvalidAddress)
}

/// Signs a Warren API request, returning the four header values.
///
/// `nonce_hex` must be 32 hex chars (16 bytes). The caller supplies `timestamp`
/// and `nonce_hex` so the binding layer owns the clock and RNG.
///
/// # Errors
///
/// [`FfiError::InvalidMnemonic`] or [`FfiError::InvalidHex`].
#[uniffi::export]
pub fn sign_request(
    mnemonic: String,
    method: String,
    path: String,
    body_utf8: String,
    timestamp: u64,
    nonce_hex: String,
) -> Result<FfiSignedHeaders, FfiError> {
    let identity =
        WarrenIdentity::from_mnemonic(&mnemonic).map_err(|_| FfiError::InvalidMnemonic)?;
    let nonce = hex16(&nonce_hex)?;
    let sig = identity.sign_request(&method, &path, body_utf8.as_bytes(), timestamp, nonce);
    Ok(FfiSignedHeaders {
        pubkey_ss58: sig.pubkey_ss58,
        signature_hex: sig.signature_hex,
        timestamp: sig.timestamp,
        nonce_hex: sig.nonce_hex,
    })
}

/// Optional client configuration for [`WarrenFfiClient::with_options`].
///
/// A future-proof bag of optional knobs so adding one does not churn the
/// constructor signature (and every generated binding). All fields are
/// optional: an all-default value is equivalent to [`WarrenFfiClient::new`].
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct FfiClientOptions {
    /// Offline multihop-directory ROOT Ed25519 pubkey pins (64-hex). With at
    /// least one, the operational cert must be signed by a pinned root.
    /// With the server pin, they name the environment whose composite
    /// anchors the client follows (`TrustAnchors::from_pins`): every signed
    /// document is then read from `/v3`, the legacy route only on a `404`.
    #[uniffi(default = [])]
    pub multihop_root_pubkey_pins: Vec<String>,
    /// Directory to persist the anti-rollback floors, the TOFU server pin,
    /// the anchor generation reached and the `/v3` routes a document was
    /// verified from (`anchors`, `anchors.v3-seen`), so they survive a
    /// restart. `None` keeps them in the client's memory: each client built
    /// starts them afresh.
    #[uniffi(default = None)]
    pub state_dir: Option<String>,
    /// Enable the DAITA traffic-analysis defense on multihop tunnels,
    /// negotiated with the exit (the exit samples and returns the machine;
    /// if it declines, the defense is not running).
    #[uniffi(default = false)]
    pub daita: bool,
    /// Explicit override: pin the DAITA uplink machine to a named
    /// curated-pool entry (for example `tamaraw`), picked client-side and
    /// unilateral (nothing negotiated). `None` = negotiated model. Implies
    /// `daita`.
    #[uniffi(default = None)]
    pub daita_machine: Option<String>,
    /// Alternative API hostnames (bare DNS names) tried in order when the primary
    /// host fails to connect (anti-censorship fallback). Empty = primary only.
    #[uniffi(default = [])]
    pub api_alternative_hosts: Vec<String>,
    /// Request a dual-stack IPv6 allocation from the exit on multihop tunnels.
    /// Always safe: an exit that serves no v6 simply stays v4-only.
    #[uniffi(default = false)]
    pub request_ipv6: bool,
    /// Pin the QUIC source IP to the default-route address per exit (multi-NIC
    /// determinism). Off by default (the OS chooses the source).
    #[uniffi(default = false)]
    pub auto_local_ip: bool,
    /// Registers this install as a device of the account (warren-core doc
    /// 115) on this platform: `android`, `ios`, `macos`, `windows`, `linux`,
    /// `cli` or `browser`. Needs `state_dir`, where the device identity is
    /// kept (`device`), and `app_version`. `None` registers no device.
    #[uniffi(default = None)]
    pub device_platform: Option<String>,
    /// The app version the device registers with (semver), with
    /// `device_platform`.
    #[uniffi(default = None)]
    pub app_version: Option<String>,
    /// The weakest suite a multihop session is sealed with, as its number in
    /// the seal suite registry (`vectors/kem_suite_v1.json`). `None` keeps
    /// the SDK's default floor, the post-quantum suite, which refuses an exit
    /// that offers no post-quantum key ([`FfiError::PostQuantumUnavailable`])
    /// rather than sealing it classically. The classical suite's number only
    /// reaches an exit that publishes no post-quantum key. A number the
    /// registry of this build does not hold is refused
    /// ([`FfiError::UnknownSealSuite`]). A number, never an enum: a new suite
    /// then reaches the hosts without a new binding.
    #[uniffi(default = None)]
    pub min_suite: Option<u16>,
}

/// One device of the account, as [`WarrenFfiClient::list_devices`] lists it.
/// The name and identifier belong in the account's own UI, never in a log:
/// `Debug` renders neither.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDevice {
    /// The install's identifier, base64url: what
    /// [`WarrenFfiClient::rename_device`] and
    /// [`WarrenFfiClient::revoke_device`] take.
    pub device_id: String,
    /// Its name.
    pub name: String,
    /// Its platform (`android`, `ios`, `macos`, `windows`, `linux`, `cli`,
    /// `browser`, or `other` for one this build does not know).
    pub platform: String,
    /// The app version it last registered with.
    pub app_version: String,
    /// The day it registered, `YYYY-MM-DD`.
    pub registered_on: String,
    /// The last day it was seen, `YYYY-MM-DD`.
    pub last_seen_on: String,
    /// Whether it is this install.
    pub this_device: bool,
}

impl std::fmt::Debug for FfiDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiDevice")
            .field("platform", &self.platform)
            .field("app_version", &self.app_version)
            .field("this_device", &self.this_device)
            .finish_non_exhaustive()
    }
}

/// The account's devices ([`WarrenFfiClient::list_devices`]).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiDeviceList {
    /// The active devices.
    pub devices: Vec<FfiDevice>,
    /// The last day an older client of the account (one that does not
    /// register) was superseded by a registered device, `YYYY-MM-DD`: the
    /// list shows it as an older version of Warren to update.
    pub older_client_seen_on: Option<String>,
}

impl From<DeviceListResponse> for FfiDeviceList {
    fn from(list: DeviceListResponse) -> Self {
        Self {
            devices: list
                .devices
                .into_iter()
                .map(|d| FfiDevice {
                    device_id: String::from(d.device_id),
                    name: d.name,
                    platform: platform_name(d.platform),
                    app_version: d.app_version,
                    registered_on: d.registered_on,
                    last_seen_on: d.last_seen_on,
                    this_device: d.this_device,
                })
                .collect(),
            older_client_seen_on: list.older_client_seen_on,
        }
    }
}

/// The platforms a binding names, by their wire name.
const PLATFORMS: [(DevicePlatform, &str); 7] = [
    (DevicePlatform::Android, "android"),
    (DevicePlatform::Ios, "ios"),
    (DevicePlatform::Macos, "macos"),
    (DevicePlatform::Windows, "windows"),
    (DevicePlatform::Linux, "linux"),
    (DevicePlatform::Cli, "cli"),
    (DevicePlatform::Browser, "browser"),
];

/// The wire name of `platform`, the one the bindings read and pass.
fn platform_name(platform: DevicePlatform) -> String {
    PLATFORMS
        .iter()
        .find(|(p, _)| *p == platform)
        .map_or("other", |(_, name)| name)
        .to_owned()
}

/// The platform `name` names, refusing one this build does not know: a
/// binding passing a typo would register its devices as `other`.
fn parse_platform(name: &str) -> Result<DevicePlatform, FfiError> {
    PLATFORMS
        .iter()
        .find(|(_, n)| *n == name)
        .map(|(p, _)| *p)
        .ok_or_else(|| FfiError::Client {
            message: "unknown device platform".to_owned(),
        })
}

fn parse_device_id(id: String) -> Result<DeviceId, FfiError> {
    DeviceId::try_from(id).map_err(|_| FfiError::InvalidDeviceId)
}

/// Optional per-proxy knobs for the `start_proxy*` methods.
///
/// Both default to `None`: pass `None` for the record (or leave the fields
/// unset) to keep the SOCKS5-only datapath resolving DNS at the exit gateway.
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct FfiProxyOptions {
    /// Also bind an HTTP `CONNECT` proxy at this address (for example
    /// `127.0.0.1:0` for an ephemeral port). `None` binds SOCKS5 only.
    #[uniffi(default = None)]
    pub http_listen: Option<String>,
    /// Resolve DNS over the tunnel at this IPv4 address (port 53 implied) instead
    /// of the exit gateway (`10.66.0.1`). Needed for an exit that runs no
    /// in-tunnel DNS forwarder (`dns_disabled`). The override still egresses over
    /// the tunnel, never the host resolver. `None` uses the gateway forwarder.
    #[uniffi(default = None)]
    pub dns_server: Option<String>,
}

/// Builds a [`ProxyConfig`] from the bound SOCKS5 address and the optional
/// per-proxy knobs, parsing the override addresses and surfacing a clear error.
fn build_proxy_config(
    socks5: SocketAddr,
    options: Option<FfiProxyOptions>,
) -> Result<ProxyConfig, FfiError> {
    let options = options.unwrap_or_default();
    let http = match options.http_listen {
        Some(a) => Some(a.parse::<SocketAddr>().map_err(|_| FfiError::Client {
            message: "invalid http listen address".to_owned(),
        })?),
        None => None,
    };
    let dns_server = match options.dns_server {
        Some(a) => Some(
            a.parse::<std::net::Ipv4Addr>()
                .map_err(|_| FfiError::Client {
                    message: "invalid dns server address".to_owned(),
                })?,
        ),
        None => None,
    };
    Ok(ProxyConfig {
        socks5,
        http,
        dns_server,
        // Fresh per proxy; the app reads them back from the handle.
        credentials: None,
    })
}

/// A live Warren SDK client exposed across the FFI boundary.
///
/// Wraps the default reqwest-backed [`DefaultClient`]. Async methods run on the
/// tokio runtime the host app drives (uniffi `async_runtime = "tokio"`). Held by
/// the foreign side as an opaque handle; drop it to release the client.
#[derive(uniffi::Object)]
pub struct WarrenFfiClient {
    inner: Arc<DefaultClient>,
}

/// Shared builder wiring for the string and handle client constructors, so the
/// option-bag plumbing (roots, persistence, DAITA, censorship, dual-stack)
/// lives in exactly one place to audit. Kept a free function (not an associated
/// item) so it stays out of the `#[uniffi::export]` impl surface.
fn build_client_with_identity(
    identity: WarrenIdentity,
    session_blinding: Option<BlindingKey>,
    entitlement_blinding: Option<BlindingKey>,
    api_base: String,
    server_pubkey_pin: String,
    options: FfiClientOptions,
) -> Result<Arc<WarrenFfiClient>, FfiError> {
    // The pins name the environment whose composite anchors the client
    // follows: every signed document is then read from `/v3` under them.
    let anchors = warren_sdk::product::TrustAnchors::from_pins(
        &[server_pubkey_pin],
        &options.multihop_root_pubkey_pins,
    );
    let mut builder = WarrenClient::builder()
        .identity(identity)
        .api_base(api_base)
        .trust_anchors(&anchors);
    if let Some(key) = session_blinding {
        builder = builder.session_blinding_key(key);
    }
    if let Some(key) = entitlement_blinding {
        builder = builder.port_entitlement_blinding_key(key);
    }
    if let Some(state_dir) = options.state_dir.as_deref() {
        let dir = std::path::Path::new(state_dir);
        let io_err = |_| FfiError::Client {
            message: "persistence state directory is not usable".to_owned(),
        };
        std::fs::create_dir_all(dir).map_err(io_err)?;
        let relay_gen = FileGenerationStore::new(dir.join("relay_generation")).map_err(io_err)?;
        let mh_gen = FileGenerationStore::new(dir.join("multihop_generation")).map_err(io_err)?;
        let key_store = FileServerKeyStore::new(dir.join("server_key")).map_err(io_err)?;
        // The anchor generation reached, and the `/v3` routes a document
        // was verified from, whose `404` a restarted client still refuses.
        // A marks file that cannot be read heals to every route marked.
        let anchor_store = FileAnchorStore::new(dir.join("anchors")).map_err(io_err)?;
        builder = builder
            .generation_store(Arc::new(relay_gen))
            .multihop_generation_store(Arc::new(mh_gen))
            .server_key_store(Arc::new(key_store))
            .anchor_store(Arc::new(anchor_store))
            .token_rotation(warren_sdk::kept_token_rotation(&dir.join("token_rotation")))
            .session_placement(dir.join("session_placement"));
    }
    if options.device_platform.is_none() && options.app_version.is_some() {
        return Err(FfiError::Client {
            message: "an app version registers a device only with a device platform".to_owned(),
        });
    }
    if let Some(platform) = options.device_platform.as_deref() {
        let platform = parse_platform(platform)?;
        let refused = |message: &str| FfiError::Client {
            message: message.to_owned(),
        };
        let dir = options
            .state_dir
            .as_deref()
            .ok_or_else(|| refused("a device needs a state directory to keep its identity"))?;
        let app_version = options
            .app_version
            .ok_or_else(|| refused("a device needs an app version"))?;
        builder = builder.device(
            std::path::Path::new(dir).join("device"),
            platform,
            app_version,
        );
    }
    if let Some(machine) = options.daita_machine {
        builder = builder.daita_machine(machine);
    } else if options.daita {
        builder = builder.daita();
    }
    if !options.api_alternative_hosts.is_empty() {
        builder = builder.api_alternative_hosts(options.api_alternative_hosts);
    }
    if options.request_ipv6 {
        builder = builder.request_ipv6();
    }
    if options.auto_local_ip {
        builder = builder.auto_local_ip();
    }
    if let Some(id) = options.min_suite {
        let suite =
            warren_sdk::KemSuite::try_from(id).map_err(|_| FfiError::UnknownSealSuite { id })?;
        builder = builder.min_suite(suite);
    }
    let inner = builder.build().map_err(|e| FfiError::Client {
        message: e.to_string(),
    })?;
    Ok(Arc::new(WarrenFfiClient {
        inner: Arc::new(inner),
    }))
}

#[uniffi::export(async_runtime = "tokio")]
impl WarrenFfiClient {
    /// Builds a client from a BIP39 mnemonic, the API base URL (no trailing
    /// slash), and the server's 64-hex Ed25519 pin.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidMnemonic`] if the phrase is not valid BIP39. (The pin
    /// is validated lazily on the first signed fetch, not here.)
    #[uniffi::constructor]
    pub fn new(
        mnemonic: String,
        api_base: String,
        server_pubkey_pin: String,
    ) -> Result<Arc<Self>, FfiError> {
        // The option bag's one code path, so the pin names the anchors this
        // client follows as it does for every other constructor.
        Self::with_options(
            mnemonic,
            api_base,
            server_pubkey_pin,
            FfiClientOptions::default(),
        )
    }

    /// Like [`new`](Self::new) but also pins one or more offline
    /// multihop-directory ROOT Ed25519 pubkeys (64-hex). With at least one root
    /// pinned, the directory's operational certificate must be signed by a pinned
    /// root, so a holder of the online server key alone cannot mint accepted
    /// exits. Pass an empty list to keep the root trust-on-first-use default
    /// on the legacy route; a server pin of an environment whose table holds
    /// a root still has its `/v3` directory verified under that root.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidMnemonic`] if the phrase is not valid BIP39.
    #[uniffi::constructor]
    pub fn with_multihop_roots(
        mnemonic: String,
        api_base: String,
        server_pubkey_pin: String,
        multihop_root_pubkey_pins: Vec<String>,
    ) -> Result<Arc<Self>, FfiError> {
        // Thin wrapper over with_options: the option bag is the single place that
        // wires roots, persistence and DAITA, so there is one code path to audit.
        Self::with_options(
            mnemonic,
            api_base,
            server_pubkey_pin,
            FfiClientOptions {
                multihop_root_pubkey_pins,
                ..FfiClientOptions::default()
            },
        )
    }

    /// Like [`with_multihop_roots`](Self::with_multihop_roots) but also persists
    /// the anti-rollback floors (signed list and multihop directory), the
    /// trust-on-first-use server pin, the anchor generation reached and the
    /// `/v3` routes a document was verified from under `state_dir`
    /// ([`FfiClientOptions::state_dir`]), so they survive a restart.
    /// Without persistence those reset every launch, letting a network attacker
    /// replay an older-but-valid list to a freshly started client.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidMnemonic`] for a bad phrase, or [`FfiError::Client`] if
    /// `state_dir` cannot be created or its existing state cannot be read. A
    /// `/v3` marks file `anchors.v3-seen` that cannot be read or does not
    /// parse is no error: it heals to every `/v3` route marked, so a `404`
    /// on any of them is refused. Removing that file is a choice: every
    /// route it marked then falls back to its legacy route on a `404` again.
    #[uniffi::constructor]
    pub fn with_persistence(
        mnemonic: String,
        api_base: String,
        server_pubkey_pin: String,
        multihop_root_pubkey_pins: Vec<String>,
        state_dir: String,
    ) -> Result<Arc<Self>, FfiError> {
        // Thin wrapper over with_options (see with_multihop_roots): persistence
        // store wiring lives only in with_options, never duplicated here.
        Self::with_options(
            mnemonic,
            api_base,
            server_pubkey_pin,
            FfiClientOptions {
                multihop_root_pubkey_pins,
                state_dir: Some(state_dir),
                ..FfiClientOptions::default()
            },
        )
    }

    /// Builds a client with the full set of optional knobs in [`FfiClientOptions`]
    /// (root pins, persistence, and the DAITA uplink defense). Prefer this over
    /// the narrower constructors when a binding needs DAITA or several options at
    /// once; an all-default `options` is equivalent to [`new`](Self::new).
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidMnemonic`] for a bad phrase, or [`FfiError::Client`] if
    /// a persistence `state_dir` cannot be created or read (a `/v3` marks
    /// file that does not parse heals instead, as
    /// [`with_persistence`](Self::with_persistence) says).
    #[uniffi::constructor]
    pub fn with_options(
        mnemonic: String,
        api_base: String,
        server_pubkey_pin: String,
        options: FfiClientOptions,
    ) -> Result<Arc<Self>, FfiError> {
        let identity =
            WarrenIdentity::from_mnemonic(&mnemonic).map_err(|_| FfiError::InvalidMnemonic)?;
        build_client_with_identity(identity, None, None, api_base, server_pubkey_pin, options)
    }

    /// Builds a client from an opaque [`WarrenWallet`] handle instead of a raw
    /// mnemonic string, so the seed never crosses the FFI boundary. Same option
    /// bag as [`with_options`](Self::with_options); prefer this constructor in
    /// new bindings.
    ///
    /// # Errors
    ///
    /// [`FfiError::Client`] if a persistence `state_dir` cannot be created or
    /// read (a `/v3` marks file that does not parse heals instead, as
    /// [`with_persistence`](Self::with_persistence) says).
    #[uniffi::constructor]
    pub fn from_wallet(
        wallet: Arc<WarrenWallet>,
        api_base: String,
        server_pubkey_pin: String,
        options: FfiClientOptions,
    ) -> Result<Arc<Self>, FfiError> {
        // Reconstruct an owned identity from the wallet's signing key (which
        // zeroizes on drop); the seed phrase is never marshalled.
        let identity = WarrenIdentity::from_signing_key(wallet.identity.signing_key());
        build_client_with_identity(
            identity,
            wallet.session_blinding.clone(),
            wallet.entitlement_blinding.clone(),
            api_base,
            server_pubkey_pin,
            options,
        )
    }

    /// The wallet SS58 `wb…` address of this client.
    #[must_use]
    pub fn address(&self) -> String {
        self.inner.api().address()
    }

    /// This install's device identifier (base64url), when the client was
    /// built with a `device_platform`. Keep it out of every log.
    #[must_use]
    pub fn device_id(&self) -> Option<String> {
        self.inner.device_id().map(String::from)
    }

    /// Whether this install's device was revoked from another device of the
    /// account, as the last credential refresh learned (every 10 minutes and
    /// at start). Sticky. When it reads `true`: disconnect. Then, only when
    /// [`Self::device_revocation_verified`] reads `true`, say "This device
    /// was disconnected from another device of your account", call
    /// [`Self::forget_device`], and ask for the recovery phrase again;
    /// otherwise keep the identity and say the disconnection could not be
    /// confirmed.
    #[must_use]
    pub fn device_revoked(&self) -> bool {
        self.inner.device_revoked()
    }

    /// Whether the revocation [`Self::device_revoked`] reports was signed
    /// by the wallet for this device, or asked for on this install: the only
    /// case in which the app may forget the identity.
    #[must_use]
    pub fn device_revocation_verified(&self) -> bool {
        self.inner.device_revocation_verified()
    }

    /// Whether the last credential refresh found the account's device cap
    /// reached: this install is not registered and is issued no session
    /// token until another device is revoked. Open the device list.
    #[must_use]
    pub fn device_limit_reached(&self) -> bool {
        self.inner.device_limit_reached()
    }

    /// Whether the last credential refresh found the account without an
    /// active subscription: a connect then fails with
    /// [`FfiError::NotSubscribed`] (a supervised proxy stops with
    /// [`FfiFatalCause::NotAuthorized`]) and no exit is contacted. Clears once
    /// a refresh mints again.
    #[must_use]
    pub fn not_subscribed(&self) -> bool {
        self.inner.not_subscribed()
    }

    /// The account's devices, this install's marked `this_device`.
    ///
    /// # Errors
    ///
    /// [`FfiError::ServerStatus`] on a non-2xx reply, [`FfiError::Client`] on a
    /// transport or other client-side failure.
    pub async fn list_devices(&self) -> Result<FfiDeviceList, FfiError> {
        self.inner
            .list_devices()
            .await
            .map(FfiDeviceList::from)
            .map_err(map_sdk_error)
    }

    /// Renames a device of the account; this install's own name is kept for
    /// its later registrations.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidDeviceId`] for a malformed identifier,
    /// [`FfiError::ServerStatus`] on a non-2xx reply (a name the registry
    /// refuses), [`FfiError::Client`] on a transport failure or when the
    /// state directory could not keep the name.
    pub async fn rename_device(&self, device_id: String, name: String) -> Result<(), FfiError> {
        let id = parse_device_id(device_id)?;
        self.inner
            .rename_device(id, &name)
            .await
            .map_err(map_sdk_error)
    }

    /// Revokes a device of the account. Revoking this install's own device is
    /// a logout.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidDeviceId`] for a malformed identifier,
    /// [`FfiError::ServerStatus`] on a non-2xx reply, [`FfiError::Client`] on a
    /// transport or other client-side failure.
    pub async fn revoke_device(&self, device_id: String) -> Result<(), FfiError> {
        let id = parse_device_id(device_id)?;
        self.inner.revoke_device(id).await.map_err(map_sdk_error)
    }

    /// Erases this install's kept device identity from the state directory,
    /// once it was revoked or logged out: the next client draws a new one.
    ///
    /// # Errors
    ///
    /// [`FfiError::Client`] when the identity file cannot be removed.
    pub fn forget_device(&self) -> Result<(), FfiError> {
        self.inner.forget_device().map_err(|_| FfiError::Client {
            message: "the device identity could not be erased".to_owned(),
        })
    }

    /// Fetches the subscription expiry (unix epoch seconds) for this account.
    ///
    /// # Errors
    ///
    /// [`FfiError::ServerStatus`] on a non-2xx reply (e.g. no subscription),
    /// [`FfiError::Client`] on a transport or other client-side failure.
    pub async fn subscription_expiry(&self) -> Result<u64, FfiError> {
        let sub = self
            .inner
            .api()
            .subscription()
            .await
            .map_err(map_client_error)?;
        Ok(sub.expires_at)
    }

    /// Redeems a voucher secret to create or extend the subscription bound to
    /// this client's wallet pubkey (unsigned `POST /v1/register`; the voucher is
    /// the proof of purchase). Returns the new expiry (unix epoch seconds),
    /// read from the wallet's signed subscription once the voucher is spent.
    ///
    /// # Errors
    ///
    /// [`FfiError::Banned`] when the wallet is banned: the voucher stays
    /// unredeemed, so keep it and redeem it once the ban ends.
    /// [`FfiError::ServerStatus`] on any other non-2xx reply (e.g. an invalid
    /// or spent voucher), [`FfiError::Client`] on a transport or other
    /// client-side failure.
    pub async fn redeem_voucher(&self, voucher_secret: String) -> Result<u64, FfiError> {
        let req = RegisterAccountRequest {
            pubkey_ss58: PubkeySs58::try_from(self.inner.api().address())
                .expect("client identity address is a valid Warren SS58 by construction"),
            voucher_secret: Some(voucher_secret),
            referral_code: None,
        };
        let resp = self
            .inner
            .api()
            .redeem(&req)
            .await
            .map_err(map_client_error)?;
        Ok(resp.expires_at)
    }

    /// Deletes the subscription bound to this client's wallet (signed
    /// `DELETE /v1/account`).
    ///
    /// # Errors
    ///
    /// [`FfiError::ServerStatus`] on a non-2xx reply, [`FfiError::Client`] on a
    /// transport or other client-side failure.
    pub async fn delete_account(&self) -> Result<(), FfiError> {
        self.inner
            .api()
            .delete_account()
            .await
            .map_err(map_client_error)
    }

    /// Whether this client's current egress IP is a Warren exit, i.e. the tunnel
    /// is active (signed `GET /v1/check`).
    ///
    /// # Errors
    ///
    /// [`FfiError::ServerStatus`] on a non-2xx reply, [`FfiError::Client`] on a
    /// transport or other client-side failure.
    pub async fn is_tunnel_active(&self) -> Result<bool, FfiError> {
        let check = self.inner.api().check().await.map_err(map_client_error)?;
        Ok(check.is_exit)
    }

    /// Fetches and verifies the signed exit list and the signed multihop
    /// directory, returning the exits both name (public data, safe to display
    /// in a server picker).
    ///
    /// # Errors
    ///
    /// [`FfiError::Client`] if either document is missing, fails verification,
    /// is expired, rolled back, or its fetch fails; [`FfiError::ServerStatus`]
    /// on a non-2xx API reply.
    pub async fn fetch_multihop_exits(&self) -> Result<Vec<FfiExit>, FfiError> {
        let exits = self.vouched_exits().await.map_err(map_sdk_error)?;
        Ok(exits
            .into_iter()
            .map(|e| FfiExit {
                exit_id_hex: hex::encode(e.exit_id),
                country: e.country,
                city: e.city,
                endpoint: e.endpoint.to_string(),
                exit_ed25519_pubkey_hex: hex::encode(e.exit_ed25519_pubkey),
            })
            .collect())
    }

    /// Starts the non-root SOCKS5 proxy over a multihop tunnel to the exit with
    /// the given `exit_id_hex` (from [`fetch_multihop_exits`](Self::fetch_multihop_exits)),
    /// binding the listener at `socks5_listen` (e.g. `127.0.0.1:0` for an
    /// ephemeral port). The returned handle's
    /// [`socks5_address`](WarrenFfiProxy::socks5_address) is the bound listener;
    /// drop it or call [`shutdown`](WarrenFfiProxy::shutdown) to tear it down.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidHex`] for a malformed `exit_id_hex`; [`FfiError::Client`]
    /// for a bad SOCKS5/HTTP/DNS address in the arguments or `options`, an exit id
    /// absent from the verified directory, or a connect/datapath failure;
    /// [`FfiError::ServerStatus`] on a non-2xx API reply.
    pub async fn start_proxy(
        &self,
        exit_id_hex: String,
        socks5_listen: String,
        options: Option<FfiProxyOptions>,
        observer: Option<Box<dyn ConnectionObserver>>,
    ) -> Result<Arc<WarrenFfiProxy>, FfiError> {
        // Validate every argument before any network so caller mistakes fail
        // fast and cheaply (and before any state is reported).
        let want = hex16(&exit_id_hex)?;
        let socks5: SocketAddr = socks5_listen.parse().map_err(|_| FfiError::Client {
            message: "invalid socks5 listen address".to_owned(),
        })?;
        let cfg = build_proxy_config(socks5, options)?;

        // Forward each supervisor transition to the foreign observer (if any),
        // ignoring states this binding does not yet model (non_exhaustive).
        let notify = |state: ConnectionState| {
            if let (Some(obs), Some(m)) = (observer.as_ref(), map_connection_state(state)) {
                obs.on_state(m);
            }
        };

        // One attempt = re-verify the documents, pick the exit, dial. Transient
        // failures retry with full-jitter backoff; each transition is reported.
        let attempt = || async {
            let exit = self
                .vouched_exits()
                .await?
                .into_iter()
                .find(|e| e.exit_id == want)
                .ok_or(SdkError::NoMultihopExit)?;
            self.inner
                .start_proxy(&Circuit::SingleHop(exit), &cfg)
                .await
        };

        let handle = connect_with_state(Backoff::HANDSHAKE, 3, notify, attempt)
            .await
            .map_err(|e| match e {
                RetryError::Exhausted { last, .. } => map_sdk_error(last),
                // NoAttempts and any future variant: a connect was not achieved.
                _ => FfiError::Client {
                    message: "connection was not established".to_owned(),
                },
            })?;
        let socks5_address = handle.local_addr().to_string();
        let http_address = handle.http_addr().map(|a| a.to_string());
        let credentials = handle.credentials().clone();
        // A detached forwarder so port forwards do not need the handle's lock.
        let forwarder = handle.forwarder();
        Ok(Arc::new(WarrenFfiProxy {
            socks5_address,
            http_address,
            credentials,
            forwarder,
            handle: Mutex::new(Some(handle)),
        }))
    }

    /// Like [`start_proxy`](Self::start_proxy) but self-healing: the returned
    /// [`WarrenFfiSupervisedProxy`] keeps the tunnel up across drops behind a
    /// stable SOCKS5 address, rebuilding from a fresh assignment on each
    /// reconnect. State transitions are reported to `observer`. Returns once the
    /// listeners are bound (the first tunnel comes up in the background).
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidHex`] for a malformed `exit_id_hex`; [`FfiError::Client`]
    /// for a bad listen address or an exit id absent from the verified directory;
    /// [`FfiError::ServerStatus`] on a non-2xx API reply.
    pub async fn start_proxy_supervised(
        &self,
        exit_id_hex: String,
        socks5_listen: String,
        options: Option<FfiProxyOptions>,
        observer: Option<Box<dyn ConnectionObserver>>,
    ) -> Result<Arc<WarrenFfiSupervisedProxy>, FfiError> {
        let want = hex16(&exit_id_hex)?;
        let socks5: SocketAddr = socks5_listen.parse().map_err(|_| FfiError::Client {
            message: "invalid socks5 listen address".to_owned(),
        })?;
        let cfg = build_proxy_config(socks5, options)?;
        // Pick the exit once up front so a bad id fails fast; the supervisor then
        // reconnects to this same exit across drops.
        let exit = self
            .vouched_exits()
            .await
            .map_err(map_sdk_error)?
            .into_iter()
            .find(|e| e.exit_id == want)
            .ok_or(SdkError::NoMultihopExit)
            .map_err(map_sdk_error)?;

        let handle = self
            .inner
            .start_proxy_supervised(&Circuit::SingleHop(exit), &cfg)
            .await
            .map_err(map_sdk_error)?;
        Ok(wrap_supervised(handle, observer))
    }

    /// A self-healing SOCKS5 proxy pinned to one exit or one country
    /// (`pin`), under an explicit `policy`; `pin_observer` hears where it
    /// stands. Every
    /// (re)connect picks its exit from the signed exit list, so an exit a
    /// rollout withdraws is never dialled; [`FfiPinPolicy`] says whether the
    /// proxy waits for the pin or runs elsewhere meanwhile, and
    /// [`WarrenFfiSupervisedProxy::pin_state`] says when the pinned location
    /// is under maintenance. Returns once the listeners are bound.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidHex`] for a malformed exit id; [`FfiError::Client`]
    /// for a country that is not two ASCII letters, or a bad listen address.
    pub async fn start_proxy_supervised_pinned(
        &self,
        pin: FfiExitPin,
        policy: FfiPinPolicy,
        socks5_listen: String,
        options: Option<FfiProxyOptions>,
        observer: Option<Box<dyn ConnectionObserver>>,
        pin_observer: Option<Box<dyn PinStateObserver>>,
    ) -> Result<Arc<WarrenFfiSupervisedProxy>, FfiError> {
        let pin = ffi_pin(pin)?;
        let socks5: SocketAddr = socks5_listen.parse().map_err(|_| FfiError::Client {
            message: "invalid socks5 listen address".to_owned(),
        })?;
        let cfg = build_proxy_config(socks5, options)?;
        let listeners = warren_sdk::ProxyListeners::bind(&cfg)
            .await
            .map_err(map_sdk_error)?;
        let handle = Arc::clone(&self.inner)
            .start_proxy_supervised_pinned(pin, map_pin_policy(policy), &listeners, cfg.dns_server)
            .await
            .map_err(map_sdk_error)?;
        let proxy = wrap_supervised(handle, observer);
        proxy.observe_pin_state(pin_observer);
        Ok(proxy)
    }

    /// Like [`start_proxy_supervised`](Self::start_proxy_supervised) but with exit
    /// FAILOVER over a prioritized list of `exit_id_hex` candidates: the datapath
    /// sticks with the first that connects and rotates to the next only when the
    /// current one fails to (re)establish, so a single broken or unreachable exit
    /// no longer wedges the tunnel. The app chooses the candidate set (for example
    /// every exit in a country), keeping egress within its constraints.
    ///
    /// # Errors
    ///
    /// [`FfiError::InvalidHex`] for a malformed id; [`FfiError::Client`] for a bad
    /// listen address or if none of the ids match a verified directory exit;
    /// [`FfiError::ServerStatus`] on a non-2xx API reply.
    pub async fn start_proxy_supervised_failover(
        &self,
        exit_id_hexes: Vec<String>,
        socks5_listen: String,
        options: Option<FfiProxyOptions>,
        observer: Option<Box<dyn ConnectionObserver>>,
    ) -> Result<Arc<WarrenFfiSupervisedProxy>, FfiError> {
        let wanted: Vec<[u8; 16]> = exit_id_hexes
            .iter()
            .map(|h| hex16(h))
            .collect::<Result<_, _>>()?;
        let socks5: SocketAddr = socks5_listen.parse().map_err(|_| FfiError::Client {
            message: "invalid socks5 listen address".to_owned(),
        })?;
        let cfg = build_proxy_config(socks5, options)?;
        // Resolve the candidates once, preserving the caller's priority order.
        let known = self.vouched_exits().await.map_err(map_sdk_error)?;
        let exits: Vec<_> = wanted
            .iter()
            .filter_map(|id| known.iter().find(|e| &e.exit_id == id).cloned())
            .collect();
        if exits.is_empty() {
            return Err(map_sdk_error(SdkError::NoMultihopExit));
        }
        let circuits: Vec<Circuit> = exits.into_iter().map(Circuit::SingleHop).collect();
        let handle = self
            .inner
            .start_proxy_supervised_failover(&circuits, &cfg)
            .await
            .map_err(map_sdk_error)?;
        Ok(wrap_supervised(handle, observer))
    }
}

impl WarrenFfiClient {
    /// The exits an app may dial, read together with the list that certifies
    /// the keys they are sealed to: a directory read alone would leave a dial
    /// on the keys an exit no longer opens.
    async fn vouched_exits(&self) -> Result<Vec<VerifiedExit>, SdkError> {
        Ok(self.inner.fetch_fleet().await?.vouched_exits())
    }
}

/// Wires the optional foreign observer to a supervised handle's state watch and
/// packages both into a [`WarrenFfiSupervisedProxy`]. The state-forwarding task
/// is tracked so it is aborted on shutdown/drop: otherwise it could call
/// `on_state` on a foreign observer the app has already released.
fn wrap_supervised(
    handle: SupervisedProxyHandle,
    observer: Option<Box<dyn ConnectionObserver>>,
) -> Arc<WarrenFfiSupervisedProxy> {
    let observer_task = observer.map(|obs| {
        let mut rx = handle.watch_state();
        tokio::spawn(async move {
            // Emit the current state immediately, then each change.
            loop {
                if let Some(m) = map_connection_state(*rx.borrow_and_update()) {
                    obs.on_state(m);
                }
                if rx.changed().await.is_err() {
                    break;
                }
            }
        })
    });
    Arc::new(WarrenFfiSupervisedProxy {
        socks5_address: handle.local_addr().to_string(),
        http_address: handle.http_addr().map(|a| a.to_string()),
        credentials: handle.credentials().clone(),
        handle: Mutex::new(Some(handle)),
        observer_task: Mutex::new(observer_task),
        pin_observer_task: Mutex::new(None),
    })
}

impl WarrenFfiSupervisedProxy {
    /// Forwards the pin state to `observer`, the current one first. Aborted
    /// with the state observer, so it never calls an observer the app
    /// released.
    fn observe_pin_state(&self, observer: Option<Box<dyn PinStateObserver>>) {
        let Some(observer) = observer else {
            return;
        };
        let Some(mut rx) = self
            .handle
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(SupervisedProxyHandle::watch_pin_state))
        else {
            return;
        };
        let task = tokio::spawn(async move {
            loop {
                observer.on_pin_state(map_pin_state(*rx.borrow_and_update()));
                if rx.changed().await.is_err() {
                    break;
                }
            }
        });
        if let Ok(mut slot) = self.pin_observer_task.lock() {
            *slot = Some(task);
        }
    }
}

/// A running non-root SOCKS5 proxy over a multihop tunnel.
///
/// Point a SOCKS5-aware app at [`socks5_address`](Self::socks5_address) with
/// [`proxy_username`](Self::proxy_username) and
/// [`proxy_password`](Self::proxy_password): the listeners refuse any client
/// that does not present them. Dropping this handle (or calling
/// [`shutdown`](Self::shutdown)) tears down the listeners and the tunnel.
#[derive(uniffi::Object)]
pub struct WarrenFfiProxy {
    socks5_address: String,
    http_address: Option<String>,
    credentials: ProxyCredentials,
    // Detached forwarder for `forward_port`: usable without the handle lock, so a
    // forward can be requested without contending with `shutdown`.
    forwarder: ProxyForwarder,
    // Taken out and consumed by `shutdown`; otherwise dropped with the object,
    // whose `ProxyHandle::drop` aborts the listener tasks.
    handle: Mutex<Option<ProxyHandle>>,
}

#[uniffi::export(async_runtime = "tokio")]
impl WarrenFfiProxy {
    /// The bound SOCKS5 listener address (`ip:port`), with the real port when the
    /// caller requested `:0`.
    #[must_use]
    pub fn socks5_address(&self) -> String {
        self.socks5_address.clone()
    }

    /// The bound HTTP CONNECT listener address, if one was configured.
    #[must_use]
    pub fn http_address(&self) -> Option<String> {
        self.http_address.clone()
    }

    /// The username every client of the listeners presents (RFC 1929 on
    /// SOCKS5, `Proxy-Authorization: Basic` on HTTP CONNECT).
    #[must_use]
    pub fn proxy_username(&self) -> String {
        self.credentials.username().to_owned()
    }

    /// The password every client of the listeners presents. A per-session
    /// secret: keep it out of logs, argv and files other accounts can read.
    #[must_use]
    pub fn proxy_password(&self) -> String {
        self.credentials.password().to_owned()
    }

    /// Forwards a tunnel-side port: asks the exit to map `internal_port` via
    /// NAT-PMP and relays inbound connections to `local_target` (an `ip:port` the
    /// app's local server listens on). Resolves once the exit grants the mapping;
    /// the returned [`WarrenFfiForwardedPort`] reports the allocated external
    /// port and keeps the mapping renewed until dropped or shut down.
    ///
    /// Needs an exit running a NAT-PMP gateway; not every exit does.
    ///
    /// The mapping presents a port entitlement of the wallet's (warren-core
    /// doc 105), drawn on its own slot and freed with the returned port.
    ///
    /// # Errors
    ///
    /// [`FfiError::Client`] for a malformed `local_target` or if the engine has
    /// stopped or the exit refuses the mapping; [`FfiError::PortForwardRefused`]
    /// when the exit refuses it for want of an entitlement it would spend;
    /// [`FfiError::Banned`] when the issuer refuses the wallet.
    pub async fn forward_port(
        &self,
        protocol: FfiMapProto,
        internal_port: u16,
        local_target: String,
    ) -> Result<Arc<WarrenFfiForwardedPort>, FfiError> {
        let target: SocketAddr = local_target.parse().map_err(|_| FfiError::Client {
            message: "invalid local target address".to_owned(),
        })?;
        let forwarded = self
            .forwarder
            .forward_port(protocol.into(), internal_port, target)
            .await
            .map_err(map_sdk_error)?;
        Ok(Arc::new(WarrenFfiForwardedPort {
            external_port: forwarded.external_port(),
            internal_port: forwarded.internal_port(),
            inner: Mutex::new(Some(forwarded)),
        }))
    }

    /// Tears down the proxy and its tunnel. Idempotent: a second call is a no-op.
    pub fn shutdown(&self) {
        // A poisoned lock means a prior holder panicked; the handle is still
        // safe to take and drop, so recover rather than propagate.
        if let Ok(mut guard) = self.handle.lock()
            && let Some(handle) = guard.take()
        {
            handle.shutdown();
        }
    }
}

/// A live forwarded port over a running proxy datapath (see
/// [`WarrenFfiProxy::forward_port`]). Dropping it lets the exit's lease lapse;
/// [`shutdown`](Self::shutdown) releases the mapping promptly.
#[derive(uniffi::Object)]
pub struct WarrenFfiForwardedPort {
    external_port: u16,
    internal_port: u16,
    inner: Mutex<Option<ForwardedPort>>,
}

#[uniffi::export(async_runtime = "tokio")]
impl WarrenFfiForwardedPort {
    /// The external port the exit allocated; remote peers reach the app here.
    #[must_use]
    pub fn external_port(&self) -> u16 {
        self.external_port
    }

    /// The tunnel-side port the exit forwards inbound connections to.
    #[must_use]
    pub fn internal_port(&self) -> u16 {
        self.internal_port
    }

    /// Releases the forward: stops accepting inbound and asks the exit to delete
    /// the mapping. Idempotent: a second call is a no-op.
    pub async fn shutdown(&self) {
        // Take the handle out under the lock, then await its async teardown with
        // the lock released (never hold a std mutex across an await).
        let taken = self.inner.lock().ok().and_then(|mut g| g.take());
        if let Some(forwarded) = taken {
            forwarded.shutdown().await;
        }
    }
}

/// A self-healing SOCKS5 proxy over a multihop tunnel (see
/// [`WarrenFfiClient::start_proxy_supervised`]). The address and the
/// credentials stay stable while the tunnel is rebuilt across drops.
#[derive(uniffi::Object)]
pub struct WarrenFfiSupervisedProxy {
    socks5_address: String,
    http_address: Option<String>,
    credentials: ProxyCredentials,
    handle: Mutex<Option<SupervisedProxyHandle>>,
    // The state-forwarding task, aborted on shutdown/drop so it cannot invoke the
    // foreign observer after the app has released the proxy.
    observer_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    // The pin-state forwarding task, aborted with the one above.
    pin_observer_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[uniffi::export]
impl WarrenFfiSupervisedProxy {
    /// The stable SOCKS5 listener address the app points at across reconnects.
    #[must_use]
    pub fn socks5_address(&self) -> String {
        self.socks5_address.clone()
    }

    /// The stable HTTP CONNECT listener address, if one was configured.
    #[must_use]
    pub fn http_address(&self) -> Option<String> {
        self.http_address.clone()
    }

    /// The username every client of the listeners presents (RFC 1929 on
    /// SOCKS5, `Proxy-Authorization: Basic` on HTTP CONNECT).
    #[must_use]
    pub fn proxy_username(&self) -> String {
        self.credentials.username().to_owned()
    }

    /// The password every client of the listeners presents. A per-session
    /// secret: keep it out of logs, argv and files other accounts can read.
    #[must_use]
    pub fn proxy_password(&self) -> String {
        self.credentials.password().to_owned()
    }

    /// The current connection state, or `Failed` if already shut down.
    #[must_use]
    pub fn state(&self) -> FfiConnectionState {
        self.handle
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|h| h.state()))
            .and_then(map_connection_state)
            .unwrap_or(FfiConnectionState::Failed)
    }

    /// Where a pinned proxy stands. A proxy not pinned through
    /// [`WarrenFfiClient::start_proxy_supervised_pinned`] may exit anywhere:
    /// `OnPin` while a session is up, `Connecting` otherwise. A proxy shut
    /// down has no session: `Connecting`.
    #[must_use]
    pub fn pin_state(&self) -> FfiPinState {
        self.handle
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|h| map_pin_state(h.pin_state())))
            .unwrap_or(FfiPinState::Connecting)
    }

    /// The definitive cause behind a [`FfiConnectionState::Failed`], or `None`
    /// when the state is not a fatal give-up (still connecting/retrying, or
    /// `Failed` only by transient-retry exhaustion). The host reads this on a
    /// `Failed` transition to tell an unauthorized account, a device-limit
    /// rejection and an opaque policy refusal apart, instead of looping
    /// "Reconnecting" forever on a rejection no redial can fix.
    #[must_use]
    pub fn fatal_cause(&self) -> Option<FfiFatalCause> {
        self.handle
            .lock()
            .ok()
            .and_then(|g| g.as_ref().and_then(|h| h.last_fatal()))
            .map(map_fatal_cause)
    }

    /// Stops the supervisor and tears down the datapath, and stops forwarding
    /// state to the observer. Idempotent.
    pub fn shutdown(&self) {
        if let Ok(mut guard) = self.handle.lock()
            && let Some(handle) = guard.take()
        {
            handle.shutdown();
        }
        self.abort_observer();
    }
}

impl WarrenFfiSupervisedProxy {
    /// Aborts the state-forwarding task so it cannot call the foreign observer
    /// after teardown. Idempotent (a poisoned lock is recovered, not propagated).
    fn abort_observer(&self) {
        for slot in [&self.observer_task, &self.pin_observer_task] {
            if let Ok(mut guard) = slot.lock()
                && let Some(task) = guard.take()
            {
                task.abort();
            }
        }
    }
}

impl Drop for WarrenFfiSupervisedProxy {
    fn drop(&mut self) {
        // The handle's own `Drop` aborts the supervisor; also stop the observer
        // task here in case the proxy is dropped without an explicit `shutdown`.
        self.abort_observer();
    }
}

/// Maps an SDK [`ConnectionState`] to its FFI mirror; `None` for states this
/// binding does not model (the enum is `#[non_exhaustive]`).
fn map_connection_state(state: ConnectionState) -> Option<FfiConnectionState> {
    match state {
        ConnectionState::Connecting => Some(FfiConnectionState::Connecting),
        ConnectionState::Connected => Some(FfiConnectionState::Connected),
        ConnectionState::Reconnecting => Some(FfiConnectionState::Reconnecting),
        ConnectionState::Draining => Some(FfiConnectionState::Draining),
        ConnectionState::Failed => Some(FfiConnectionState::Failed),
        _ => None,
    }
}

/// Maps the engine's fatal verdict to its FFI mirror. `FatalCause` is
/// `#[non_exhaustive]`: a future cause the binding does not yet model degrades to
/// [`FfiFatalCause::PolicyRefused`] (still surfaced as a definitive refusal, never
/// silently dropped into a retry loop) until the binding adds an explicit arm.
fn map_fatal_cause(cause: FatalCause) -> FfiFatalCause {
    match cause {
        FatalCause::NotAuthorized => FfiFatalCause::NotAuthorized,
        FatalCause::DeviceLimit => FfiFatalCause::DeviceLimit,
        FatalCause::PolicyRefused => FfiFatalCause::PolicyRefused,
        FatalCause::NoReachableEntry => FfiFatalCause::NoReachableEntry,
        FatalCause::ClockSkew => FfiFatalCause::ClockSkew,
        FatalCause::UpdateRequired => FfiFatalCause::UpdateRequired,
        FatalCause::ExitUpdateRequired => FfiFatalCause::ExitUpdateRequired,
        _ => FfiFatalCause::PolicyRefused,
    }
}

/// Maps a [`ClientError`] to the FFI error, keeping the no-log discipline: the
/// server-status body is dropped and only redaction-safe `Display` text crosses.
fn map_client_error(e: ClientError) -> FfiError {
    match e {
        ClientError::ServerStatus { status, .. } => FfiError::ServerStatus { status },
        ClientError::Banned {
            reason_code,
            lapses_at_unix_secs,
        } => FfiError::Banned {
            reason: match reason_code {
                BanReasonCode::PortForwardingAbuse => FfiBanReason::PortForwardingAbuse,
                // `BanReasonCode` is `#[non_exhaustive]`: a reason this build
                // does not know is still a ban.
                _ => FfiBanReason::Other,
            },
            lapses_at_unix_secs,
        },
        ClientError::ClockSkew { offset_secs } => FfiError::ClockSkew { offset_secs },
        ClientError::DeviceRevoked { .. } => FfiError::DeviceRevoked,
        ClientError::DeviceLimitReached => FfiError::DeviceLimitReached,
        ClientError::NotSubscribed => FfiError::NotSubscribed,
        ClientError::UpdateRequired => FfiError::UpdateRequired,
        ClientError::AccountClosed => FfiError::AccountClosed,
        ClientError::DocumentWithdrawn { route } => FfiError::DocumentWithdrawn { route },
        // The verifier's reason stays on this side: the route says which
        // document, and a host has nothing to do with why.
        ClientError::DocumentRefused { route, .. } => FfiError::DocumentRefused { route },
        other => FfiError::Client {
            message: other.to_string(),
        },
    }
}

/// Maps an [`SdkError`] to the FFI error. The nested API case reuses
/// [`map_client_error`] (so a server status stays structured); every other
/// variant has a no-log-safe `Display` (transparent verification errors or fixed
/// strings, no pubkey/address/IP).
fn map_sdk_error(e: SdkError) -> FfiError {
    match e {
        e if e.is_update_required() => FfiError::UpdateRequired,
        e if e.is_exit_update_required() => FfiError::ExitUpdateRequired,
        e if e.is_below_seal_floor() => FfiError::PostQuantumUnavailable,
        SdkError::Api(inner) => map_client_error(inner),
        SdkError::PortForwardRefused {
            entitlement_presented,
        } => FfiError::PortForwardRefused {
            entitlement_presented,
        },
        other => FfiError::Client {
            message: other.to_string(),
        },
    }
}

fn to_ffi(identity: &WarrenIdentity, mnemonic: String) -> FfiIdentity {
    FfiIdentity {
        mnemonic,
        address: identity.address(),
        public_key_hex: hex::encode(identity.public_key()),
    }
}

fn hex32(s: &str) -> Result<[u8; 32], FfiError> {
    hex::decode(s)
        .map_err(|e| FfiError::InvalidHex(e.to_string()))?
        .try_into()
        .map_err(|_| FfiError::InvalidHex("expected 32 bytes".to_owned()))
}

fn hex16(s: &str) -> Result<[u8; 16], FfiError> {
    hex::decode(s)
        .map_err(|e| FfiError::InvalidHex(e.to_string()))?
        .try_into()
        .map_err(|_| FfiError::InvalidHex("expected 16 bytes".to_owned()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_pin_names_one_exit_or_one_country_of_two_ascii_letters() {
        use super::FfiExitPin;
        assert_eq!(
            super::ffi_pin(FfiExitPin::ExitId {
                hex: "01".repeat(16)
            })
            .ok(),
            Some(warren_sdk::ExitPin::ExitId([1; 16]))
        );
        assert_eq!(
            super::ffi_pin(FfiExitPin::Country {
                code: "NL".to_owned()
            })
            .ok(),
            Some(warren_sdk::ExitPin::Location {
                country: "nl".to_owned(),
                city: None
            })
        );
        assert!(
            super::ffi_pin(FfiExitPin::Country {
                code: "nld".to_owned()
            })
            .is_err()
        );
        // Two bytes, one character: it would never match a directory exit,
        // and a strict proxy would wait for it for ever.
        assert!(
            super::ffi_pin(FfiExitPin::Country {
                code: "é".to_owned()
            })
            .is_err()
        );
        assert!(
            super::ffi_pin(FfiExitPin::Country {
                code: "n1".to_owned()
            })
            .is_err()
        );
    }

    #[test]
    fn the_pin_policy_and_state_cross_the_boundary_unchanged() {
        assert_eq!(
            super::map_pin_policy(super::FfiPinPolicy::default()),
            warren_sdk::PinPolicy::Strict
        );
        assert_eq!(
            super::map_pin_policy(super::FfiPinPolicy::Prefer),
            warren_sdk::PinPolicy::Prefer
        );
        assert_eq!(
            super::map_pin_state(warren_sdk::PinState::PinnedLocationUnavailable),
            super::FfiPinState::PinnedLocationUnavailable
        );
        assert_eq!(
            super::map_pin_state(warren_sdk::PinState::OutsidePin),
            super::FfiPinState::OutsidePin
        );
        assert_eq!(
            super::map_pin_state(warren_sdk::PinState::OnPin),
            super::FfiPinState::OnPin
        );
        assert_eq!(
            super::map_pin_state(warren_sdk::PinState::Connecting),
            super::FfiPinState::Connecting
        );
    }

    use super::*;

    #[test]
    fn a_wallet_handle_keeps_its_blinding_keys_and_never_its_seed() {
        let (_, phrase) = WarrenIdentity::generate();
        for wallet in [
            WarrenWallet::generate(),
            WarrenWallet::from_mnemonic(phrase).expect("valid mnemonic"),
        ] {
            let mut wallet = Arc::try_unwrap(wallet).expect("sole handle");

            assert!(wallet.session_blinding.is_some());
            assert_eq!(
                wallet.entitlement_blinding.as_ref().map(BlindingKey::class),
                Some(warren_sdk::api::CredentialClass::PortEntitlement),
                "a client built from the handle forwards on the wallet's batch"
            );
            assert!(wallet.identity.take_seed().is_none());
        }
    }

    const ZERO_ENTROPY_24W: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

    #[test]
    fn a_port_forward_refusal_crosses_the_ffi_typed() {
        let err = map_sdk_error(SdkError::PortForwardRefused {
            entitlement_presented: false,
        });

        assert!(
            matches!(
                err,
                FfiError::PortForwardRefused {
                    entitlement_presented: false
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn a_ban_crosses_the_ffi_typed_with_its_reason_and_lapse() {
        let err = map_sdk_error(SdkError::Api(ClientError::Banned {
            reason_code: warren_sdk::api::BanReasonCode::PortForwardingAbuse,
            lapses_at_unix_secs: Some(1_790_000_000),
        }));

        assert!(
            matches!(
                err,
                FfiError::Banned {
                    reason: FfiBanReason::PortForwardingAbuse,
                    lapses_at_unix_secs: Some(1_790_000_000),
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn a_clock_refusal_crosses_the_ffi_typed_with_the_measured_offset() {
        let err = map_sdk_error(SdkError::Api(ClientError::ClockSkew {
            offset_secs: Some(-91),
        }));

        assert!(
            matches!(
                err,
                FfiError::ClockSkew {
                    offset_secs: Some(-91)
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn address_from_mnemonic_matches_frozen_vector() {
        let addr = address_from_mnemonic(ZERO_ENTROPY_24W.to_owned()).expect("valid");
        assert_eq!(addr, "wbDSf2fncAfyDQkNbkyqjuhi8kpg3z8kCHqL2TYDSM2F1nVED");
    }

    #[test]
    fn one_mnemonic_derives_the_vector_composite_and_anchor_public_keys() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/key_derivation_v1.json"
        );
        let file: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("read")).expect("parse");
        let vectors = file["vectors"].as_array().expect("vectors");
        assert!(!vectors.is_empty());

        for vector in vectors {
            let keys = account_public_keys_from_mnemonic(
                vector["mnemonic"].as_str().expect("mnemonic").to_owned(),
            )
            .expect("a valid phrase");

            assert_eq!(
                Some(keys.login_public_key_hex.as_str()),
                vector["composite"]["public_key_hex"].as_str()
            );
            assert_eq!(
                Some(keys.anchor_public_key_hex.as_str()),
                vector["account_anchor"]["public_key_hex"].as_str()
            );
        }
        assert!(matches!(
            account_public_keys_from_mnemonic("not a phrase".to_owned()),
            Err(FfiError::InvalidMnemonic)
        ));
    }

    #[test]
    fn identity_roundtrips_through_ffi() {
        let id = generate_identity();
        let restored = identity_from_mnemonic(id.mnemonic.clone()).expect("valid");
        assert_eq!(id, restored);
        assert!(id.address.starts_with("wb"));
    }

    #[test]
    fn ss58_encode_decode_roundtrip() {
        let id = generate_identity();
        let decoded = ss58_decode(id.address.clone()).expect("decode");
        assert_eq!(decoded, id.public_key_hex);
        let encoded = ss58_encode(id.public_key_hex.clone()).expect("encode");
        assert_eq!(encoded, id.address);
    }

    #[test]
    fn sign_request_emits_four_header_values() {
        let id = generate_identity();
        let headers = sign_request(
            id.mnemonic,
            "GET".to_owned(),
            "/v1/subscription".to_owned(),
            String::new(),
            1_700_000_000,
            "00112233445566778899aabbccddeeff".to_owned(),
        )
        .expect("sign");
        assert_eq!(headers.pubkey_ss58, id.address);
        assert_eq!(headers.signature_hex.len(), 128);
        assert_eq!(headers.nonce_hex.len(), 32);
    }

    #[test]
    fn ffi_identity_debug_redacts_the_mnemonic() {
        let id = generate_identity();
        let rendered = format!("{id:?}");
        assert!(
            !rendered.contains(&id.mnemonic),
            "the seed mnemonic must never appear in Debug output"
        );
        assert!(rendered.contains("<redacted>"));
        // The public address stays visible for debugging.
        assert!(rendered.contains(&id.address));
    }

    #[test]
    fn wallet_signs_identically_to_the_string_path() {
        // Wire-compat guard: the opaque handle must derive the SAME key and emit
        // the SAME signature bytes as the proven string surface, for a fixed
        // mnemonic/timestamp/nonce. If the handle drifts, this goes red.
        let (method, path, ts, nonce) = (
            "GET".to_owned(),
            "/v1/subscription".to_owned(),
            1_700_000_000_u64,
            "00112233445566778899aabbccddeeff".to_owned(),
        );
        let via_string = sign_request(
            ZERO_ENTROPY_24W.to_owned(),
            method.clone(),
            path.clone(),
            String::new(),
            ts,
            nonce.clone(),
        )
        .expect("string sign");
        let wallet = WarrenWallet::from_mnemonic(ZERO_ENTROPY_24W.to_owned()).expect("valid");
        let via_wallet = wallet
            .sign_request(method, path, String::new(), ts, nonce)
            .expect("wallet sign");
        assert_eq!(via_wallet.signature_hex, via_string.signature_hex);
        assert_eq!(via_wallet.pubkey_ss58, via_string.pubkey_ss58);
        assert_eq!(
            wallet.address(),
            "wbDSf2fncAfyDQkNbkyqjuhi8kpg3z8kCHqL2TYDSM2F1nVED"
        );
    }

    #[test]
    fn wallet_reveals_backup_exactly_once() {
        let wallet = WarrenWallet::generate();
        let phrase = wallet
            .reveal_mnemonic_for_backup()
            .expect("first reveal returns the phrase");
        // The revealed phrase must reproduce the same wallet.
        assert_eq!(
            address_from_mnemonic(phrase).expect("valid phrase"),
            wallet.address()
        );
        assert!(
            wallet.reveal_mnemonic_for_backup().is_none(),
            "the backup phrase is single-use"
        );
    }

    #[test]
    fn restored_wallet_never_reveals_a_seed() {
        let wallet = WarrenWallet::from_mnemonic(ZERO_ENTROPY_24W.to_owned()).expect("valid");
        assert!(
            wallet.reveal_mnemonic_for_backup().is_none(),
            "a restored wallet holds no backup phrase to leak"
        );
    }

    #[test]
    fn wallet_debug_never_contains_the_seed() {
        let wallet = WarrenWallet::generate();
        let rendered = format!("{wallet:?}");
        assert!(!rendered.contains("backup"));
        assert!(rendered.contains(&wallet.address()));
    }

    #[test]
    fn client_from_wallet_builds_without_a_phrase_string() {
        let wallet = WarrenWallet::from_mnemonic(ZERO_ENTROPY_24W.to_owned()).expect("valid");
        let client = WarrenFfiClient::from_wallet(
            wallet.clone(),
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            FfiClientOptions::default(),
        )
        .expect("build from handle");
        assert_eq!(client.address(), wallet.address());
    }

    #[test]
    fn invalid_mnemonic_is_rejected() {
        assert!(matches!(
            address_from_mnemonic("not a mnemonic".to_owned()),
            Err(FfiError::InvalidMnemonic)
        ));
    }

    #[test]
    fn client_new_rejects_bad_mnemonic() {
        let r = WarrenFfiClient::new(
            "not a mnemonic".to_owned(),
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
        );
        assert!(matches!(r, Err(FfiError::InvalidMnemonic)));
    }

    #[test]
    fn client_new_accepts_valid_inputs_and_exposes_address() {
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic.clone(),
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        assert_eq!(client.address(), id.address);
    }

    #[test]
    fn client_with_multihop_roots_accepts_valid_inputs() {
        let id = generate_identity();
        let client = WarrenFfiClient::with_multihop_roots(
            id.mnemonic.clone(),
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            vec!["cd".repeat(32)],
        )
        .expect("valid build with a root pin");
        assert_eq!(client.address(), id.address);
    }

    fn device_client(
        state: &std::path::Path,
        platform: &str,
    ) -> Result<Arc<WarrenFfiClient>, FfiError> {
        WarrenFfiClient::with_options(
            generate_identity().mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            FfiClientOptions {
                state_dir: Some(state.to_string_lossy().into_owned()),
                device_platform: Some(platform.to_owned()),
                app_version: Some("1.2.0".to_owned()),
                ..FfiClientOptions::default()
            },
        )
    }

    #[test]
    fn a_client_given_a_device_platform_keeps_its_identity_in_the_state_dir() {
        let dir = tempfile::tempdir().unwrap();

        let client = device_client(dir.path(), "android").expect("valid build");

        let kept = warren_sdk::kept_device_identity(&dir.path().join("device"));
        assert_eq!(client.device_id(), Some(String::from(kept.device_id)));
        assert!(!client.device_revoked());
        assert!(!client.device_revocation_verified());
    }

    #[test]
    fn a_client_without_a_device_platform_has_no_device() {
        let dir = tempfile::tempdir().unwrap();
        let client = WarrenFfiClient::with_persistence(
            generate_identity().mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            vec![],
            dir.path().to_string_lossy().into_owned(),
        )
        .expect("valid build");

        assert_eq!(client.device_id(), None);
        assert!(!dir.path().join("device").exists());
    }

    #[test]
    fn an_unknown_device_platform_is_refused() {
        let dir = tempfile::tempdir().unwrap();

        let err = device_client(dir.path(), "amiga").map(|_| ()).unwrap_err();

        assert!(matches!(err, FfiError::Client { .. }), "{err:?}");
    }

    #[test]
    fn a_device_without_a_state_dir_is_refused() {
        // A device drawn anew at every launch would add a line to the
        // account's device list at every launch.
        let err = WarrenFfiClient::with_options(
            generate_identity().mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            FfiClientOptions {
                device_platform: Some("linux".to_owned()),
                app_version: Some("1.2.0".to_owned()),
                ..FfiClientOptions::default()
            },
        )
        .map(|_| ())
        .unwrap_err();

        assert!(matches!(err, FfiError::Client { .. }), "{err:?}");
    }

    #[test]
    fn a_device_without_an_app_version_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let err = WarrenFfiClient::with_options(
            generate_identity().mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            FfiClientOptions {
                state_dir: Some(dir.path().to_string_lossy().into_owned()),
                device_platform: Some("linux".to_owned()),
                ..FfiClientOptions::default()
            },
        )
        .map(|_| ())
        .unwrap_err();

        assert!(matches!(err, FfiError::Client { .. }), "{err:?}");
    }

    #[test]
    fn forgetting_the_device_erases_its_identity_from_the_state_dir() {
        let dir = tempfile::tempdir().unwrap();
        let client = device_client(dir.path(), "ios").expect("valid build");

        client.forget_device().expect("forgotten");

        assert!(!dir.path().join("device").exists());
    }

    #[tokio::test]
    async fn a_malformed_device_id_is_refused_before_any_request() {
        let dir = tempfile::tempdir().unwrap();
        let client = device_client(dir.path(), "macos").expect("valid build");

        let renamed = client
            .rename_device("not-a-device".to_owned(), "calm heron".to_owned())
            .await;
        let revoked = client.revoke_device("not-a-device".to_owned()).await;

        assert!(
            matches!(renamed, Err(FfiError::InvalidDeviceId)),
            "{renamed:?}"
        );
        assert!(
            matches!(revoked, Err(FfiError::InvalidDeviceId)),
            "{revoked:?}"
        );
    }

    #[test]
    fn the_device_cap_crosses_the_ffi_typed() {
        let err = map_sdk_error(SdkError::Api(ClientError::DeviceLimitReached));

        assert!(matches!(err, FfiError::DeviceLimitReached), "{err:?}");
    }

    #[test]
    fn a_missing_subscription_crosses_the_ffi_typed() {
        let err = map_sdk_error(SdkError::Api(ClientError::NotSubscribed));

        assert!(matches!(err, FfiError::NotSubscribed), "{err:?}");
    }

    #[test]
    fn an_ffi_client_never_falls_back_to_the_wallet_by_default() {
        // No setup naming the wallet without a token: the FFI exposes no
        // admission choice, so every binding gets the SDK's tokens-only
        // default, whatever options it passes.
        let dir = tempfile::tempdir().unwrap();
        let clients = [
            device_client(dir.path(), "linux").expect("valid build"),
            WarrenFfiClient::with_options(
                generate_identity().mnemonic,
                "https://api.example.test".to_owned(),
                "ab".repeat(32),
                FfiClientOptions::default(),
            )
            .expect("valid build"),
        ];

        for client in clients {
            assert_eq!(
                client.inner.session_admission(),
                &warren_sdk::SessionAdmission::TokensOnly
            );
            assert!(
                !client.not_subscribed(),
                "nothing is known before a refresh"
            );
        }
    }

    #[test]
    fn a_new_client_has_not_met_the_device_cap() {
        let dir = tempfile::tempdir().unwrap();

        let client = device_client(dir.path(), "linux").expect("valid build");

        assert!(!client.device_limit_reached());
    }

    #[test]
    fn an_app_version_without_a_device_platform_is_refused() {
        // The binding meant to register a device and named no platform.
        let err = WarrenFfiClient::with_options(
            generate_identity().mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            FfiClientOptions {
                app_version: Some("1.2.0".to_owned()),
                ..FfiClientOptions::default()
            },
        )
        .map(|_| ())
        .unwrap_err();

        assert!(matches!(err, FfiError::Client { .. }), "{err:?}");
    }

    #[test]
    fn a_listed_device_renders_neither_its_name_nor_its_whole_identifier() {
        let device = FfiDevice {
            device_id: String::from(warren_sdk::api::DeviceId::from_bytes([7; 16])),
            name: "calm heron".to_owned(),
            platform: "linux".to_owned(),
            app_version: "1.2.0".to_owned(),
            registered_on: "2026-10-01".to_owned(),
            last_seen_on: "2026-10-28".to_owned(),
            this_device: false,
        };

        let rendered = format!("{device:?}");

        assert!(!rendered.contains("heron"), "{rendered}");
        assert!(!rendered.contains(&device.device_id), "{rendered}");
    }

    #[test]
    fn a_device_revocation_crosses_the_ffi_typed() {
        let err = map_sdk_error(SdkError::Api(ClientError::DeviceRevoked {
            revocation: None,
            revocation_v2: None,
        }));

        assert!(matches!(err, FfiError::DeviceRevoked), "{err:?}");
    }

    #[test]
    fn an_account_that_moved_crosses_the_ffi_as_account_closed() {
        let err = map_sdk_error(SdkError::Api(ClientError::AccountClosed));

        assert!(matches!(err, FfiError::AccountClosed), "{err:?}");
    }

    #[test]
    fn a_withdrawn_v3_document_crosses_the_ffi_as_its_own_error() {
        let err = map_sdk_error(SdkError::Api(ClientError::DocumentWithdrawn {
            route: "/v3/exits".to_owned(),
        }));

        assert!(
            matches!(&err, FfiError::DocumentWithdrawn { route } if route == "/v3/exits"),
            "{err:?}"
        );
    }

    #[test]
    fn a_refused_v3_document_crosses_the_ffi_as_its_own_error() {
        let err = map_sdk_error(SdkError::Api(ClientError::DocumentRefused {
            route: "/v3/multihop/directory".to_owned(),
            reason: Box::new(std::io::Error::other("does not verify")),
        }));

        assert!(
            matches!(&err, FfiError::DocumentRefused { route } if route == "/v3/multihop/directory"),
            "{err:?}"
        );
    }

    #[test]
    fn an_api_that_refuses_this_build_crosses_the_ffi_as_update_required() {
        let err = map_sdk_error(SdkError::Api(ClientError::UpdateRequired));

        assert!(matches!(err, FfiError::UpdateRequired), "{err:?}");
    }

    #[test]
    fn a_device_list_crosses_the_ffi_with_every_field() {
        let id = warren_sdk::api::DeviceId::from_bytes([7; 16]);
        let list = warren_sdk::api::DeviceListResponse {
            devices: vec![warren_sdk::api::DeviceView {
                device_id: id,
                name: "calm heron".to_owned(),
                platform: warren_sdk::api::DevicePlatform::Windows,
                app_version: "1.2.0".to_owned(),
                registered_on: "2026-10-01".to_owned(),
                last_seen_on: "2026-10-28".to_owned(),
                this_device: true,
            }],
            older_client_seen_on: Some("2026-10-27".to_owned()),
        };

        let crossed = FfiDeviceList::from(list);

        assert_eq!(
            crossed,
            FfiDeviceList {
                devices: vec![FfiDevice {
                    device_id: String::from(id),
                    name: "calm heron".to_owned(),
                    platform: "windows".to_owned(),
                    app_version: "1.2.0".to_owned(),
                    registered_on: "2026-10-01".to_owned(),
                    last_seen_on: "2026-10-28".to_owned(),
                    this_device: true,
                }],
                older_client_seen_on: Some("2026-10-27".to_owned()),
            }
        );
    }

    #[test]
    fn client_with_persistence_builds_and_creates_state_dir() {
        let id = generate_identity();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("warren-state");
        let client = WarrenFfiClient::with_persistence(
            id.mnemonic.clone(),
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            vec![],
            state.to_string_lossy().into_owned(),
        )
        .expect("valid build with persistence");
        assert_eq!(client.address(), id.address);
        assert!(state.is_dir(), "the state directory is created");
    }

    /// The beta server key and multi-hop root, from the table.
    fn beta_pins() -> (String, String) {
        let beta = warren_sdk::product::Environment::Beta;
        (
            beta.server_pubkeys_hex().unwrap()[0].to_owned(),
            beta.multihop_root_pubkeys_hex().unwrap()[0].to_owned(),
        )
    }

    #[test]
    fn a_client_pinning_an_environment_follows_its_composite_anchors() {
        let id = generate_identity();
        let (server, root) = beta_pins();
        let built = |server: String, roots: Vec<String>| {
            WarrenFfiClient::with_options(
                id.mnemonic.clone(),
                "https://api.example.test".to_owned(),
                server,
                FfiClientOptions {
                    multihop_root_pubkey_pins: roots,
                    ..FfiClientOptions::default()
                },
            )
            .expect("builds")
        };

        let beta = built(server.clone(), vec![root]);
        let other = built("ab".repeat(32), vec![]);
        let plain = WarrenFfiClient::new(
            id.mnemonic.clone(),
            "https://api.example.test".to_owned(),
            server.clone(),
        )
        .expect("builds");

        assert!(beta.inner.api().followed_anchors().is_some());
        assert!(
            plain.inner.api().followed_anchors().is_some(),
            "every constructor follows the anchors its pins name"
        );
        assert!(
            other.inner.api().followed_anchors().is_none(),
            "a key of no environment reads the legacy routes"
        );
    }

    #[test]
    fn a_client_with_a_state_directory_keeps_its_v3_marks_there() {
        let id = generate_identity();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("warren-state");
        std::fs::create_dir_all(&state).unwrap();
        let scope = warren_sdk::product::Environment::Beta
            .anchor_table(warren_sdk::product::Anchor::ServerKey)
            .unwrap()
            .subject();
        // What a previous run of this install marked.
        {
            use warren_sdk::api::AnchorStore as _;
            let mut exits = warren_sdk::api::V3Seen::new();
            exits.restore(&["/v3/exits"]);
            FileAnchorStore::new(state.join("anchors"))
                .unwrap()
                .store_seen(&scope, &exits);
        }
        let (server, root) = beta_pins();

        let client = WarrenFfiClient::with_persistence(
            id.mnemonic.clone(),
            "https://api.example.test".to_owned(),
            server,
            vec![root],
            state.to_string_lossy().into_owned(),
        )
        .expect("builds");

        let anchors = client.inner.api().followed_anchors().expect("beta's");
        assert!(
            anchors.v3_seen().is_seen("/v3/exits"),
            "a restarted client still refuses a 404 there"
        );
    }

    #[test]
    fn a_state_directory_that_cannot_hold_the_anchor_store_refuses_the_build() {
        let id = generate_identity();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("warren-state");
        // A directory where the anchor file goes: it cannot be read.
        std::fs::create_dir_all(state.join("anchors")).unwrap();
        let (server, root) = beta_pins();

        let built = WarrenFfiClient::with_persistence(
            id.mnemonic.clone(),
            "https://api.example.test".to_owned(),
            server,
            vec![root],
            state.to_string_lossy().into_owned(),
        );

        assert!(
            matches!(built, Err(FfiError::Client { .. })),
            "a client whose marks would last for the process only is refused"
        );
    }

    #[test]
    fn a_damaged_v3_marks_file_heals_to_every_route_marked_and_the_client_builds() {
        let id = generate_identity();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("warren-state");
        std::fs::create_dir_all(&state).unwrap();
        // What a writer that crashed before its data reached the disk left.
        std::fs::write(state.join("anchors.v3-seen"), "").unwrap();
        let (server, root) = beta_pins();

        let client = WarrenFfiClient::with_persistence(
            id.mnemonic.clone(),
            "https://api.example.test".to_owned(),
            server,
            vec![root],
            state.to_string_lossy().into_owned(),
        )
        .expect("a damaged marks file never refuses the client");

        let seen = client
            .inner
            .api()
            .followed_anchors()
            .expect("beta's")
            .v3_seen();
        assert!(seen.is_all(), "{seen:?}");
        assert_eq!(
            std::fs::read(state.join("anchors.v3-seen")).unwrap(),
            b"{\"all_routes_marked\":true}"
        );
    }

    #[test]
    fn client_with_options_threads_daita_and_persistence() {
        let id = generate_identity();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("warren-state");
        let client = WarrenFfiClient::with_options(
            id.mnemonic.clone(),
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            FfiClientOptions {
                multihop_root_pubkey_pins: vec!["cd".repeat(32)],
                state_dir: Some(state.to_string_lossy().into_owned()),
                daita: true,
                daita_machine: Some("tamaraw".to_owned()),
                api_alternative_hosts: vec!["mirror.example.test".to_owned()],
                request_ipv6: true,
                auto_local_ip: true,
                device_platform: Some("linux".to_owned()),
                app_version: Some("1.2.0".to_owned()),
                min_suite: Some(warren_sdk::KemSuite::XWing768.id()),
            },
        )
        .expect("valid build with full options");
        assert_eq!(client.address(), id.address);
        assert!(state.is_dir(), "persistence state directory is created");
    }

    #[test]
    fn client_with_options_threads_censorship_and_dualstack_knobs() {
        // The anti-censorship mirror hosts and the dual-stack / multi-NIC knobs
        // must be reachable from the FFI surface (regression: they were SDK-only).
        let id = generate_identity();
        let client = WarrenFfiClient::with_options(
            id.mnemonic.clone(),
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            FfiClientOptions {
                api_alternative_hosts: vec![
                    "mirror-a.example.test".to_owned(),
                    "mirror-b.example.test".to_owned(),
                ],
                request_ipv6: true,
                auto_local_ip: true,
                ..FfiClientOptions::default()
            },
        )
        .expect("valid build with censorship + dual-stack options");
        assert_eq!(client.address(), id.address);
    }

    #[test]
    fn client_with_options_enables_daita_without_a_named_machine() {
        // The daita=true / daita_machine=None branch (SDK picks the machine) is
        // distinct from the named-machine branch and must build.
        let id = generate_identity();
        let client = WarrenFfiClient::with_options(
            id.mnemonic.clone(),
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            FfiClientOptions {
                daita: true,
                daita_machine: None,
                ..FfiClientOptions::default()
            },
        )
        .expect("valid build with DAITA on and no named machine");
        assert_eq!(client.address(), id.address);
    }

    #[test]
    fn client_with_options_defaults_match_the_basic_constructor() {
        let id = generate_identity();
        let client = WarrenFfiClient::with_options(
            id.mnemonic.clone(),
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            FfiClientOptions::default(),
        )
        .expect("valid default build");
        assert_eq!(client.address(), id.address);
    }

    #[test]
    fn client_with_options_rejects_a_bad_mnemonic() {
        let r = WarrenFfiClient::with_options(
            "not a valid mnemonic".to_owned(),
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            FfiClientOptions::default(),
        );
        assert!(matches!(r, Err(FfiError::InvalidMnemonic)));
    }

    #[tokio::test]
    async fn subscription_expiry_surfaces_a_client_error_on_unroutable_host() {
        // Port 1 on loopback refuses fast, so this exercises the full async FFI
        // bridge and ClientError -> FfiError mapping without a live server.
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://127.0.0.1:1".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client.subscription_expiry().await;
        assert!(
            matches!(
                r,
                Err(FfiError::Client { .. }) | Err(FfiError::ServerStatus { .. })
            ),
            "an unroutable host must surface as a client/server error, not panic"
        );
    }

    #[tokio::test]
    async fn delete_account_surfaces_a_client_error_on_unroutable_host() {
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://127.0.0.1:1".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client.delete_account().await;
        assert!(matches!(
            r,
            Err(FfiError::Client { .. }) | Err(FfiError::ServerStatus { .. })
        ));
    }

    #[tokio::test]
    async fn redeem_voucher_surfaces_a_client_error_on_unroutable_host() {
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://127.0.0.1:1".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client.redeem_voucher("voucher-secret".to_owned()).await;
        assert!(matches!(
            r,
            Err(FfiError::Client { .. }) | Err(FfiError::ServerStatus { .. })
        ));
    }

    #[tokio::test]
    async fn redeem_voucher_of_a_banned_wallet_is_a_typed_ban() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf).expect("read request");
            let body = r#"{"error":"banned","reason_code":"port_forwarding_abuse"}"#;
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).expect("write response");
        });
        let id = generate_identity();
        let client = WarrenFfiClient::new(id.mnemonic, format!("http://{addr}"), "ab".repeat(32))
            .expect("valid build");

        let r = client.redeem_voucher("voucher-secret".to_owned()).await;

        server.join().expect("server thread");
        assert!(
            matches!(
                r,
                Err(FfiError::Banned {
                    reason: FfiBanReason::PortForwardingAbuse,
                    lapses_at_unix_secs: None,
                })
            ),
            "{r:?}"
        );
    }

    #[tokio::test]
    async fn is_tunnel_active_surfaces_a_client_error_on_unroutable_host() {
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://127.0.0.1:1".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client.is_tunnel_active().await;
        assert!(matches!(
            r,
            Err(FfiError::Client { .. }) | Err(FfiError::ServerStatus { .. })
        ));
    }

    #[tokio::test]
    async fn fetch_multihop_exits_surfaces_a_client_error_on_unroutable_host() {
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://127.0.0.1:1".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client.fetch_multihop_exits().await;
        assert!(matches!(
            r,
            Err(FfiError::Client { .. }) | Err(FfiError::ServerStatus { .. })
        ));
    }

    #[tokio::test]
    async fn start_proxy_rejects_bad_exit_id_hex_before_any_network() {
        let id = generate_identity();
        // api_base is bogus but never contacted: hex parsing fails first.
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client
            .start_proxy("not-hex".to_owned(), "127.0.0.1:0".to_owned(), None, None)
            .await;
        assert!(matches!(r, Err(FfiError::InvalidHex(_))));
    }

    #[tokio::test]
    async fn start_proxy_rejects_bad_listen_address_before_any_network() {
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client
            .start_proxy(
                "ab".repeat(16),
                "definitely not an address".to_owned(),
                None,
                None,
            )
            .await;
        assert!(matches!(r, Err(FfiError::Client { .. })));
    }

    #[tokio::test]
    async fn start_proxy_rejects_bad_option_addresses_before_any_network() {
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        // A malformed HTTP listen address in the options fails fast.
        let r = client
            .start_proxy(
                "ab".repeat(16),
                "127.0.0.1:0".to_owned(),
                Some(FfiProxyOptions {
                    http_listen: Some("not an address".to_owned()),
                    dns_server: None,
                }),
                None,
            )
            .await;
        assert!(matches!(r, Err(FfiError::Client { .. })));
        // A malformed DNS server address fails fast too.
        let r = client
            .start_proxy(
                "ab".repeat(16),
                "127.0.0.1:0".to_owned(),
                Some(FfiProxyOptions {
                    http_listen: None,
                    dns_server: Some("nope".to_owned()),
                }),
                None,
            )
            .await;
        assert!(matches!(r, Err(FfiError::Client { .. })));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_supervised_proxy_hands_out_the_credentials_its_listener_demands() {
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
        let exit = warren_sdk::discovery::VerifiedExit {
            exit_id: keys.exit_id,
            exit_ed25519_pubkey: keys.ed25519_pubkey,
            exit_x25519_multihop_pubkey: keys.x25519_pubkey,
            endpoint: addr,
            endpoint_v6: None,
            country: "ZZ".to_owned(),
            asn: 0,
            city: "Test".to_owned(),
            weight: 100,
            dns_disabled: false,
            cover_domain: None,
            tcp_fallback: false,
            edge_cert_sha256: None,
            exit_mlkem768_pubkey: None,
        };
        let client = WarrenClient::builder()
            // The fake exit admits the wallet-signed request only.
            .session_admission(warren_sdk::SessionAdmission::TokensOrWallet)
            .min_suite(warren_sdk::KemSuite::Dhkem)
            .identity(WarrenIdentity::generate().0)
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .build()
            .expect("client");
        let cfg = build_proxy_config("127.0.0.1:0".parse().unwrap(), None).expect("config");
        let handle = client
            .start_proxy_supervised(&Circuit::SingleHop(exit), &cfg)
            .await
            .expect("supervised proxy");
        let proxy = wrap_supervised(handle, None);
        for _ in 0..200 {
            if proxy.state() == FfiConnectionState::Connected {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        let given =
            ProxyCredentials::new(proxy.proxy_username(), proxy.proxy_password()).expect("valid");
        warren_sdk::net::prove_socks5_listener(proxy.socks5_address().parse().unwrap(), &given)
            .await
            .expect("the credentials handed to the app are the listener's");
        proxy.shutdown();
    }

    #[test]
    fn build_proxy_config_threads_optional_overrides() {
        let socks5: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        let cfg = build_proxy_config(
            socks5,
            Some(FfiProxyOptions {
                http_listen: Some("127.0.0.1:8080".to_owned()),
                dns_server: Some("10.66.0.1".to_owned()),
            }),
        )
        .expect("valid options");
        assert_eq!(cfg.socks5, socks5);
        assert_eq!(cfg.http, Some("127.0.0.1:8080".parse().unwrap()));
        assert_eq!(cfg.dns_server, Some("10.66.0.1".parse().unwrap()));
        // None options leave the SOCKS5-only gateway-DNS default.
        let plain = build_proxy_config(socks5, None).expect("default");
        assert_eq!(plain.http, None);
        assert_eq!(plain.dns_server, None);
    }

    #[tokio::test]
    async fn start_proxy_supervised_rejects_bad_exit_id_hex_before_any_network() {
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client
            .start_proxy_supervised("not-hex".to_owned(), "127.0.0.1:0".to_owned(), None, None)
            .await;
        assert!(matches!(r, Err(FfiError::InvalidHex(_))));
    }

    #[tokio::test]
    async fn start_proxy_supervised_rejects_bad_listen_address_before_any_network() {
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client
            .start_proxy_supervised(
                "ab".repeat(16),
                "definitely not an address".to_owned(),
                None,
                None,
            )
            .await;
        assert!(matches!(r, Err(FfiError::Client { .. })));
    }

    #[tokio::test]
    async fn start_proxy_supervised_failover_rejects_bad_exit_id_hex_before_any_network() {
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client
            .start_proxy_supervised_failover(
                vec!["ab".repeat(16), "not-hex".to_owned()],
                "127.0.0.1:0".to_owned(),
                None,
                None,
            )
            .await;
        assert!(matches!(r, Err(FfiError::InvalidHex(_))));
    }

    #[tokio::test]
    async fn start_proxy_supervised_failover_rejects_bad_listen_address_before_any_network() {
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client
            .start_proxy_supervised_failover(
                vec!["ab".repeat(16)],
                "definitely not an address".to_owned(),
                None,
                None,
            )
            .await;
        assert!(matches!(r, Err(FfiError::Client { .. })));
    }

    #[tokio::test]
    async fn ffi_map_proto_maps_to_sdk_proto() {
        // The FFI selector maps to the SDK protocol enum (the only logic on the
        // forward_port path testable without a live tunnel).
        assert_eq!(MapProto::from(FfiMapProto::Tcp), MapProto::Tcp);
        assert_eq!(MapProto::from(FfiMapProto::Udp), MapProto::Udp);
    }

    #[tokio::test]
    async fn start_proxy_surfaces_a_client_error_on_unroutable_host() {
        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://127.0.0.1:1".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client
            .start_proxy("ab".repeat(16), "127.0.0.1:0".to_owned(), None, None)
            .await;
        assert!(matches!(
            r,
            Err(FfiError::Client { .. }) | Err(FfiError::ServerStatus { .. })
        ));
    }

    #[tokio::test]
    async fn start_proxy_reports_states_to_the_observer_and_ends_in_failed() {
        // A callback interface is a plain trait, so it is fully testable in Rust.
        struct Recorder {
            log: Arc<Mutex<Vec<FfiConnectionState>>>,
        }
        impl ConnectionObserver for Recorder {
            fn on_state(&self, state: FfiConnectionState) {
                self.log.lock().unwrap().push(state);
            }
        }
        let log = Arc::new(Mutex::new(Vec::new()));
        let observer = Recorder {
            log: Arc::clone(&log),
        };

        let id = generate_identity();
        let client = WarrenFfiClient::new(
            id.mnemonic,
            "https://127.0.0.1:1".to_owned(),
            "ab".repeat(32),
        )
        .expect("valid build");
        let r = client
            .start_proxy(
                "ab".repeat(16),
                "127.0.0.1:0".to_owned(),
                None,
                Some(Box::new(observer)),
            )
            .await;
        assert!(r.is_err(), "an unroutable host must fail");
        let states = log.lock().unwrap();
        assert_eq!(
            states.first(),
            Some(&FfiConnectionState::Connecting),
            "the first reported state is Connecting"
        );
        assert_eq!(
            states.last(),
            Some(&FfiConnectionState::Failed),
            "exhausted retries end in Failed"
        );
        assert!(
            states.contains(&FfiConnectionState::Reconnecting),
            "retries report Reconnecting"
        );
    }

    fn fake_verified_exit(
        addr: SocketAddr,
        keys: &warren_test_support::MultihopExitKeys,
    ) -> warren_sdk::discovery::VerifiedExit {
        warren_sdk::discovery::VerifiedExit {
            exit_id: keys.exit_id,
            exit_ed25519_pubkey: keys.ed25519_pubkey,
            exit_x25519_multihop_pubkey: keys.x25519_pubkey,
            endpoint: addr,
            endpoint_v6: None,
            country: "ZZ".to_owned(),
            asn: 0,
            city: "Test".to_owned(),
            weight: 100,
            dns_disabled: false,
            cover_domain: None,
            tcp_fallback: false,
            edge_cert_sha256: None,
            exit_mlkem768_pubkey: None,
        }
    }

    fn ffi_client(options: FfiClientOptions) -> Arc<WarrenFfiClient> {
        WarrenFfiClient::with_options(
            generate_identity().mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            options,
        )
        .expect("valid build")
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn ffi_default_is_xwing() {
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
        let client = ffi_client(FfiClientOptions::default());

        let err = match client
            .inner
            .connect_multihop(&fake_verified_exit(addr, &keys))
            .await
        {
            Ok(_) => panic!("default FFI options sealed a session with an exit without ML-KEM key"),
            Err(e) => e,
        };

        assert!(
            matches!(
                err,
                SdkError::Multihop(warren_sdk::transport::MultihopError::PostQuantumUnavailable)
            ),
            "expected the post-quantum refusal, got {err:?}"
        );
    }

    #[test]
    fn a_seal_floor_number_outside_the_registry_is_refused_when_the_client_is_built() {
        let id = generate_identity();
        let built = WarrenFfiClient::with_options(
            id.mnemonic,
            "https://api.example.test".to_owned(),
            "ab".repeat(32),
            FfiClientOptions {
                min_suite: Some(0xffff),
                ..FfiClientOptions::default()
            },
        );

        assert!(
            matches!(built, Err(FfiError::UnknownSealSuite { id: 0xffff })),
            "a floor this build cannot name must never fall back to a default"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_ffi_dhkem_floor_reaches_a_classical_only_exit() {
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
        let client = ffi_client(FfiClientOptions {
            min_suite: Some(warren_sdk::KemSuite::Dhkem.id()),
            ..FfiClientOptions::default()
        });

        // The FFI client is tokens-only and this one has no token, so the
        // dial ends on the missing token, past the floor: the default floor
        // would have refused this exit first, before any packet.
        let err = client
            .inner
            .connect_multihop(&fake_verified_exit(addr, &keys))
            .await
            .map(|_| ())
            .expect_err("no token, no session");

        assert!(
            !err.is_below_seal_floor(),
            "a classical floor accepts the classical suite the exit offers: got {err:?}"
        );
        assert!(
            matches!(
                err,
                SdkError::Multihop(warren_sdk::transport::MultihopError::NoSessionToken(_))
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn a_key_exchange_floor_refusal_crosses_the_ffi_as_an_exit_update() {
        let err = map_sdk_error(SdkError::Multihop(
            warren_sdk::transport::MultihopError::TlsKeyExchangeBelowFloor,
        ));

        assert!(matches!(err, FfiError::ExitUpdateRequired), "{err:?}");
    }

    #[cfg(feature = "pq-hpke")]
    #[test]
    fn a_seal_floor_refusal_crosses_the_ffi_as_post_quantum_unavailable() {
        let err = map_sdk_error(SdkError::Multihop(
            warren_sdk::transport::MultihopError::PostQuantumUnavailable,
        ));

        assert!(matches!(err, FfiError::PostQuantumUnavailable), "{err:?}");
    }

    #[cfg(feature = "pq-hpke")]
    #[test]
    fn an_exit_refusing_the_sealed_suite_crosses_the_ffi_as_post_quantum_unavailable() {
        // Code 4 is the exit's seal-floor refusal of the setup.
        let err = map_sdk_error(SdkError::Multihop(
            warren_sdk::transport::MultihopError::Setup(
                warren_sdk::transport::SetupError::SetupRefused(4),
            ),
        ));

        assert!(matches!(err, FfiError::PostQuantumUnavailable), "{err:?}");
    }

    #[test]
    fn fatal_cause_kinds_stay_distinguishable_across_the_ffi() {
        // The fatal-cause guarantee: the engine's three definitive fatal causes must reach
        // the host as distinct kinds, not collapse to one opaque "failed", so a
        // subscription lapse, a device-limit rejection and an opaque policy
        // refusal each drive their own UI instead of an endless "Reconnecting".
        assert_eq!(
            map_fatal_cause(FatalCause::NotAuthorized),
            FfiFatalCause::NotAuthorized
        );
        assert_eq!(
            map_fatal_cause(FatalCause::DeviceLimit),
            FfiFatalCause::DeviceLimit
        );
        assert_eq!(
            map_fatal_cause(FatalCause::PolicyRefused),
            FfiFatalCause::PolicyRefused
        );
        assert_eq!(
            map_fatal_cause(FatalCause::NoReachableEntry),
            FfiFatalCause::NoReachableEntry
        );
        assert_eq!(
            map_fatal_cause(FatalCause::ClockSkew),
            FfiFatalCause::ClockSkew
        );
        assert_eq!(
            map_fatal_cause(FatalCause::UpdateRequired),
            FfiFatalCause::UpdateRequired
        );
        assert_eq!(
            map_fatal_cause(FatalCause::ExitUpdateRequired),
            FfiFatalCause::ExitUpdateRequired,
            "an update of the exit is not an update of the app nor a policy refusal"
        );
        // No two engine causes may collapse to the same FFI kind.
        assert_ne!(
            FfiFatalCause::NoReachableEntry,
            FfiFatalCause::PolicyRefused
        );
        assert_ne!(FfiFatalCause::NotAuthorized, FfiFatalCause::DeviceLimit);
        assert_ne!(FfiFatalCause::DeviceLimit, FfiFatalCause::PolicyRefused);
        assert_ne!(FfiFatalCause::NotAuthorized, FfiFatalCause::PolicyRefused);
    }

    #[test]
    fn bad_nonce_hex_is_rejected() {
        let id = generate_identity();
        assert!(matches!(
            sign_request(
                id.mnemonic,
                "GET".to_owned(),
                "/x".to_owned(),
                String::new(),
                1,
                "tooshort".to_owned(),
            ),
            Err(FfiError::InvalidHex(_))
        ));
    }
}
