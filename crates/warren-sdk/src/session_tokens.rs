//! The wallet's anonymous session tokens for the SDK's own dials (warren-core
//! doc 64), so an exit admits a session without learning the wallet.
//!
//! The shape mirrors warren-app's token providers: one manager per wallet and
//! API, shared by every client of that wallet in the process, opened with the
//! client and refreshed on a coarse timer, so a dial never asks the issuer for
//! anything. What differs is
//! what a dial draws: the whole current-epoch batch rather than one popped
//! token, because every client of a wallet holds the same batch (it is derived
//! from the wallet) and an exit leases each serial to one live session in the
//! fleet. A dial walks the batch from this manager's own starting point, past
//! the serials this process's sessions hold and past the ones the exit
//! refuses (`warren_transport::MultihopClientTunnel::with_session_tokens`).
//!
//! Nothing is persisted: a process that restarts derives the same batch, and
//! the issuer serves an account's batch again to whoever sends it bit for bit
//! (warren-core `PROD-READINESS.md` section 7).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Duration;

use warren_api::{
    BlindingKey, DeviceRegistration, HttpTransport, SerialLease, TokenClientError, TokenManager,
    WarrenApiClient,
};
use warren_transport::{
    MultihopClientTunnel, SESSION_TOKEN_LEN, SessionAdmission, SessionToken, SessionTokenSource,
    TokenHold,
};

/// How often the batch is topped up: the app's timer, for the same reason.
const REFRESH_PERIOD: Duration = Duration::from_secs(600);

/// How soon a refresh that left the current epoch without a token is tried
/// again, so a blip at launch does not hold every dial on the wallet for a
/// whole refresh period. What it costs while the epoch stays empty is one
/// unsigned directory fetch: an epoch the issuer answered is never re-asked.
const RETRY_PERIOD: Duration = Duration::from_secs(60);

/// How long a wallet's first dial waits for the issuer's first answer before
/// it dials with whatever the batch holds. Only the first: once the issuer has
/// answered, no dial waits on a refresh again.
const FIRST_ANSWER_WAIT: Duration = Duration::from_secs(10);

/// How long a dial that found no token for the current epoch waits for the
/// refresh it asked for.
const ASKED_REFRESH_WAIT: Duration = Duration::from_secs(5);

/// The least time between two refreshes dials ask for, so a supervisor that
/// redials an empty wallet at its backoff pace does not drive the issuer.
const ASKED_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// Epochs past the current one a refresh mints. The issuer serves a derived
/// batch again to whoever sends it, so a narrow window loses nothing across a
/// restart, and a launch costs a few signed requests rather than one per
/// published epoch.
const MINT_HORIZON: u64 = 2;

type RefreshFuture<'a> = Pin<Box<dyn Future<Output = Result<(), TokenClientError>> + Send + 'a>>;

/// Called once a refresh has the issuer's answer for the current epoch
/// ([`TokenManager::refresh_announcing`]).
type Announce = Box<dyn FnOnce() + Send>;

type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// A wallet's session-token batch, erased over the HTTP transport.
trait TokenBatch: Send + Sync {
    fn stack(&self, now_unix_secs: u64) -> Vec<[u8; SESSION_TOKEN_LEN]>;
    fn claim(&self, token: &[u8; SESSION_TOKEN_LEN]) -> Option<SerialLease>;
    /// Whether the batch holds a token for the epoch `now` falls in, held by
    /// a live session or not.
    fn holds_current(&self, now_unix_secs: u64) -> bool;
    fn refresh(&self, now_unix_secs: u64, current_settled: Announce) -> RefreshFuture<'_>;
    /// Whether the batch's device was revoked; never, for a batch with no
    /// device.
    fn device_revoked(&self) -> bool {
        false
    }
    /// Whether that revocation carried a statement the wallet signed for the
    /// batch's device.
    fn device_revocation_verified(&self) -> bool {
        false
    }
    /// Whether the last refresh found the account without a subscription
    /// (the issuer refused the current epoch `not_subscribed`).
    fn not_subscribed(&self) -> bool {
        false
    }
    /// Registers the batch's device under `name` from the next refresh on.
    fn set_device_name(&self, _name: &str) {}
    /// The batch's device name as the registry last answered it.
    fn device_name(&self) -> Option<String> {
        None
    }
}

impl<T: HttpTransport + 'static> TokenBatch for TokenManager<T> {
    fn stack(&self, now_unix_secs: u64) -> Vec<[u8; SESSION_TOKEN_LEN]> {
        self.session_stack(now_unix_secs)
    }

    fn claim(&self, token: &[u8; SESSION_TOKEN_LEN]) -> Option<SerialLease> {
        TokenManager::claim(self, token)
    }

    fn holds_current(&self, now_unix_secs: u64) -> bool {
        self.epoch_at(now_unix_secs)
            .is_some_and(|epoch| self.available(epoch) > 0)
    }

    fn refresh(&self, now_unix_secs: u64, current_settled: Announce) -> RefreshFuture<'_> {
        Box::pin(self.refresh_announcing(now_unix_secs, current_settled))
    }

    fn device_revoked(&self) -> bool {
        TokenManager::device_revoked(self)
    }

    fn device_revocation_verified(&self) -> bool {
        TokenManager::device_revocation_verified(self)
    }

    fn not_subscribed(&self) -> bool {
        TokenManager::not_subscribed(self)
    }

    fn set_device_name(&self, name: &str) {
        TokenManager::set_device_name(self, name);
    }

    fn device_name(&self) -> Option<String> {
        TokenManager::device_name(self)
    }
}

/// One wallet's batch and its refresh.
struct Inner {
    batch: Arc<dyn TokenBatch>,
    clock: Clock,
    /// The install's device the batch issues as, which keeps the name the
    /// registry answers with.
    device: Option<Arc<crate::device::Device>>,
    /// Whether the last refresh found the account's device cap reached.
    device_limit: std::sync::atomic::AtomicBool,
    /// Whether the last refresh found the account without a subscription,
    /// latched once the refresh is over.
    not_subscribed: std::sync::atomic::AtomicBool,
    /// The issuer's last word on this device's clock: `Some` when the last
    /// refresh was refused because the request stamp fell outside the
    /// issuer's window (the server's clock minus this device's, when known).
    clock_refused: Mutex<Option<Option<i64>>>,
    /// The issuer's last word on a ban of the wallet: `Some` when the last
    /// refresh was refused because the account is banned.
    banned: Mutex<Option<(warren_api::BanReasonCode, Option<u64>)>>,
    /// `Some` when the last refresh stopped on the signed issuer directory:
    /// the anchors refused it, or its `/v3` route answered `404` after a
    /// verified copy.
    document_refused: Mutex<Option<DocumentRefusal>>,
    /// `true` once a dial has something to go by: the current epoch is in
    /// stock, or the first refresh has come back, whatever it answered.
    answered: tokio::sync::watch::Sender<bool>,
    /// How many times a refresh has settled something for a waiting dial: the
    /// current epoch, then its own end.
    refreshed: tokio::sync::watch::Sender<u64>,
    /// Cuts the refresh task's wait short: a dial found no token.
    asked: Arc<tokio::sync::Notify>,
    /// When a dial last asked for a refresh.
    last_asked: Mutex<Option<tokio::time::Instant>>,
    refresh: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Inner {
    fn new(
        batch: Arc<dyn TokenBatch>,
        clock: Clock,
        device: Option<Arc<crate::device::Device>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            batch,
            clock,
            device,
            device_limit: std::sync::atomic::AtomicBool::new(false),
            not_subscribed: std::sync::atomic::AtomicBool::new(false),
            clock_refused: Mutex::new(None),
            banned: Mutex::new(None),
            document_refused: Mutex::new(None),
            answered: tokio::sync::watch::channel(false).0,
            refreshed: tokio::sync::watch::channel(0).0,
            asked: Arc::new(tokio::sync::Notify::new()),
            last_asked: Mutex::new(None),
            refresh: Mutex::new(None),
        })
    }

    /// Starts the refresh task unless one is running, which also restarts it
    /// when the runtime that ran it has gone (an embedder may tear its runtime
    /// down between sessions).
    fn ensure_refreshing(self: &Arc<Self>) {
        let mut task = self.refresh.lock().unwrap_or_else(PoisonError::into_inner);
        if task.as_ref().is_some_and(|t| !t.is_finished()) {
            return;
        }
        let batch = Arc::downgrade(self);
        *task = Some(tokio::spawn(async move {
            loop {
                let Some(inner) = batch.upgrade() else {
                    return;
                };
                // A dial waits for the current epoch alone: the later ones
                // are still being minted when it starts.
                let (answered, refreshed) = (inner.answered.clone(), inner.refreshed.clone());
                let current_settled = Box::new(move || {
                    answered.send_replace(true);
                    refreshed.send_modify(|n| *n += 1);
                });
                let answer = inner.batch.refresh((inner.clock)(), current_settled).await;
                *inner
                    .clock_refused
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = match &answer {
                    Err(TokenClientError::Api(warren_api::ClientError::ClockSkew {
                        offset_secs,
                    })) => Some(*offset_secs),
                    _ => None,
                };
                *inner.banned.lock().unwrap_or_else(PoisonError::into_inner) = match &answer {
                    Err(TokenClientError::Api(warren_api::ClientError::Banned {
                        reason_code,
                        lapses_at_unix_secs,
                    })) => Some((*reason_code, *lapses_at_unix_secs)),
                    _ => None,
                };
                inner.device_limit.store(
                    matches!(
                        answer,
                        Err(TokenClientError::Api(
                            warren_api::ClientError::DeviceLimitReached
                        ))
                    ),
                    std::sync::atomic::Ordering::Relaxed,
                );
                inner.not_subscribed.store(
                    inner.batch.not_subscribed(),
                    std::sync::atomic::Ordering::Relaxed,
                );
                if let (Some(device), Some(name)) = (&inner.device, inner.batch.device_name()) {
                    device.adopt(&name);
                }
                let document_refused = match answer {
                    Ok(()) => None,
                    Err(error) => {
                        // The tokens already held stay usable; the next tick
                        // asks again. The error names epochs and API
                        // verdicts, never a token or the wallet.
                        tracing::debug!(%error, "session token refresh failed");
                        DocumentRefusal::of(error)
                    }
                };
                *inner
                    .document_refused
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = document_refused;
                inner.answered.send_replace(true);
                inner.refreshed.send_modify(|n| *n += 1);
                let next = if inner.batch.holds_current((inner.clock)()) {
                    REFRESH_PERIOD
                } else {
                    RETRY_PERIOD
                };
                let asked = Arc::clone(&inner.asked);
                drop(inner);
                tokio::select! {
                    () = tokio::time::sleep(next) => {}
                    () = asked.notified() => {}
                }
            }
        }));
    }
}

impl Inner {
    /// Whether a dial may ask for a refresh now, at most once per
    /// [`ASKED_REFRESH_INTERVAL`]; records the ask when it may.
    fn may_ask(&self) -> bool {
        let now = tokio::time::Instant::now();
        let mut last = self
            .last_asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|at| now.saturating_duration_since(at) < ASKED_REFRESH_INTERVAL) {
            return false;
        }
        *last = Some(now);
        true
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Some(task) = self
            .refresh
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            task.abort();
        }
    }
}

/// Every wallet batch alive in this process, by API and wallet. Weak: a batch
/// lives as long as a client or a session of its wallet does, and is rebuilt
/// (and re-served by the issuer) after that.
static REGISTRY: OnceLock<Mutex<HashMap<String, Weak<Inner>>>> = OnceLock::new();

/// The manager of a wallet's batch, starting each session stack at
/// `rotation` when the client keeps one across restarts, and issuing as
/// `device` when the client registers one.
fn wallet_manager<T: HttpTransport>(
    api: &Arc<WarrenApiClient<T>>,
    key: BlindingKey,
    rotation: Option<u64>,
    device: Option<DeviceRegistration>,
    composite_server: warren_api::CompositeServer,
) -> TokenManager<T> {
    let mut manager = TokenManager::new(Arc::clone(api), key)
        .with_mint_horizon(MINT_HORIZON)
        .with_composite_server(composite_server);
    if let Some(rotation) = rotation {
        manager = manager.with_rotation(rotation);
    }
    if let Some(device) = device {
        manager = manager.with_device(device);
    }
    manager
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The floors a client starts at: the seal floor it is built with and the
/// classical key-exchange floor, which admits every exit until a signed
/// directory raises it once the fleet negotiates the hybrid.
pub(crate) fn compiled_floors(
    min_suite: warren_transport::KemSuite,
) -> warren_transport::SharedClientFloors {
    warren_transport::SharedClientFloors::new(warren_transport::ClientFloors::compiled(
        min_suite,
        warren_transport::KxFloor::Classical,
    ))
}

/// The wallet's session tokens as a client sees them. Cheap to clone.
#[derive(Clone)]
pub(crate) struct SessionTokens {
    inner: Arc<Inner>,
}

impl SessionTokens {
    /// The session tokens of the wallet `api` signs for, shared with every
    /// other client of the same wallet and API in the process, so their
    /// sessions never lead with each other's serial. `key` must be that
    /// wallet's session blinding key; it is dropped when a batch is already
    /// open. A batch issues as one device: a client of the wallet with
    /// another device (a new identity drawn after a revocation, while the
    /// revoked client still lives) opens its own.
    pub(crate) fn for_wallet<T: HttpTransport + 'static>(
        registry_key: String,
        api: &Arc<WarrenApiClient<T>>,
        key: BlindingKey,
        rotation: Option<u64>,
        device: Option<Arc<crate::device::Device>>,
        composite_server: warren_api::CompositeServer,
    ) -> Self {
        let registry_key = crate::device::registry_key(registry_key, device.as_deref());
        let mut registry = REGISTRY
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let inner = match registry.get(&registry_key).and_then(Weak::upgrade) {
            Some(inner) => inner,
            None => {
                registry.retain(|_, batch| batch.strong_count() > 0);
                let manager = wallet_manager(
                    api,
                    key,
                    rotation,
                    device.as_ref().map(|d| d.registration()),
                    composite_server,
                );
                let inner = Inner::new(Arc::new(manager), Arc::new(now_unix_secs), device);
                registry.insert(registry_key, Arc::downgrade(&inner));
                inner
            }
        };
        // Opened with the client, so the first mint does not wait for (and
        // does not line up with) the first dial. Outside a runtime, the first
        // dial opens it instead.
        if tokio::runtime::Handle::try_current().is_ok() {
            inner.ensure_refreshing();
        }
        Self { inner }
    }

    /// A batch outside the registry, for tests that must not share one.
    #[cfg(test)]
    fn unregistered(batch: Arc<dyn TokenBatch>, clock: Clock) -> Self {
        Self {
            inner: Inner::new(batch, clock, None),
        }
    }

    /// The source a dial presents. Makes sure the batch is being refreshed
    /// (restarting a refresh whose runtime has gone), then waits, bounded, for
    /// the issuer's first answer, so the wallet's first session does not race
    /// its first mint.
    pub(crate) async fn source(&self) -> Arc<dyn SessionTokenSource> {
        self.inner.ensure_refreshing();
        let mut answered = self.inner.answered.subscribe();
        let answered_before = *answered.borrow_and_update();
        let _ = tokio::time::timeout(FIRST_ANSWER_WAIT, answered.wait_for(|done| *done)).await;
        // An answer that came before this dial and left the epoch empty (the
        // issuer was out of reach then): ask again now, rather than dialing
        // with nothing until the retry tick.
        if answered_before
            && !self.inner.batch.holds_current((self.inner.clock)())
            && self.inner.may_ask()
        {
            let mut refreshed = self.inner.refreshed.subscribe();
            let seen = *refreshed.borrow_and_update();
            self.inner.asked.notify_one();
            let _ =
                tokio::time::timeout(ASKED_REFRESH_WAIT, refreshed.wait_for(|n| *n > seen)).await;
        }
        Arc::new(DialSource(Arc::clone(&self.inner)))
    }
}

impl SessionTokens {
    /// Whether the wallet's device was revoked from another device of the
    /// account, as the last refresh learned.
    pub(crate) fn device_revoked(&self) -> bool {
        self.inner.batch.device_revoked()
    }

    /// Whether that revocation carried a statement the wallet signed for
    /// this device.
    pub(crate) fn device_revocation_verified(&self) -> bool {
        self.inner.batch.device_revocation_verified()
    }

    /// Whether the last refresh found the account's device cap reached: this
    /// install is not registered and is issued nothing until another device
    /// of the account is revoked.
    pub(crate) fn device_limit_reached(&self) -> bool {
        self.inner
            .device_limit
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the last refresh found the account without a subscription:
    /// the issuer refused the current epoch's tokens `not_subscribed`, so a
    /// tokens-only dial has nothing to present. Not sticky: a later refresh
    /// that mints, or that says nothing about the subscription (the API
    /// unreachable, a 5xx), clears it.
    pub(crate) fn not_subscribed(&self) -> bool {
        self.inner
            .not_subscribed
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Registers the wallet's device under `name` from the next refresh on.
    pub(crate) fn set_device_name(&self, name: &str) {
        self.inner.batch.set_device_name(name);
    }

    /// Names the device clock as the cause of a dial that found no token,
    /// when the issuer refused this wallet's last refresh for it: the user
    /// can fix a clock, and an app that only sees "no token" retries for
    /// ever. A revoked device's dial is named the revocation instead, which
    /// no retry heals, and an unregistered one past the account's device cap
    /// the cap, which the device list heals, and an account the issuer found
    /// without a subscription [`ClientError::NotSubscribed`](warren_api::ClientError::NotSubscribed),
    /// which no redial heals until the user subscribes. A refresh stopped on
    /// the signed issuer directory names that directory's refusal
    /// ([`ClientError::DocumentRefused`](warren_api::ClientError::DocumentRefused),
    /// [`ClientError::DocumentWithdrawn`](warren_api::ClientError::DocumentWithdrawn)):
    /// a forged or withdrawn directory is not a lack of subscription. Every
    /// other error, and a stack the wallet's other devices hold, passes
    /// through unchanged.
    pub(crate) fn explain(&self, error: crate::SdkError) -> crate::SdkError {
        use warren_transport::{MultihopError, NoSessionTokenCause};
        let tokenless = matches!(
            error,
            crate::SdkError::Multihop(MultihopError::NoSessionToken(
                NoSessionTokenCause::Empty | NoSessionTokenCause::AllRefused
            ))
        );
        if !tokenless {
            return error;
        }
        if self.device_revoked() {
            return crate::SdkError::Api(warren_api::ClientError::DeviceRevoked {
                revocation: None,
                revocation_v2: None,
            });
        }
        if self.device_limit_reached() {
            return crate::SdkError::Api(warren_api::ClientError::DeviceLimitReached);
        }
        if self.not_subscribed() {
            return crate::SdkError::Api(warren_api::ClientError::NotSubscribed);
        }
        if let Some((reason_code, lapses_at_unix_secs)) = *self
            .inner
            .banned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return crate::SdkError::Api(warren_api::ClientError::Banned {
                reason_code,
                lapses_at_unix_secs,
            });
        }
        if let Some(refusal) = self
            .inner
            .document_refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            return crate::SdkError::Api(refusal.error());
        }
        match *self
            .inner
            .clock_refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            Some(offset_secs) => {
                crate::SdkError::Api(warren_api::ClientError::ClockSkew { offset_secs })
            }
            None => error,
        }
    }
}

/// The signed issuer directory a refresh stopped on, kept so a dial left
/// without a token names it rather than the empty batch.
#[derive(Debug)]
enum DocumentRefusal {
    /// [`warren_api::ClientError::DocumentWithdrawn`].
    Withdrawn { route: String },
    /// [`warren_api::ClientError::DocumentRefused`], its reason shared by
    /// every dial that names it.
    Refused {
        route: String,
        reason: Arc<dyn std::error::Error + Send + Sync>,
    },
}

impl DocumentRefusal {
    fn of(error: TokenClientError) -> Option<Self> {
        match error {
            TokenClientError::Api(warren_api::ClientError::DocumentWithdrawn { route }) => {
                Some(Self::Withdrawn { route })
            }
            TokenClientError::Api(warren_api::ClientError::DocumentRefused { route, reason }) => {
                Some(Self::Refused {
                    route,
                    reason: Arc::from(reason),
                })
            }
            _ => None,
        }
    }

    fn error(&self) -> warren_api::ClientError {
        match self {
            Self::Withdrawn { route } => warren_api::ClientError::DocumentWithdrawn {
                route: route.clone(),
            },
            Self::Refused { route, reason } => warren_api::ClientError::DocumentRefused {
                route: route.clone(),
                reason: Box::new(SharedReason(Arc::clone(reason))),
            },
        }
    }
}

/// A verifier's refusal handed to more than one error.
#[derive(Debug)]
struct SharedReason(Arc<dyn std::error::Error + Send + Sync>);

impl std::fmt::Display for SharedReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for SharedReason {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

/// What a dial draws from: the batch at the moment of dialing.
struct DialSource(Arc<Inner>);

impl SessionTokenSource for DialSource {
    fn stack(&self) -> Vec<SessionToken> {
        self.0
            .batch
            .stack((self.0.clock)())
            .into_iter()
            .map(SessionToken)
            .collect()
    }

    fn claim(&self, token: &SessionToken) -> Option<TokenHold> {
        let lease = self.0.batch.claim(&token.0)?;
        // The hold keeps the batch, and so its refresh, alive for as long as
        // the session lives, even past the client that dialed it.
        Some(TokenHold::new((lease, Arc::clone(&self.0))))
    }
}

/// How a client's dials are admitted at the exit: the wallet key the
/// wallet-signed request proves, the wallet's session tokens when the client
/// could derive them, and the policy between the two.
#[derive(Clone)]
pub(crate) struct DialAuth {
    pub(crate) signing: warren_identity::ed25519_dalek::SigningKey,
    pub(crate) tokens: Option<SessionTokens>,
    pub(crate) admission: SessionAdmission,
    /// The clock a dated setup carries: the one the client's API calls are
    /// corrected with, so an exit sees the time the API accepts. `None`
    /// dates setups with the device clock.
    pub(crate) setup_clock: Option<warren_transport::SetupClock>,
    /// Where this client's sessions were placed, named on its next token
    /// dial to the same exit.
    pub(crate) placement: Arc<crate::placement::SessionPlacement>,
    /// The floors every tunnel of the client dials at: the seal floor of
    /// [`crate::WarrenClientBuilder::min_suite`] and the classical
    /// key-exchange floor, each raised by the signed floor of a verified
    /// `/v3` directory and never lowered.
    pub(crate) floors: warren_transport::SharedClientFloors,
    /// The identity each dialed node must prove in band, as the last
    /// verified multi-hop directory names it. Shared by every clone, so a
    /// supervisor dialing on its own copy reads the directory the client
    /// verified last.
    pub(crate) node_identities: warren_transport::NodeIdentityBook,
    /// The seal keys each exit certifies, as the relay list and the directory
    /// the client verified last name them. Shared by every clone, like
    /// `node_identities`.
    pub(crate) seal_keys: crate::seal_keys::SealKeyBook,
}

impl DialAuth {
    /// Admission on the wallet-signed request alone, the in-process fake
    /// exits' only path.
    #[cfg(test)]
    pub(crate) fn wallet(signing: warren_identity::ed25519_dalek::SigningKey) -> Self {
        Self {
            signing,
            tokens: None,
            admission: SessionAdmission::TokensOrWallet,
            setup_clock: None,
            placement: Arc::default(),
            // The in-process fake exits publish no ML-KEM key.
            floors: compiled_floors(warren_transport::KemSuite::Dhkem),
            node_identities: warren_transport::NodeIdentityBook::default(),
            seal_keys: crate::seal_keys::SealKeyBook::default(),
        }
    }

    /// `exit` sealed to the keys its exit certifies now
    /// ([`crate::seal_keys::SealKeyBook::sealed`]), the window judged on the
    /// clock the setup is dated with.
    pub(crate) fn sealed(
        &self,
        exit: &warren_discovery::VerifiedExit,
    ) -> warren_discovery::VerifiedExit {
        let now = self
            .setup_clock
            .as_ref()
            .map_or_else(now_unix_secs, |clock| clock());
        self.seal_keys.sealed(exit, now)
    }

    /// The seal floor a dial of this client starts at now.
    pub(crate) fn seal_floor(&self) -> warren_transport::KemSuite {
        self.floors.current().seal()
    }

    /// Apply the signed floor of a verified directory: a member above the
    /// floor raises it for every later dial of the client, one at or below
    /// it changes nothing, and one this build cannot read is refused alone.
    pub(crate) fn apply_client_floor(&self, floor: Option<&warren_discovery::ClientFloorV3>) {
        let Some(floor) = floor else {
            return;
        };
        let outcome = self
            .floors
            .apply_signed(floor.min_seal_suite, floor.min_tls_kx.as_deref());
        if outcome.refused() {
            tracing::warn!(
                "multihop directory: the signed client floor names a value this build cannot \
                 read; that member is ignored, update the client"
            );
        }
        if outcome.raised() {
            let now = self.floors.current();
            tracing::info!(
                seal = ?now.seal(),
                tls_kx = ?now.tls_kx(),
                "multihop directory: the signed client floor raised this client's floors"
            );
        }
    }

    /// [`SessionTokens::explain`] for this admission's tokens, if any.
    pub(crate) fn explain(&self, error: crate::SdkError) -> crate::SdkError {
        match &self.tokens {
            Some(tokens) => tokens.explain(error),
            None => error,
        }
    }

    /// A tunnel dialer carrying this admission.
    pub(crate) async fn tunnel(&self) -> MultihopClientTunnel {
        let mut tunnel = MultihopClientTunnel::new(self.signing.clone())
            .with_session_admission(self.admission.clone())
            .with_min_suite(self.seal_floor())
            .with_signed_floors(self.floors.clone())
            .with_node_identities(self.node_identities.clone());
        if let Some(clock) = &self.setup_clock {
            tunnel = tunnel.with_setup_clock(Arc::clone(clock));
        }
        match &self.tokens {
            Some(tokens) => tunnel.with_session_tokens(tokens.source().await),
            None => tunnel,
        }
    }

    /// [`Self::tunnel`] for an independent session to `exit`: it names the
    /// address this client's last session there was placed on.
    pub(crate) async fn tunnel_to(&self, exit: [u8; 16]) -> MultihopClientTunnel {
        let tunnel = self.tunnel().await;
        match self.placement.named_for(exit) {
            Some(address) => tunnel.resuming(address),
            None => tunnel,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    fn directory_floor(seal: Option<u16>, tls_kx: Option<&str>) -> warren_discovery::ClientFloorV3 {
        warren_discovery::ClientFloorV3 {
            min_seal_suite: seal,
            min_tls_kx: tls_kx.map(str::to_owned),
        }
    }

    #[tokio::test]
    async fn a_signed_floor_raise_is_applied_and_a_signed_floor_drop_is_ignored() {
        let auth = DialAuth::wallet(warren_identity::ed25519_dalek::SigningKey::from_bytes(
            &[3; 32],
        ));
        let before = auth.tunnel().await;
        assert_eq!(
            before.dial_floors(),
            (
                warren_transport::KemSuite::Dhkem,
                warren_transport::KxFloor::Classical
            )
        );

        auth.apply_client_floor(Some(&directory_floor(Some(2), Some("hybrid"))));
        let expected = (
            warren_transport::KemSuite::XWing768,
            warren_transport::KxFloor::Hybrid,
        );
        assert_eq!(auth.tunnel().await.dial_floors(), expected, "the next dial");
        assert_eq!(
            before.dial_floors(),
            expected,
            "a tunnel built before it too"
        );
        assert_eq!(auth.seal_floor(), warren_transport::KemSuite::XWing768);

        auth.apply_client_floor(Some(&directory_floor(Some(1), Some("classical"))));
        auth.apply_client_floor(None);
        assert_eq!(
            auth.tunnel().await.dial_floors(),
            expected,
            "a later directory naming lower floors, or none, lowers nothing"
        );
    }

    /// Replays the client cases of `vectors/client_floor_v1.json` through the
    /// floors every tunnel of a client dials at.
    #[tokio::test]
    async fn every_client_floor_vector_case_leaves_the_tunnel_at_its_floors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/client_floor_v1.json"
        );
        let raw = std::fs::read_to_string(path).unwrap_or_else(|e| {
            panic!("read vectors/client_floor_v1.json: {e}; run `git submodule update --init`")
        });
        let file: serde_json::Value = serde_json::from_str(&raw).expect("parse");
        assert_eq!(file["schema"], "client_floor/v1");
        let floors_of = |floors: &serde_json::Value| {
            let seal = u16::try_from(floors["min_seal_suite"].as_u64().expect("a suite id"))
                .expect("a u16");
            (
                warren_transport::KemSuite::try_from(seal).expect("an implemented suite"),
                warren_transport::KxFloor::from_name(
                    floors["min_tls_kx"].as_str().expect("a name"),
                )
                .expect("a known floor"),
            )
        };
        let cases = file["cases"].as_array().expect("cases");
        assert!(!cases.is_empty());
        for case in cases {
            let (seal, tls_kx) = floors_of(&case["start"]);
            let mut auth = DialAuth::wallet(
                warren_identity::ed25519_dalek::SigningKey::from_bytes(&[3; 32]),
            );
            auth.floors = warren_transport::SharedClientFloors::new(
                warren_transport::ClientFloors::compiled(seal, tls_kx),
            );
            for document in case["documents"].as_array().expect("documents") {
                let floor: Option<warren_discovery::ClientFloorV3> = document["client_floor_json"]
                    .as_str()
                    .map(|text| serde_json::from_str(text).expect("a member"));
                auth.apply_client_floor(floor.as_ref());
                assert_eq!(
                    auth.tunnel().await.dial_floors(),
                    floors_of(&document["floors"]),
                    "{}",
                    case["name"]
                );
            }
        }
    }

    #[tokio::test]
    async fn a_signed_floor_member_this_build_cannot_read_is_refused_alone() {
        let auth = DialAuth::wallet(warren_identity::ed25519_dalek::SigningKey::from_bytes(
            &[3; 32],
        ));
        auth.apply_client_floor(Some(&directory_floor(Some(0x7777), Some("hybrid"))));
        assert_eq!(
            auth.tunnel().await.dial_floors(),
            (
                warren_transport::KemSuite::Dhkem,
                warren_transport::KxFloor::Hybrid
            )
        );
    }

    /// A batch whose refresh answers after `delay` (never, for `None`) and
    /// stocks `stack` when it does.
    struct ScriptedBatch {
        delay: Option<Duration>,
        stack: Vec<[u8; SESSION_TOKEN_LEN]>,
        stocked: std::sync::atomic::AtomicBool,
        refreshes: AtomicUsize,
        /// The refresh (1-based) that stocks the batch.
        stock_from: AtomicUsize,
        /// Whether a refresh that stocked the current epoch never comes back
        /// from minting the later ones.
        stuck_on_later_epochs: bool,
    }

    impl ScriptedBatch {
        fn answering_after(delay: Option<Duration>, markers: &[u8]) -> Arc<Self> {
            Arc::new(Self::new(delay, markers, 1, false))
        }

        /// A batch whose refresh number `stock_from` stocks the current epoch
        /// at once, then never comes back from the later ones.
        fn stuck_after_the_current_epoch(stock_from: usize) -> Arc<Self> {
            Arc::new(Self::new(Some(Duration::ZERO), &[1, 2], stock_from, true))
        }

        fn new(
            delay: Option<Duration>,
            markers: &[u8],
            stock_from: usize,
            stuck_on_later_epochs: bool,
        ) -> Self {
            Self {
                delay,
                stack: markers.iter().map(|&m| [m; SESSION_TOKEN_LEN]).collect(),
                stocked: std::sync::atomic::AtomicBool::new(false),
                refreshes: AtomicUsize::new(0),
                stock_from: AtomicUsize::new(stock_from),
                stuck_on_later_epochs,
            }
        }
    }

    impl TokenBatch for ScriptedBatch {
        fn stack(&self, _now: u64) -> Vec<[u8; SESSION_TOKEN_LEN]> {
            if self.stocked.load(Ordering::SeqCst) {
                self.stack.clone()
            } else {
                Vec::new()
            }
        }

        fn claim(&self, _token: &[u8; SESSION_TOKEN_LEN]) -> Option<SerialLease> {
            None
        }

        fn holds_current(&self, _now: u64) -> bool {
            self.stocked.load(Ordering::SeqCst)
        }

        fn refresh(&self, _now: u64, current_settled: Announce) -> RefreshFuture<'_> {
            Box::pin(async move {
                let nth = self.refreshes.fetch_add(1, Ordering::SeqCst) + 1;
                match self.delay {
                    Some(delay) => tokio::time::sleep(delay).await,
                    None => std::future::pending::<()>().await,
                }
                if nth >= self.stock_from.load(Ordering::SeqCst) {
                    self.stocked.store(true, Ordering::SeqCst);
                    current_settled();
                    if self.stuck_on_later_epochs {
                        std::future::pending::<()>().await;
                    }
                }
                Ok(())
            })
        }
    }

    /// A batch the issuer refuses for this device's clock, every time.
    struct SkewedBatch(Option<i64>);

    impl TokenBatch for SkewedBatch {
        fn stack(&self, _now: u64) -> Vec<[u8; SESSION_TOKEN_LEN]> {
            Vec::new()
        }

        fn claim(&self, _token: &[u8; SESSION_TOKEN_LEN]) -> Option<SerialLease> {
            None
        }

        fn holds_current(&self, _now: u64) -> bool {
            false
        }

        fn refresh(&self, _now: u64, _current_settled: Announce) -> RefreshFuture<'_> {
            let offset_secs = self.0;
            Box::pin(async move {
                Err(TokenClientError::Api(warren_api::ClientError::ClockSkew {
                    offset_secs,
                }))
            })
        }
    }

    fn no_token(cause: warren_transport::NoSessionTokenCause) -> crate::SdkError {
        crate::SdkError::Multihop(warren_transport::MultihopError::NoSessionToken(cause))
    }

    #[tokio::test]
    async fn a_dial_left_without_a_token_by_a_wrong_clock_says_so() {
        let tokens = SessionTokens::unregistered(
            Arc::new(SkewedBatch(Some(-7200))) as Arc<dyn TokenBatch>,
            Arc::new(|| 0),
        );
        let _ = tokens.source().await;
        let err = tokens.explain(no_token(warren_transport::NoSessionTokenCause::Empty));
        assert!(
            matches!(
                err,
                crate::SdkError::Api(warren_api::ClientError::ClockSkew {
                    offset_secs: Some(-7200)
                })
            ),
            "an app must be able to tell the user to set the clock right instead of \
             retrying for ever: got {err:?}"
        );
    }

    /// The route of the session-token issuer directory a refusal names.
    const ISSUER_DIRECTORY: &str = "/v3/tokens/keys";

    /// A batch whose issuer directory the client's anchors refuse at every
    /// refresh: forged (`withdrawn` false) or answered `404` after a
    /// verified copy (`withdrawn` true).
    struct RefusedDirectoryBatch {
        withdrawn: bool,
    }

    /// A verifier's refusal, as the anchors give it.
    #[derive(Debug)]
    struct Forged;

    impl std::fmt::Display for Forged {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("the envelope signature does not verify")
        }
    }

    impl std::error::Error for Forged {}

    impl TokenBatch for RefusedDirectoryBatch {
        fn stack(&self, _now: u64) -> Vec<[u8; SESSION_TOKEN_LEN]> {
            Vec::new()
        }

        fn claim(&self, _token: &[u8; SESSION_TOKEN_LEN]) -> Option<SerialLease> {
            None
        }

        fn holds_current(&self, _now: u64) -> bool {
            false
        }

        fn refresh(&self, _now: u64, _current_settled: Announce) -> RefreshFuture<'_> {
            let route = ISSUER_DIRECTORY.to_owned();
            let refusal = if self.withdrawn {
                warren_api::ClientError::DocumentWithdrawn { route }
            } else {
                warren_api::ClientError::DocumentRefused {
                    route,
                    reason: Box::new(Forged),
                }
            };
            Box::pin(async move { Err(TokenClientError::Api(refusal)) })
        }
    }

    #[tokio::test]
    async fn a_dial_left_without_a_token_by_a_refused_issuer_directory_says_so() {
        let tokens = SessionTokens::unregistered(
            Arc::new(RefusedDirectoryBatch { withdrawn: false }) as Arc<dyn TokenBatch>,
            Arc::new(|| 0),
        );
        let _ = tokens.source().await;

        let err = tokens.explain(no_token(warren_transport::NoSessionTokenCause::Empty));

        match err {
            crate::SdkError::Api(warren_api::ClientError::DocumentRefused { route, reason }) => {
                assert_eq!(route, ISSUER_DIRECTORY);
                assert_eq!(reason.to_string(), Forged.to_string());
            }
            other => {
                panic!("a forged directory must not read as a mere lack of tokens: got {other:?}")
            }
        }
    }

    #[tokio::test]
    async fn a_dial_left_without_a_token_by_a_withdrawn_issuer_directory_says_so() {
        let tokens = SessionTokens::unregistered(
            Arc::new(RefusedDirectoryBatch { withdrawn: true }) as Arc<dyn TokenBatch>,
            Arc::new(|| 0),
        );
        let _ = tokens.source().await;

        let err = tokens.explain(no_token(warren_transport::NoSessionTokenCause::AllRefused));

        assert!(
            matches!(
                &err,
                crate::SdkError::Api(warren_api::ClientError::DocumentWithdrawn { route })
                    if route == ISSUER_DIRECTORY
            ),
            "a 404 after a verified directory must not read as a mere lack of tokens: \
             got {err:?}"
        );
    }

    /// A batch whose first refresh stops on a withdrawn issuer directory,
    /// and whose later ones come back.
    struct WithdrawnOnceBatch {
        refreshes: AtomicUsize,
    }

    impl TokenBatch for WithdrawnOnceBatch {
        fn stack(&self, _now: u64) -> Vec<[u8; SESSION_TOKEN_LEN]> {
            Vec::new()
        }

        fn claim(&self, _token: &[u8; SESSION_TOKEN_LEN]) -> Option<SerialLease> {
            None
        }

        fn holds_current(&self, _now: u64) -> bool {
            false
        }

        fn refresh(&self, _now: u64, _current_settled: Announce) -> RefreshFuture<'_> {
            let first = self.refreshes.fetch_add(1, Ordering::SeqCst) == 0;
            Box::pin(async move {
                if first {
                    Err(TokenClientError::Api(
                        warren_api::ClientError::DocumentWithdrawn {
                            route: ISSUER_DIRECTORY.to_owned(),
                        },
                    ))
                } else {
                    Ok(())
                }
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_refresh_that_comes_back_clears_the_directory_refusal() {
        let batch = Arc::new(WithdrawnOnceBatch {
            refreshes: AtomicUsize::new(0),
        });
        let tokens =
            SessionTokens::unregistered(Arc::clone(&batch) as Arc<dyn TokenBatch>, Arc::new(|| 0));
        let _ = tokens.source().await;

        // The next dial asks for a refresh, which comes back.
        let _ = tokens.source().await;

        assert_eq!(batch.refreshes.load(Ordering::SeqCst), 2);
        let err = tokens.explain(no_token(warren_transport::NoSessionTokenCause::Empty));
        assert!(
            matches!(
                err,
                crate::SdkError::Multihop(warren_transport::MultihopError::NoSessionToken(_))
            ),
            "the directory came back: got {err:?}"
        );
    }

    #[tokio::test]
    async fn a_dial_left_without_a_token_on_a_right_clock_keeps_its_error() {
        let batch = ScriptedBatch::answering_after(Some(Duration::from_millis(1)), &[]);
        let tokens = tokens(&batch);
        let _ = tokens.source().await;
        let err = tokens.explain(no_token(warren_transport::NoSessionTokenCause::Empty));
        assert!(
            matches!(
                err,
                crate::SdkError::Multihop(warren_transport::MultihopError::NoSessionToken(_))
            ),
            "nothing says the clock is wrong: got {err:?}"
        );
    }

    /// A batch whose device was revoked from another device of the account.
    struct RevokedBatch;

    impl TokenBatch for RevokedBatch {
        fn stack(&self, _now: u64) -> Vec<[u8; SESSION_TOKEN_LEN]> {
            Vec::new()
        }

        fn claim(&self, _token: &[u8; SESSION_TOKEN_LEN]) -> Option<SerialLease> {
            None
        }

        fn holds_current(&self, _now: u64) -> bool {
            false
        }

        fn refresh(&self, _now: u64, _current_settled: Announce) -> RefreshFuture<'_> {
            Box::pin(async {
                Err(warren_api::ClientError::DeviceRevoked {
                    revocation: None,
                    revocation_v2: None,
                }
                .into())
            })
        }

        fn device_revoked(&self) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn a_dial_left_without_a_token_by_a_revocation_says_so() {
        let tokens = SessionTokens::unregistered(
            Arc::new(RevokedBatch) as Arc<dyn TokenBatch>,
            Arc::new(|| 0),
        );
        let _ = tokens.source().await;

        let err = tokens.explain(no_token(warren_transport::NoSessionTokenCause::Empty));

        assert!(
            matches!(
                err,
                crate::SdkError::Api(warren_api::ClientError::DeviceRevoked { .. })
            ),
            "an app must disconnect and forget a revoked device, not retry: got {err:?}"
        );
    }

    /// A batch whose device the registry has no room for.
    struct UnregisteredBatch;

    impl TokenBatch for UnregisteredBatch {
        fn stack(&self, _now: u64) -> Vec<[u8; SESSION_TOKEN_LEN]> {
            Vec::new()
        }

        fn claim(&self, _token: &[u8; SESSION_TOKEN_LEN]) -> Option<SerialLease> {
            None
        }

        fn holds_current(&self, _now: u64) -> bool {
            false
        }

        fn refresh(&self, _now: u64, _current_settled: Announce) -> RefreshFuture<'_> {
            Box::pin(async { Err(warren_api::ClientError::DeviceLimitReached.into()) })
        }
    }

    #[tokio::test]
    async fn a_dial_left_without_a_token_by_the_device_cap_says_so() {
        let tokens = SessionTokens::unregistered(
            Arc::new(UnregisteredBatch) as Arc<dyn TokenBatch>,
            Arc::new(|| 0),
        );
        let _ = tokens.source().await;

        let err = tokens.explain(no_token(warren_transport::NoSessionTokenCause::Empty));

        assert!(
            matches!(
                err,
                crate::SdkError::Api(warren_api::ClientError::DeviceLimitReached)
            ),
            "the app opens the device list on this: got {err:?}"
        );
    }

    /// A batch whose issuer refuses the current epoch `not_subscribed` while
    /// `unsubscribed` holds, and mints nothing either way.
    struct UnsubscribedBatch {
        unsubscribed: std::sync::atomic::AtomicBool,
        refreshes: AtomicUsize,
    }

    impl UnsubscribedBatch {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                unsubscribed: std::sync::atomic::AtomicBool::new(true),
                refreshes: AtomicUsize::new(0),
            })
        }
    }

    impl TokenBatch for UnsubscribedBatch {
        fn stack(&self, _now: u64) -> Vec<[u8; SESSION_TOKEN_LEN]> {
            Vec::new()
        }

        fn claim(&self, _token: &[u8; SESSION_TOKEN_LEN]) -> Option<SerialLease> {
            None
        }

        fn holds_current(&self, _now: u64) -> bool {
            false
        }

        fn refresh(&self, _now: u64, _current_settled: Announce) -> RefreshFuture<'_> {
            self.refreshes.fetch_add(1, Ordering::SeqCst);
            // The mint answers 200: a per-epoch refusal is not an error.
            Box::pin(async { Ok(()) })
        }

        fn not_subscribed(&self) -> bool {
            self.unsubscribed.load(Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn a_dial_left_without_a_token_by_a_missing_subscription_is_refused_for_good() {
        let batch = UnsubscribedBatch::new();
        let tokens =
            SessionTokens::unregistered(Arc::clone(&batch) as Arc<dyn TokenBatch>, Arc::new(|| 0));
        let _ = tokens.source().await;

        let err = tokens.explain(no_token(warren_transport::NoSessionTokenCause::Empty));

        assert!(tokens.not_subscribed());
        assert!(
            matches!(
                err,
                crate::SdkError::Api(warren_api::ClientError::NotSubscribed)
            ),
            "the app says the account has no active subscription: got {err:?}"
        );
        assert_eq!(
            err.retryability(),
            warren_transport::Retryability::Fatal(warren_transport::FatalCause::NotAuthorized),
            "no redial helps until the user subscribes"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_missing_subscription_clears_once_a_later_refresh_finds_one() {
        let batch = UnsubscribedBatch::new();
        let tokens =
            SessionTokens::unregistered(Arc::clone(&batch) as Arc<dyn TokenBatch>, Arc::new(|| 0));
        let _ = tokens.source().await;
        assert!(tokens.not_subscribed());

        // The user subscribes; the next refresh (an empty epoch retries
        // within RETRY_PERIOD) finds it.
        batch.unsubscribed.store(false, Ordering::SeqCst);
        while batch.refreshes.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;

        assert!(!tokens.not_subscribed());
        let err = tokens.explain(no_token(warren_transport::NoSessionTokenCause::Empty));
        assert!(
            matches!(
                err,
                crate::SdkError::Multihop(warren_transport::MultihopError::NoSessionToken(_))
            ),
            "a subscribed account is not stuck on the old refusal: got {err:?}"
        );
        assert!(!err.retryability().is_fatal());
    }

    #[tokio::test]
    async fn tokens_held_by_other_devices_are_not_blamed_on_the_clock() {
        let tokens = SessionTokens::unregistered(
            Arc::new(SkewedBatch(Some(-7200))) as Arc<dyn TokenBatch>,
            Arc::new(|| 0),
        );
        let _ = tokens.source().await;
        let err = tokens.explain(no_token(warren_transport::NoSessionTokenCause::AllInUse));
        assert!(
            matches!(
                err,
                crate::SdkError::Multihop(warren_transport::MultihopError::NoSessionToken(
                    warren_transport::NoSessionTokenCause::AllInUse
                ))
            ),
            "every slot held by the wallet's other devices is not a clock problem"
        );
    }

    fn tokens(batch: &Arc<ScriptedBatch>) -> SessionTokens {
        SessionTokens::unregistered(Arc::clone(batch) as Arc<dyn TokenBatch>, Arc::new(|| 0))
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_dial_waits_for_the_first_mint_and_presents_its_batch() {
        let batch = ScriptedBatch::answering_after(Some(Duration::from_secs(2)), &[1, 2]);

        let source = tokens(&batch).source().await;

        assert_eq!(source.stack().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_dial_starts_on_the_current_epoch_without_the_later_ones() {
        let batch = ScriptedBatch::stuck_after_the_current_epoch(1);
        let started = tokio::time::Instant::now();

        let source = tokens(&batch).source().await;

        assert_eq!(source.stack().len(), 2);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the epochs minted ahead hold no dial back: waited {:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_dial_that_asked_again_starts_on_the_current_epoch_without_the_later_ones() {
        let batch = ScriptedBatch::stuck_after_the_current_epoch(2);
        let tokens = tokens(&batch);
        assert!(tokens.source().await.stack().is_empty());
        let started = tokio::time::Instant::now();

        let source = tokens.source().await;

        assert_eq!(source.stack().len(), 2);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "waited {:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_dial_stops_waiting_on_an_issuer_that_never_answers() {
        let batch = ScriptedBatch::answering_after(None, &[1]);
        let started = tokio::time::Instant::now();

        let source = tokens(&batch).source().await;

        assert_eq!(started.elapsed(), FIRST_ANSWER_WAIT);
        assert!(source.stack().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_refresh_that_left_no_current_token_is_retried_within_a_minute() {
        // A blip at launch must not leave every dial on the wallet for the
        // whole refresh period.
        let batch = ScriptedBatch::answering_after(Some(Duration::from_millis(10)), &[1]);
        batch.stock_from.store(2, Ordering::SeqCst);
        let tokens = tokens(&batch);
        assert!(tokens.source().await.stack().is_empty());

        tokio::time::sleep(RETRY_PERIOD + Duration::from_secs(1)).await;

        assert_eq!(batch.refreshes.load(Ordering::SeqCst), 2);
        assert_eq!(tokens.source().await.stack().len(), 1);
    }

    /// A refresh that could not reach the issuer (a firewall held at launch,
    /// a network not up yet) left the epoch empty: the next dial asks the
    /// issuer again at once instead of failing for want of a token until the
    /// retry tick a minute later.
    #[tokio::test(start_paused = true)]
    async fn a_dial_left_without_a_current_token_asks_the_issuer_again_at_once() {
        let batch = ScriptedBatch::answering_after(Some(Duration::from_millis(10)), &[1]);
        batch.stock_from.store(2, Ordering::SeqCst);
        let tokens = tokens(&batch);
        assert!(tokens.source().await.stack().is_empty());
        tokio::time::sleep(Duration::from_secs(1)).await;

        let started = tokio::time::Instant::now();
        let source = tokens.source().await;

        assert_eq!(
            source.stack().len(),
            1,
            "the dial asked again and got its token"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(batch.refreshes.load(Ordering::SeqCst), 2);

        // Dials that keep finding nothing ask at most once per interval.
        batch.stocked.store(false, Ordering::SeqCst);
        let _ = tokens.source().await;
        let _ = tokens.source().await;
        assert_eq!(batch.refreshes.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn a_wallet_batch_given_its_rotation_back_leads_where_its_predecessor_led() {
        let api = Arc::new(WarrenApiClient::new(
            "https://api.example.test",
            warren_identity::WarrenIdentity::from_seed(&[0x7c; 32]),
            Unreachable,
        ));
        let batch: Vec<String> = (1..=200u8)
            .map(|fill| {
                let mut token = [fill; SESSION_TOKEN_LEN];
                token[..2].copy_from_slice(&2u16.to_be_bytes());
                data_encoding::BASE64URL_NOPAD.encode(&token)
            })
            .collect();
        let bundle = warren_api::PersistedTokens::from_json(
            &serde_json::json!({ "epoch_secs": 3600, "epochs": { "100": batch } }).to_string(),
        )
        .expect("a bundle");
        let lead = || {
            let manager = super::wallet_manager(
                &api,
                BlindingKey::session(&[0x7c; 32]),
                Some(41),
                None,
                warren_api::CompositeServer::default(),
            );
            manager.restore_persisted(&bundle);
            manager.session_stack(100 * 3600 + 5)[0]
        };

        assert_eq!(lead(), lead());
    }

    #[tokio::test]
    async fn clients_of_one_wallet_share_its_batch_until_the_last_one_is_gone() {
        let api = Arc::new(WarrenApiClient::new(
            "https://api.example.test",
            warren_identity::WarrenIdentity::from_seed(&[0x7c; 32]),
            Unreachable,
        ));
        let open = || {
            SessionTokens::for_wallet(
                "registry-test\nwallet".to_owned(),
                &api,
                BlindingKey::session(&[0x7c; 32]),
                None,
                None,
                warren_api::CompositeServer::default(),
            )
        };
        let first = open();
        let second = open();
        assert!(Arc::ptr_eq(&first.inner, &second.inner));

        let old = Arc::downgrade(&first.inner);
        drop((first, second));
        let reopened = open();

        assert!(
            old.upgrade().is_none(),
            "the batch went with its last client"
        );
        assert!(reopened.inner.batch.stack(0).is_empty());
    }

    /// Answers nothing: the registry test never mints.
    struct Unreachable;

    impl HttpTransport for Unreachable {
        async fn execute(
            &self,
            _: warren_api::HttpRequest,
        ) -> Result<warren_api::HttpResponse, warren_api::TransportError> {
            Err(warren_api::TransportError::Connect(
                "unreachable".to_owned(),
            ))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn later_dials_never_refresh_and_the_timer_does() {
        let batch = ScriptedBatch::answering_after(Some(Duration::from_millis(10)), &[1]);
        let tokens = tokens(&batch);
        let _ = tokens.source().await;
        let _ = tokens.source().await;

        assert_eq!(batch.refreshes.load(Ordering::SeqCst), 1);
        tokio::time::sleep(REFRESH_PERIOD + Duration::from_secs(1)).await;
        assert_eq!(batch.refreshes.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn the_refresh_stops_with_the_last_holder_of_the_batch() {
        let batch = ScriptedBatch::answering_after(Some(Duration::from_millis(1)), &[1]);
        let tokens = tokens(&batch);
        let _ = tokens.source().await;
        let task = tokens
            .inner
            .refresh
            .lock()
            .expect("refresh lock")
            .as_ref()
            .map(tokio::task::JoinHandle::abort_handle)
            .expect("a refresh task");

        drop(tokens);
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert!(task.is_finished());
    }
}
