//! End-to-end minting tests for the anonymous session-token client
//! (Privacy Pass): real blinding, real RSA blind signatures, real
//! finalization/verification, with only the HTTP layer faked (the transport
//! is the system boundary the shared TDD rules allow mocking).
//!
//! The fake issuer signs with `warrenguard_token::IssuerSecretKey`, i.e. the
//! same engine crypto warren-api uses server-side, so a passing test means
//! the client's bytes would satisfy a real issuer.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use data_encoding::BASE64URL_NOPAD;
use rand010::SeedableRng;
use rand010::rngs::StdRng;
use warren_api::transport::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use warren_api::{
    BanReasonCode, BlindingKey, ClientError, DeviceId, DevicePlatform, DeviceRegistration,
    DeviceRevocation, DeviceView, TokenClientError, TokenEpochResponse, TokenIssueRequest,
    TokenIssueResponse, TokenIssuerDirectory, TokenIssuerKey, TokenManager, TokenStore,
    WarrenApiClient, current_epoch, mint_tokens,
};
use warren_identity::WarrenIdentity;
use warrenguard_token::{IssuerSecretKey, TokenChallenge};

const EPOCH_SECS: u64 = 3600;
const QUOTA: u32 = 3;
const ISSUER_NAME: &str = "api.warrenbrowse.com";
const CONTEXT_LABEL: &str = "warren/session-token/v1";

/// A fake warren-api issuer behind the real `HttpTransport` seam: serves the
/// directory and blind-signs issue requests with per-epoch engine keys.
struct FakeIssuer {
    keys: HashMap<u64, IssuerSecretKey>,
    /// Epochs the fake refuses (simulating quota/subscription rejects).
    refuse: Vec<u64>,
    /// Machine-readable reject code returned for every epoch in `refuse`
    /// (default `not_subscribed`; set to `already_issued` to exercise the
    /// definitive once-per-account-epoch settle).
    refuse_reason: String,
    /// When set, `refuse` no longer applies: the account subscribed.
    refusals_healed: AtomicBool,
    /// When set, the first `/v1/tokens/issue` call answers 503 (a
    /// transport-class failure) then heals, so a refresh can prove it retries.
    fail_issue_once: AtomicBool,
    /// When set, every `/v1/tokens/issue` call is lost on the way.
    issue_cut: AtomicBool,
    /// When set, every `/v1/tokens/issue` call is answered with this status
    /// and body instead of a batch.
    issue_refusal: Mutex<Option<(u16, &'static str)>>,
    /// Count of `/v1/tokens/issue` calls, to prove a settled epoch is never
    /// re-asked.
    issue_calls: AtomicUsize,
    /// Last issue request seen, for asserting what left the client.
    last_issue: Mutex<Option<(HttpRequest, TokenIssueRequest)>>,
    /// Headers seen on the directory fetch.
    last_keys_headers: Mutex<Option<Vec<(String, String)>>>,
    /// URL of the last directory fetch.
    last_keys_url: Mutex<Option<String>>,
    /// When set, the fake keeps warren-api's issuance ledger: the first batch
    /// sent for an epoch takes it, the SAME batch sent again is signed again,
    /// and any other batch is refused as `already_issued`.
    replay_ledger: bool,
    /// The batch that took each epoch, under `replay_ledger`.
    ledger: Mutex<HashMap<u64, Vec<String>>>,
    /// The raw `route_admission` block the directory serves, when set, so a
    /// test can serve one the contract cannot read.
    route_admission: Mutex<Option<serde_json::Value>>,
    /// When set, the fake keeps warren-api's device registry (warren-core doc
    /// 115): an issue request naming a device it does not know is refused
    /// `device_unregistered`, and one naming a revoked device
    /// `device_revoked`, as is that device's registration.
    enforce_devices: bool,
    /// The devices registered through `POST /v1/devices`.
    devices: Mutex<HashMap<DeviceId, DeviceRegistration>>,
    /// The devices revoked from another device of the account.
    revoked_devices: Mutex<HashSet<DeviceId>>,
    /// Count of `POST /v1/devices` calls.
    register_calls: AtomicUsize,
    /// When set, the next `POST /v1/devices` answers 503 and records nothing.
    fail_register_once: AtomicBool,
    /// When set, `POST /v1/devices` answers 404, as a backend that predates
    /// the registry does.
    registry_absent: bool,
    /// Count of directory fetches.
    keys_calls: AtomicUsize,
    /// Every issue request body, as JSON, in order.
    issue_bodies: Mutex<Vec<serde_json::Value>>,
    /// The name each `POST /v1/devices` carried, in order.
    registered_names: Mutex<Vec<String>>,
    /// When set, a registration of a device the registry does not know
    /// answers 409, as warren-api does past the active-device cap.
    device_limit_reached: AtomicBool,
    /// When set, every issue call waits for a permit before it answers, so a
    /// test can hold a refresh in flight.
    issue_gate: Option<std::sync::Arc<tokio::sync::Semaphore>>,
    /// When set, every `POST /v1/devices` waits for a permit before it
    /// answers.
    register_gate: Option<std::sync::Arc<tokio::sync::Semaphore>>,
    /// When set, the directory lists its keys from the latest epoch down.
    newest_key_first: bool,
    /// When set, `POST /v1/devices` answers 403 with this body and records
    /// nothing, as warren-api answers a wallet that holds no subscription
    /// (a bare 403 today; a `not_subscribed` body read the same).
    never_subscribed: Mutex<Option<&'static str>>,
    /// Per epoch, the key of the exempt rate class, listed apart from the
    /// default keys as warren-api lists it.
    class_keys: HashMap<u64, IssuerSecretKey>,
    /// When set, the account is due its rate class key: a batch naming
    /// another key is refused `rate_class`, the refusal naming the due key.
    account_classed: bool,
    /// When set, the batch an operator's device limit gives the account: a
    /// batch of another size under the due key is refused `account_quota`.
    account_quota: Option<u32>,
}

impl FakeIssuer {
    /// The fake for an account an operator gave a device limit of its own.
    fn device_limited(epochs: &[u64], quota: u32) -> Self {
        Self {
            account_quota: Some(quota),
            ..Self::new(epochs)
        }
    }

    /// The fake for an account whose bandwidth class is exempt.
    fn classed(epochs: &[u64]) -> Self {
        let mut rng = StdRng::seed_from_u64(4343);
        Self {
            class_keys: epochs
                .iter()
                .map(|&e| (e, IssuerSecretKey::generate(&mut rng).unwrap()))
                .collect(),
            account_classed: true,
            ..Self::new(epochs)
        }
    }

    /// The key the account is due for `epoch`.
    fn due_key(&self, epoch: u64) -> &IssuerSecretKey {
        let keys = if self.account_classed {
            &self.class_keys
        } else {
            &self.keys
        };
        keys.get(&epoch).expect("key for requested epoch")
    }

    fn new(epochs: &[u64]) -> Self {
        let mut rng = StdRng::seed_from_u64(4242);
        let keys = epochs
            .iter()
            .map(|&e| (e, IssuerSecretKey::generate(&mut rng).unwrap()))
            .collect();
        Self {
            keys,
            refuse: Vec::new(),
            refuse_reason: "not_subscribed".to_owned(),
            refusals_healed: AtomicBool::new(false),
            fail_issue_once: AtomicBool::new(false),
            issue_cut: AtomicBool::new(false),
            issue_refusal: Mutex::new(None),
            issue_calls: AtomicUsize::new(0),
            last_issue: Mutex::new(None),
            last_keys_headers: Mutex::new(None),
            last_keys_url: Mutex::new(None),
            replay_ledger: false,
            ledger: Mutex::new(HashMap::new()),
            route_admission: Mutex::new(None),
            enforce_devices: false,
            devices: Mutex::new(HashMap::new()),
            revoked_devices: Mutex::new(HashSet::new()),
            register_calls: AtomicUsize::new(0),
            fail_register_once: AtomicBool::new(false),
            registry_absent: false,
            keys_calls: AtomicUsize::new(0),
            issue_bodies: Mutex::new(Vec::new()),
            registered_names: Mutex::new(Vec::new()),
            device_limit_reached: AtomicBool::new(false),
            issue_gate: None,
            register_gate: None,
            newest_key_first: false,
            never_subscribed: Mutex::new(None),
            class_keys: HashMap::new(),
            account_classed: false,
            account_quota: None,
        }
    }

    /// The device refusal an issue request naming `device` earns, if any.
    fn device_refusal(&self, device: Option<DeviceId>) -> Option<&'static str> {
        let device = device.filter(|_| self.enforce_devices)?;
        if self.revoked_devices.lock().unwrap().contains(&device) {
            return Some(r#"{"error":"device_revoked"}"#);
        }
        (!self.devices.lock().unwrap().contains_key(&device))
            .then_some(r#"{"error":"device_unregistered"}"#)
    }

    fn register(&self, registration: DeviceRegistration) -> HttpResponse {
        self.register_calls.fetch_add(1, Ordering::SeqCst);
        if self.registry_absent {
            return HttpResponse::new(404, Vec::new());
        }
        if self.fail_register_once.swap(false, Ordering::SeqCst) {
            return HttpResponse::new(503, Vec::new());
        }
        if let Some(body) = *self.never_subscribed.lock().unwrap() {
            return HttpResponse::new(403, body.as_bytes().to_vec());
        }
        self.registered_names
            .lock()
            .unwrap()
            .push(registration.name.clone());
        if self
            .revoked_devices
            .lock()
            .unwrap()
            .contains(&registration.device_id)
        {
            return HttpResponse::new(403, br#"{"error":"device_revoked"}"#.to_vec());
        }
        let mut devices = self.devices.lock().unwrap();
        if !devices.contains_key(&registration.device_id)
            && self.device_limit_reached.load(Ordering::SeqCst)
        {
            return HttpResponse::new(409, Vec::new());
        }
        // warren-api keeps a known device's name: a rename goes through
        // PATCH, from whichever device of the account.
        let kept = devices
            .entry(registration.device_id)
            .and_modify(|known| {
                known.platform = registration.platform;
                known.app_version.clone_from(&registration.app_version);
            })
            .or_insert(registration);
        let view = DeviceView {
            device_id: kept.device_id,
            name: kept.name.clone(),
            platform: kept.platform,
            app_version: kept.app_version.clone(),
            registered_on: "2026-10-28".to_owned(),
            last_seen_on: "2026-10-28".to_owned(),
            this_device: true,
        };
        HttpResponse::new(200, serde_json::to_vec(&view).unwrap())
    }

    fn serve_route_admission(&self, block: Option<serde_json::Value>) {
        *self.route_admission.lock().unwrap() = block;
    }

    fn directory(&self) -> TokenIssuerDirectory {
        let listed = |keys: &HashMap<u64, IssuerSecretKey>, rate_bps: Option<u64>| {
            let mut listed: Vec<TokenIssuerKey> = keys
                .iter()
                .map(|(&epoch, sk)| {
                    let pk = sk.public_key();
                    TokenIssuerKey {
                        epoch,
                        token_key_id: pk.key_id().to_hex(),
                        spki_b64: BASE64URL_NOPAD.encode(&pk.to_spki()),
                        not_before: epoch * EPOCH_SECS,
                        not_after: (epoch + 1) * EPOCH_SECS,
                        rate_bps,
                    }
                })
                .collect();
            listed.sort_by_key(|k| k.epoch);
            if self.newest_key_first {
                listed.reverse();
            }
            listed
        };
        let keys = listed(&self.keys, None);
        let rate_class_keys = listed(&self.class_keys, Some(0));
        TokenIssuerDirectory {
            issuer_name: ISSUER_NAME.to_owned(),
            token_type: warrenguard_token::TokenSuite::ISSUED.id(),
            epoch_secs: EPOCH_SECS,
            context_label: CONTEXT_LABEL.to_owned(),
            quota_per_epoch: QUOTA,
            prefetch_epochs: 48,
            keys,
            rate_class_keys,
            attribution_verifying_key_hex: None,
            route_admission: None,
        }
    }
}

impl HttpTransport for FakeIssuer {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let ok = |body: Vec<u8>| Ok(HttpResponse::new(200, body));
        if request.url.ends_with("/v1/tokens/keys")
            || request.url.ends_with("/v1/browser-proxy/keys")
        {
            self.keys_calls.fetch_add(1, Ordering::SeqCst);
            *self.last_keys_headers.lock().unwrap() = Some(request.headers.clone());
            *self.last_keys_url.lock().unwrap() = Some(request.url.clone());
            let mut directory = serde_json::to_value(self.directory()).unwrap();
            if let Some(block) = self.route_admission.lock().unwrap().clone() {
                directory["route_admission"] = block;
            }
            return ok(serde_json::to_vec(&directory).unwrap());
        }
        if request.url.ends_with("/v1/devices") {
            if let Some(gate) = &self.register_gate {
                gate.acquire().await.unwrap().forget();
            }
            return Ok(self.register(serde_json::from_slice(&request.body).unwrap()));
        }
        assert!(
            request.url.ends_with("/v1/tokens/issue")
                || request.url.ends_with("/v1/browser-proxy/issue"),
            "unexpected URL {}",
            request.url
        );
        self.issue_calls.fetch_add(1, Ordering::SeqCst);
        self.issue_bodies
            .lock()
            .unwrap()
            .push(serde_json::from_slice(&request.body).unwrap());
        if let Some((status, body)) = *self.issue_refusal.lock().unwrap() {
            return Ok(HttpResponse::new(status, body.as_bytes().to_vec()));
        }
        if self.issue_cut.load(Ordering::SeqCst) {
            return Err(TransportError::Io("request timed out".to_owned()));
        }
        if self.fail_issue_once.swap(false, Ordering::SeqCst) {
            // A connected-but-unavailable answer: a transient transport-class
            // failure the client must retry, not a definitive ledger refusal.
            return Ok(HttpResponse::new(503, Vec::new()));
        }
        if let Some(gate) = &self.issue_gate {
            gate.acquire().await.unwrap().forget();
        }
        let req: TokenIssueRequest = serde_json::from_slice(&request.body).unwrap();
        if let Some(body) = self.device_refusal(req.device_id) {
            return Ok(HttpResponse::new(403, body.as_bytes().to_vec()));
        }
        let mut epochs = Vec::new();
        for e in &req.epochs {
            let sk = match &e.token_key_id {
                None => self.keys.get(&e.epoch).expect("key for requested epoch"),
                Some(named) => {
                    let due = self.due_key(e.epoch);
                    let due_id = due.public_key().key_id().to_hex();
                    let reject = if *named != due_id {
                        Some("rate_class")
                    } else if self
                        .account_quota
                        .is_some_and(|quota| e.blinded.len() != quota as usize)
                    {
                        Some("account_quota")
                    } else {
                        None
                    };
                    if let Some(reason) = reject {
                        epochs.push(TokenEpochResponse {
                            epoch: e.epoch,
                            issued: false,
                            blind_signatures: Vec::new(),
                            token_key_id: Some(due_id),
                            reject_reason: Some(reason.to_owned()),
                            attribution_tags: Vec::new(),
                            quota: self.account_quota,
                        });
                        continue;
                    }
                    due
                }
            };
            let taken_by_another_batch = self.replay_ledger
                && self
                    .ledger
                    .lock()
                    .unwrap()
                    .entry(e.epoch)
                    .or_insert_with(|| e.blinded.clone())
                    != &e.blinded;
            if taken_by_another_batch {
                epochs.push(TokenEpochResponse {
                    epoch: e.epoch,
                    issued: false,
                    blind_signatures: Vec::new(),
                    token_key_id: None,
                    reject_reason: Some("already_issued".to_owned()),
                    attribution_tags: Vec::new(),
                    quota: None,
                });
                continue;
            }
            if self.refuse.contains(&e.epoch) && !self.refusals_healed.load(Ordering::SeqCst) {
                epochs.push(TokenEpochResponse {
                    epoch: e.epoch,
                    issued: false,
                    blind_signatures: Vec::new(),
                    token_key_id: None,
                    reject_reason: Some(self.refuse_reason.clone()),
                    attribution_tags: Vec::new(),
                    quota: None,
                });
                continue;
            }
            let sigs = e
                .blinded
                .iter()
                .map(|b| {
                    let bytes = BASE64URL_NOPAD.decode(b.as_bytes()).unwrap();
                    BASE64URL_NOPAD.encode(&sk.blind_sign(&bytes).unwrap())
                })
                .collect();
            epochs.push(TokenEpochResponse {
                epoch: e.epoch,
                issued: true,
                blind_signatures: sigs,
                token_key_id: Some(sk.public_key().key_id().to_hex()),
                reject_reason: None,
                attribution_tags: Vec::new(),
                quota: None,
            });
        }
        *self.last_issue.lock().unwrap() = Some((request.clone(), req));
        ok(serde_json::to_vec(&TokenIssueResponse { epochs }).unwrap())
    }
}

/// The wallet every client here signs as.
const WALLET_SEED: [u8; 32] = [0x33; 32];

fn client(fake: FakeIssuer) -> WarrenApiClient<FakeIssuer> {
    WarrenApiClient::new(
        "https://api.example.test",
        WarrenIdentity::from_seed(&WALLET_SEED),
        fake,
    )
}

fn session_key() -> BlindingKey {
    BlindingKey::session(&WALLET_SEED)
}

#[tokio::test]
async fn mints_verifying_tokens_for_the_requested_epochs() {
    let c = client(FakeIssuer::new(&[100, 101]));
    let directory = c.token_keys().await.unwrap();

    let minted = mint_tokens(&c, &directory, &[100, 101], &session_key())
        .await
        .unwrap();

    assert_eq!(minted.len(), 2);
    for m in &minted {
        assert_eq!(m.tokens.len(), QUOTA as usize, "full fixed-size batch");
        // Every token is bound to ITS epoch's challenge, derived exactly as
        // the engine freezes it.
        let ch = TokenChallenge::for_epoch(ISSUER_NAME, CONTEXT_LABEL, m.epoch).unwrap();
        for t in &m.tokens {
            assert_eq!(t.challenge_digest(), &ch.digest());
        }
    }
    // Serials are unique across the whole mint (fresh nonce per token).
    let mut serials: Vec<String> = minted
        .iter()
        .flat_map(|m| m.tokens.iter().map(|t| t.serial().to_hex()))
        .collect();
    serials.sort();
    serials.dedup();
    assert_eq!(serials.len(), 2 * QUOTA as usize);
}

#[tokio::test]
async fn keys_fetch_is_unsigned_and_issue_is_wallet_signed() {
    // The privacy split: fetching the public directory must not name the
    // wallet; the issue request must (that is where policy is enforced).
    let c = client(FakeIssuer::new(&[100]));
    let directory = c.token_keys().await.unwrap();
    mint_tokens(&c, &directory, &[100], &session_key())
        .await
        .unwrap();

    let keys_headers = c
        .transport()
        .last_keys_headers
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert!(
        !keys_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-warren-pubkey")),
        "directory fetch must be unsigned"
    );
    let (issue_req, parsed) = c.transport().last_issue.lock().unwrap().take().unwrap();
    assert!(
        issue_req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-warren-pubkey")),
        "issue must be wallet-signed"
    );
    assert_eq!(parsed.epochs.len(), 1);
    assert_eq!(parsed.epochs[0].blinded.len(), QUOTA as usize);
}

#[tokio::test]
async fn an_issue_request_names_the_key_it_blinded_under() {
    let c = client(FakeIssuer::new(&[100]));
    let directory = c.token_keys().await.unwrap();
    mint_tokens(&c, &directory, &[100], &session_key())
        .await
        .unwrap();

    let (_, parsed) = c.transport().last_issue.lock().unwrap().take().unwrap();
    assert_eq!(
        parsed.epochs[0].token_key_id,
        Some(directory.keys[0].token_key_id.clone()),
        "the issuer refuses a key the account is not due only when the request names it"
    );
}

#[tokio::test]
async fn an_account_with_a_rate_class_mints_tokens_of_its_class_key() {
    let c = client(FakeIssuer::classed(&[100, 101]));
    let directory = c.token_keys().await.unwrap();

    let minted = mint_tokens(&c, &directory, &[100, 101], &session_key())
        .await
        .expect("the refusal names the class key, and the second round mints under it");

    assert_eq!(
        minted.iter().map(|m| m.epoch).collect::<Vec<_>>(),
        vec![100, 101]
    );
    for m in &minted {
        let class_key = c.transport().class_keys[&m.epoch].public_key();
        assert_eq!(m.tokens.len(), QUOTA as usize);
        for t in &m.tokens {
            class_key
                .verify_token(t)
                .expect("the exit reads the account's rate from the key that signed the token");
        }
    }
    assert_eq!(
        c.transport().issue_calls.load(Ordering::SeqCst),
        2,
        "one refused round under the default key, one served under the class key"
    );
}

#[tokio::test]
async fn an_account_with_a_device_limit_mints_the_batch_the_issuer_names() {
    let quota = QUOTA + 3;
    let c = client(FakeIssuer::device_limited(&[100, 101], quota));
    let directory = c.token_keys().await.unwrap();

    let minted = mint_tokens(&c, &directory, &[100, 101], &session_key())
        .await
        .expect("the refusal names the account's batch, and the second round blinds that many");

    assert_eq!(
        minted.iter().map(|m| m.tokens.len()).collect::<Vec<_>>(),
        vec![quota as usize; 2],
        "one token per device the operator allowed the account"
    );
    assert_eq!(c.transport().issue_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_batch_size_past_the_issuer_cap_is_refused_before_blinding() {
    let c = client(FakeIssuer::device_limited(&[100], 65));
    let directory = c.token_keys().await.unwrap();

    let refused = mint_tokens(&c, &directory, &[100], &session_key()).await;

    assert!(
        matches!(refused, Err(TokenClientError::BatchMismatch { epoch: 100 })),
        "an issuer's word cannot make the client blind an unbounded batch: {refused:?}"
    );
    assert_eq!(c.transport().issue_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_refused_epoch_fails_the_mint_with_the_server_reason() {
    let mut fake = FakeIssuer::new(&[100, 101]);
    fake.refuse.push(101);
    let c = client(fake);
    let directory = c.token_keys().await.unwrap();

    let err = mint_tokens(&c, &directory, &[100, 101], &session_key())
        .await
        .unwrap_err();
    match err {
        TokenClientError::EpochRefused { epoch, reason } => {
            assert_eq!(epoch, 101);
            assert_eq!(reason.as_deref(), Some("not_subscribed"));
        }
        other => panic!("expected EpochRefused, got {other:?}"),
    }
}

#[tokio::test]
async fn a_missing_directory_key_fails_before_any_network_issue() {
    let c = client(FakeIssuer::new(&[100]));
    let directory = c.token_keys().await.unwrap();

    let err = mint_tokens(&c, &directory, &[999], &session_key())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TokenClientError::MissingEpochKey { epoch: 999 }
    ));
    assert!(
        c.transport().last_issue.lock().unwrap().is_none(),
        "no issue request may leave the device without a valid epoch key"
    );
}

#[tokio::test]
async fn a_directory_whose_token_type_names_no_token_suite_fails_before_any_network_issue() {
    let c = client(FakeIssuer::new(&[100]));
    let mut directory = c.token_keys().await.unwrap();
    for token_type in [0x0000, 0x0001, 0x0003, 0xffff] {
        directory.token_type = token_type;

        let err = mint_tokens(&c, &directory, &[100], &session_key())
            .await
            .unwrap_err();
        assert!(
            matches!(err, TokenClientError::BadDirectoryPolicy),
            "token type {token_type:#06x} is outside the registry, got {err:?}"
        );
    }
    assert!(
        c.transport().last_issue.lock().unwrap().is_none(),
        "no issue request may leave the device for a token type it cannot read"
    );
}

#[tokio::test]
async fn a_tampered_directory_key_id_fails_closed() {
    let c = client(FakeIssuer::new(&[100]));
    let mut directory = c.token_keys().await.unwrap();
    directory.keys[0].token_key_id = "00".repeat(32);

    let err = mint_tokens(&c, &directory, &[100], &session_key())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TokenClientError::BadDirectoryKey { epoch: 100 }
    ));
}

#[tokio::test]
async fn store_pops_tokens_once_and_prunes_past_epochs() {
    let c = client(FakeIssuer::new(&[100, 101]));
    let directory = c.token_keys().await.unwrap();
    let minted = mint_tokens(&c, &directory, &[100, 101], &session_key())
        .await
        .unwrap();

    let mut store = TokenStore::new();
    for m in minted {
        store.insert(m);
    }
    assert_eq!(store.available(100), QUOTA as usize);

    // One token = one admission: takes are consuming and run dry.
    let mut seen = Vec::new();
    while let Some(t) = store.take(100) {
        seen.push(t.serial().to_hex());
    }
    assert_eq!(seen.len(), QUOTA as usize);
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), QUOTA as usize, "takes never repeat a token");
    assert_eq!(store.available(100), 0);

    // Rollover housekeeping: pruning drops only strictly-past epochs.
    store.prune_before(101);
    assert_eq!(store.available(101), QUOTA as usize);
    store.prune_before(102);
    assert_eq!(store.available(101), 0);
    assert!(store.epochs().is_empty());
}

#[test]
fn current_epoch_follows_the_directory_policy() {
    let fake = FakeIssuer::new(&[1]);
    let dir = fake.directory();
    assert_eq!(current_epoch(&dir, 0), Some(0));
    assert_eq!(current_epoch(&dir, EPOCH_SECS - 1), Some(0));
    assert_eq!(current_epoch(&dir, EPOCH_SECS), Some(1));
    let mut broken = dir;
    broken.epoch_secs = 0;
    assert_eq!(current_epoch(&broken, 10), None, "zero policy fails closed");
}

#[tokio::test]
async fn token_manager_refreshes_then_vends_one_serialized_token_per_session() {
    use std::sync::Arc;
    use warren_api::TokenManager;

    // Current epoch 100; the directory also publishes 101 (prefetch horizon).
    let now = 100 * EPOCH_SECS + 5;
    let manager = TokenManager::new(
        Arc::new(client(FakeIssuer::new(&[100, 101]))),
        session_key(),
    );
    manager.refresh(now).await.expect("refresh mints");

    // Current epoch is fully stocked; the prefetch horizon stocked the next.
    assert_eq!(manager.available(100), QUOTA as usize);
    assert!(
        manager.available(101) > 0,
        "prefetch horizon stocks future epochs"
    );

    // The provider vends exactly one serialized token per call, pinned to the
    // clock's epoch, until drained; then an empty stack (v6 fallback).
    for _ in 0..QUOTA {
        let stack = manager.take_current_stack(now);
        assert_eq!(stack.len(), 1, "one token per session");
    }
    assert!(
        manager.take_current_stack(now).is_empty(),
        "a drained epoch yields an empty stack (v6 fallback)"
    );
    assert_eq!(manager.available(100), 0);
}

#[tokio::test]
async fn token_manager_provider_is_empty_before_any_refresh() {
    use std::sync::Arc;
    use warren_api::TokenManager;
    // No directory yet: the provider must yield an empty stack (never panic),
    // so a connect before the first refresh cleanly uses the v6 path.
    let manager = TokenManager::new(Arc::new(client(FakeIssuer::new(&[100]))), session_key());
    assert!(manager.take_current_stack(100 * EPOCH_SECS).is_empty());
}

#[tokio::test]
async fn a_transient_mint_failure_is_retried_on_the_next_refresh() {
    use std::sync::Arc;
    use warren_api::TokenManager;

    // The issue endpoint answers 503 exactly once (a transport-class failure),
    // then heals.
    let fake = FakeIssuer::new(&[100]);
    fake.fail_issue_once.store(true, Ordering::SeqCst);
    let manager = TokenManager::new(Arc::new(client(fake)), session_key());
    let now = 100 * EPOCH_SECS + 5;

    let err = manager
        .refresh(now)
        .await
        .expect_err("a pass that leaves the current epoch without an answer says so");
    assert!(
        matches!(
            err,
            TokenClientError::Api(ClientError::ServerStatus { status: 503, .. })
        ),
        "{err:?}"
    );
    assert_eq!(
        manager.available(100),
        0,
        "the failed mint cannot have stocked the epoch"
    );

    // The failure was transient, so the next tick must re-ask. Settling the
    // epoch on a transport error would silently downgrade every session of the
    // whole epoch to the v6 wallet-signed path after one blip.
    manager.refresh(now).await.expect("second refresh");
    assert_eq!(
        manager.available(100),
        QUOTA as usize,
        "a transient mint failure must be retried on the next refresh tick"
    );
}

/// The app's daemon read such a pass as a success, waited its whole period of
/// ten minutes, and told the user no token was left for the device.
#[tokio::test]
async fn a_failed_current_epoch_is_told_once_the_later_ones_are_stocked() {
    let fake = FakeIssuer::new(&[100, 101]);
    fake.fail_issue_once.store(true, Ordering::SeqCst);
    let manager = TokenManager::new(std::sync::Arc::new(client(fake)), session_key());

    manager
        .refresh(100 * EPOCH_SECS + 5)
        .await
        .expect_err("the current epoch has no answer");

    assert_eq!(manager.available(100), 0);
    assert_eq!(manager.available(101), QUOTA as usize);
}

#[tokio::test]
async fn a_later_epoch_the_issuer_cannot_serve_yet_fails_no_pass() {
    let fake = FakeIssuer::new(&[100, 101]);
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key());

    let refreshed = manager
        .refresh_announcing(100 * EPOCH_SECS + 5, || {
            api.transport()
                .fail_issue_once
                .store(true, Ordering::SeqCst);
        })
        .await;

    assert!(refreshed.is_ok(), "{refreshed:?}");
    assert_eq!(manager.available(100), QUOTA as usize);
    assert_eq!(manager.available(101), 0, "asked again at the next pass");
}

/// The issuer is late publishing its key, or an old directory was served
/// again: read as a success, the pass would leave the device without a token
/// until the next period.
#[tokio::test]
async fn a_directory_without_a_key_for_the_current_epoch_fails_the_pass() {
    let manager = TokenManager::new(
        std::sync::Arc::new(client(FakeIssuer::new(&[101]))),
        session_key(),
    );

    let err = manager
        .refresh(100 * EPOCH_SECS + 5)
        .await
        .expect_err("the current epoch has no answer");

    assert!(
        matches!(err, TokenClientError::MissingEpochKey { epoch: 100 }),
        "{err:?}"
    );
    assert_eq!(
        manager.available(101),
        QUOTA as usize,
        "stocked all the same"
    );
}

#[tokio::test]
async fn a_current_epoch_in_stock_needs_no_key_in_the_directory() {
    let manager = TokenManager::new(
        std::sync::Arc::new(client(FakeIssuer::new(&[101]))),
        session_key(),
    );
    let bundle = warren_api::PersistedTokens::from_json(&bundle_json(100, &[fake_token_bytes(4)]))
        .expect("parse");
    manager.restore_persisted(&bundle);

    let refreshed = manager.refresh(100 * EPOCH_SECS + 5).await;

    assert!(refreshed.is_ok(), "{refreshed:?}");
}

#[tokio::test]
async fn a_pass_whose_current_epoch_reaches_no_api_fails_at_once() {
    let fake = FakeIssuer::new(&[100, 101, 102]);
    fake.issue_cut.store(true, Ordering::SeqCst);
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key());

    let err = manager
        .refresh(100 * EPOCH_SECS + 5)
        .await
        .expect_err("no API");

    assert!(
        matches!(err, TokenClientError::Api(ClientError::Transport(_))),
        "{err:?}"
    );
    assert_eq!(api.transport().issue_calls.load(Ordering::SeqCst), 1);
}

/// Each later epoch would wait out the same timeout, up to 48 of them. The
/// pass is no failure: the epoch a session dials on has its tokens, and a
/// caller that keeps what a successful pass read keeps it.
#[tokio::test]
async fn a_pass_stops_at_the_first_later_epoch_that_reaches_no_api() {
    let fake = FakeIssuer::new(&[100, 101, 102, 103]);
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key());

    let refreshed = manager
        .refresh_announcing(100 * EPOCH_SECS + 5, || {
            api.transport().issue_cut.store(true, Ordering::SeqCst);
        })
        .await;

    assert!(refreshed.is_ok(), "{refreshed:?}");
    assert_eq!(manager.available(100), QUOTA as usize, "kept");
    assert_eq!(api.transport().issue_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_definitive_already_issued_refusal_settles_the_epoch() {
    use std::sync::Arc;
    use warren_api::TokenManager;

    // The issuer's once-per-account-epoch ledger already holds this account for
    // epoch 100 (a previous run minted it), so every issue answers the
    // definitive `already_issued` refusal.
    let mut fake = FakeIssuer::new(&[100]);
    fake.refuse.push(100);
    fake.refuse_reason = "already_issued".to_owned();
    let api = Arc::new(client(fake));
    let manager = TokenManager::new(Arc::clone(&api), session_key());
    let now = 100 * EPOCH_SECS + 5;

    manager.refresh(now).await.expect("refused refresh");
    assert_eq!(manager.available(100), 0, "a refused epoch stocks nothing");
    let calls_after_refusal = api.transport().issue_calls.load(Ordering::SeqCst);
    assert_eq!(calls_after_refusal, 1, "the epoch was asked exactly once");

    // already_issued is definitive: the next tick must not re-ask the issuer.
    manager.refresh(now).await.expect("third refresh");
    assert_eq!(
        api.transport().issue_calls.load(Ordering::SeqCst),
        calls_after_refusal,
        "an already_issued refusal is definitive; re-asking every tick would hammer the issuer"
    );
}

#[tokio::test]
async fn an_epoch_refused_as_already_issued_reads_as_issued_to_another_batch() {
    use std::sync::Arc;
    use warren_api::TokenManager;

    // Another client of the wallet, blinding otherwise (a release older than
    // the wallet-derived batch), took epoch 100 first. A caller waiting for
    // this epoch's tokens must learn that none will come.
    let mut fake = FakeIssuer::new(&[100]);
    fake.refuse.push(100);
    fake.refuse_reason = "already_issued".to_owned();
    let manager = TokenManager::new(Arc::new(client(fake)), session_key());
    let now = 100 * EPOCH_SECS + 5;

    manager.refresh(now).await.expect("refused refresh");

    assert!(manager.issued_to_another_batch(100));
}

#[tokio::test]
async fn an_epoch_refused_for_a_reason_that_can_heal_is_not_issued_to_another_batch() {
    use std::sync::Arc;
    use warren_api::TokenManager;

    let mut fake = FakeIssuer::new(&[100]);
    fake.refuse.push(100);
    let manager = TokenManager::new(Arc::new(client(fake)), session_key());
    let now = 100 * EPOCH_SECS + 5;

    manager.refresh(now).await.expect("refused refresh");

    assert!(!manager.issued_to_another_batch(100));
}

#[tokio::test]
async fn a_current_epoch_refused_not_subscribed_reads_as_no_subscription_until_a_mint_succeeds() {
    use std::sync::Arc;
    use warren_api::TokenManager;

    // The issuer answers the mint with 200 and a per-epoch `not_subscribed`
    // for every epoch: an account with no subscription.
    let mut fake = FakeIssuer::new(&[100, 101]);
    fake.refuse.extend([100, 101]);
    let api = Arc::new(client(fake));
    let manager = TokenManager::new(Arc::clone(&api), session_key());
    let now = 100 * EPOCH_SECS + 5;
    assert!(
        !manager.not_subscribed(),
        "nothing is known before a refresh"
    );

    manager
        .refresh(now)
        .await
        .expect("a refused epoch is not an error");
    assert!(manager.not_subscribed());

    // The user subscribes: the next refresh mints, and the account is no
    // longer read as unsubscribed.
    api.transport()
        .refusals_healed
        .store(true, Ordering::SeqCst);
    manager.refresh(now).await.expect("the healed refresh");
    assert_eq!(manager.available(100), QUOTA as usize);
    assert!(!manager.not_subscribed());
}

#[tokio::test]
async fn a_later_epoch_past_the_subscription_end_is_not_a_missing_subscription() {
    use std::sync::Arc;
    use warren_api::TokenManager;

    // The subscription covers the current epoch and ends before the next:
    // the issuer refuses only the later one.
    let mut fake = FakeIssuer::new(&[100, 101]);
    fake.refuse.push(101);
    let manager = TokenManager::new(Arc::new(client(fake)), session_key());

    manager
        .refresh(100 * EPOCH_SECS + 5)
        .await
        .expect("refresh");

    assert_eq!(manager.available(100), QUOTA as usize);
    assert!(!manager.not_subscribed());
}

#[tokio::test]
async fn a_transient_mint_failure_is_never_read_as_no_subscription() {
    use std::sync::Arc;
    use warren_api::TokenManager;

    let mut fake = FakeIssuer::new(&[100]);
    fake.refuse.push(100);
    let api = Arc::new(client(fake));
    let manager = TokenManager::new(Arc::clone(&api), session_key());
    let now = 100 * EPOCH_SECS + 5;
    manager.refresh(now).await.expect("refused refresh");
    assert!(manager.not_subscribed());

    // The issuer answers 503 on the next pass: it says nothing about the
    // subscription, so the last word is not kept past it.
    *api.transport().issue_refusal.lock().unwrap() = Some((503, ""));
    let _ = manager.refresh(now).await;

    assert!(!manager.not_subscribed());
}

/// A well-formed serialized token for persistence-path tests: the codec never
/// verifies, only the byte layout matters. `marker` distinguishes tokens.
fn fake_token_bytes(marker: u8) -> [u8; warrenguard_token::TOKEN_LEN] {
    let mut bytes = [0u8; warrenguard_token::TOKEN_LEN];
    bytes[0..2].copy_from_slice(&warrenguard_token::TOKEN_TYPE_BLIND_RSA.to_be_bytes());
    bytes[2] = marker;
    bytes
}

fn bundle_json(epoch: u64, tokens: &[[u8; warrenguard_token::TOKEN_LEN]]) -> String {
    let encoded: Vec<String> = tokens.iter().map(|t| BASE64URL_NOPAD.encode(t)).collect();
    serde_json::json!({
        "epoch_secs": EPOCH_SECS,
        "epochs": { epoch.to_string(): encoded },
    })
    .to_string()
}

#[tokio::test]
async fn a_mint_horizon_narrows_refresh_to_current_plus_horizon() {
    use std::sync::Arc;
    use warren_api::TokenManager;

    // Five epochs published; a horizon of 2 must mint only current..=current+2.
    let api = Arc::new(client(FakeIssuer::new(&[100, 101, 102, 103, 104])));
    let manager = TokenManager::new(Arc::clone(&api), session_key()).with_mint_horizon(2);
    manager
        .refresh(100 * EPOCH_SECS + 5)
        .await
        .expect("refresh");

    assert_eq!(manager.available(100), QUOTA as usize);
    assert_eq!(manager.available(102), QUOTA as usize);
    assert_eq!(
        manager.available(103),
        0,
        "epochs beyond the horizon must not be minted"
    );
    assert_eq!(
        api.transport().issue_calls.load(Ordering::SeqCst),
        3,
        "one issue call per epoch inside the horizon only"
    );

    // The horizon slides with the clock: one epoch later, exactly the newly
    // in-horizon epoch is minted (settled ones are never re-asked).
    manager
        .refresh(101 * EPOCH_SECS + 5)
        .await
        .expect("second refresh");
    assert_eq!(manager.available(103), QUOTA as usize);
    assert_eq!(manager.available(104), 0);
    assert_eq!(api.transport().issue_calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn a_restored_bundle_vends_tokens_before_any_refresh() {
    use std::sync::Arc;
    use warren_api::{PersistedTokens, TokenManager};

    // A replacement process restores the persisted bundle: the store must vend
    // v7 tokens immediately, with no directory fetch and no mint (the whole
    // point of persistence is surviving process death while offline).
    let api = Arc::new(client(FakeIssuer::new(&[])));
    let manager = TokenManager::new(Arc::clone(&api), session_key());
    let token = fake_token_bytes(7);
    let bundle = PersistedTokens::from_json(&bundle_json(100, &[token])).expect("parse");
    assert_eq!(manager.restore_persisted(&bundle), 1, "one token restored");

    let stack = manager.take_current_stack(100 * EPOCH_SECS + 5);
    assert_eq!(stack, vec![token], "the restored token is vended as-is");
    assert!(
        manager.take_current_stack(100 * EPOCH_SECS + 6).is_empty(),
        "restored stock drains like minted stock"
    );
    assert_eq!(
        api.transport().issue_calls.load(Ordering::SeqCst),
        0,
        "restore must never touch the network"
    );
    assert!(
        manager.export_persistable().is_some(),
        "the epoch length restored from the bundle makes the store re-exportable"
    );
}

#[tokio::test]
async fn a_refresh_after_restore_keeps_the_restored_stock_on_already_issued() {
    use std::sync::Arc;
    use warren_api::{PersistedTokens, TokenManager};

    // The issuer's ledger already holds this account for epoch 100 (the
    // previous process minted the batch now being restored): the refresh must
    // settle the epoch without clearing the restored tokens.
    let mut fake = FakeIssuer::new(&[100]);
    fake.refuse.push(100);
    fake.refuse_reason = "already_issued".to_owned();
    let api = Arc::new(client(fake));
    let manager = TokenManager::new(Arc::clone(&api), session_key());
    let bundle =
        PersistedTokens::from_json(&bundle_json(100, &[fake_token_bytes(9)])).expect("parse");
    manager.restore_persisted(&bundle);

    manager
        .refresh(100 * EPOCH_SECS + 5)
        .await
        .expect("refresh");
    assert_eq!(
        manager.available(100),
        1,
        "an already_issued settle must keep the restored stock"
    );
    assert_eq!(manager.take_current_stack(100 * EPOCH_SECS + 6).len(), 1);
}

#[tokio::test]
async fn a_restarted_process_given_its_rotation_back_leads_with_its_predecessors_token() {
    use std::sync::Arc;
    use warren_api::{PersistedTokens, TokenManager};

    // The exit keys a session's inner address and forwarded ports on the
    // serial it was admitted on: a restarted client that leads with another
    // serial of the same batch is a stranger and loses both.
    let batch: Vec<_> = (1..=8).map(fake_token_bytes).collect();
    let bundle = PersistedTokens::from_json(&bundle_json(100, &batch)).expect("parse");
    let now = 100 * EPOCH_SECS + 5;
    let lead_of = |rotation: u64| {
        let manager = TokenManager::new(Arc::new(client(FakeIssuer::new(&[]))), session_key())
            .with_rotation(rotation);
        manager.restore_persisted(&bundle);
        manager.session_stack(now)[0]
    };

    assert_eq!(lead_of(u64::MAX - 2), lead_of(u64::MAX - 2));
    assert_ne!(lead_of(u64::MAX - 2), lead_of(u64::MAX - 1));
}

const BANNED_BODY: &str =
    r#"{"error":"banned","reason_code":"port_forwarding_abuse","lapses_at_unix_secs":1790336000}"#;

#[tokio::test]
async fn a_banned_wallet_gets_a_typed_refusal_from_token_issuance() {
    // The app shows the revocation from this answer, without dialing an exit.
    let fake = FakeIssuer::new(&[100]);
    *fake.issue_refusal.lock().unwrap() = Some((403, BANNED_BODY));
    let c = client(fake);
    let directory = c.token_keys().await.unwrap();

    let err = mint_tokens(&c, &directory, &[100], &session_key())
        .await
        .expect_err("a banned wallet mints nothing");

    assert!(
        matches!(
            err,
            TokenClientError::Api(ClientError::Banned {
                reason_code: BanReasonCode::PortForwardingAbuse,
                lapses_at_unix_secs: Some(1_790_336_000),
            })
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_forbidden_answer_that_is_not_a_ban_keeps_the_status_error() {
    let fake = FakeIssuer::new(&[100]);
    *fake.issue_refusal.lock().unwrap() = Some((403, r#"{"error":"forbidden"}"#));
    let c = client(fake);
    let directory = c.token_keys().await.unwrap();

    let err = mint_tokens(&c, &directory, &[100], &session_key())
        .await
        .expect_err("refused");

    assert!(
        matches!(
            err,
            TokenClientError::Api(ClientError::ServerStatus { status: 403, .. })
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn a_refresh_surfaces_a_ban_and_mints_once_it_is_lifted() {
    // Every other per-epoch failure is swallowed and retried at the next tick;
    // a ban is the one the caller must see, since it is the only thing the
    // user can act on. It settles nothing: a lifted ban mints at the next tick.
    let fake = FakeIssuer::new(&[100, 101]);
    *fake.issue_refusal.lock().unwrap() = Some((403, BANNED_BODY));
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key());

    let err = manager
        .refresh(100 * EPOCH_SECS)
        .await
        .expect_err("the ban reaches the caller");

    assert!(
        matches!(err, TokenClientError::Api(ClientError::Banned { .. })),
        "{err:?}"
    );
    assert_eq!(
        api.transport().issue_calls.load(Ordering::SeqCst),
        1,
        "the pass stops at the ban: every later epoch would get the same answer"
    );
    *api.transport().issue_refusal.lock().unwrap() = None;
    manager
        .refresh(100 * EPOCH_SECS)
        .await
        .expect("the ban is lifted");
    assert_eq!(manager.available(100), QUOTA as usize);
}

/// Forum topic 219: a clock outside the window was refused 401 on every issue
/// call, the refusal was swallowed as one epoch's transient failure, and the
/// daemon logged a successful refresh round that stocked nothing. A clock
/// refusal answers every epoch alike, so it ends the pass and names the clock.
#[tokio::test]
async fn a_refresh_refused_for_the_clock_ends_the_pass_and_names_the_clock() {
    let fake = FakeIssuer::new(&[100, 101]);
    *fake.issue_refusal.lock().unwrap() = Some((401, r#"{"error":"clock_skew"}"#));
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key());

    let err = manager
        .refresh(100 * EPOCH_SECS)
        .await
        .expect_err("the clock refusal reaches the caller");

    assert!(
        matches!(err, TokenClientError::Api(ClientError::ClockSkew { .. })),
        "{err:?}"
    );
    assert_eq!(api.transport().issue_calls.load(Ordering::SeqCst), 1);
}

/// A 401 that does not name the clock is a key the server does not accept:
/// no later epoch will be answered otherwise, so it ends the pass as well.
#[tokio::test]
async fn a_refresh_refused_401_ends_the_pass() {
    let fake = FakeIssuer::new(&[100, 101]);
    *fake.issue_refusal.lock().unwrap() = Some((401, ""));
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key());

    let err = manager
        .refresh(100 * EPOCH_SECS)
        .await
        .expect_err("the refusal reaches the caller");

    assert!(
        matches!(
            err,
            TokenClientError::Api(ClientError::ServerStatus { status: 401, .. })
        ),
        "{err:?}"
    );
    assert_eq!(api.transport().issue_calls.load(Ordering::SeqCst), 1);
}

fn drain(manager: &TokenManager<FakeIssuer>, now: u64) -> Vec<[u8; warrenguard_token::TOKEN_LEN]> {
    let mut tokens = Vec::new();
    loop {
        let stack = manager.take_current_stack(now);
        if stack.is_empty() {
            return tokens;
        }
        tokens.extend(stack);
    }
}

#[tokio::test]
async fn every_client_of_a_wallet_is_served_the_batch_the_issuer_first_signed() {
    // The issuer takes an account's epoch with the first batch it signs and
    // serves that batch again to whoever sends it bit for bit. Two devices of
    // one wallet (or the app and the extension) derive the same batch, so the
    // second is served the account's credentials instead of being refused.
    use std::sync::Arc;

    let mut fake = FakeIssuer::new(&[100]);
    fake.replay_ledger = true;
    let api = Arc::new(client(fake));
    let now = 100 * EPOCH_SECS + 5;
    let first = TokenManager::new(Arc::clone(&api), session_key());
    let second = TokenManager::new(Arc::clone(&api), session_key());

    first.refresh(now).await.expect("first device");
    second.refresh(now).await.expect("second device");

    let (mut a, mut b) = (drain(&first, now), drain(&second, now));
    a.sort_unstable();
    b.sort_unstable();
    assert_eq!(a.len(), QUOTA as usize);
    assert_eq!(a, b, "both devices hold the account's credentials");
    let stranger = TokenManager::new(Arc::clone(&api), BlindingKey::session(&[0x44; 32]));
    stranger.refresh(now).await.expect("refused, not failed");
    assert_eq!(
        stranger.available(100),
        0,
        "a batch the wallet does not derive is still refused once the epoch is taken"
    );
}

#[tokio::test]
async fn a_larger_quota_sends_the_smaller_batch_first_unchanged() {
    // When the quota grows, warren-api completes an epoch slot held by a
    // smaller batch only if the larger request starts with that batch, byte
    // for byte. Every wallet held 3-token batches for its whole horizon when
    // the device cap went to 5, so this is what spares those wallets an
    // `already_issued` lockout: each slot derives from the wallet, the class,
    // the epoch and its own index, never from the batch size.
    let c = client(FakeIssuer::new(&[100]));
    let small = c.token_keys().await.unwrap();
    let mut large = small.clone();
    large.quota_per_epoch = small.quota_per_epoch + 2;
    let sent = |c: &WarrenApiClient<FakeIssuer>| {
        let (_, req) = c.transport().last_issue.lock().unwrap().take().unwrap();
        req.epochs[0].blinded.clone()
    };

    mint_tokens(&c, &small, &[100], &session_key())
        .await
        .unwrap();
    let before = sent(&c);
    let minted = mint_tokens(&c, &large, &[100], &session_key())
        .await
        .unwrap();
    let after = sent(&c);

    assert_eq!(after.len(), large.quota_per_epoch as usize);
    assert_eq!(minted[0].tokens.len(), after.len());
    assert_eq!(
        after[..before.len()],
        before[..],
        "the smaller batch must lead the larger one unchanged"
    );
}

#[tokio::test]
async fn a_browser_proxy_key_mints_from_the_browser_proxy_issuer() {
    use std::sync::Arc;

    let api = Arc::new(client(FakeIssuer::new(&[100])));
    let manager = TokenManager::new(Arc::clone(&api), BlindingKey::browser_proxy(&WALLET_SEED));

    manager
        .refresh(100 * EPOCH_SECS + 5)
        .await
        .expect("refresh");

    assert_eq!(manager.available(100), QUOTA as usize);
    let keys_url = api
        .transport()
        .last_keys_url
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert!(keys_url.ends_with("/v1/browser-proxy/keys"), "{keys_url}");
    let (issue, _) = api.transport().last_issue.lock().unwrap().take().unwrap();
    assert!(
        issue.url.ends_with("/v1/browser-proxy/issue"),
        "{}",
        issue.url
    );
}

// ---- route admission by anchor (warren-core doc 107 sections 6.5, 10.2) ----

/// The API server key: it signs the route KEM key, which it also derives.
const SERVER_SEED: [u8; 32] = [0x71; 32];
const REFRESH_AT: u64 = 100 * EPOCH_SECS;

fn server_pin() -> String {
    hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&SERVER_SEED)
            .verifying_key()
            .as_bytes(),
    )
}

/// The route KEM key a server derives from its signing key, published.
fn route_kem_hex() -> String {
    kem_hex_of(&SERVER_SEED)
}

fn kem_hex_of(seed: &[u8; 32]) -> String {
    hex::encode(
        warrenguard_multihop::RouteKemSecretKey::derive(seed, 1)
            .unwrap()
            .public_key()
            .to_bytes(),
    )
}

/// A block as a server with route admission on serves it, unsigned.
fn route_admission_block(kem_hex: &str) -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "kem_key_id": 1,
        "kem_pubkey_hex": kem_hex,
        "max_routes_per_anchor": 32,
        "exit_ids_hex": ["0303030303030303030303030303030303030303", "04040404040404040404040404040404"],
    })
}

/// The server key's signature over `kem_hex` (key id 1, block version 1),
/// valid until `valid_until`, as the block's `kem_signature` field.
fn kem_signature(kem_hex: &str, valid_until: u64) -> serde_json::Value {
    let info = warren_contract::dto::RouteAdmissionInfo {
        version: 1,
        kem_key_id: 1,
        kem_pubkey_hex: warren_contract::dto::PubkeyHex::try_from(kem_hex).unwrap(),
        max_routes_per_anchor: 1,
        exit_ids_hex: Vec::new(),
        kem_signature: None,
        kem_key_envelope: None,
        kem_keys: Vec::new(),
    };
    serde_json::to_value(warren_contract::route_kem::sign(
        &info,
        &ed25519_dalek::SigningKey::from_bytes(&SERVER_SEED),
        valid_until,
    ))
    .unwrap()
}

/// `block` with the server's signature over its key, valid for a day.
fn signed(mut block: serde_json::Value) -> serde_json::Value {
    let kem_hex = block["kem_pubkey_hex"].as_str().unwrap().to_owned();
    block["kem_signature"] = kem_signature(&kem_hex, REFRESH_AT + 86_400);
    block
}

fn one_exit(mut block: serde_json::Value) -> serde_json::Value {
    block["exit_ids_hex"] = serde_json::json!(["03030303030303030303030303030303"]);
    block
}

async fn refreshed_at(
    block: Option<serde_json::Value>,
    pins: &[String],
    now: u64,
) -> TokenManager<FakeIssuer> {
    let fake = FakeIssuer::new(&[now / EPOCH_SECS]);
    fake.serve_route_admission(block);
    let manager = TokenManager::new(std::sync::Arc::new(client(fake)), session_key())
        .with_server_pubkey_pins(pins.iter().cloned());
    manager.refresh(now).await.expect("refresh mints");
    manager
}

async fn refreshed_with(block: Option<serde_json::Value>) -> TokenManager<FakeIssuer> {
    refreshed_at(block, &[server_pin()], REFRESH_AT).await
}

#[tokio::test]
async fn a_refresh_hands_out_the_route_admission_the_directory_announces() {
    let block = signed(one_exit(route_admission_block(&route_kem_hex())));

    let manager = refreshed_with(Some(block)).await;

    let admission = manager.route_admission().expect("route admission");
    assert_eq!(hex::encode(admission.kem().to_bytes()), route_kem_hex());
    assert_eq!(admission.max_routes_per_anchor(), 32);
    assert!(admission.offers_routes(&[3; 16]));
    assert!(!admission.offers_routes(&[4; 16]));
}

#[tokio::test]
async fn an_unsigned_route_kem_key_is_never_handed_out() {
    let manager = refreshed_with(Some(one_exit(route_admission_block(&route_kem_hex())))).await;

    assert!(manager.route_admission().is_none());
    assert_eq!(manager.available(100), QUOTA as usize);
}

#[tokio::test]
async fn a_route_kem_key_substituted_in_transit_is_never_handed_out() {
    // What a TLS interceptor serves: its own key, under the signature the API
    // made over the real one.
    let mut block = one_exit(route_admission_block(&kem_hex_of(&[0x72; 32])));
    block["kem_signature"] = kem_signature(&route_kem_hex(), REFRESH_AT + 86_400);

    let manager = refreshed_with(Some(block)).await;

    assert!(manager.route_admission().is_none());
    assert_eq!(manager.available(100), QUOTA as usize);
}

#[tokio::test]
async fn a_manager_with_no_pinned_server_key_hands_out_no_route_admission() {
    let block = signed(one_exit(route_admission_block(&route_kem_hex())));

    let manager = refreshed_at(Some(block), &[], REFRESH_AT).await;

    assert!(manager.route_admission().is_none());
}

#[tokio::test]
async fn a_signature_expired_at_the_refresh_is_not_used() {
    let block = signed(one_exit(route_admission_block(&route_kem_hex())));

    let manager = refreshed_at(Some(block), &[server_pin()], REFRESH_AT + 86_400).await;

    assert!(manager.route_admission().is_none());
}

#[tokio::test]
async fn route_admission_is_withdrawn_once_its_signature_ends_even_without_a_refresh() {
    let block = signed(one_exit(route_admission_block(&route_kem_hex())));

    let manager = refreshed_with(Some(block)).await;

    assert!(manager.route_admission_at(REFRESH_AT + 86_399).is_some());
    assert!(
        manager.route_admission_at(REFRESH_AT + 86_400).is_none(),
        "a directory that cannot be fetched again must not stretch the signature"
    );
}

#[tokio::test]
async fn a_directory_without_route_admission_leaves_routes_on_tokens() {
    let manager = refreshed_with(None).await;

    assert!(manager.route_admission().is_none());
    assert_eq!(manager.available(100), QUOTA as usize);
}

#[tokio::test]
async fn a_block_the_contract_cannot_read_neither_fails_the_refresh_nor_is_used() {
    // One exit id is 20 bytes: the contract reads the whole block as absent.
    let manager = refreshed_with(Some(signed(route_admission_block(&route_kem_hex())))).await;

    assert!(manager.route_admission().is_none());
    assert_eq!(manager.available(100), QUOTA as usize);
}

#[tokio::test]
async fn a_key_no_seal_can_use_neither_fails_the_refresh_nor_is_used() {
    let mut block = signed(route_admission_block(&"00".repeat(32)));
    block["exit_ids_hex"] = serde_json::json!([]);

    let manager = refreshed_with(Some(block)).await;

    assert!(manager.route_admission().is_none());
    assert_eq!(manager.available(100), QUOTA as usize);
}

#[tokio::test]
async fn route_admission_turned_off_at_the_server_is_forgotten_at_the_next_refresh() {
    let fake = FakeIssuer::new(&[100]);
    let mut block = signed(route_admission_block(&route_kem_hex()));
    block["exit_ids_hex"] = serde_json::json!([]);
    fake.serve_route_admission(Some(block));
    let client = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(std::sync::Arc::clone(&client), session_key())
        .with_server_pubkey_pins([server_pin()]);
    manager.refresh(REFRESH_AT).await.unwrap();
    assert!(manager.route_admission().is_some());

    client.transport().serve_route_admission(None);
    manager.refresh(REFRESH_AT + 60).await.unwrap();

    assert!(manager.route_admission().is_none());
}

#[tokio::test]
async fn a_browser_proxy_manager_never_offers_route_admission() {
    let fake = FakeIssuer::new(&[100]);
    let mut block = signed(route_admission_block(&route_kem_hex()));
    block["exit_ids_hex"] = serde_json::json!([]);
    fake.serve_route_admission(Some(block));
    let manager = TokenManager::new(
        std::sync::Arc::new(client(fake)),
        BlindingKey::browser_proxy(&WALLET_SEED),
    )
    .with_server_pubkey_pins([server_pin()]);

    manager.refresh(REFRESH_AT).await.expect("refresh");

    assert!(manager.route_admission().is_none());
}

// ---- Device registry (warren-core doc 115) ----

fn this_device() -> DeviceRegistration {
    DeviceRegistration {
        device_id: DeviceId::from_bytes([0x5A; 16]),
        name: "brave otter".to_owned(),
        platform: DevicePlatform::Linux,
        app_version: "1.2.0".to_owned(),
    }
}

/// The `device_id` member of each issue request the fake saw, verbatim.
fn issued_device_ids(fake: &FakeIssuer) -> Vec<Option<serde_json::Value>> {
    fake.issue_bodies
        .lock()
        .unwrap()
        .iter()
        .map(|body| body.get("device_id").cloned())
        .collect()
}

#[tokio::test]
async fn a_manager_given_a_device_names_it_on_every_issue_request() {
    let api = std::sync::Arc::new(client(FakeIssuer::new(&[100, 101])));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());

    manager.refresh(100 * EPOCH_SECS).await.expect("refresh");

    let named = serde_json::Value::String(this_device().device_id.into());
    assert_eq!(
        issued_device_ids(api.transport()),
        vec![Some(named.clone()), Some(named)],
        "one issue request per epoch, each naming the device"
    );
}

#[tokio::test]
async fn a_manager_without_a_device_sends_the_original_issue_body() {
    let api = std::sync::Arc::new(client(FakeIssuer::new(&[100, 101])));
    let manager = TokenManager::new(api.clone(), session_key());

    manager.refresh(100 * EPOCH_SECS).await.expect("refresh");

    assert_eq!(
        issued_device_ids(api.transport()),
        vec![None, None],
        "an older server must see the body it always parsed"
    );
}

#[tokio::test]
async fn a_refresh_registers_the_device_before_it_mints() {
    let mut fake = FakeIssuer::new(&[100]);
    fake.enforce_devices = true;
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());

    manager.refresh(100 * EPOCH_SECS).await.expect("refresh");

    assert_eq!(
        api.transport()
            .devices
            .lock()
            .unwrap()
            .get(&this_device().device_id),
        Some(&this_device()),
        "the registration the manager holds is the one sent"
    );
    assert_eq!(
        api.transport().issue_calls.load(Ordering::SeqCst),
        1,
        "registered first, the device is served at once"
    );
    assert_eq!(manager.available(100), QUOTA as usize);
}

#[tokio::test]
async fn an_unregistered_device_registers_then_asks_again() {
    let mut fake = FakeIssuer::new(&[100]);
    fake.enforce_devices = true;
    fake.fail_register_once.store(true, Ordering::SeqCst);
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());

    manager.refresh(100 * EPOCH_SECS).await.expect("refresh");

    assert_eq!(
        api.transport().register_calls.load(Ordering::SeqCst),
        2,
        "the pass's registration failed, the refusal registered again"
    );
    assert_eq!(
        api.transport().issue_calls.load(Ordering::SeqCst),
        2,
        "refused once as unregistered, then served"
    );
    assert_eq!(manager.available(100), QUOTA as usize);
    assert!(!manager.device_revoked());
}

/// A device of a wallet that never subscribed: warren-api refuses its
/// registration with a 403 (bare, or naming `not_subscribed`), then refuses
/// the unregistered device's mint `device_unregistered` before it reads any
/// epoch, so the per-epoch `not_subscribed` never comes.
async fn a_never_subscribed_device_reads_as_no_subscription(body: &'static str) {
    let mut fake = FakeIssuer::new(&[100, 101]);
    fake.enforce_devices = true;
    *fake.never_subscribed.lock().unwrap() = Some(body);
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());

    let refreshed = manager.refresh(100 * EPOCH_SECS + 5).await;

    assert!(
        matches!(
            refreshed,
            Err(TokenClientError::Api(ClientError::NotSubscribed))
        ),
        "got {refreshed:?}"
    );
    assert!(manager.not_subscribed());
    assert_eq!(
        api.transport().issue_calls.load(Ordering::SeqCst),
        0,
        "nothing is asked of an issuer that will only refuse the device"
    );
    assert_eq!(api.transport().register_calls.load(Ordering::SeqCst), 1);
    assert!(!manager.device_revoked());

    // The user subscribes: the next pass registers, mints, and the account
    // is no longer read as unsubscribed.
    *api.transport().never_subscribed.lock().unwrap() = None;
    manager
        .refresh(100 * EPOCH_SECS + 5)
        .await
        .expect("subscribed");
    assert!(!manager.not_subscribed());
    assert_eq!(manager.available(100), QUOTA as usize);
}

#[tokio::test]
async fn a_registration_refused_with_a_bare_403_reads_as_no_subscription() {
    a_never_subscribed_device_reads_as_no_subscription("").await;
}

#[tokio::test]
async fn a_registration_refused_not_subscribed_reads_as_no_subscription() {
    a_never_subscribed_device_reads_as_no_subscription(r#"{"error":"not_subscribed"}"#).await;
}

#[tokio::test]
async fn a_mint_refused_unregistered_after_a_registration_refused_for_the_subscription_stops_there()
{
    // The pass's own registration meets a 503; the mint then refuses the
    // unknown device, and the one registration it allows meets the 403.
    let mut fake = FakeIssuer::new(&[100, 101]);
    fake.enforce_devices = true;
    fake.fail_register_once.store(true, Ordering::SeqCst);
    *fake.never_subscribed.lock().unwrap() = Some("");
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());

    let refreshed = manager.refresh(100 * EPOCH_SECS + 5).await;

    assert!(
        matches!(
            refreshed,
            Err(TokenClientError::Api(ClientError::NotSubscribed))
        ),
        "the cause is named, not the unregistered device: {refreshed:?}"
    );
    assert!(manager.not_subscribed());
    assert_eq!(api.transport().register_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        api.transport().issue_calls.load(Ordering::SeqCst),
        1,
        "one mint, no loop"
    );
}

#[tokio::test]
async fn a_registration_the_registry_cannot_serve_is_no_verdict_on_the_subscription() {
    let mut fake = FakeIssuer::new(&[100]);
    fake.registry_absent = false;
    fake.fail_register_once.store(true, Ordering::SeqCst);
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());

    manager
        .refresh(100 * EPOCH_SECS)
        .await
        .expect("a 503 is retried");

    assert!(!manager.not_subscribed());
    assert_eq!(manager.available(100), QUOTA as usize);
}

#[tokio::test]
async fn a_backend_without_the_registry_still_issues_to_a_device() {
    let mut fake = FakeIssuer::new(&[100]);
    fake.registry_absent = true;
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());

    manager.refresh(100 * EPOCH_SECS).await.expect("refresh");

    assert_eq!(manager.available(100), QUOTA as usize);
}

#[tokio::test]
async fn an_issuance_answering_device_revoked_revokes_the_device() {
    let fake = FakeIssuer::new(&[100]);
    *fake.issue_refusal.lock().unwrap() = Some((403, r#"{"error":"device_revoked"}"#));
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());

    let err = manager
        .refresh(100 * EPOCH_SECS)
        .await
        .expect_err("the revocation reaches the caller");

    assert!(
        matches!(
            err,
            TokenClientError::Api(ClientError::DeviceRevoked {
                revocation: None,
                ..
            })
        ),
        "{err:?}"
    );
    assert!(manager.device_revoked());
    assert!(
        !manager.device_revocation_verified(),
        "an unsigned revocation disconnects but never lets the device erase itself"
    );
}

/// A refusal of this device's issuance carrying `statement`.
fn signed_refusal(statement: &DeviceRevocation) -> &'static str {
    let body =
        serde_json::json!({ "error": "device_revoked", "revocation": statement }).to_string();
    Box::leak(body.into_boxed_str())
}

#[tokio::test]
async fn a_revocation_this_wallet_signed_for_this_device_is_verified() {
    let fake = FakeIssuer::new(&[100]);
    let statement = warren_contract::device_revocation::sign(
        &WarrenIdentity::from_seed(&WALLET_SEED).signing_key(),
        &this_device().device_id,
        1_794_960_000,
    );
    *fake.issue_refusal.lock().unwrap() = Some((403, signed_refusal(&statement)));
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());

    let err = manager
        .refresh(100 * EPOCH_SECS)
        .await
        .expect_err("the revocation reaches the caller");

    assert!(manager.device_revoked());
    assert!(manager.device_revocation_verified());
    let again = manager.refresh(101 * EPOCH_SECS).await;
    assert!(
        matches!(
            (&err, &again),
            (
                TokenClientError::Api(ClientError::DeviceRevoked {
                    revocation: Some(a),
                    ..
                }),
                Err(TokenClientError::Api(ClientError::DeviceRevoked {
                    revocation: Some(b),
                    ..
                })),
            ) if *a == statement && *b == statement
        ),
        "{err:?} then {again:?}"
    );
}

#[tokio::test]
async fn a_revocation_signed_for_another_device_is_not_verified() {
    let fake = FakeIssuer::new(&[100]);
    let statement = warren_contract::device_revocation::sign(
        &WarrenIdentity::from_seed(&WALLET_SEED).signing_key(),
        &DeviceId::from_bytes([0xEE; 16]),
        1_794_960_000,
    );
    *fake.issue_refusal.lock().unwrap() = Some((403, signed_refusal(&statement)));
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());

    manager
        .refresh(100 * EPOCH_SECS)
        .await
        .expect_err("the revocation reaches the caller");

    assert!(manager.device_revoked());
    assert!(!manager.device_revocation_verified());
}

#[tokio::test]
async fn a_revoked_device_stops_refreshing_and_holds_nothing_for_good() {
    let mut fake = FakeIssuer::new(&[100, 101]);
    fake.enforce_devices = true;
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());
    manager
        .refresh(100 * EPOCH_SECS)
        .await
        .expect("first refresh");
    assert!(!manager.session_stack(100 * EPOCH_SECS).is_empty());
    api.transport()
        .revoked_devices
        .lock()
        .unwrap()
        .insert(this_device().device_id);

    let err = manager
        .refresh(101 * EPOCH_SECS + 5)
        .await
        .expect_err("the revocation reaches the caller");

    assert!(
        matches!(
            err,
            TokenClientError::Api(ClientError::DeviceRevoked { .. })
        ),
        "{err:?}"
    );
    assert!(manager.device_revoked());
    assert!(
        manager.session_stack(101 * EPOCH_SECS + 5).is_empty(),
        "a revoked device presents nothing"
    );
    let calls = |fake: &FakeIssuer| {
        [&fake.register_calls, &fake.keys_calls, &fake.issue_calls]
            .map(|count| count.load(Ordering::SeqCst))
    };
    let before = calls(api.transport());
    let again = manager.refresh(102 * EPOCH_SECS).await;
    assert!(
        matches!(
            again,
            Err(TokenClientError::Api(ClientError::DeviceRevoked { .. }))
        ),
        "the revocation is sticky: {again:?}"
    );
    assert_eq!(
        calls(api.transport()),
        before,
        "a revoked device asks the API nothing more"
    );
}

#[tokio::test]
async fn a_renamed_device_registers_under_its_new_name_at_the_next_refresh() {
    // The registry keeps a known device's name, but one that deleted the
    // row (unseen for 90 days) takes the name the registration carries.
    let api = std::sync::Arc::new(client(FakeIssuer::new(&[100])));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());
    manager.refresh(100 * EPOCH_SECS).await.expect("refresh");

    manager.set_device_name("calm heron");
    manager.refresh(100 * EPOCH_SECS).await.expect("refresh");

    assert_eq!(
        api.transport()
            .registered_names
            .lock()
            .unwrap()
            .last()
            .map(String::as_str),
        Some("calm heron")
    );
}

#[tokio::test]
async fn a_name_given_from_another_device_is_taken_from_the_registration_answer() {
    let fake = FakeIssuer::new(&[100]);
    fake.devices.lock().unwrap().insert(
        this_device().device_id,
        DeviceRegistration {
            name: "calm heron".to_owned(),
            ..this_device()
        },
    );
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());
    assert_eq!(manager.device_name().as_deref(), Some("brave otter"));

    manager.refresh(100 * EPOCH_SECS).await.expect("refresh");

    assert_eq!(manager.device_name().as_deref(), Some("calm heron"));
}

#[tokio::test]
async fn a_device_past_the_account_limit_stops_the_pass_until_a_place_frees() {
    let mut fake = FakeIssuer::new(&[100]);
    fake.enforce_devices = true;
    fake.device_limit_reached.store(true, Ordering::SeqCst);
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());

    let err = manager
        .refresh(100 * EPOCH_SECS)
        .await
        .expect_err("the limit reaches the caller");

    assert!(
        matches!(err, TokenClientError::Api(ClientError::DeviceLimitReached)),
        "{err:?}"
    );
    assert_eq!(
        api.transport().issue_calls.load(Ordering::SeqCst),
        0,
        "an unregistered device asks for nothing it cannot be given"
    );
    api.transport()
        .device_limit_reached
        .store(false, Ordering::SeqCst);
    manager
        .refresh(100 * EPOCH_SECS)
        .await
        .expect("another device was revoked, a place is free");
    assert_eq!(manager.available(100), QUOTA as usize);
}

#[tokio::test]
async fn a_refresh_in_flight_when_the_device_is_revoked_stocks_nothing() {
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let mut fake = FakeIssuer::new(&[100]);
    fake.issue_gate = Some(gate.clone());
    let api = std::sync::Arc::new(client(fake));
    let manager = std::sync::Arc::new(
        TokenManager::new(api.clone(), session_key()).with_device(this_device()),
    );
    let in_flight = tokio::spawn({
        let manager = manager.clone();
        async move { manager.refresh(100 * EPOCH_SECS).await }
    });
    while api.transport().issue_bodies.lock().unwrap().is_empty() {
        tokio::task::yield_now().await;
    }
    api.transport()
        .revoked_devices
        .lock()
        .unwrap()
        .insert(this_device().device_id);
    let _ = manager.refresh(100 * EPOCH_SECS).await;
    assert!(manager.device_revoked());

    gate.add_permits(1);
    let _ = in_flight.await.unwrap();

    assert_eq!(manager.available(100), 0, "a revoked device holds nothing");
}

#[tokio::test]
async fn a_revoked_manager_restores_no_bundle() {
    let fake = FakeIssuer::new(&[100]);
    fake.revoked_devices
        .lock()
        .unwrap()
        .insert(this_device().device_id);
    let manager = TokenManager::new(std::sync::Arc::new(client(fake)), session_key())
        .with_device(this_device());
    let _ = manager.refresh(100 * EPOCH_SECS).await;
    let bundle = warren_api::PersistedTokens::from_json(&bundle_json(100, &[fake_token_bytes(4)]))
        .expect("parse");

    assert_eq!(manager.restore_persisted(&bundle), 0);
    assert!(manager.take_current_stack(100 * EPOCH_SECS + 5).is_empty());
}

/// Runs the runtime until `reached`, or fails: every step here is in memory,
/// so a state that is coming comes within a few turns.
async fn until(what: &str, reached: impl Fn() -> bool) {
    for _ in 0..10_000 {
        if reached() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("never reached: {what}");
}

#[tokio::test]
async fn the_current_epoch_is_announced_while_the_later_ones_are_still_being_minted() {
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let mut fake = FakeIssuer::new(&[100, 101, 102]);
    fake.issue_gate = Some(gate.clone());
    let manager = std::sync::Arc::new(TokenManager::new(
        std::sync::Arc::new(client(fake)),
        session_key(),
    ));
    let held_when_announced = std::sync::Arc::new(Mutex::new(Vec::new()));
    let refresh = tokio::spawn({
        let (manager, held) = (manager.clone(), held_when_announced.clone());
        async move {
            manager
                .refresh_announcing(100 * EPOCH_SECS, || {
                    held.lock().unwrap().push(manager.available(100));
                })
                .await
        }
    });

    until("the current epoch announced", || {
        !held_when_announced.lock().unwrap().is_empty()
    })
    .await;

    assert!(!refresh.is_finished(), "the later epochs are held back");
    assert_eq!(manager.available(101), 0);
    gate.add_permits(2);
    refresh.await.unwrap().expect("refreshed");
    assert_eq!(manager.available(102), QUOTA as usize);
    assert_eq!(
        *held_when_announced.lock().unwrap(),
        [QUOTA as usize],
        "announced once, with the epoch's tokens in stock"
    );
}

#[tokio::test]
async fn a_current_epoch_already_in_stock_is_announced_before_the_issuer_answers() {
    let earlier_run = TokenManager::new(
        std::sync::Arc::new(client(FakeIssuer::new(&[100, 101]))),
        session_key(),
    );
    earlier_run.refresh(100 * EPOCH_SECS).await.expect("minted");
    let kept = earlier_run.export_persistable().expect("a bundle");
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    let mut fake = FakeIssuer::new(&[100, 101]);
    fake.register_gate = Some(gate.clone());
    let manager = std::sync::Arc::new(
        TokenManager::new(std::sync::Arc::new(client(fake)), session_key())
            .with_device(this_device()),
    );
    manager.restore_persisted(&kept);
    let announced = std::sync::Arc::new(AtomicUsize::new(0));

    let refresh = tokio::spawn({
        let (manager, announced) = (manager.clone(), announced.clone());
        async move {
            manager
                .refresh_announcing(100 * EPOCH_SECS, || {
                    announced.fetch_add(1, Ordering::SeqCst);
                })
                .await
        }
    });

    until("the held epoch announced", || {
        announced.load(Ordering::SeqCst) == 1
    })
    .await;
    assert!(!refresh.is_finished(), "the registration is held back");
    gate.add_permits(1);
    refresh.await.unwrap().expect("refreshed");
    assert_eq!(announced.load(Ordering::SeqCst), 1, "announced once");
}

#[tokio::test]
async fn an_epoch_the_issuer_gave_another_batch_is_announced_as_settled() {
    let mut fake = FakeIssuer::new(&[100]);
    fake.refuse = vec![100];
    "already_issued".clone_into(&mut fake.refuse_reason);
    let manager = TokenManager::new(std::sync::Arc::new(client(fake)), session_key());
    let announced = AtomicUsize::new(0);

    manager
        .refresh_announcing(100 * EPOCH_SECS, || {
            announced.fetch_add(1, Ordering::SeqCst);
        })
        .await
        .expect("a settled epoch is no failure");

    assert_eq!(announced.load(Ordering::SeqCst), 1);
    assert!(manager.issued_to_another_batch(100));
}

#[tokio::test]
async fn a_current_epoch_that_was_not_minted_is_never_announced() {
    let fake = FakeIssuer::new(&[100, 101]);
    fake.fail_issue_once.store(true, Ordering::SeqCst);
    let manager = TokenManager::new(std::sync::Arc::new(client(fake)), session_key());
    let announced = AtomicUsize::new(0);

    manager
        .refresh_announcing(100 * EPOCH_SECS, || {
            announced.fetch_add(1, Ordering::SeqCst);
        })
        .await
        .expect_err("the current epoch has no answer");

    assert_eq!(manager.available(101), QUOTA as usize);
    assert_eq!(announced.load(Ordering::SeqCst), 0);
}

/// A refresh whose device registration is held back until the test gives the
/// gate a permit, once its first batch has been asked for.
async fn refresh_registering_slowly(
    mut fake: FakeIssuer,
) -> (
    std::sync::Arc<WarrenApiClient<FakeIssuer>>,
    std::sync::Arc<TokenManager<FakeIssuer>>,
    std::sync::Arc<tokio::sync::Semaphore>,
    tokio::task::JoinHandle<Result<(), TokenClientError>>,
) {
    let gate = std::sync::Arc::new(tokio::sync::Semaphore::new(0));
    fake.register_gate = Some(gate.clone());
    let api = std::sync::Arc::new(client(fake));
    let manager = std::sync::Arc::new(
        TokenManager::new(api.clone(), session_key()).with_device(this_device()),
    );
    let refresh = tokio::spawn({
        let manager = manager.clone();
        async move { manager.refresh(100 * EPOCH_SECS).await }
    });
    until("a batch asked for", || {
        api.transport().issue_calls.load(Ordering::SeqCst) == 1
    })
    .await;
    (api, manager, gate, refresh)
}

#[tokio::test]
async fn the_current_epoch_alone_is_asked_for_while_the_device_registers() {
    let (api, manager, gate, refresh) =
        refresh_registering_slowly(FakeIssuer::new(&[100, 101])).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }

    assert_eq!(
        api.transport().issue_calls.load(Ordering::SeqCst),
        1,
        "the epochs minted ahead wait for the registration"
    );
    assert_eq!(manager.available(100), 0, "nothing is stocked before it");
    gate.add_permits(1);
    refresh.await.unwrap().expect("refreshed");
    assert_eq!(manager.available(100), QUOTA as usize);
    assert_eq!(manager.available(101), QUOTA as usize);
    assert_eq!(
        api.transport().issue_calls.load(Ordering::SeqCst),
        2,
        "each epoch asked for once"
    );
}

#[tokio::test]
async fn a_device_refused_while_it_was_registering_asks_once_more_when_it_is_registered() {
    let mut fake = FakeIssuer::new(&[100]);
    fake.enforce_devices = true;
    let (api, manager, gate, refresh) = refresh_registering_slowly(fake).await;

    gate.add_permits(1);
    refresh.await.unwrap().expect("refreshed");

    assert_eq!(manager.available(100), QUOTA as usize);
    assert_eq!(api.transport().issue_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        api.transport().register_calls.load(Ordering::SeqCst),
        1,
        "the registration under way is the one the second request relies on"
    );
}

#[tokio::test]
async fn a_batch_asked_for_during_a_refused_registration_is_not_stocked() {
    let fake = FakeIssuer::new(&[100]);
    fake.device_limit_reached.store(true, Ordering::SeqCst);
    let (_api, manager, gate, refresh) = refresh_registering_slowly(fake).await;

    gate.add_permits(1);
    let refused = refresh.await.unwrap();

    assert!(
        matches!(
            refused,
            Err(TokenClientError::Api(ClientError::DeviceLimitReached))
        ),
        "the registration's refusal is the one reported: {refused:?}"
    );
    assert_eq!(manager.available(100), 0);
}

#[tokio::test]
async fn a_current_epoch_already_minted_is_not_asked_for_beside_the_registration() {
    let api = std::sync::Arc::new(client(FakeIssuer::new(&[100])));
    let manager = TokenManager::new(api.clone(), session_key()).with_device(this_device());
    manager.refresh(100 * EPOCH_SECS).await.expect("minted");

    manager.refresh(100 * EPOCH_SECS).await.expect("refreshed");

    assert_eq!(api.transport().issue_calls.load(Ordering::SeqCst), 1);
    assert_eq!(api.transport().register_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_directory_listing_its_latest_epoch_first_has_the_current_one_minted_first() {
    let mut fake = FakeIssuer::new(&[100, 101, 102]);
    fake.newest_key_first = true;
    let api = std::sync::Arc::new(client(fake));
    let manager = TokenManager::new(api.clone(), session_key());

    manager.refresh(100 * EPOCH_SECS).await.expect("refreshed");

    let asked: Vec<u64> = api
        .transport()
        .issue_bodies
        .lock()
        .unwrap()
        .iter()
        .map(|body| body["epochs"][0]["epoch"].as_u64().unwrap())
        .collect();
    assert_eq!(asked, [100, 101, 102]);
}
