//! Authentication `/v2` of the API client against a fake API that runs the
//! contract's own server-side checks: the registration of the account's
//! key set, the composite-signed login, the session tags, and the `/v1`
//! refusals of an account that registered one.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use warren_api::transport::{HttpRequest, HttpResponse, HttpTransport, Method, TransportError};
use warren_api::{
    ClientError, DEFAULT_CLIENT_LABEL, DeviceId, DeviceRevocation, DeviceRevocationError,
    DeviceRevocationV2, HEADER_CLIENT, WarrenApiClient,
};
use warren_contract::account_keys::{KeyHolder, KeySet, KeyStatementRequest, verify_registration};
use warren_contract::auth_v2::{
    self, AUDIENCE_API, HEADER_SESSION, HEADER_TAG, LoginRequest, SESSION_RENEW_MARGIN_SECS,
    SESSION_TTL_SECS,
};
use warren_contract::device_revocation;
use warren_contract::ss58::AccountAddress;
use warren_identity::{HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIMESTAMP, WarrenIdentity};
use warrenguard_suite::SigAlg;
use warrenguard_suite::signature::{JsonSetEntry, SignedSuccession};

const BASE: &str = "https://api.example.test";
const SECRET: &[u8] = b"the fake api's session secret";
const WALLET_SEED: [u8; 32] = [0x42; 32];

/// One request as the fake API saw it.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    /// The request carried the wallet's `/v1` signature.
    v1_signature: bool,
    /// The session id it ran under.
    session: Option<String>,
    /// Signatures by the account's composite key in its body.
    composite_signatures: usize,
    /// The `X-Warren-Client` header.
    client_header: Option<String>,
}

#[derive(Default)]
struct State {
    key_set: Option<KeySet>,
    sessions: HashMap<String, u64>,
    grants: u64,
    seen: Vec<Seen>,
    logins: Vec<LoginRequest>,
    revocations: Vec<(Option<bool>, Option<bool>)>,
}

struct FakeApi {
    /// Whether the API serves authentication `/v2`.
    v2: AtomicBool,
    /// How long a granted session lives.
    session_ttl: AtomicU64,
    /// Answers every session request `session_expired`.
    expire_every_session: AtomicBool,
    /// The account moved away (decision D17): its sessions are gone, and a
    /// login or a `/v1` request answers `account_closed`.
    closed: AtomicBool,
    /// How many of the next logins answer `503`.
    failing_logins: AtomicU64,
    /// How many of the next registrations answer `503`.
    failing_registrations: AtomicU64,
    state: Mutex<State>,
}

impl FakeApi {
    fn new(v2: bool) -> Arc<Self> {
        Arc::new(Self {
            v2: AtomicBool::new(v2),
            session_ttl: AtomicU64::new(SESSION_TTL_SECS),
            expire_every_session: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            failing_logins: AtomicU64::new(0),
            failing_registrations: AtomicU64::new(0),
            state: Mutex::default(),
        })
    }

    /// Takes one from `counter` when it is above zero.
    fn take_one(counter: &AtomicU64) -> bool {
        counter
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.forget_sessions();
    }

    fn seen(&self) -> Vec<Seen> {
        self.state.lock().unwrap().seen.clone()
    }

    fn grants(&self) -> u64 {
        self.state.lock().unwrap().grants
    }

    fn forget_sessions(&self) {
        self.state.lock().unwrap().sessions.clear();
    }

    fn handle(&self, request: &HttpRequest) -> HttpResponse {
        let path = request
            .url
            .strip_prefix(BASE)
            .expect("the client's base")
            .to_owned();
        let header = |name: &str| {
            request
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.clone())
        };
        let mut seen = Seen {
            path: path.clone(),
            v1_signature: header(HEADER_SIGNATURE).is_some(),
            session: header(HEADER_SESSION),
            composite_signatures: 0,
            client_header: header(HEADER_CLIENT),
        };
        let answer = self.answer(request, &path, &header, &mut seen);
        self.state.lock().unwrap().seen.push(seen);
        answer
    }

    fn answer(
        &self,
        request: &HttpRequest,
        path: &str,
        header: &dyn Fn(&str) -> Option<String>,
        seen: &mut Seen,
    ) -> HttpResponse {
        if path.starts_with("/v2/") && !self.v2.load(Ordering::SeqCst) {
            return reply(404, "");
        }
        let closed = reply(401, r#"{"error":"account_closed"}"#);
        match path {
            "/v2/keys/register" if Self::take_one(&self.failing_registrations) => {
                return reply(503, r#"{"error":"store_unavailable"}"#);
            }
            "/v2/keys/register" => return self.register(request, seen),
            "/v2/auth/login" if Self::take_one(&self.failing_logins) => {
                return reply(503, r#"{"error":"store_unavailable"}"#);
            }
            "/v2/auth/login" if self.closed.load(Ordering::SeqCst) => return closed,
            "/v2/auth/login" => return self.login(request, seen),
            _ => {}
        }
        if let Some(session) = &seen.session {
            if let Some(refusal) = self.refuse_session(request, path, session, header) {
                return refusal;
            }
        } else if seen.v1_signature && self.closed.load(Ordering::SeqCst) {
            return closed;
        } else if seen.v1_signature && self.state.lock().unwrap().key_set.is_some() {
            return reply(401, r#"{"error":"update_required"}"#);
        }
        if request.method == Method::Delete && path.starts_with("/v1/devices/") {
            return self.revoke(request, path, seen);
        }
        assert_eq!(path, "/v1/subscription", "the fake serves no {path}");
        reply(200, r#"{"expires_at":4000000000}"#)
    }

    fn register(&self, request: &HttpRequest, seen: &mut Seen) -> HttpResponse {
        let body: KeyStatementRequest = serde_json::from_slice(&request.body).unwrap();
        let address = AccountAddress::decode(&body.subject).unwrap();
        let signed = hex::decode(&body.statement_hex).unwrap();
        seen.composite_signatures = composites(
            &SignedSuccession::decode(&signed)
                .unwrap()
                .signatures()
                .to_json_entries(),
        );
        let mut state = self.state.lock().unwrap();
        match verify_registration(KeyHolder::Account, &address, &signed) {
            Ok(set) => match &state.key_set {
                Some(held) if held.keys() != set.keys() => reply(409, r#"{"error":"conflict"}"#),
                Some(_) => reply(200, r#"{"generation":1}"#),
                None => {
                    state.key_set = Some(set);
                    reply(200, r#"{"generation":1}"#)
                }
            },
            Err(error) => reply(422, &format!(r#"{{"error":"{error}"}}"#)),
        }
    }

    fn login(&self, request: &HttpRequest, seen: &mut Seen) -> HttpResponse {
        let login: LoginRequest = serde_json::from_slice(&request.body).unwrap();
        seen.composite_signatures = composites(&login.signatures);
        let mut state = self.state.lock().unwrap();
        state.logins.push(login.clone());
        let Some(set) = state.key_set.clone() else {
            return reply(401, r#"{"error":"not_registered"}"#);
        };
        if login.verify(AUDIENCE_API, &set).is_err()
            || now().abs_diff(login.timestamp) > auth_v2::SIGNATURE_WINDOW_SECS
        {
            return reply(401, r#"{"error":"bad_signature"}"#);
        }
        state.grants += 1;
        let id = [u8::try_from(state.grants).unwrap(); 16];
        let expires = now() + self.session_ttl.load(Ordering::SeqCst);
        let grant = auth_v2::grant_session(SECRET, AUDIENCE_API, &id, expires);
        state.sessions.insert(grant.session_id_hex.clone(), expires);
        reply(200, &serde_json::to_string(&grant).unwrap())
    }

    fn refuse_session(
        &self,
        request: &HttpRequest,
        path: &str,
        session: &str,
        header: &dyn Fn(&str) -> Option<String>,
    ) -> Option<HttpResponse> {
        let expired = reply(401, r#"{"error":"session_expired"}"#);
        if self.expire_every_session.load(Ordering::SeqCst) {
            return Some(expired);
        }
        let alive = self
            .state
            .lock()
            .unwrap()
            .sessions
            .get(session)
            .is_some_and(|&expires| now() < expires);
        if !alive {
            return Some(expired);
        }
        let id = auth_v2::parse_session_id(session).unwrap();
        let tag = auth_v2::verify_request_tag(
            SECRET,
            AUDIENCE_API,
            &id,
            request.method.as_str(),
            path,
            header(HEADER_TIMESTAMP).unwrap().parse().unwrap(),
            &header(HEADER_NONCE).unwrap(),
            &request.body,
            &header(HEADER_TAG).unwrap(),
        );
        tag.is_err().then(|| reply(401, r#"{"error":"bad_tag"}"#))
    }

    fn revoke(&self, request: &HttpRequest, path: &str, seen: &mut Seen) -> HttpResponse {
        let device =
            DeviceId::try_from(path.trim_start_matches("/v1/devices/").to_owned()).unwrap();
        let mut state = self.state.lock().unwrap();
        // As the API reads the body: the `/v2` statement when it parses as
        // one, the wallet key's `/v1` statement otherwise.
        let verified = match serde_json::from_slice::<DeviceRevocationV2>(&request.body) {
            Ok(statement) => {
                seen.composite_signatures = composites(&statement.signatures);
                let set = state.key_set.as_ref().expect("a registered key set");
                (
                    None,
                    Some(device_revocation::verify_v2(&statement, set, &device).is_ok()),
                )
            }
            Err(_) => {
                let statement: DeviceRevocation = serde_json::from_slice(&request.body).unwrap();
                let wallet = WarrenIdentity::from_seed(&WALLET_SEED).verifying_key();
                (
                    Some(device_revocation::verify(&statement, &wallet, &device).is_ok()),
                    None,
                )
            }
        };
        state.revocations.push(verified);
        reply(204, "")
    }
}

/// The fake API, shared between the clients of one test.
struct Api(Arc<FakeApi>);

impl HttpTransport for Api {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        // Two calls made together are in flight together, as on a network.
        tokio::task::yield_now().await;
        Ok(self.0.handle(&request))
    }
}

fn reply(status: u16, body: &str) -> HttpResponse {
    HttpResponse::new(status, body.as_bytes().to_vec())
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn composites(entries: &[JsonSetEntry]) -> usize {
    entries
        .iter()
        .filter(|entry| entry.alg.as_deref() == Some(SigAlg::WALLET.text_id()))
        .count()
}

/// A client of this build: the identity read from the wallet's phrase,
/// under authentication `/v2`.
fn client(api: &Arc<FakeApi>) -> WarrenApiClient<Api> {
    WarrenApiClient::new(
        BASE,
        WarrenIdentity::from_seed(&WALLET_SEED),
        Api(Arc::clone(api)),
    )
    .with_auth_v2()
}

/// A client of an older build of the same wallet: `/v1` only.
fn older_client(api: &Arc<FakeApi>) -> WarrenApiClient<Api> {
    let signing = WarrenIdentity::from_seed(&WALLET_SEED).signing_key();
    WarrenApiClient::new(
        BASE,
        WarrenIdentity::from_signing_key(signing),
        Api(Arc::clone(api)),
    )
}

fn paths(seen: &[Seen]) -> Vec<&str> {
    seen.iter().map(|s| s.path.as_str()).collect()
}

fn device(byte: u8) -> DeviceId {
    DeviceId::from_bytes([byte; warren_api::DEVICE_ID_LEN])
}

#[tokio::test]
async fn a_first_signed_call_registers_the_key_set_then_logs_in_and_runs_under_the_session() {
    let api = FakeApi::new(true);
    let client = client(&api);

    for _ in 0..3 {
        client
            .subscription()
            .await
            .expect("served under the session");
    }

    let seen = api.seen();
    assert_eq!(
        paths(&seen),
        [
            "/v2/auth/login",
            "/v2/keys/register",
            "/v2/auth/login",
            "/v1/subscription",
            "/v1/subscription",
            "/v1/subscription",
        ]
    );
    assert!(api.state.lock().unwrap().key_set.is_some());
    assert_eq!(api.grants(), 1, "one session serves every call");
    for call in &seen[3..] {
        assert!(call.session.is_some(), "{call:?}");
        assert!(!call.v1_signature, "{call:?}");
    }
}

#[tokio::test]
async fn the_composite_signs_only_the_login_and_the_registration() {
    let api = FakeApi::new(true);
    let client = client(&api);

    client.subscription().await.expect("served");
    client.subscription().await.expect("served");

    for call in api.seen() {
        let expected = usize::from(call.path.starts_with("/v2/"));
        assert_eq!(call.composite_signatures, expected, "{call:?}");
        assert!(!call.v1_signature, "{call:?}");
    }
}

#[tokio::test]
async fn an_api_without_v2_keeps_the_client_on_v1_naming_its_version() {
    let api = FakeApi::new(false);
    let client = client(&api);

    client.subscription().await.expect("served under /v1");
    client.subscription().await.expect("served under /v1");

    let seen = api.seen();
    assert_eq!(
        paths(&seen),
        ["/v2/auth/login", "/v1/subscription", "/v1/subscription"],
        "a 404 is asked once per process, and nothing is registered"
    );
    for call in &seen[1..] {
        assert!(call.v1_signature && call.session.is_none(), "{call:?}");
        assert_eq!(call.client_header.as_deref(), Some(DEFAULT_CLIENT_LABEL));
    }
    assert_ne!(auth_v2::client_label(DEFAULT_CLIENT_LABEL), "other");
}

#[tokio::test]
async fn an_older_build_of_a_registered_account_is_told_to_update() {
    let api = FakeApi::new(true);
    client(&api).subscription().await.expect("registers");

    let err = older_client(&api)
        .subscription()
        .await
        .expect_err("refused under /v1");

    assert!(matches!(err, ClientError::UpdateRequired), "{err:?}");
}

#[tokio::test]
async fn a_session_about_to_end_is_renewed_before_the_call() {
    let api = FakeApi::new(true);
    api.session_ttl
        .store(SESSION_RENEW_MARGIN_SECS - 20, Ordering::SeqCst);
    let client = client(&api);

    client.subscription().await.expect("served");
    client.subscription().await.expect("served");

    let seen = api.seen();
    assert_eq!(api.grants(), 2);
    assert_eq!(
        paths(&seen)[4..],
        ["/v2/auth/login", "/v1/subscription"],
        "the second call logs in before it is sent"
    );
    assert_ne!(seen[3].session, None);
    assert_ne!(seen[3].session, seen[5].session);
}

#[tokio::test]
async fn a_session_the_api_forgot_is_replaced_and_the_call_sent_again() {
    let api = FakeApi::new(true);
    let client = client(&api);
    client.subscription().await.expect("served");
    api.forget_sessions();

    client
        .subscription()
        .await
        .expect("served under a new session");

    assert_eq!(api.grants(), 2);
    assert_eq!(
        paths(&api.seen())[4..],
        ["/v1/subscription", "/v2/auth/login", "/v1/subscription"]
    );
}

/// A cold start registers the device and mints at once: the second refusal
/// must not throw away the session the first one's login just opened.
#[tokio::test]
async fn two_calls_refused_together_for_a_forgotten_session_log_in_once() {
    let api = FakeApi::new(true);
    api.session_ttl
        .store(SESSION_TTL_SECS - 60, Ordering::SeqCst);
    let client = client(&api);
    client.subscription().await.expect("served");
    api.forget_sessions();
    // The next session ends at another second than the forgotten one, as any
    // does that was not opened within the same second.
    api.session_ttl.store(SESSION_TTL_SECS, Ordering::SeqCst);

    let (one, other) = tokio::join!(client.subscription(), client.subscription());

    one.expect("served under the new session");
    other.expect("served under the new session");
    assert_eq!(api.grants(), 2);
}

#[tokio::test]
async fn a_session_refused_again_after_a_new_login_ends_the_call() {
    let api = FakeApi::new(true);
    let client = client(&api);
    client.subscription().await.expect("served");
    api.expire_every_session.store(true, Ordering::SeqCst);

    let err = client.subscription().await.expect_err("refused twice");

    assert!(
        matches!(err, ClientError::ServerStatus { status: 401, .. }),
        "{err:?}"
    );
    assert_eq!(api.grants(), 2, "one new login, not a loop");
}

#[tokio::test]
async fn a_login_names_the_app_and_binds_the_session_to_the_device() {
    let api = FakeApi::new(true);
    let client = client(&api)
        .with_client_label("warren-app/1.2.3")
        .with_login_device(device(7));

    client.subscription().await.expect("served");

    let state = api.state.lock().unwrap();
    let login = state.logins.last().expect("a login");
    assert_eq!(login.client, "warren-app/1.2.3");
    assert_eq!(login.device_id, Some(device(7)));
}

#[tokio::test]
async fn a_revocation_carries_the_statement_the_account_key_set_signed() {
    let api = FakeApi::new(true);
    let client = client(&api);

    client.revoke_device(device(9)).await.expect("revoked");

    assert_eq!(
        api.state.lock().unwrap().revocations,
        [(None, Some(true))],
        "the key set's statement, and no wallet key statement beside it"
    );
}

#[tokio::test]
async fn a_revocation_on_an_api_without_v2_carries_the_wallet_statement() {
    let api = FakeApi::new(false);
    let client = client(&api);

    client.revoke_device(device(9)).await.expect("revoked");

    assert_eq!(api.state.lock().unwrap().revocations, [(Some(true), None)]);
}

#[tokio::test]
async fn a_client_on_v1_logs_in_once_the_api_refuses_v1_for_a_registered_account() {
    let api = FakeApi::new(false);
    let early = client(&api);
    early.subscription().await.expect("served under /v1");
    api.v2.store(true, Ordering::SeqCst);
    client(&api).subscription().await.expect("registers");

    early
        .subscription()
        .await
        .expect("served under a session once the client logs in");

    let seen = api.seen();
    let last = seen.last().expect("a call");
    assert_eq!(last.path, "/v1/subscription");
    assert!(last.session.is_some(), "{last:?}");
    assert_eq!(api.grants(), 2, "one session per client");
}

#[tokio::test]
async fn a_client_that_has_not_logged_in_believes_no_wallet_key_revocation() {
    let api = FakeApi::new(true);
    let identity = WarrenIdentity::from_seed(&WALLET_SEED);
    let v1 = device_revocation::sign(&identity.signing_key(), &device(3), 86_400);

    assert_eq!(
        client(&api).verify_device_revocation(Some(&v1), None, device(3)),
        Err(DeviceRevocationError::Unsigned),
        "before the first login says whether the account left /v1"
    );
    let v1_only = FakeApi::new(false);
    let on_v1 = client(&v1_only);
    on_v1.subscription().await.expect("served under /v1");
    assert_eq!(
        on_v1.verify_device_revocation(Some(&v1), None, device(3)),
        Ok(()),
        "an API without /v2 leaves the wallet key's statement deciding"
    );
}

#[tokio::test]
async fn a_registered_account_believes_only_the_revocation_its_key_set_signed() {
    let api = FakeApi::new(true);
    let client = client(&api);
    client.subscription().await.expect("registers");
    let identity = WarrenIdentity::from_seed(&WALLET_SEED);
    let keys = identity.account_keys().expect("account keys");
    let address = AccountAddress::Legacy(identity.public_key());
    let v1 = device_revocation::sign(&identity.signing_key(), &device(3), 86_400);
    let v2 = device_revocation::sign_v2(
        keys.holder_keys().login(),
        &address,
        &device(3),
        86_400,
        &[5; 32],
    )
    .expect("signed");

    assert_eq!(
        client.verify_device_revocation(Some(&v1), Some(&v2), device(3)),
        Ok(())
    );
    assert_eq!(
        client.verify_device_revocation(Some(&v1), Some(&v2), device(4)),
        Err(DeviceRevocationError::BadSignature)
    );
    assert_eq!(
        client.verify_device_revocation(Some(&v1), None, device(3)),
        Err(DeviceRevocationError::Unsigned),
        "the address key authenticates nothing once the key set is registered"
    );
}

#[tokio::test]
async fn a_closed_account_is_terminal_and_never_logs_in_again() {
    let api = FakeApi::new(true);
    let client = client(&api);
    client.subscription().await.expect("served");
    api.close();

    let err = client.subscription().await.expect_err("the account moved");
    assert!(matches!(err, ClientError::AccountClosed), "{err:?}");
    let asked = api.seen().len();
    let again = client.subscription().await.expect_err("still moved");

    assert!(matches!(again, ClientError::AccountClosed), "{again:?}");
    assert_eq!(
        api.seen().len(),
        asked,
        "a closed account sends nothing more"
    );
}

#[tokio::test]
async fn an_older_build_of_a_closed_account_is_told_the_account_closed() {
    let api = FakeApi::new(true);
    client(&api).subscription().await.expect("registers");
    api.close();

    let err = older_client(&api)
        .subscription()
        .await
        .expect_err("refused under /v1");

    assert!(matches!(err, ClientError::AccountClosed), "{err:?}");
}

#[tokio::test]
async fn a_failed_renewal_logs_in_once_more_before_the_call() {
    let api = FakeApi::new(true);
    api.session_ttl
        .store(SESSION_RENEW_MARGIN_SECS - 20, Ordering::SeqCst);
    let client = client(&api);
    client.subscription().await.expect("served");
    api.failing_logins.store(1, Ordering::SeqCst);

    client
        .subscription()
        .await
        .expect("served under the second login");

    let seen = api.seen();
    assert_eq!(api.grants(), 2);
    assert_eq!(
        paths(&seen)[4..],
        ["/v2/auth/login", "/v2/auth/login", "/v1/subscription"]
    );
    assert_ne!(seen[6].session, seen[3].session);
}

#[tokio::test]
async fn a_renewal_failing_twice_keeps_the_session_that_still_runs() {
    let api = FakeApi::new(true);
    api.session_ttl
        .store(SESSION_RENEW_MARGIN_SECS - 20, Ordering::SeqCst);
    let client = client(&api);
    client.subscription().await.expect("served");
    api.failing_logins.store(2, Ordering::SeqCst);

    client
        .subscription()
        .await
        .expect("served under the session that has not ended");

    let seen = api.seen();
    assert_eq!(api.grants(), 1);
    assert_eq!(
        paths(&seen)[4..],
        ["/v2/auth/login", "/v2/auth/login", "/v1/subscription"]
    );
    assert_eq!(seen[6].session, seen[3].session);
}

#[tokio::test]
async fn a_login_failing_twice_with_no_running_session_fails_the_call() {
    let api = FakeApi::new(true);
    client(&api).subscription().await.expect("registers");
    api.failing_logins.store(2, Ordering::SeqCst);
    let before = api.seen().len();

    let err = client(&api)
        .subscription()
        .await
        .expect_err("no session to run under");

    assert!(
        matches!(err, ClientError::ServerStatus { status: 503, .. }),
        "{err:?}"
    );
    assert_eq!(
        paths(&api.seen())[before..],
        ["/v2/auth/login", "/v2/auth/login"],
        "one login more, not a loop"
    );
}

#[tokio::test(start_paused = true)]
async fn a_registration_the_api_failed_is_retried_after_a_backoff_on_v1_meanwhile() {
    let api = FakeApi::new(true);
    api.failing_registrations.store(1, Ordering::SeqCst);
    let client = client(&api);

    client.subscription().await.expect("served under /v1");
    client
        .subscription()
        .await
        .expect("still /v1, no new attempt");
    tokio::time::advance(std::time::Duration::from_secs(
        warren_api::REGISTRATION_RETRY_FIRST_SECS,
    ))
    .await;
    client.subscription().await.expect("served under a session");

    let seen = api.seen();
    assert_eq!(
        paths(&seen),
        [
            "/v2/auth/login",
            "/v2/keys/register",
            "/v1/subscription",
            "/v1/subscription",
            "/v2/auth/login",
            "/v2/keys/register",
            "/v2/auth/login",
            "/v1/subscription",
        ]
    );
    assert!(seen[2].v1_signature && seen[3].v1_signature);
    assert!(seen[7].session.is_some());
}

#[tokio::test(start_paused = true)]
async fn a_registration_failing_again_waits_twice_as_long() {
    let api = FakeApi::new(true);
    api.failing_registrations.store(2, Ordering::SeqCst);
    let client = client(&api);
    let first = std::time::Duration::from_secs(warren_api::REGISTRATION_RETRY_FIRST_SECS);

    client.subscription().await.expect("served under /v1");
    tokio::time::advance(first).await;
    client
        .subscription()
        .await
        .expect("second attempt fails, /v1");
    tokio::time::advance(first).await;
    client.subscription().await.expect("backing off, /v1");
    tokio::time::advance(first).await;
    client
        .subscription()
        .await
        .expect("third attempt registers");

    let registrations = paths(&api.seen())
        .into_iter()
        .filter(|path| *path == "/v2/keys/register")
        .count();
    assert_eq!(registrations, 3);
    assert!(api.seen().last().unwrap().session.is_some());
}
