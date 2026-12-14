//! A client following composite anchors reads the relay list from
//! `/v3/exits` under its server anchor, and `/v2/exits` only when the API
//! answers `404` there: a forged `/v3` list, or another status, is an error
//! and never a read of the legacy route. The anchor's reached generation is
//! kept in the anchor store, which a file keeps across restarts.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey as LegacyKey;
use warren_contract::product::{AnchorSuccessionChain, Environment};
use warren_contract::v3_read::FollowedAnchor;
use warren_discovery_core::suite_types::{
    AnchorKey, HolderSeed, KeyClass, KeyPurpose, PolicyRow, SigAlg, SigPolicy, SigningKey,
    TrustAnchor,
};
use warren_discovery_core::{
    DirectoryTrustV3, EnvelopeTrust, RelayListV3, schema, sign_document, sign_relay_list_v2,
    sign_relay_list_v3,
};
use warren_sdk::api::{
    AnchorStore, ClientError, FollowedAnchors, HttpRequest, HttpResponse, HttpTransport,
    InMemoryAnchorStore, TransportError, V3Seen,
};
use warren_sdk::identity::WarrenIdentity;
use warren_sdk::{
    FileAnchorStore, GenerationStore, InMemoryGenerationStore, SdkError, ServerKeyStore,
    WarrenClient,
};

const BASE: &str = "https://api.example.test";

/// Answers each path from a table, `404` for any other, and records every
/// path asked.
#[derive(Clone, Default)]
struct Routes {
    answers: Arc<Mutex<HashMap<String, (u16, String)>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Routes {
    fn serve(&self, path: &str, status: u16, body: impl Into<String>) -> &Self {
        self.answers
            .lock()
            .unwrap()
            .insert(path.to_owned(), (status, body.into()));
        self
    }

    fn asked(&self, path: &str) -> bool {
        self.asked.lock().unwrap().iter().any(|p| p == path)
    }
}

impl HttpTransport for Routes {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let path = request
            .url
            .strip_prefix(BASE)
            .unwrap_or(&request.url)
            .to_owned();
        self.asked.lock().unwrap().push(path.clone());
        let (status, body) = self
            .answers
            .lock()
            .unwrap()
            .get(&path)
            .cloned()
            .unwrap_or((404, "not found".to_owned()));
        Ok(HttpResponse::new(status, body.into_bytes()))
    }
}

/// A trust-on-first-use store that records what it was handed.
#[derive(Default)]
struct KeyStore(Mutex<Option<String>>);

impl ServerKeyStore for KeyStore {
    fn load_pin(&self) -> Option<String> {
        self.0.lock().unwrap().clone()
    }

    fn store_pin(&self, server_pubkey_hex: &str) {
        *self.0.lock().unwrap() = Some(server_pubkey_hex.to_owned());
    }
}

fn composite(seed: u8) -> SigningKey {
    SigningKey::derive(
        &HolderSeed::from_bytes([seed; 32]),
        KeyClass::new("server").unwrap(),
        SigAlg::ANCHOR,
        KeyPurpose::Objects,
    )
    .unwrap()
}

/// The statement that moves `subject` to `generation`, held by the key of
/// seed `next` and signed by the key of seed `signer`, as a store keeps it.
fn statement(subject: &str, signer: u8, next: u8, generation: u64) -> String {
    use warrenguard_suite::signature::{SignedSuccession, SuccessionStatement};

    let statement = SuccessionStatement {
        subject: subject.as_bytes().to_vec(),
        generation,
        keys: vec![AnchorKey {
            key: composite(next).public_key().clone(),
            purpose: KeyPurpose::Objects,
        }],
    };
    hex::encode(
        SignedSuccession::sign(&statement, &[(&composite(signer), [7; 32])])
            .unwrap()
            .encode(),
    )
}

/// The chain of `subject` kept as `statements`.
fn chain_of(subject: &str, statements: &[&String]) -> AnchorSuccessionChain {
    AnchorSuccessionChain {
        subject: subject.to_owned(),
        statements_hex: statements.iter().map(|s| (*s).clone()).collect(),
    }
}

fn row() -> PolicyRow {
    PolicyRow::new(
        SigPolicy::Hybrid,
        vec![SigAlg::ANCHOR],
        vec![SigAlg::ANCHOR],
        Vec::new(),
    )
    .unwrap()
}

fn anchors(server: &SigningKey) -> FollowedAnchors {
    anchors_in(server, Arc::new(InMemoryAnchorStore::default()))
}

/// The anchor of `warren/test/server` shipped at generation 1 under
/// `server`, restored from `store` and kept there.
fn anchors_in(server: &SigningKey, store: Arc<dyn AnchorStore>) -> FollowedAnchors {
    FollowedAnchors::new(
        FollowedAnchor::new(
            TrustAnchor::new(
                b"warren/test/server".to_vec(),
                1,
                vec![AnchorKey {
                    key: server.public_key().clone(),
                    purpose: KeyPurpose::Objects,
                }],
            ),
            row(),
            row(),
        ),
        None,
        store,
    )
}

fn window() -> (u64, u64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    (now - 60, now + 3600)
}

/// The `/v3` list, generation 7, signed by `signer`.
fn v3(signer: &SigningKey) -> String {
    let (signed_at, expires_at) = window();
    let list = RelayListV3 {
        nodes: Vec::new(),
        generation: 7,
        signed_at,
        expires_at,
        evicted: Vec::new(),
        seal_rotations: Vec::new(),
    };
    serde_json::to_string(&sign_relay_list_v3(&list, &[signer]).unwrap()).unwrap()
}

/// The `/v2` list, generation 3, signed by the legacy server key.
fn v2(legacy: &LegacyKey) -> String {
    let (signed_at, expires_at) = window();
    serde_json::to_string(&sign_relay_list_v2(
        Vec::new(),
        legacy,
        3,
        signed_at,
        expires_at,
    ))
    .unwrap()
}

struct Client {
    client: WarrenClient<Routes>,
    floor: Arc<InMemoryGenerationStore>,
    tofu: Arc<KeyStore>,
}

/// A client trusting the legacy key on first use (so a `/v2` read is seen
/// in its store) and following `server` when given.
fn client(routes: &Routes, server: Option<&SigningKey>) -> Client {
    client_following(routes, server.map(anchors))
}

/// [`client`], following `anchors` when given.
fn client_following(routes: &Routes, anchors: Option<FollowedAnchors>) -> Client {
    let (identity, _mnemonic) = WarrenIdentity::generate();
    let floor = Arc::new(InMemoryGenerationStore::default());
    let tofu = Arc::new(KeyStore::default());
    let builder = WarrenClient::builder()
        .identity(identity)
        .api_base(BASE)
        .server_key_store(tofu.clone())
        .generation_store(floor.clone());
    let builder = match anchors {
        Some(anchors) => builder.followed_anchors(anchors),
        None => builder,
    };
    Client {
        client: builder.build_with_transport(routes.clone()).expect("build"),
        floor,
        tofu,
    }
}

#[tokio::test]
async fn the_relay_list_is_read_from_v3_under_the_server_anchor() {
    let (server, legacy) = (composite(1), LegacyKey::from_bytes(&[3; 32]));
    let routes = Routes::default();
    routes
        .serve("/v3/exits", 200, v3(&server))
        .serve("/v2/exits", 200, v2(&legacy));
    let c = client(&routes, Some(&server));

    assert!(!c.client.requires_route_kem_envelope());

    c.client.fetch_exits().await.expect("the /v3 list");

    assert_eq!(c.floor.load_floor(), 7, "the floor is the /v3 list's");
    assert!(!routes.asked("/v2/exits"));
    assert_eq!(
        c.tofu.load_pin(),
        None,
        "a /v3 list names no Ed25519 key to trust on first use"
    );
    assert!(
        c.client.requires_route_kem_envelope(),
        "a stack that signs its relay list under the anchor envelopes its route KEM key too"
    );
}

#[tokio::test]
async fn a_forged_v3_relay_list_is_an_error_and_v2_is_never_read() {
    let (server, stranger, legacy) = (composite(1), composite(9), LegacyKey::from_bytes(&[3; 32]));
    let (signed_at, expires_at) = window();
    let wrong_schema = serde_json::to_string(
        &sign_document(
            schema::NOTICES_V3,
            &RelayListV3 {
                nodes: Vec::new(),
                generation: 7,
                signed_at,
                expires_at,
                evicted: Vec::new(),
                seal_rotations: Vec::new(),
            },
            &[&server],
        )
        .unwrap(),
    )
    .unwrap();
    for (forgery, body) in [
        ("foreign signer", v3(&stranger)),
        (
            "changed body",
            v3(&server).replace("\\\"generation\\\":7", "\\\"generation\\\":8"),
        ),
        ("wrong schema", wrong_schema),
    ] {
        let routes = Routes::default();
        routes
            .serve("/v3/exits", 200, body)
            .serve("/v2/exits", 200, v2(&legacy));
        let c = client(&routes, Some(&server));

        let refused = c.client.fetch_exits().await;

        assert!(
            matches!(
                refused,
                Err(SdkError::Api(ClientError::DocumentRefused { .. }))
            ),
            "{forgery}: {:?}",
            refused.err()
        );
        assert!(!routes.asked("/v2/exits"), "{forgery}");
        assert_eq!(c.floor.load_floor(), 0, "{forgery}");
    }
}

#[tokio::test]
async fn a_500_on_v3_is_an_error_and_v2_is_never_read() {
    let (server, legacy) = (composite(1), LegacyKey::from_bytes(&[3; 32]));
    let routes = Routes::default();
    routes
        .serve("/v3/exits", 500, "")
        .serve("/v2/exits", 200, v2(&legacy));
    let c = client(&routes, Some(&server));

    let refused = c.client.fetch_exits().await;

    assert!(
        matches!(
            refused,
            Err(SdkError::Api(ClientError::ServerStatus { status: 500, .. }))
        ),
        "{:?}",
        refused.err()
    );
    assert!(!routes.asked("/v2/exits"));
}

#[tokio::test]
async fn a_404_on_v3_reads_v2_as_before() {
    let (server, legacy) = (composite(1), LegacyKey::from_bytes(&[3; 32]));
    let routes = Routes::default();
    routes.serve("/v2/exits", 200, v2(&legacy));
    let c = client(&routes, Some(&server));

    c.client.fetch_exits().await.expect("the /v2 list");

    assert!(routes.asked("/v3/exits"));
    assert_eq!(c.floor.load_floor(), 3);
    assert_eq!(
        c.tofu.load_pin(),
        Some(hex::encode(legacy.verifying_key().as_bytes()))
    );
    assert!(!c.client.requires_route_kem_envelope());
}

#[tokio::test]
async fn a_404_after_a_verified_v3_relay_list_is_refused_and_v2_is_never_read() {
    let (server, legacy) = (composite(1), LegacyKey::from_bytes(&[3; 32]));
    let routes = Routes::default();
    routes
        .serve("/v3/exits", 200, v3(&server))
        .serve("/v2/exits", 200, v2(&legacy));
    let c = client(&routes, Some(&server));
    c.client.fetch_exits().await.expect("the /v3 list");

    routes.serve("/v3/exits", 404, "not found");
    let refused = c.client.fetch_exits().await;

    assert!(
        matches!(
            refused,
            Err(SdkError::Api(ClientError::DocumentWithdrawn { .. }))
        ),
        "{:?}",
        refused.err()
    );
    assert!(!routes.asked("/v2/exits"));
    assert_eq!(c.floor.load_floor(), 7);
}

#[tokio::test]
async fn a_stale_v3_relay_list_marks_nothing() {
    let (server, legacy) = (composite(1), LegacyKey::from_bytes(&[3; 32]));
    let (signed_at, _) = window();
    let stale = RelayListV3 {
        nodes: Vec::new(),
        generation: 7,
        signed_at: signed_at - 7200,
        expires_at: signed_at - 3600,
        evicted: Vec::new(),
        seal_rotations: Vec::new(),
    };
    let routes = Routes::default();
    routes
        .serve(
            "/v3/exits",
            200,
            serde_json::to_string(&sign_relay_list_v3(&stale, &[&server]).unwrap()).unwrap(),
        )
        .serve("/v2/exits", 200, v2(&legacy));
    let c = client(&routes, Some(&server));
    let refused = c.client.fetch_exits().await;
    assert!(
        matches!(refused, Err(SdkError::StaleRelayList)),
        "{:?}",
        refused.err()
    );
    assert!(!routes.asked("/v2/exits"));

    routes.serve("/v3/exits", 404, "not found");
    c.client.fetch_exits().await.expect("the /v2 list");

    assert!(routes.asked("/v2/exits"));
    assert_eq!(c.floor.load_floor(), 3);
}

#[tokio::test]
async fn a_client_without_composite_anchors_never_asks_v3() {
    let legacy = LegacyKey::from_bytes(&[3; 32]);
    let routes = Routes::default();
    routes
        .serve("/v3/exits", 200, v3(&composite(1)))
        .serve("/v2/exits", 200, v2(&legacy));
    let c = client(&routes, None);

    c.client.fetch_exits().await.expect("the /v2 list");

    assert!(!routes.asked("/v3/exits"));
    assert!(c.client.api().followed_anchors().is_none());
}

/// Records the subjects asked for, and keeps nothing.
#[derive(Default)]
struct Recording(Mutex<Vec<String>>);

impl AnchorStore for Recording {
    fn load(&self, subject: &str) -> Option<AnchorSuccessionChain> {
        self.0.lock().unwrap().push(subject.to_owned());
        None
    }

    fn store(&self, _reached: &AnchorSuccessionChain) {}

    fn load_seen(&self, _scope: &str) -> V3Seen {
        V3Seen::new()
    }

    fn store_seen(&self, _scope: &str, _seen: &V3Seen) {}
}

/// The marks of `routes`.
fn marks(routes: &[&str]) -> V3Seen {
    let mut seen = V3Seen::new();
    seen.restore(routes);
    seen
}

/// The marks file of a store healed to every route marked.
const ALL_ROUTES_MARKED: &[u8] = b"{\"all_routes_marked\":true}";

/// Collects what the SDK logs.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Runs `run` on this thread, and returns what it logged at `WARN` and
/// above, one line per event.
fn warnings_of<T>(run: impl FnOnce() -> T) -> (T, Vec<String>) {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing_subscriber::filter::LevelFilter::WARN)
        .with_writer(move || writer.clone())
        .finish();
    let out = tracing::subscriber::with_default(subscriber, run);
    let text = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    (out, text.lines().map(str::to_owned).collect())
}

/// The one warning of a heal names no path, and none of the bytes read.
fn assert_one_redacted_warning(warnings: &[String], dir: &std::path::Path, read: &str) {
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    let warning = &warnings[0];
    assert!(warning.contains("WARN"), "{warning}");
    for leak in [
        dir.to_string_lossy().as_ref(),
        "anchors",
        "v3-seen",
        "warren/",
    ] {
        assert!(!warning.contains(leak), "{leak} in {warning}");
    }
    if !read.is_empty() {
        assert!(!warning.contains(read), "{warning}");
    }
}

/// Which file sits at `path`: every whole write renames a new one there.
#[cfg(unix)]
fn written_file(path: &std::path::Path) -> u64 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).unwrap().ino()
}

/// Which file sits at `path`, as far as this platform tells: its bytes.
#[cfg(not(unix))]
fn written_file(path: &std::path::Path) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

/// A route of every kind a store that healed answers for: a route this
/// build reads, one of a later build, and a succession route, never marked.
fn assert_every_route_marked(seen: &V3Seen) {
    assert!(seen.is_all(), "{seen:?}");
    assert!(seen.is_seen("/v3/exits"));
    assert!(seen.is_seen("/v3/a-route-of-a-later-build"));
    assert!(!seen.is_seen("/v3/anchors/server/succession"));
}

#[test]
fn the_shipped_anchors_of_the_channel_are_followed_from_the_anchor_store() {
    let anchors =
        warren_sdk::product::TrustAnchors::resolve(warren_sdk::product::Channel::Beta, None, None)
            .expect("beta is provisioned");
    let store = Arc::new(Recording::default());
    let (identity, _mnemonic) = WarrenIdentity::generate();

    let client = WarrenClient::builder()
        .identity(identity)
        .api_base(BASE)
        .trust_anchors(&anchors)
        .anchor_store(store.clone())
        .build_with_transport(Routes::default())
        .expect("build");

    let followed = client.api().followed_anchors().expect("beta's anchors");
    assert!(followed.follows());
    assert!(followed.directory_trust().is_some());
    assert_eq!(
        *store.0.lock().unwrap(),
        vec![
            Environment::Beta
                .anchor_table(warren_contract::product::Anchor::ServerKey)
                .unwrap()
                .subject(),
            Environment::Beta
                .anchor_table(warren_contract::product::Anchor::MultihopRoot)
                .unwrap()
                .subject(),
        ]
    );
}

#[test]
fn a_file_anchor_store_keeps_each_anchor_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let (server, root) = ("warren/beta/server", "warren/beta/multihop_root");
    let [s2, s3, s4] = [2, 3, 4].map(|g| statement(server, g - 1, g, u64::from(g)));
    let r2 = statement(root, 1, 2, 2);
    {
        let store = FileAnchorStore::new(&path).expect("opens");
        store.store(&chain_of(server, &[&s2, &s3]));
        store.store(&chain_of(root, &[&r2]));
        store.store(&chain_of(server, &[&s2, &s3, &s4]));
        // A chain behind the kept one never replaces it.
        store.store(&chain_of(server, &[&s2, &s3]));
    }

    let restarted = FileAnchorStore::new(&path).expect("reopens");

    assert_eq!(
        restarted.load(server),
        Some(chain_of(server, &[&s2, &s3, &s4]))
    );
    assert_eq!(restarted.load(root), Some(chain_of(root, &[&r2])));
    assert_eq!(restarted.load("warren/prod/server"), None);
}

#[test]
fn two_stores_sharing_an_anchor_file_never_move_it_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let server = "warren/beta/server";
    let [s2, s3] = [2, 3].map(|g| statement(server, g - 1, g, u64::from(g)));
    // Two processes on one state directory, both opened before either wrote.
    let first = FileAnchorStore::new(&path).expect("opens");
    let second = FileAnchorStore::new(&path).expect("opens");

    first.store(&chain_of(server, &[&s2, &s3]));
    second.store(&chain_of(server, &[&s2]));

    assert_eq!(
        FileAnchorStore::new(&path).expect("reopens").load(server),
        Some(chain_of(server, &[&s2, &s3]))
    );
}

#[test]
fn a_file_anchor_store_moves_forward_on_the_chain_of_a_build_that_ships_a_later_generation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let server = "warren/beta/server";
    let [s2, s3, s4] = [2, 3, 4].map(|g| statement(server, g - 1, g, u64::from(g)));
    // Kept by a build that ships generation 1.
    FileAnchorStore::new(&path)
        .expect("opens")
        .store(&chain_of(server, &[&s2, &s3]));

    // A build that ships generation 2 keeps what lies above it, and reached
    // generation 4.
    let upgraded = FileAnchorStore::new(&path).expect("opens");
    upgraded.store(&chain_of(server, &[&s3, &s4]));

    assert_eq!(
        FileAnchorStore::new(&path).expect("reopens").load(server),
        Some(chain_of(server, &[&s2, &s3, &s4])),
        "the older build still finds the statements it replays"
    );
}

#[test]
fn a_file_anchor_store_keeps_the_v3_marks_of_each_environment_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    {
        let store = FileAnchorStore::new(&path).expect("opens");
        store.store_seen("warren/beta/server", &marks(&["/v3/exits"]));
        store.store_seen(
            "warren/beta/server",
            &marks(&["/v3/tokens/keys", "/v3/a-later-route"]),
        );
        store.store_seen("warren/staging/server", &marks(&["/v3/multihop/directory"]));
    }

    let restarted = FileAnchorStore::new(&path).expect("reopens");

    assert_eq!(
        restarted.load_seen("warren/beta/server"),
        marks(&["/v3/a-later-route", "/v3/exits", "/v3/tokens/keys"]),
        "only ever grows, unknown routes kept"
    );
    assert_eq!(
        restarted.load_seen("warren/staging/server"),
        marks(&["/v3/multihop/directory"])
    );
    assert_eq!(restarted.load_seen("warren/prod/server"), V3Seen::new());
    assert_eq!(
        std::fs::read_to_string(dir.path().join("anchors.v3-seen")).unwrap(),
        "{\"warren/beta/server\":[\"/v3/a-later-route\",\"/v3/exits\",\"/v3/tokens/keys\"],\
         \"warren/staging/server\":[\"/v3/multihop/directory\"]}",
        "the sorted route lists of the earlier builds, one per environment"
    );
}

#[test]
fn a_file_anchor_store_never_trades_its_chain_for_a_fork() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let server = "warren/beta/server";
    let [s2, s3, s4] = [2, 3, 4].map(|g| statement(server, g - 1, g, u64::from(g)));
    let [f3, f4, f5] = [3, 4, 5].map(|g| {
        let signer = if g == 3 { 2 } else { g + 6 };
        statement(server, signer, g + 7, u64::from(g))
    });
    // Two processes; the second started before the first kept anything,
    // so its follower started from the shipped generation.
    let first = FileAnchorStore::new(&path).expect("opens");
    let second = FileAnchorStore::new(&path).expect("opens");
    first.store(&chain_of(server, &[&s2, &s3, &s4]));

    // And was served a fork, further than the kept chain.
    second.store(&chain_of(server, &[&s2, &f3, &f4, &f5]));

    assert_eq!(
        FileAnchorStore::new(&path).expect("reopens").load(server),
        Some(chain_of(server, &[&s2, &s3, &s4]))
    );
}

#[test]
fn a_kept_entry_with_damaged_signatures_is_repaired_and_no_copy_read_back_undoes_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let (server, root) = ("warren/beta/server", "warren/beta/multihop_root");
    let [s2, s3] = [2, 3].map(|g| statement(server, g - 1, g, u64::from(g)));
    // The statement of `s3` under signatures no follower verifies.
    let damaged = statement(server, 8, 3, 3);
    assert_ne!(damaged, s3);
    std::fs::write(
        &path,
        serde_json::to_vec(&vec![chain_of(server, &[&s2, &damaged])]).unwrap(),
    )
    .unwrap();
    // A process that read the damaged copy and holds it.
    let holding = FileAnchorStore::new(&path).expect("opens");

    // Another process's follower replayed up to generation 2, then
    // verified the served chain from there.
    FileAnchorStore::new(&path)
        .expect("opens")
        .store(&chain_of(server, &[&s2, &s3]));
    assert_eq!(
        FileAnchorStore::new(&path).expect("reopens").load(server),
        Some(chain_of(server, &[&s2, &s3])),
        "the entry a follower verified replaces the damaged one"
    );

    // The first process writes the file again, its own copies with it.
    holding.store(&chain_of(root, &[&statement(root, 1, 2, 2)]));

    assert_eq!(
        FileAnchorStore::new(&path).expect("reopens").load(server),
        Some(chain_of(server, &[&s2, &s3])),
        "a copy read back never replaces signatures"
    );
}

#[test]
fn a_kept_statement_damaged_into_another_one_is_repaired_by_the_next_follower() {
    use warrenguard_suite::signature::{SignedSuccession, SuccessionStatement};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let subject = "warren/test/server";
    let [s2, s3] = [2, 3].map(|g| statement(subject, g - 1, g, u64::from(g)));
    // The signatures of `s3` over another statement of generation 3: it
    // decodes, and no key verifies it.
    let signatures = SignedSuccession::decode(&hex::decode(&s3).unwrap())
        .unwrap()
        .signatures()
        .encode()
        .unwrap();
    let other = SuccessionStatement {
        subject: subject.as_bytes().to_vec(),
        generation: 3,
        keys: vec![AnchorKey {
            key: composite(9).public_key().clone(),
            purpose: KeyPurpose::Objects,
        }],
    }
    .encode();
    let mut damaged = vec![u8::try_from(other.len() & 0x7f).unwrap() | 0x80];
    damaged.push(u8::try_from(other.len() >> 7).unwrap());
    assert!(other.len() >> 14 == 0, "a two-byte length");
    damaged.extend_from_slice(&other);
    damaged.extend_from_slice(&signatures);
    let damaged = hex::encode(damaged);
    assert!(SignedSuccession::decode(&hex::decode(&damaged).unwrap()).is_ok());
    std::fs::write(
        &path,
        serde_json::to_vec(&vec![chain_of(subject, &[&s2, &damaged])]).unwrap(),
    )
    .unwrap();

    let restarted = anchors_in(
        &composite(1),
        Arc::new(FileAnchorStore::new(&path).expect("opens")),
    );
    assert_eq!(
        restarted.generation(warren_contract::product::Anchor::ServerKey),
        Some(2)
    );
    assert!(
        restarted
            .apply_chain(
                warren_contract::product::Anchor::ServerKey,
                &chain_of(subject, &[&s2, &s3])
            )
            .advanced
    );

    assert_eq!(
        FileAnchorStore::new(&path).expect("reopens").load(subject),
        Some(chain_of(subject, &[&s2, &s3]))
    );
}

#[test]
fn an_anchor_store_whose_directory_is_missing_is_refused() {
    let dir = tempfile::tempdir().unwrap();

    let opened = FileAnchorStore::new(dir.path().join("missing").join("anchors"));

    assert!(
        opened.is_err(),
        "a store that cannot keep a mark is refused"
    );
}

#[cfg(unix)]
#[test]
fn an_anchor_store_in_a_read_only_directory_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir(&state).unwrap();
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o555)).unwrap();
    // A superuser writes through the mode: nothing to prove there.
    let writable = std::fs::write(state.join("probe"), "x").is_ok();

    let opened = FileAnchorStore::new(state.join("anchors"));

    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !writable {
        assert!(opened.is_err());
    }
}

#[test]
fn processes_storing_one_anchor_file_at_once_lose_no_chain() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let writers = 16;
    let subject = |i: usize| format!("warren/env-{i:02}/server");
    let start = Arc::new(std::sync::Barrier::new(writers));
    let threads: Vec<_> = (0..writers)
        .map(|i| {
            let (start, subject) = (start.clone(), subject(i));
            // One store each, opened before any wrote: one process each.
            let store = FileAnchorStore::new(&path).expect("opens");
            std::thread::spawn(move || {
                start.wait();
                store.store(&AnchorSuccessionChain {
                    subject,
                    statements_hex: vec!["aa".to_owned()],
                });
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }

    let restarted = FileAnchorStore::new(&path).expect("reopens");
    let lost: Vec<_> = (0..writers)
        .map(subject)
        .filter(|subject| restarted.load(subject).is_none())
        .collect();

    assert!(lost.is_empty(), "{lost:?}");
}

/// The names in `dir` that hold `.partial`.
fn side_files(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".partial"))
        .collect();
    names.sort();
    names
}

/// Writes `name` in `dir` as a writer that died an hour ago left it.
fn left_an_hour_ago(dir: &std::path::Path, name: &str) {
    let path = dir.join(name);
    std::fs::write(&path, "x").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
        .unwrap();
}

/// Holds the advisory lock on each of `names` in `dir`, as a writer at work.
fn hold_locks(dir: &std::path::Path, names: &[&str]) -> Vec<std::fs::File> {
    names
        .iter()
        .map(|name| {
            let file = std::fs::File::create(dir.join(name)).unwrap();
            file.lock().unwrap();
            file
        })
        .collect()
}

#[test]
fn side_files_a_dead_writer_left_are_removed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    // A crash between the write and the rename, of each of the two files,
    // and the side file of another store in the same directory.
    left_an_hour_ago(dir.path(), "anchors.partial.4242.0");
    left_an_hour_ago(dir.path(), "anchors.v3-seen.partial.4242.1");
    left_an_hour_ago(dir.path(), "token_rotation.partial.4242.2");

    let store = FileAnchorStore::new(&path).expect("opens");

    assert_eq!(
        side_files(dir.path()),
        vec!["token_rotation.partial.4242.2"]
    );

    // And at a write, for one left after the store opened.
    left_an_hour_ago(dir.path(), "anchors.partial.4242.3");
    left_an_hour_ago(dir.path(), "anchors.v3-seen.partial.4242.4");
    store.store(&AnchorSuccessionChain {
        subject: "warren/beta/server".to_owned(),
        statements_hex: vec!["aa".to_owned()],
    });
    store.store_seen("warren/beta/server", &marks(&["/v3/exits"]));

    assert_eq!(
        side_files(dir.path()),
        vec!["token_rotation.partial.4242.2"]
    );
}

#[test]
fn the_side_files_of_a_writer_holding_the_lock_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    // Another process, in the middle of its writes: it holds both locks.
    // Its side files are old enough to be a dead writer's: the lock alone
    // keeps them.
    let held = hold_locks(dir.path(), &["anchors.lock", "anchors.v3-seen.lock"]);
    left_an_hour_ago(dir.path(), "anchors.partial.4242.0");
    left_an_hour_ago(dir.path(), "anchors.v3-seen.partial.4242.1");

    let _store = FileAnchorStore::new(&path).expect("opens without waiting");

    assert_eq!(
        side_files(dir.path()),
        vec!["anchors.partial.4242.0", "anchors.v3-seen.partial.4242.1"]
    );
    drop(held);
}

#[test]
fn each_file_is_cleared_under_its_own_lock() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    // Another process writing the marks, and only the marks.
    let held = hold_locks(dir.path(), &["anchors.v3-seen.lock"]);
    left_an_hour_ago(dir.path(), "anchors.partial.4242.0");
    left_an_hour_ago(dir.path(), "anchors.v3-seen.partial.4242.1");

    let _store = FileAnchorStore::new(&path).expect("opens");

    assert_eq!(
        side_files(dir.path()),
        vec!["anchors.v3-seen.partial.4242.1"]
    );
    drop(held);
}

#[test]
fn a_fresh_side_file_is_kept_even_with_its_lock_free() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    // A writer that could not take the lock (a lock file it may not open,
    // a mount without file locks) writes anyway: its side file is seconds
    // old, and stays.
    std::fs::write(dir.path().join("anchors.partial.4242.0"), "[").unwrap();
    std::fs::write(dir.path().join("anchors.v3-seen.partial.4242.1"), "{").unwrap();

    let store = FileAnchorStore::new(&path).expect("opens");
    store.store(&AnchorSuccessionChain {
        subject: "warren/beta/server".to_owned(),
        statements_hex: vec!["aa".to_owned()],
    });
    store.store_seen("warren/beta/server", &marks(&["/v3/exits"]));

    assert_eq!(
        side_files(dir.path()),
        vec!["anchors.partial.4242.0", "anchors.v3-seen.partial.4242.1"]
    );
}

#[test]
fn processes_marking_one_file_at_once_lose_no_mark() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let writers = 16;
    let start = Arc::new(std::sync::Barrier::new(writers));
    let threads: Vec<_> = (0..writers)
        .map(|i| {
            let start = start.clone();
            // One store each, opened before any wrote: one process each.
            let store = FileAnchorStore::new(&path).expect("opens");
            std::thread::spawn(move || {
                start.wait();
                store.store_seen(
                    "warren/beta/server",
                    &marks(&[&format!("/v3/route-{i:02}")]),
                );
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }

    let kept = FileAnchorStore::new(&path)
        .expect("reopens")
        .load_seen("warren/beta/server");

    assert_eq!(kept.persisted().len(), writers, "{kept:?}");
}

#[test]
fn a_v3_marks_file_damaged_of_another_shape_or_empty_heals_to_every_route_marked() {
    for damaged in [
        "not json",
        "",
        "{\"warren/beta/server\":\"/v3/exits\"}",
        "[\"/v3/exits\"]",
        "{\"all_routes_marked\":false}",
        "{\"warren/beta/server\":[\"/v3/exits\"],\"warren/prod/server\":3}",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("anchors");
        let marks_file = dir.path().join("anchors.v3-seen");
        std::fs::write(&marks_file, damaged).unwrap();

        let (store, warnings) = warnings_of(|| FileAnchorStore::new(&path));
        let store = store.expect("a damaged marks file never refuses the store");

        for scope in ["warren/beta/server", "warren/prod/server"] {
            assert_every_route_marked(&store.load_seen(scope));
        }
        assert_eq!(
            std::fs::read(&marks_file).unwrap(),
            ALL_ROUTES_MARKED,
            "{damaged:?} is rewritten whole"
        );
        assert_one_redacted_warning(&warnings, dir.path(), damaged);
        let restarted = FileAnchorStore::new(&path).expect("reopens");
        assert_every_route_marked(&restarted.load_seen("warren/beta/server"));
    }
}

#[cfg(unix)]
#[test]
fn a_v3_marks_file_this_process_cannot_read_heals_and_is_rewritten() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let marks_file = dir.path().join("anchors.v3-seen");
    FileAnchorStore::new(&path)
        .unwrap()
        .store_seen("warren/beta/server", &marks(&["/v3/exits"]));
    std::fs::set_permissions(&marks_file, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&marks_file).is_ok() {
        // Running as a user that reads any file: nothing to test here.
        return;
    }

    let (store, warnings) = warnings_of(|| FileAnchorStore::new(&path));

    assert_every_route_marked(&store.expect("opens").load_seen("warren/beta/server"));
    assert_eq!(std::fs::read(&marks_file).unwrap(), ALL_ROUTES_MARKED);
    assert_one_redacted_warning(&warnings, dir.path(), "");
}

#[test]
fn a_v3_marks_path_that_is_no_file_heals_in_memory_and_warns_once() {
    let dir = tempfile::tempdir().unwrap();
    // A directory where the marks file goes: it cannot be read, and no
    // rename lands there.
    std::fs::create_dir(dir.path().join("anchors.v3-seen")).unwrap();

    let (store, warnings) = warnings_of(|| {
        let store = FileAnchorStore::new(dir.path().join("anchors")).expect("opens");
        store.store_seen("warren/beta/server", &marks(&["/v3/exits"]));
        let seen = store.load_seen("warren/beta/server");
        store.store_seen("warren/prod/server", &marks(&["/v3/notices"]));
        assert_every_route_marked(&seen);
        store
    });

    assert_every_route_marked(&store.load_seen("warren/prod/server"));
    assert_one_redacted_warning(&warnings, dir.path(), "");
    let left: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".partial"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[cfg(unix)]
#[test]
fn a_v3_marks_file_that_cannot_be_written_leaves_the_marks_to_the_process() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let marks_file = dir.path().join("anchors.v3-seen");
    let store = FileAnchorStore::new(&path).expect("opens");
    store.store_seen("warren/beta/server", &marks(&["/v3/exits"]));
    let written = std::fs::read(&marks_file).unwrap();
    // The directory stops taking files once the store is open: no side
    // file, so no rename.
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o555)).unwrap();
    let writable = std::fs::File::create(dir.path().join("probe")).is_ok();

    store.store_seen("warren/beta/server", &marks(&["/v3/notices"]));
    let seen = store.load_seen("warren/beta/server");

    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    if writable {
        // Running as a user that writes any directory: nothing to test here.
        return;
    }
    assert_eq!(seen, marks(&["/v3/exits", "/v3/notices"]));
    assert_eq!(
        std::fs::read(&marks_file).unwrap(),
        written,
        "the file stays as it was"
    );
}

#[test]
fn a_healthy_v3_marks_file_is_read_as_it_is_and_logs_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let marks_file = dir.path().join("anchors.v3-seen");
    FileAnchorStore::new(&path)
        .unwrap()
        .store_seen("warren/beta/server", &marks(&["/v3/exits"]));
    let written = std::fs::read(&marks_file).unwrap();

    let (store, warnings) = warnings_of(|| {
        let store = FileAnchorStore::new(&path).expect("reopens");
        let seen = store.load_seen("warren/beta/server");
        (store, seen)
    });

    assert_eq!(store.1, marks(&["/v3/exits"]));
    assert_eq!(store.0.load_seen("warren/prod/server"), V3Seen::new());
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(std::fs::read(&marks_file).unwrap(), written);
}

#[test]
fn a_v3_marks_file_damaged_while_open_heals_and_drops_no_mark() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let marks_file = dir.path().join("anchors.v3-seen");
    let store = FileAnchorStore::new(&path).expect("opens");
    store.store_seen("warren/beta/server", &marks(&["/v3/exits"]));
    // Another process marked a route since; then the file was damaged.
    let other = FileAnchorStore::new(&path).expect("opens");
    other.store_seen("warren/staging/server", &marks(&["/v3/notices"]));
    std::fs::write(&marks_file, "{\"warren/beta/se").unwrap();

    let (_, warnings) = warnings_of(|| {
        let seen = store.load_seen("warren/staging/server");
        assert_every_route_marked(&seen);
        let healed = written_file(&marks_file);
        // A mark on a store that healed changes nothing on disk.
        store.store_seen("warren/prod/server", &marks(&["/v3/tokens/keys"]));
        assert_eq!(written_file(&marks_file), healed, "not written again");
    });

    assert_eq!(std::fs::read(&marks_file).unwrap(), ALL_ROUTES_MARKED);
    assert_one_redacted_warning(&warnings, dir.path(), "{\"warren/beta/se");
    for scope in ["warren/beta/server", "warren/staging/server"] {
        assert_every_route_marked(&store.load_seen(scope));
        assert_every_route_marked(&other.load_seen(scope));
    }
}

#[tokio::test]
async fn a_client_whose_v3_marks_file_is_empty_starts_and_refuses_a_404_on_the_v3_relay_list() {
    let (server, legacy) = (composite(1), LegacyKey::from_bytes(&[3; 32]));
    let dir = tempfile::tempdir().unwrap();
    // What a writer that crashed before its data reached the disk left.
    std::fs::write(dir.path().join("anchors.v3-seen"), "").unwrap();
    let store = FileAnchorStore::new(dir.path().join("anchors")).expect("opens");
    let routes = Routes::default();
    // `/v3/exits` answers 404, and so does the succession route: an anchor
    // never rotated, read as before.
    routes.serve("/v2/exits", 200, v2(&legacy));
    let c = client_following(&routes, Some(anchors_in(&server, Arc::new(store))));

    let refused = c.client.fetch_exits().await;

    assert!(
        matches!(
            refused,
            Err(SdkError::Api(ClientError::DocumentWithdrawn { .. }))
        ),
        "{:?}",
        refused.err()
    );
    assert!(!routes.asked("/v2/exits"));
    assert!(routes.asked("/v3/exits"));
}

#[test]
fn a_damaged_anchor_file_reads_as_nothing_kept() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    std::fs::write(&path, "not json").unwrap();

    let store = FileAnchorStore::new(&path).expect("a damaged file is not an error");

    assert_eq!(store.load("warren/beta/server"), None);
}

#[test]
fn an_anchor_path_that_cannot_be_read_is_an_error() {
    let dir = tempfile::tempdir().unwrap();

    assert!(FileAnchorStore::new(dir.path()).is_err());
}

#[test]
fn composite_anchors_handed_to_the_builder_win_over_the_ones_the_channel_ships() {
    let shipped =
        warren_sdk::product::TrustAnchors::resolve(warren_sdk::product::Channel::Beta, None, None)
            .expect("beta is provisioned");
    let held = |key: &SigningKey| EnvelopeTrust {
        anchor: TrustAnchor::new(
            b"warren/test/server".to_vec(),
            1,
            vec![AnchorKey {
                key: key.public_key().clone(),
                purpose: KeyPurpose::Objects,
            }],
        ),
        row: row(),
    };
    let trust = DirectoryTrustV3 {
        server: held(&composite(1)),
        root: held(&composite(2)),
    };
    for shipped_first in [true, false] {
        let (identity, _mnemonic) = WarrenIdentity::generate();
        let builder = WarrenClient::builder().identity(identity).api_base(BASE);
        let builder = if shipped_first {
            builder
                .trust_anchors(&shipped)
                .directory_trust_v3(trust.clone())
        } else {
            builder
                .directory_trust_v3(trust.clone())
                .trust_anchors(&shipped)
        };

        let client = builder
            .build_with_transport(Routes::default())
            .expect("build");

        let followed = client.api().followed_anchors().expect("anchors");
        assert!(!followed.follows(), "shipped first: {shipped_first}");
        assert_eq!(
            followed.server_trust().anchor.keys()[0].key,
            composite(1).public_key().clone(),
            "shipped first: {shipped_first}"
        );
    }
}
