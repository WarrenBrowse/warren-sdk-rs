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
    InMemoryAnchorStore, TransportError,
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
        Arc::new(InMemoryAnchorStore::default()),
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
    let (identity, _mnemonic) = WarrenIdentity::generate();
    let floor = Arc::new(InMemoryGenerationStore::default());
    let tofu = Arc::new(KeyStore::default());
    let builder = WarrenClient::builder()
        .identity(identity)
        .api_base(BASE)
        .server_key_store(tofu.clone())
        .generation_store(floor.clone());
    let builder = match server {
        Some(server) => builder.followed_anchors(anchors(server)),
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

    fn load_seen(&self, _scope: &str) -> Vec<String> {
        Vec::new()
    }

    fn store_seen(&self, _scope: &str, _routes: &[String]) {}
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
    let server = AnchorSuccessionChain {
        subject: "warren/beta/server".to_owned(),
        statements_hex: vec!["aa".to_owned(), "bb".to_owned()],
    };
    let root = AnchorSuccessionChain {
        subject: "warren/beta/multihop_root".to_owned(),
        statements_hex: vec!["cc".to_owned()],
    };
    {
        let store = FileAnchorStore::new(&path).expect("opens");
        store.store(&server);
        store.store(&root);
        store.store(&AnchorSuccessionChain {
            statements_hex: vec!["aa".to_owned(), "bb".to_owned(), "dd".to_owned()],
            ..server.clone()
        });
        // A chain the kept one extends is behind it, and never replaces it.
        store.store(&server);
    }

    let restarted = FileAnchorStore::new(&path).expect("reopens");

    assert_eq!(
        restarted
            .load("warren/beta/server")
            .map(|c| c.statements_hex.len()),
        Some(3)
    );
    assert_eq!(restarted.load("warren/beta/multihop_root"), Some(root));
    assert_eq!(restarted.load("warren/prod/server"), None);
}

#[test]
fn two_stores_sharing_an_anchor_file_never_move_it_back() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let chain = |statements: &[&str]| AnchorSuccessionChain {
        subject: "warren/beta/server".to_owned(),
        statements_hex: statements.iter().map(|s| (*s).to_owned()).collect(),
    };
    // Two processes on one state directory, both opened before either wrote.
    let first = FileAnchorStore::new(&path).expect("opens");
    let second = FileAnchorStore::new(&path).expect("opens");

    first.store(&chain(&["aa", "bb"]));
    second.store(&chain(&["aa"]));

    assert_eq!(
        FileAnchorStore::new(&path)
            .expect("reopens")
            .load("warren/beta/server"),
        Some(chain(&["aa", "bb"]))
    );
}

#[test]
fn a_file_anchor_store_keeps_the_v3_marks_of_each_environment_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let routes = |routes: &[&str]| routes.iter().map(|r| (*r).to_owned()).collect::<Vec<_>>();
    {
        let store = FileAnchorStore::new(&path).expect("opens");
        store.store_seen("warren/beta/server", &routes(&["/v3/exits"]));
        store.store_seen(
            "warren/beta/server",
            &routes(&["/v3/tokens/keys", "/v3/a-later-route"]),
        );
        store.store_seen(
            "warren/staging/server",
            &routes(&["/v3/multihop/directory"]),
        );
    }

    let restarted = FileAnchorStore::new(&path).expect("reopens");

    assert_eq!(
        restarted.load_seen("warren/beta/server"),
        routes(&["/v3/a-later-route", "/v3/exits", "/v3/tokens/keys"]),
        "only ever grows, unknown routes kept, sorted"
    );
    assert_eq!(
        restarted.load_seen("warren/staging/server"),
        routes(&["/v3/multihop/directory"])
    );
    assert!(restarted.load_seen("warren/prod/server").is_empty());
}

#[test]
fn processes_marking_one_file_at_once_lose_no_mark() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let writers = 16;
    let start = Arc::new(std::sync::Barrier::new(writers));
    let threads: Vec<_> = (0..writers)
        .map(|i| {
            let (path, start) = (path.clone(), start.clone());
            std::thread::spawn(move || {
                // One store each, opened before any wrote: one process each.
                let store = FileAnchorStore::new(&path).expect("opens");
                start.wait();
                store.store_seen("warren/beta/server", &[format!("/v3/route-{i:02}")]);
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }

    let kept = FileAnchorStore::new(&path)
        .expect("reopens")
        .load_seen("warren/beta/server");

    assert_eq!(kept.len(), writers, "{kept:?}");
}

#[test]
fn a_marks_file_that_cannot_be_written_leaves_the_marks_to_the_process() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    // A directory where the marks file goes: no rename lands there.
    std::fs::create_dir(dir.path().join("anchors.v3-seen")).unwrap();
    let store = FileAnchorStore::new(&path).expect("opens");

    store.store_seen("warren/beta/server", &["/v3/exits".to_owned()]);

    assert_eq!(
        store.load_seen("warren/beta/server"),
        vec!["/v3/exits".to_owned()]
    );
    let left: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains(".partial"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn a_damaged_v3_marks_file_reads_as_no_mark() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    std::fs::write(dir.path().join("anchors.v3-seen"), "not json").unwrap();

    let store = FileAnchorStore::new(&path).expect("opens");

    assert!(store.load_seen("warren/beta/server").is_empty());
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
