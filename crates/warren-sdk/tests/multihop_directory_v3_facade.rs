//! The client reads the multi-hop directory from `/v3` when it holds the
//! composite anchors, and from `/v2` only when the backend answers `404` on
//! `/v3`: a `/v3` copy that does not verify, an expired one or another
//! status is an error, never a read of `/v2`.

use std::sync::{Arc, Mutex};

use ed25519_dalek::SigningKey as LegacyKey;
use warren_discovery_core::suite_types::{
    AnchorKey, HolderSeed, KeyClass, KeyPurpose, PolicyRow, SigAlg, SigPolicy, SigningKey,
    TrustAnchor,
};
use warren_discovery_core::{DirectoryTrustV3, EnvelopeTrust};
use warren_sdk::api::{ClientError, HttpRequest, HttpResponse, HttpTransport, TransportError};
use warren_sdk::discovery::multihop_directory::test_helpers::{
    DirectoryV3Signers, mint_directory_json, mint_directory_v3_json,
};
use warren_sdk::identity::WarrenIdentity;
use warren_sdk::{SdkError, WarrenClient};

/// Serves `/v3` and `/v2` copies by path and records what was asked.
#[derive(Clone)]
struct Routes {
    v3: Option<String>,
    v2: String,
    /// The status the `/v3` route answers instead of its copy, if any.
    v3_status: Arc<Mutex<Option<u16>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Routes {
    fn fail_v3_with(&self, status: u16) {
        *self.v3_status.lock().unwrap() = Some(status);
    }
}

impl HttpTransport for Routes {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.asked.lock().unwrap().push(req.url.clone());
        if req.url.ends_with("/v3/multihop/directory")
            && let Some(status) = *self.v3_status.lock().unwrap()
        {
            return Ok(HttpResponse::new(status, Vec::new()));
        }
        let body = if req.url.ends_with("/v3/multihop/directory") {
            self.v3.clone()
        } else if req.url.ends_with("/v2/multihop/directory") {
            Some(self.v2.clone())
        } else {
            None
        };
        Ok(match body {
            Some(body) => HttpResponse::new(200, body.into_bytes()),
            None => HttpResponse::new(404, b"not found".to_vec()),
        })
    }
}

fn composite(class: &'static str, seed: u8) -> SigningKey {
    SigningKey::derive(
        &HolderSeed::from_bytes([seed; 32]),
        KeyClass::new(class).unwrap(),
        SigAlg::ANCHOR,
        KeyPurpose::Objects,
    )
    .unwrap()
}

fn trust(key: &SigningKey) -> EnvelopeTrust {
    EnvelopeTrust {
        anchor: TrustAnchor::new(
            b"warren/test/anchor".to_vec(),
            1,
            vec![AnchorKey {
                key: key.public_key().clone(),
                purpose: key.purpose(),
            }],
        ),
        row: PolicyRow::new(
            SigPolicy::Hybrid,
            vec![SigAlg::ANCHOR],
            vec![SigAlg::ANCHOR],
            Vec::new(),
        )
        .unwrap(),
    }
}

struct Fleet {
    root_legacy: LegacyKey,
    op_legacy: LegacyKey,
    server_legacy: LegacyKey,
    root: SigningKey,
    operational: SigningKey,
    server: SigningKey,
}

impl Fleet {
    fn new() -> Self {
        Self {
            root_legacy: LegacyKey::from_bytes(&[1; 32]),
            op_legacy: LegacyKey::from_bytes(&[2; 32]),
            server_legacy: LegacyKey::from_bytes(&[3; 32]),
            root: composite("root", 4),
            operational: composite("operational", 5),
            server: composite("server", 6),
        }
    }

    fn window() -> (u64, u64) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        (now - 60, now + 6 * 3600)
    }

    fn v2(&self, generation: u64) -> String {
        let (signed_at, expires_at) = Self::window();
        mint_directory_json(
            &self.root_legacy,
            &self.op_legacy,
            &self.server_legacy,
            generation,
            signed_at,
            expires_at,
        )
    }

    fn v3(&self, server: &SigningKey, generation: u64) -> String {
        let (signed_at, expires_at) = Self::window();
        mint_directory_v3_json(
            &DirectoryV3Signers {
                root: &self.root,
                operational: &self.operational,
                operational_legacy: &self.op_legacy,
                server,
            },
            generation,
            signed_at,
            expires_at,
        )
    }

    fn trust(&self) -> DirectoryTrustV3 {
        DirectoryTrustV3 {
            server: trust(&self.server),
            root: trust(&self.root),
        }
    }

    fn client(&self, routes: Routes, v3: bool) -> WarrenClient<Routes> {
        let (identity, _m) = WarrenIdentity::generate();
        let builder = WarrenClient::builder()
            .identity(identity)
            .api_base("https://api.example.test")
            .server_pubkey_pin(hex::encode(self.server_legacy.verifying_key().as_bytes()))
            .multihop_root_pubkey_pin(hex::encode(self.root_legacy.verifying_key().as_bytes()));
        let builder = if v3 {
            builder.directory_trust_v3(self.trust())
        } else {
            builder
        };
        builder.build_with_transport(routes).expect("build")
    }
}

fn routes(v3: Option<String>, v2: String) -> Routes {
    Routes {
        v3,
        v2,
        v3_status: Arc::new(Mutex::new(None)),
        asked: Arc::new(Mutex::new(Vec::new())),
    }
}

fn asked_v2(routes: &Routes) -> bool {
    routes
        .asked
        .lock()
        .unwrap()
        .iter()
        .any(|url| url.ends_with("/v2/multihop/directory"))
}

#[tokio::test]
async fn a_client_holding_the_composite_anchors_reads_v3() {
    let fleet = Fleet::new();
    // The /v2 copy carries another generation, so the result names its source.
    let served = routes(Some(fleet.v3(&fleet.server, 7)), fleet.v2(3));
    let client = fleet.client(served.clone(), true);
    assert!(!client.requires_route_kem_envelope());

    let dir = client
        .fetch_multihop_directory_full()
        .await
        .expect("a directory");

    assert_eq!(dir.generation, 7);
    assert_eq!(dir.exits.len(), 2);
    assert!(!asked_v2(&served), "a verified /v3 copy is enough");
    assert!(
        client.requires_route_kem_envelope(),
        "a stack that serves /v3 envelopes its route KEM key too"
    );
}

#[tokio::test]
async fn a_backend_without_v3_leaves_the_client_on_v2() {
    let fleet = Fleet::new();
    let served = routes(None, fleet.v2(3));
    let client = fleet.client(served.clone(), true);

    let dir = client
        .fetch_multihop_directory_full()
        .await
        .expect("a directory");

    assert_eq!(dir.generation, 3);
    assert!(asked_v2(&served));
    assert!(!client.requires_route_kem_envelope());
}

#[tokio::test]
async fn a_v3_copy_signed_outside_the_anchor_is_refused_and_v2_is_never_read() {
    let fleet = Fleet::new();
    let stranger = composite("server", 9);
    let served = routes(Some(fleet.v3(&stranger, 7)), fleet.v2(3));
    let client = fleet.client(served.clone(), true);

    let refused = client.fetch_multihop_directory_full().await;

    assert!(
        matches!(
            refused,
            Err(SdkError::Api(ClientError::DocumentRefused { .. }))
        ),
        "{:?}",
        refused.err()
    );
    assert!(
        !asked_v2(&served),
        "a refused /v3 copy is never traded for /v2"
    );
    assert!(!client.requires_route_kem_envelope());
}

#[tokio::test]
async fn a_v3_route_answering_another_status_is_an_error_and_v2_is_never_read() {
    let fleet = Fleet::new();
    let served = routes(None, fleet.v2(3));
    let client = fleet.client(served.clone(), true);
    served.fail_v3_with(500);

    let refused = client.fetch_multihop_directory_full().await;

    assert!(
        matches!(
            refused,
            Err(SdkError::Api(ClientError::ServerStatus { status: 500, .. }))
        ),
        "{:?}",
        refused.err()
    );
    assert!(!asked_v2(&served));
}

#[tokio::test]
async fn an_expired_v3_copy_is_stale_and_v2_is_never_read() {
    // A stack whose `/v3` signing stalled: an old copy replayed must not
    // move the client to `/v2` either.
    let fleet = Fleet::new();
    let (signed_at, _) = Fleet::window();
    let expired = mint_directory_v3_json(
        &DirectoryV3Signers {
            root: &fleet.root,
            operational: &fleet.operational,
            operational_legacy: &fleet.op_legacy,
            server: &fleet.server,
        },
        7,
        signed_at - 7200,
        signed_at - 3600,
    );
    let served = routes(Some(expired), fleet.v2(3));
    let client = fleet.client(served.clone(), true);

    let refused = client.fetch_multihop_directory_full().await;

    assert!(
        matches!(refused, Err(SdkError::StaleMultihopDirectory)),
        "{:?}",
        refused.err()
    );
    assert!(!asked_v2(&served));
    assert!(!client.requires_route_kem_envelope());
}

#[tokio::test]
async fn a_404_after_a_verified_v3_directory_is_refused_and_v2_is_never_read() {
    let fleet = Fleet::new();
    let served = routes(Some(fleet.v3(&fleet.server, 7)), fleet.v2(3));
    let client = fleet.client(served.clone(), true);
    client
        .fetch_multihop_directory_full()
        .await
        .expect("a directory");

    served.fail_v3_with(404);
    let refused = client.fetch_multihop_directory_full().await;

    assert!(
        matches!(
            refused,
            Err(SdkError::Api(ClientError::DocumentWithdrawn { .. }))
        ),
        "{:?}",
        refused.err()
    );
    assert!(!asked_v2(&served));
}

#[tokio::test]
async fn a_held_trust_keeps_its_marks_in_the_anchor_store_across_restarts() {
    let fleet = Fleet::new();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anchors");
    let served = routes(Some(fleet.v3(&fleet.server, 7)), fleet.v2(3));
    let build = || {
        let (identity, _m) = WarrenIdentity::generate();
        WarrenClient::builder()
            .identity(identity)
            .api_base("https://api.example.test")
            .server_pubkey_pin(hex::encode(fleet.server_legacy.verifying_key().as_bytes()))
            .multihop_root_pubkey_pin(hex::encode(fleet.root_legacy.verifying_key().as_bytes()))
            .directory_trust_v3(fleet.trust())
            .anchor_store(Arc::new(
                warren_sdk::FileAnchorStore::new(&path).expect("opens"),
            ))
            .build_with_transport(served.clone())
            .expect("build")
    };
    build()
        .fetch_multihop_directory_full()
        .await
        .expect("a directory");

    served.fail_v3_with(404);
    let refused = build().fetch_multihop_directory_full().await;

    assert!(
        matches!(
            refused,
            Err(SdkError::Api(ClientError::DocumentWithdrawn { .. }))
        ),
        "{:?}",
        refused.err()
    );
    assert!(!asked_v2(&served));
}

#[tokio::test]
async fn a_v3_copy_below_the_floor_marks_nothing_and_a_later_404_reads_v2() {
    use warren_sdk::{GenerationStore, InMemoryGenerationStore};

    let fleet = Fleet::new();
    let served = routes(Some(fleet.v3(&fleet.server, 7)), fleet.v2(10));
    let floor = Arc::new(InMemoryGenerationStore::default());
    floor.store_floor(9);
    let (identity, _m) = WarrenIdentity::generate();
    let client = WarrenClient::builder()
        .identity(identity)
        .api_base("https://api.example.test")
        .server_pubkey_pin(hex::encode(fleet.server_legacy.verifying_key().as_bytes()))
        .multihop_root_pubkey_pin(hex::encode(fleet.root_legacy.verifying_key().as_bytes()))
        .directory_trust_v3(fleet.trust())
        .multihop_generation_store(floor)
        .build_with_transport(served.clone())
        .expect("build");
    let refused = client.fetch_multihop_directory_full().await;
    assert!(
        matches!(
            refused,
            Err(SdkError::RolledBackMultihopDirectory { got: 7, floor: 9 })
        ),
        "{:?}",
        refused.err()
    );

    served.fail_v3_with(404);
    let dir = client
        .fetch_multihop_directory_full()
        .await
        .expect("the /v2 directory");

    assert_eq!(dir.generation, 10);
    assert!(asked_v2(&served));
}

#[tokio::test]
async fn a_v3_copy_below_the_generation_floor_is_refused_and_teaches_nothing() {
    use warren_sdk::{GenerationStore, InMemoryGenerationStore};

    let fleet = Fleet::new();
    let served = routes(Some(fleet.v3(&fleet.server, 7)), fleet.v2(3));
    let floor = Arc::new(InMemoryGenerationStore::default());
    floor.store_floor(9);
    let (identity, _m) = WarrenIdentity::generate();
    let client = WarrenClient::builder()
        .identity(identity)
        .api_base("https://api.example.test")
        .server_pubkey_pin(hex::encode(fleet.server_legacy.verifying_key().as_bytes()))
        .multihop_root_pubkey_pin(hex::encode(fleet.root_legacy.verifying_key().as_bytes()))
        .directory_trust_v3(fleet.trust())
        .multihop_generation_store(floor)
        .build_with_transport(served.clone())
        .expect("build");

    let refused = client.fetch_multihop_directory_full().await;

    assert!(
        matches!(
            refused,
            Err(SdkError::RolledBackMultihopDirectory { got: 7, floor: 9 })
        ),
        "{:?}",
        refused.err()
    );
    assert!(
        !client.requires_route_kem_envelope(),
        "a replayed older copy proves nothing the floor did not refuse"
    );
}

#[tokio::test]
async fn a_client_without_composite_anchors_never_asks_v3() {
    let fleet = Fleet::new();
    let served = routes(Some(fleet.v3(&fleet.server, 7)), fleet.v2(3));
    let client = fleet.client(served.clone(), false);

    let dir = client
        .fetch_multihop_directory_full()
        .await
        .expect("a directory");

    assert_eq!(dir.generation, 3);
    assert!(
        served
            .asked
            .lock()
            .unwrap()
            .iter()
            .all(|url| !url.contains("/v3/"))
    );
}
