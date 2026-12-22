//! A multihop session seals to the keys an exit drew at random and certified
//! with its node key once the latest verified relay list carries that
//! statement, and to the keys the signed directory names otherwise. A
//! supervised session reads them again at every redial.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey as LegacyKey};
use warren_contract::v3_read::FollowedAnchor;
use warren_discovery_core::suite_types::{
    AnchorKey, HolderSeed, KemSuite, KeyClass, KeyPurpose, PolicyRow, SigAlg, SigPolicy,
    SigningKey, TrustAnchor, TypedKey,
};
use warren_discovery_core::{NodeEntry, RelayListV3, sign_multihop_directory, sign_relay_list_v3};
use warren_sdk::api::{
    FollowedAnchors, HttpRequest, HttpResponse, HttpTransport, InMemoryAnchorStore, TransportError,
};
use warren_sdk::discovery::VerifiedExit;
use warren_sdk::identity::WarrenIdentity;
use warren_sdk::net::ProxyConfig;
use warren_sdk::{
    Circuit, ConnectionState, ExitPin, PinPolicy, ProxyListeners, SdkError, WarrenClient,
};
use warren_test_support::MultihopExitKeys;
use warren_transport::SessionAdmission;
use warrenguard_multihop::seal_rotation::{SealRotationStatement, SignedSealRotation};
use warrenguard_multihop::{
    ExitDescriptorSigned, ExitId, RelayDescriptorSigned, exit_descriptor_signing_payload,
    relay_descriptor_signing_payload, sign_node_attestation, sign_operational_cert,
};

const BASE: &str = "https://api.example.test";

/// The seal key the signed directory names for the exit. The fake exit holds
/// no secret for it, so a setup sealed to it never opens.
const DIRECTORY_KEY: [u8; 32] = [0x5a; 32];

/// Answers each path from a table that a test may change between reads,
/// `404` for any other, and records every path asked.
#[derive(Clone, Default)]
struct Routes {
    bodies: Arc<Mutex<HashMap<String, String>>>,
    asked: Arc<Mutex<Vec<String>>>,
    /// A path answered only once another one was asked for.
    held: Arc<Mutex<Option<(String, String)>>>,
}

impl Routes {
    fn serve(&self, path: &str, body: String) {
        self.bodies.lock().unwrap().insert(path.to_owned(), body);
    }

    /// Answers `path` only once `other` was asked for.
    fn hold_until_asked(&self, path: &str, other: &str) {
        *self.held.lock().unwrap() = Some((path.to_owned(), other.to_owned()));
    }

    fn times_asked(&self, path: &str) -> usize {
        let asked = self.asked.lock().unwrap();
        asked.iter().filter(|asked| *asked == path).count()
    }
}

impl HttpTransport for Routes {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let path = request.url.strip_prefix(BASE).unwrap_or(&request.url);
        self.asked.lock().unwrap().push(path.to_owned());
        let held = self.held.lock().unwrap().clone();
        if let Some((_, other)) = held.filter(|(held, _)| held == path) {
            while self.times_asked(&other) == 0 {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }
        Ok(match self.bodies.lock().unwrap().get(path) {
            Some(body) => HttpResponse::new(200, body.clone().into_bytes()),
            None => HttpResponse::new(404, b"not found".to_vec()),
        })
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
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

struct Fleet {
    root_legacy: LegacyKey,
    op_legacy: LegacyKey,
    server_legacy: LegacyKey,
    server: SigningKey,
}

impl Fleet {
    fn new() -> Self {
        Self {
            root_legacy: LegacyKey::from_bytes(&[1; 32]),
            op_legacy: LegacyKey::from_bytes(&[2; 32]),
            server_legacy: LegacyKey::from_bytes(&[3; 32]),
            server: SigningKey::derive(
                &HolderSeed::from_bytes([4; 32]),
                KeyClass::new("server").unwrap(),
                SigAlg::ANCHOR,
                KeyPurpose::Objects,
            )
            .unwrap(),
        }
    }

    /// The `/v2` directory naming the fake exit at `addr` with
    /// [`DIRECTORY_KEY`] as its seal key.
    fn directory(&self, addr: SocketAddr, keys: &MultihopExitKeys) -> String {
        let op = &self.op_legacy;
        let node_id = keys.exit_id;
        let exit_id = ExitId::from_bytes(node_id);
        let node = NodeEntry {
            relay: RelayDescriptorSigned {
                relay_id: node_id,
                relay_ed25519_pubkey: keys.ed25519_pubkey,
                endpoint: addr,
                endpoint_v6: None,
                cover_domain: None,
                tcp_fallback: false,
                signature: op
                    .sign(&relay_descriptor_signing_payload(
                        &node_id,
                        &keys.ed25519_pubkey,
                    ))
                    .to_bytes(),
            },
            exit: ExitDescriptorSigned {
                exit_id,
                exit_ed25519_pubkey: keys.ed25519_pubkey,
                exit_x25519_multihop_pubkey: DIRECTORY_KEY,
                endpoint: Some(addr),
                cover_domain: None,
                signature: op
                    .sign(&exit_descriptor_signing_payload(exit_id, &DIRECTORY_KEY))
                    .to_bytes(),
                dns_disabled: false,
                exit_mlkem768_pubkey: None,
            },
            country: "RO".to_owned(),
            city: "City".to_owned(),
            asn: 100,
            weight: 100,
            attestation_hex: hex::encode(sign_node_attestation(
                op,
                &node_id,
                &keys.ed25519_pubkey,
                100,
                "RO",
            )),
            edge_cert_sha256: None,
        };
        let cert = sign_operational_cert(&self.root_legacy, &op.verifying_key());
        let signed = sign_multihop_directory(
            vec![node],
            &self.server_legacy,
            &op.verifying_key(),
            &cert,
            3,
            now() - 60,
            now() + 3600,
        )
        .expect("the directory signs");
        serde_json::to_string(&signed).unwrap()
    }

    /// The `/v3` relay list of `generation`, carrying `seal_rotations`.
    fn relay_list(&self, generation: u64, seal_rotations: Vec<String>) -> String {
        let list = RelayListV3 {
            nodes: Vec::new(),
            generation,
            signed_at: now() - 60,
            expires_at: now() + 3600,
            evicted: Vec::new(),
            seal_rotations,
        };
        serde_json::to_string(&sign_relay_list_v3(&list, &[&self.server]).unwrap()).unwrap()
    }

    /// A client following the server anchor, which reads the relay list
    /// from `/v3` and the directory from `/v2`.
    fn client(&self, routes: &Routes) -> WarrenClient<Routes> {
        let (identity, _mnemonic) = WarrenIdentity::generate();
        let anchors = FollowedAnchors::new(
            FollowedAnchor::new(
                TrustAnchor::new(
                    b"warren/test/server".to_vec(),
                    1,
                    vec![AnchorKey {
                        key: self.server.public_key().clone(),
                        purpose: KeyPurpose::Objects,
                    }],
                ),
                row(),
                row(),
            ),
            None,
            Arc::new(InMemoryAnchorStore::default()),
        );
        WarrenClient::builder()
            .identity(identity)
            .api_base(BASE)
            .followed_anchors(anchors)
            .server_pubkey_pin(hex::encode(self.server_legacy.verifying_key().as_bytes()))
            .multihop_root_pubkey_pin(hex::encode(self.root_legacy.verifying_key().as_bytes()))
            // The fake exit publishes no post-quantum key and admits the
            // wallet-signed request only.
            .min_suite(warren_transport::KemSuite::Dhkem)
            .session_admission(SessionAdmission::TokensOrWallet)
            .build_with_transport(routes.clone())
            .expect("build")
    }
}

/// The statement in which the exit's node key certifies `seal_key`, as the
/// API serves it.
fn certifying(node_key: &LegacyKey, keys: &MultihopExitKeys, seal_key: [u8; 32]) -> String {
    let statement = SealRotationStatement {
        node_id: keys.exit_id,
        seal_keys: vec![TypedKey {
            id: KemSuite::FROZEN_CLASSICAL.id(),
            public_key: seal_key.to_vec(),
        }],
        not_before: now() - 60,
        not_after: now() + 3600,
    };
    hex::encode(SignedSealRotation::sign(statement, node_key).to_bytes())
}

async fn directory_exit(client: &WarrenClient<Routes>, keys: &MultihopExitKeys) -> VerifiedExit {
    client
        .fetch_multihop_directory()
        .await
        .expect("the directory")
        .into_iter()
        .find(|exit| exit.exit_id == keys.exit_id)
        .expect("the directory names the fake exit")
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_seals_to_the_key_the_exit_certified_in_the_relay_list() {
    let fleet = Fleet::new();
    let node_key = LegacyKey::from_bytes(&[9; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(node_key.clone()).await;
    let routes = Routes::default();
    routes.serve("/v2/multihop/directory", fleet.directory(addr, &keys));
    routes.serve(
        "/v3/exits",
        fleet.relay_list(7, vec![certifying(&node_key, &keys, keys.x25519_pubkey)]),
    );
    let client = fleet.client(&routes);

    client.fetch_exits().await.expect("the /v3 relay list");
    let exit = directory_exit(&client, &keys).await;
    let sink = client
        .connect_multihop(&exit)
        .await
        .expect("the exit opens a setup sealed to the key it certified");

    assert_eq!(exit.exit_x25519_multihop_pubkey, keys.x25519_pubkey);
    assert_eq!(sink.session().assigned_ipv4(), Ipv4Addr::new(10, 66, 0, 2));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fleet_read_asks_for_both_documents_at_once_and_applies_the_list_first() {
    let fleet = Fleet::new();
    let node_key = LegacyKey::from_bytes(&[9; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(node_key.clone()).await;
    let routes = Routes::default();
    routes.serve("/v2/multihop/directory", fleet.directory(addr, &keys));
    routes.serve(
        "/v3/exits",
        fleet.relay_list(7, vec![certifying(&node_key, &keys, keys.x25519_pubkey)]),
    );
    // The list answers last: read one after the other, it never would.
    routes.hold_until_asked("/v3/exits", "/v2/multihop/directory");
    let client = fleet.client(&routes);

    let read = tokio::time::timeout(Duration::from_secs(5), client.fetch_fleet())
        .await
        .expect("the directory does not wait for the list")
        .expect("both documents");

    let exit = read
        .directory
        .exits
        .iter()
        .find(|exit| exit.exit_id == keys.exit_id)
        .expect("the directory names the fake exit");
    assert_eq!(
        exit.exit_x25519_multihop_pubkey, keys.x25519_pubkey,
        "the directory's exits carry the seal keys the list certifies"
    );
}

#[tokio::test]
async fn a_fleet_read_without_a_directory_says_so_and_keeps_the_list_it_verified() {
    let fleet = Fleet::new();
    let routes = Routes::default();
    routes.serve("/v3/exits", fleet.relay_list(7, Vec::new()));
    let client = fleet.client(&routes);

    let refused = client.fetch_fleet().await;

    assert!(
        matches!(refused, Err(SdkError::NoMultihopDirectory)),
        "{:?}",
        refused.err()
    );
    routes.serve("/v3/exits", fleet.relay_list(6, Vec::new()));
    let rolled_back = client.fetch_exits().await;
    assert!(
        matches!(rolled_back, Err(SdkError::RolledBackRelayList { .. })),
        "the list of generation 7 raised the floor: {:?}",
        rolled_back.err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pinned_start_dials_from_the_fleet_the_client_has_just_read() {
    let fleet = Fleet::new();
    let node_key = LegacyKey::from_bytes(&[9; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(node_key.clone()).await;
    let routes = Routes::default();
    routes.serve("/v2/multihop/directory", fleet.directory(addr, &keys));
    routes.serve(
        "/v3/exits",
        fleet.relay_list(7, vec![certifying(&node_key, &keys, keys.x25519_pubkey)]),
    );
    let client = Arc::new(fleet.client(&routes));
    client.fetch_fleet().await.expect("both documents");
    let listeners = ProxyListeners::bind(&ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        ..ProxyConfig::default()
    })
    .await
    .expect("a loopback listener");

    let proxy = Arc::clone(&client)
        .start_proxy_supervised_pinned(
            ExitPin::ExitId(keys.exit_id),
            PinPolicy::Strict,
            &listeners,
            None,
        )
        .await
        .expect("the pinned proxy");
    proxy
        .first_session(Duration::from_secs(10))
        .await
        .expect("a first session");

    assert_eq!(routes.times_asked("/v3/exits"), 1);
    assert_eq!(routes.times_asked("/v2/multihop/directory"), 1);
}

/// The newer list is the one that may drain or evict the exit about to be
/// dialed.
#[tokio::test(flavor = "multi_thread")]
async fn a_pinned_start_reads_again_once_the_client_took_a_newer_list_alone() {
    let fleet = Fleet::new();
    let node_key = LegacyKey::from_bytes(&[9; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(node_key.clone()).await;
    let routes = Routes::default();
    let certified = || vec![certifying(&node_key, &keys, keys.x25519_pubkey)];
    routes.serve("/v2/multihop/directory", fleet.directory(addr, &keys));
    routes.serve("/v3/exits", fleet.relay_list(7, certified()));
    let client = Arc::new(fleet.client(&routes));
    client.fetch_fleet().await.expect("both documents");
    routes.serve("/v3/exits", fleet.relay_list(8, certified()));
    client.fetch_exits().await.expect("the newer list");
    let listeners = ProxyListeners::bind(&ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        ..ProxyConfig::default()
    })
    .await
    .expect("a loopback listener");

    let proxy = Arc::clone(&client)
        .start_proxy_supervised_pinned(
            ExitPin::ExitId(keys.exit_id),
            PinPolicy::Strict,
            &listeners,
            None,
        )
        .await
        .expect("the pinned proxy");
    proxy
        .first_session(Duration::from_secs(10))
        .await
        .expect("a first session");

    assert_eq!(
        routes.times_asked("/v2/multihop/directory"),
        2,
        "the start judged on the list of generation 7"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_later_relay_list_without_the_statement_returns_the_exit_to_its_directory_key() {
    let fleet = Fleet::new();
    let node_key = LegacyKey::from_bytes(&[9; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(node_key.clone()).await;
    let routes = Routes::default();
    routes.serve("/v2/multihop/directory", fleet.directory(addr, &keys));
    routes.serve(
        "/v3/exits",
        fleet.relay_list(7, vec![certifying(&node_key, &keys, keys.x25519_pubkey)]),
    );
    let client = fleet.client(&routes);
    client
        .fetch_exits()
        .await
        .expect("the first /v3 relay list");
    routes.serve("/v3/exits", fleet.relay_list(8, Vec::new()));

    client
        .fetch_exits()
        .await
        .expect("the later /v3 relay list");
    let exit = directory_exit(&client, &keys).await;

    assert_eq!(
        exit.exit_x25519_multihop_pubkey, DIRECTORY_KEY,
        "only the latest verified relay list speaks for the exit's seal keys"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_supervised_redial_after_the_exit_rotated_seals_to_the_key_the_client_verified_since() {
    let fleet = Fleet::new();
    let node_key = LegacyKey::from_bytes(&[9; 32]);
    let (addr, keys, exit_node, rotation) =
        warren_test_support::spawn_rotating_multihop_exit(node_key.clone()).await;
    let routes = Routes::default();
    routes.serve("/v2/multihop/directory", fleet.directory(addr, &keys));
    routes.serve(
        "/v3/exits",
        fleet.relay_list(7, vec![certifying(&node_key, &keys, keys.x25519_pubkey)]),
    );
    let client = fleet.client(&routes);
    client
        .fetch_exits()
        .await
        .expect("the first /v3 relay list");
    let exit = directory_exit(&client, &keys).await;
    let proxy = client
        .start_proxy_supervised(
            &Circuit::SingleHop(exit),
            &ProxyConfig {
                socks5: "127.0.0.1:0".parse().unwrap(),
                ..ProxyConfig::default()
            },
        )
        .await
        .expect("the supervised proxy");
    let mut state = proxy.watch_state();
    tokio::time::timeout(
        Duration::from_secs(10),
        state.wait_for(|now| *now == ConnectionState::Connected),
    )
    .await
    .expect("the first session")
    .expect("the supervisor runs");

    let rotated = rotation.rotate();
    routes.serve(
        "/v3/exits",
        fleet.relay_list(8, vec![certifying(&node_key, &keys, rotated)]),
    );
    client
        .fetch_exits()
        .await
        .expect("the relay list certifying the new key");
    let opened = exit_node.seen().len();
    rotation.drop_sessions();

    let resealed = tokio::time::timeout(Duration::from_secs(20), async {
        while exit_node.seen().len() == opened {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        resealed.is_ok(),
        "the redial seals to the key the exit certifies now: the one read when the session \
         began is erased, and the exit refuses every setup sealed to it"
    );
}
