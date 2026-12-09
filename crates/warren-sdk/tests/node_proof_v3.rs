//! A dial to a node the verified `/v3` directory names with a composite
//! identity requires the node proof `/v2` on that connection; a node the
//! directory names by its Ed25519 key alone, or any node of a directory read
//! under `/v2`, is dialed as before.

use std::net::SocketAddr;

use ed25519_dalek::{Signer, SigningKey as LegacyKey};
use warren_discovery_core::suite_types::{
    AnchorKey, HolderSeed, KeyClass, KeyPurpose, PolicyRow, SigAlg, SigPolicy, SigningKey,
    TrustAnchor,
};
use warren_discovery_core::{
    DirectoryTrustV3, EnvelopeTrust, JsonTypedKey, MultiHopDirectoryDraft, NodeEntry, NodeExtrasV3,
    mint_chain_v3, sign_directory_v3, sign_multihop_directory,
};
use warren_sdk::api::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use warren_sdk::identity::WarrenIdentity;
use warren_sdk::{SdkError, WarrenClient};
use warren_test_support::MultihopExitKeys;
use warren_transport::{KemSuite, MultihopError, SessionAdmission};
use warrenguard_multihop::directory_chain_v3::typed_public_key;
use warrenguard_multihop::{
    ExitDescriptorSigned, ExitId, RelayDescriptorSigned, exit_descriptor_signing_payload,
    relay_descriptor_signing_payload, sign_node_attestation, sign_operational_cert,
};

/// Serves the `/v3` and `/v2` directory copies by path.
#[derive(Clone)]
struct Routes {
    v3: Option<String>,
    v2: String,
}

impl HttpTransport for Routes {
    async fn execute(&self, req: HttpRequest) -> Result<HttpResponse, TransportError> {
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

fn composite(class: &'static str, seed: u8, suite: SigAlg) -> SigningKey {
    SigningKey::derive(
        &HolderSeed::from_bytes([seed; 32]),
        KeyClass::new(class).unwrap(),
        suite,
        KeyPurpose::Objects,
    )
    .unwrap()
}

/// The node's login key, as `KeyHolder::Node` derives it: the wallet suite.
fn node_key(seed: u8) -> SigningKey {
    composite("node", seed, SigAlg::WALLET)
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
            root: composite("root", 4, SigAlg::ANCHOR),
            operational: composite("operational", 5, SigAlg::ANCHOR),
            server: composite("server", 6, SigAlg::ANCHOR),
        }
    }

    fn window() -> (u64, u64) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        (now - 60, now + 6 * 3600)
    }

    /// The fake exit at `addr` as a fully vouched node of the fleet.
    fn node(&self, addr: SocketAddr, keys: &MultihopExitKeys) -> NodeEntry {
        let op = &self.op_legacy;
        let node_id = keys.exit_id;
        let exit_id = ExitId::from_bytes(node_id);
        NodeEntry {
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
                exit_x25519_multihop_pubkey: keys.x25519_pubkey,
                endpoint: Some(addr),
                cover_domain: None,
                signature: op
                    .sign(&exit_descriptor_signing_payload(
                        exit_id,
                        &keys.x25519_pubkey,
                    ))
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
        }
    }

    /// The `/v3` copy naming `node`, with `identity` as the node's identity
    /// keys beyond its Ed25519 one.
    fn v3(&self, node: NodeEntry, identity: Option<&SigningKey>) -> String {
        let (signed_at, expires_at) = Self::window();
        let extras = identity
            .map(|key| NodeExtrasV3 {
                node_id_hex: hex::encode(node.relay.relay_id),
                identity_keys: vec![JsonTypedKey::from(&typed_public_key(key))],
                seal_keys: Vec::new(),
            })
            .into_iter()
            .collect();
        let nodes = vec![node];
        let chain = mint_chain_v3(
            &nodes,
            extras,
            &self.op_legacy.verifying_key(),
            &[(&self.root, [1; 32])],
            &[(&self.operational, [2; 32])],
        )
        .expect("the chain mints");
        let draft = MultiHopDirectoryDraft {
            nodes: nodes.clone(),
            operational_pubkey_hex: hex::encode(self.op_legacy.verifying_key().as_bytes()),
            operational_cert_hex: String::new(),
            generation: 7,
            chain_v3: Some(chain),
        };
        let signed = sign_directory_v3(&draft, nodes, &[&self.server], signed_at, expires_at)
            .expect("the directory signs");
        serde_json::to_string(&signed).unwrap()
    }

    /// The `/v2` copy naming `node`.
    fn v2(&self, node: NodeEntry) -> String {
        let (signed_at, expires_at) = Self::window();
        let cert = sign_operational_cert(&self.root_legacy, &self.op_legacy.verifying_key());
        let signed = sign_multihop_directory(
            vec![node],
            &self.server_legacy,
            &self.op_legacy.verifying_key(),
            &cert,
            3,
            signed_at,
            expires_at,
        )
        .expect("the directory signs");
        serde_json::to_string(&signed).unwrap()
    }

    fn client(&self, routes: Routes) -> WarrenClient<Routes> {
        let (identity, _m) = WarrenIdentity::generate();
        WarrenClient::builder()
            .identity(identity)
            .api_base("https://api.example.test")
            .server_pubkey_pin(hex::encode(self.server_legacy.verifying_key().as_bytes()))
            .multihop_root_pubkey_pin(hex::encode(self.root_legacy.verifying_key().as_bytes()))
            .directory_trust_v3(DirectoryTrustV3 {
                server: trust(&self.server),
                root: trust(&self.root),
            })
            // The fake exits publish no ML-KEM key and admit the
            // wallet-signed request only.
            .min_suite(KemSuite::Dhkem)
            .session_admission(SessionAdmission::TokensOrWallet)
            .build_with_transport(routes)
            .expect("build")
    }
}

/// Reads the directory `routes` serves, then dials the fake exit through it.
async fn dial(
    fleet: &Fleet,
    routes: Routes,
    keys: &MultihopExitKeys,
) -> Result<std::net::Ipv4Addr, SdkError> {
    let client = fleet.client(routes);
    let dir = client
        .fetch_multihop_directory_full()
        .await
        .expect("a directory");
    let exit = dir
        .exits
        .iter()
        .find(|exit| exit.exit_id == keys.exit_id)
        .expect("the directory names the fake exit");
    let sink = client.connect_multihop(exit).await?;
    Ok(sink.session().assigned_ipv4())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_v3_directory_naming_a_composite_identity_refuses_a_node_without_the_proof() {
    let fleet = Fleet::new();
    let (addr, keys) =
        warren_test_support::spawn_fake_multihop_exit(LegacyKey::from_bytes(&[9; 32])).await;
    let node = fleet.node(addr, &keys);
    let routes = Routes {
        v3: Some(fleet.v3(node.clone(), Some(&node_key(0x31)))),
        v2: fleet.v2(node),
    };

    let err = dial(&fleet, routes, &keys)
        .await
        .expect_err("a node that does not prove the identity the directory names");

    assert!(
        matches!(err, SdkError::Multihop(MultihopError::RelayIdentity(_))),
        "got {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_v3_directory_naming_a_composite_identity_admits_the_node_that_proves_it() {
    let fleet = Fleet::new();
    let (addr, keys) = warren_test_support::spawn_proving_multihop_exit(
        LegacyKey::from_bytes(&[9; 32]),
        node_key(0x31),
    )
    .await;
    let node = fleet.node(addr, &keys);
    let routes = Routes {
        v3: Some(fleet.v3(node.clone(), Some(&node_key(0x31)))),
        v2: fleet.v2(node),
    };

    let assigned = dial(&fleet, routes, &keys)
        .await
        .expect("the node proves the identity the directory names");

    assert_eq!(assigned, std::net::Ipv4Addr::new(10, 66, 0, 2));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proof_by_another_key_set_than_the_directory_names_is_refused() {
    let fleet = Fleet::new();
    let (addr, keys) = warren_test_support::spawn_proving_multihop_exit(
        LegacyKey::from_bytes(&[9; 32]),
        node_key(0x32),
    )
    .await;
    let node = fleet.node(addr, &keys);
    let routes = Routes {
        v3: Some(fleet.v3(node.clone(), Some(&node_key(0x31)))),
        v2: fleet.v2(node),
    };

    let err = dial(&fleet, routes, &keys)
        .await
        .expect_err("a proof by a key set the directory does not name");

    assert!(
        matches!(err, SdkError::Multihop(MultihopError::RelayIdentity(_))),
        "got {err:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_the_v3_directory_names_by_its_ed25519_key_alone_is_dialed_as_before() {
    // A node not yet upgraded: its identity is the TLS key, and it sends no
    // proof.
    let fleet = Fleet::new();
    let (addr, keys) =
        warren_test_support::spawn_fake_multihop_exit(LegacyKey::from_bytes(&[9; 32])).await;
    let node = fleet.node(addr, &keys);
    let routes = Routes {
        v3: Some(fleet.v3(node.clone(), None)),
        v2: fleet.v2(node),
    };

    dial(&fleet, routes, &keys)
        .await
        .expect("no proof is asked of a node named by its TLS key alone");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_directory_read_under_v2_asks_no_node_for_a_proof() {
    let fleet = Fleet::new();
    let (addr, keys) =
        warren_test_support::spawn_fake_multihop_exit(LegacyKey::from_bytes(&[9; 32])).await;
    let node = fleet.node(addr, &keys);
    let routes = Routes {
        v3: None,
        v2: fleet.v2(node),
    };

    dial(&fleet, routes, &keys)
        .await
        .expect("a /v2 directory names no identity beyond the TLS key");
}
