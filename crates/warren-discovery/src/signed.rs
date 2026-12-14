//! Signed relay-list verification, delegated to the neutral
//! `warren-discovery-core` crate (the single verifier, shared with the backend).
//! Keeps the SDK-facing flat `RelayList` / `VerifiedRelayList` (projected from
//! the neutral's rich `WarrenRelay` model) so the SDK's public API is unchanged.

use warren_discovery_core::WarrenRelay;

pub use warren_discovery_core::{
    JsonEgress, JsonEndpoint, JsonListener, JsonLocation, JsonNode, SIGNED_VERSION, SignedError,
    SignedRelayList, sign_relay_list,
};

use crate::relay::{Location, Relay, RelayList};

/// Verified relay list: the SDK's flat `Relay` model plus the freshness metadata
/// the caller enforces (`generation` anti-rollback, `expires_at`).
#[derive(Debug, Clone)]
pub struct VerifiedRelayList {
    /// Resolved relays (flat client model).
    pub relays: RelayList,
    /// Monotonic content version (anti-rollback high-water mark).
    pub generation: u64,
    /// Unix epoch seconds the list was signed.
    pub signed_at: u64,
    /// Unix epoch seconds the list expires.
    pub expires_at: u64,
    /// Hex of the server key that signed this list (for TOFU pinning).
    pub server_pubkey_hex: String,
}

impl VerifiedRelayList {
    /// True once `now_unix_secs` reaches `expires_at`.
    #[must_use]
    pub fn is_expired(&self, now_unix_secs: u64) -> bool {
        now_unix_secs >= self.expires_at
    }
}

/// Projects the neutral verifier's rich `WarrenRelay` to the SDK's flat `Relay`.
/// The client dials the single derived endpoint; the rich entry/relay/exit
/// listener structure is not needed by the userland datapath.
fn relay_from_warren(wr: &WarrenRelay) -> Relay {
    let addrs = wr.endpoint_addr().ip_addrs().collect();
    let location = Location::new(wr.location().country_code(), wr.location().city());
    Relay::new(
        *wr.endpoint_id().as_bytes(),
        crate::exit_id::ExitId::from_bytes(*wr.exit_id().as_bytes()),
        addrs,
        location,
        wr.weight(),
        wr.is_active(),
    )
    .with_stale(wr.is_stale())
    .with_ipv6_egress(wr.egress_v6())
    .with_cover_domain(wr.endpoint_addr().cover_domain.clone())
    .with_port_forward(wr.port_forward())
    // The v10 carrier flag rides inside `endpoint_addr` (only set when the
    // signed roster carried `Some(true)`), mirroring `cover_domain`.
    .with_tcp_fallback(if wr.endpoint_addr().tcp_fallback {
        Some(true)
    } else {
        None
    })
}

/// The list a `/v3/exits` read verified (`warren_api`'s `relay_list_v3`), in
/// the flat model, so both routes feed one selector.
impl From<warren_discovery_core::VerifiedRelayList> for VerifiedRelayList {
    fn from(verified: warren_discovery_core::VerifiedRelayList) -> Self {
        project(verified)
    }
}

fn project(v: warren_discovery_core::VerifiedRelayList) -> VerifiedRelayList {
    VerifiedRelayList {
        relays: RelayList::new(v.relays.relays().iter().map(relay_from_warren).collect())
            .with_evicted(v.evicted)
            .with_seal_rotations(v.seal_rotations),
        generation: v.generation,
        signed_at: v.signed_at,
        expires_at: v.expires_at,
        server_pubkey_hex: v.server_pubkey_hex,
    }
}

/// Verifies a signed relay list against a single pinned server key (None = TOFU).
///
/// # Errors
///
/// [`SignedError`] on any verification failure.
pub fn verify_signed_relay_list(
    s: &str,
    expected_server_pubkey: Option<&str>,
) -> Result<VerifiedRelayList, SignedError> {
    warren_discovery_core::verify_signed_relay_list(s, expected_server_pubkey).map(project)
}

/// Multi-key variant for pinned-key rotation (empty slice = TOFU).
///
/// # Errors
///
/// See [`SignedError`].
pub fn verify_signed_relay_list_any(
    s: &str,
    expected_server_pubkeys: &[&str],
) -> Result<VerifiedRelayList, SignedError> {
    warren_discovery_core::verify_signed_relay_list_any(s, expected_server_pubkeys).map(project)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use warren_discovery_core::warren_types::ExitId;
    use warren_discovery_core::{
        JsonEgress, JsonEndpoint, JsonListener, JsonLocation, JsonNode, sign_relay_list,
        sign_relay_list_v2,
    };

    fn node(port_forward: Option<bool>) -> JsonNode {
        JsonNode {
            id: "11".repeat(32),
            exit_id: ExitId::from_bytes([0xaa; 16]),
            location: JsonLocation {
                country: "NL".to_owned(),
                city: "Amsterdam".to_owned(),
            },
            weight: 100,
            active: true,
            egress: JsonEgress {
                ipv4: true,
                ipv6: false,
            },
            endpoints: vec![JsonEndpoint {
                addr: "50.7.46.90".to_owned(),
                family: "ipv4".to_owned(),
                listeners: vec![JsonListener {
                    port: 443,
                    transport: "quic".to_owned(),
                    alpn: "h3".to_owned(),
                }],
            }],
            cover_domain: None,
            port_forward,
            tcp_fallback: None,
            last_seen_unix: None,
            stale: None,
            name: None,
            provider: None,
            virt: None,
            asn: None,
            attestation_hex: None,
            relay_descriptor: None,
            exit_descriptor: None,
            edge_cert_sha256: None,
        }
    }

    #[test]
    fn a_v3_list_reaches_the_flat_model_with_the_relays_of_its_nodes() {
        use warren_discovery_core::suite_types::{
            AnchorKey, HolderSeed, KeyClass, KeyPurpose, PolicyRow, SigAlg, SigPolicy,
            SigningKey as AnchorSigningKey, TrustAnchor,
        };
        use warren_discovery_core::{
            EnvelopeTrust, RelayListV3, sign_relay_list_v3, verify_relay_list_v3,
        };

        let server = AnchorSigningKey::derive(
            &HolderSeed::from_bytes([0x0c; 32]),
            KeyClass::new("server").unwrap(),
            SigAlg::ANCHOR,
            KeyPurpose::Objects,
        )
        .unwrap();
        let trust = EnvelopeTrust {
            anchor: TrustAnchor::new(
                b"warren/test/server".to_vec(),
                1,
                vec![AnchorKey {
                    key: server.public_key().clone(),
                    purpose: KeyPurpose::Objects,
                }],
            ),
            row: PolicyRow::new(
                SigPolicy::Hybrid,
                vec![SigAlg::ANCHOR],
                vec![SigAlg::ANCHOR],
                Vec::new(),
            )
            .unwrap(),
        };
        let list = RelayListV3 {
            nodes: vec![node(Some(true))],
            generation: 4,
            signed_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            evicted: vec!["22".repeat(32)],
            seal_rotations: vec!["0a0b".to_owned()],
        };
        let raw = serde_json::to_string(&sign_relay_list_v3(&list, &[&server]).unwrap()).unwrap();

        let verified: VerifiedRelayList = verify_relay_list_v3(&raw, &trust)
            .expect("verify must pass")
            .into();

        assert_eq!(verified.generation, 4);
        assert_eq!(verified.expires_at, 1_700_086_400);
        let relays = verified.relays.relays();
        assert_eq!(relays.len(), 1);
        assert_eq!(relays[0].endpoint_id()[0], 0x11);
        assert_eq!(relays[0].port_forward(), Some(true));
        assert_eq!(
            verified.relays.evicted(),
            [warrenguard_wire::WarrenPubkey::from_bytes([0x22; 32])],
            "an exit the signed list names as evicted must reach the judge of the flat list"
        );
        assert_eq!(
            verified.relays.seal_rotations(),
            [vec![0x0a, 0x0b]],
            "the statements the signed list serves must reach the client that seals to them"
        );
    }

    #[test]
    fn signed_v9_list_projects_port_forward_capability_onto_flat_relay() {
        // doc 79: the v9 roster's per-exit NAT-PMP flag must reach the SDK's
        // flat `Relay` through the projection (JsonNode -> WarrenRelay -> Relay)
        // so the client can gate the port-forwarding feature.
        let key = SigningKey::from_bytes(&[0x07; 32]);
        let pin = hex::encode(key.verifying_key().as_bytes());
        let signed = sign_relay_list(
            vec![node(Some(true))],
            &key,
            1,
            1_700_000_000,
            1_700_086_400,
        );
        let json = serde_json::to_string(&signed).expect("serialize");

        let verified = verify_signed_relay_list(&json, Some(&pin)).expect("verify must pass");
        let relay = &verified.relays.relays()[0];
        assert_eq!(relay.port_forward(), Some(true));
        assert!(
            relay.supports_port_forward(),
            "enabled NAT-PMP is supported"
        );
    }

    #[test]
    fn signed_v9_list_without_flag_projects_as_unknown_and_unsupported() {
        let key = SigningKey::from_bytes(&[0x08; 32]);
        let pin = hex::encode(key.verifying_key().as_bytes());
        let signed = sign_relay_list(vec![node(None)], &key, 1, 1_700_000_000, 1_700_086_400);
        let json = serde_json::to_string(&signed).expect("serialize");

        let verified = verify_signed_relay_list(&json, Some(&pin)).expect("verify must pass");
        let relay = &verified.relays.relays()[0];
        assert_eq!(relay.port_forward(), None, "no flag surfaces as unknown");
        assert!(
            !relay.supports_port_forward(),
            "unknown capability is not supported for the gate"
        );
    }

    #[test]
    fn signed_v10_list_projects_tcp_fallback_capability_onto_flat_relay() {
        // roster v10: the per-exit TLS-over-TCP carrier flag must reach the
        // SDK's flat `Relay` through the projection (JsonNode -> WarrenRelay ->
        // Relay) so the client can gate the anti-censorship UDP->TCP fallback.
        let key = SigningKey::from_bytes(&[0x09; 32]);
        let pin = hex::encode(key.verifying_key().as_bytes());
        let mut carrier = node(None);
        carrier.tcp_fallback = Some(true);
        let signed = sign_relay_list(vec![carrier], &key, 1, 1_700_000_000, 1_700_086_400);
        let json = serde_json::to_string(&signed).expect("serialize");

        let verified = verify_signed_relay_list(&json, Some(&pin)).expect("verify must pass");
        let relay = &verified.relays.relays()[0];
        assert_eq!(relay.tcp_fallback(), Some(true));
        assert!(
            relay.supports_tcp_fallback(),
            "an advertised carrier is supported by the gate"
        );
    }

    #[test]
    fn signed_list_without_tcp_fallback_projects_as_unknown_and_unsupported() {
        let key = SigningKey::from_bytes(&[0x0a; 32]);
        let pin = hex::encode(key.verifying_key().as_bytes());
        let signed = sign_relay_list(vec![node(None)], &key, 1, 1_700_000_000, 1_700_086_400);
        let json = serde_json::to_string(&signed).expect("serialize");

        let verified = verify_signed_relay_list(&json, Some(&pin)).expect("verify must pass");
        let relay = &verified.relays.relays()[0];
        assert_eq!(relay.tcp_fallback(), None, "no flag surfaces as unknown");
        assert!(
            !relay.supports_tcp_fallback(),
            "unknown carrier capability is not supported for the gate"
        );
    }

    #[test]
    fn signed_v11_list_projects_each_nodes_stale_mark_onto_its_relay() {
        // A node past its heartbeat window is announced `stale: true` and
        // stays `active`: only this mark says it cannot be served.
        let key = SigningKey::from_bytes(&[0x0b; 32]);
        let pin = hex::encode(key.verifying_key().as_bytes());
        let mut stale = node(None);
        stale.stale = Some(true);
        let mut live = node(None);
        live.id = "22".repeat(32);
        live.stale = Some(false);
        let mut unmarked = node(None);
        unmarked.id = "33".repeat(32);
        let signed = sign_relay_list_v2(
            vec![live, stale, unmarked],
            &key,
            1,
            1_700_000_000,
            1_700_086_400,
        );
        let json = serde_json::to_string(&signed).expect("serialize");

        let verified = verify_signed_relay_list(&json, Some(&pin)).expect("verify must pass");

        let marks: Vec<(u8, bool, bool)> = verified
            .relays
            .relays()
            .iter()
            .map(|r| (r.endpoint_id()[0], r.is_stale(), r.is_active()))
            .collect();
        assert_eq!(
            marks,
            vec![(0x22, false, true), (0x11, true, true), (0x33, false, true)]
        );
    }
}
