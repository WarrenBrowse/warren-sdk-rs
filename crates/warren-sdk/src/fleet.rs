//! What the network serves, as a client reads it once before it connects.

use warren_discovery::{ExitSelector, Relay, VerifiedDirectory, VerifiedEntry, VerifiedExit};

/// The signed exit list and the signed multihop directory, read and verified
/// at one moment
/// ([`WarrenClient::fetch_fleet`](crate::WarrenClient::fetch_fleet)).
#[derive(Debug)]
#[non_exhaustive]
pub struct Fleet {
    /// The signed exit list, resolved.
    pub exits: ExitSelector,
    /// The signed multihop directory, its exits sealed to the keys the list
    /// certifies.
    pub directory: VerifiedDirectory,
}

impl Fleet {
    /// The directory's exits the signed list names too, in the directory's
    /// order: the ones an app may dial. The directory certifies who an exit
    /// is, down from the offline root where one is pinned; the list says
    /// which ones the API serves now.
    #[must_use]
    pub fn vouched_exits(&self) -> Vec<VerifiedExit> {
        self.vouched(&self.directory.exits, |relay, exit| {
            relay.endpoint_id() == exit.exit_ed25519_pubkey
        })
    }

    /// The directory's entry hops the signed list names too, under the rule
    /// of [`Self::vouched_exits`]: an entry sees the client's address.
    #[must_use]
    pub fn vouched_entries(&self) -> Vec<VerifiedEntry> {
        self.vouched(&self.directory.entries, |relay, entry| {
            relay.endpoint_id() == entry.relay_ed25519_pubkey
        })
    }

    fn vouched<N: Clone>(&self, nodes: &[N], names: impl Fn(&Relay, &N) -> bool) -> Vec<N> {
        nodes
            .iter()
            .filter(|node| self.exits.relays().iter().any(|relay| names(relay, node)))
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use warren_discovery::{CircuitPolicy, ExitId, Location, RelayList};

    use super::*;

    fn exit(tag: u8) -> VerifiedExit {
        VerifiedExit {
            exit_id: [tag; 16],
            exit_ed25519_pubkey: [tag; 32],
            exit_x25519_multihop_pubkey: [tag; 32],
            endpoint: SocketAddr::from(([198, 51, 100, tag], 443)),
            endpoint_v6: None,
            country: "DE".to_owned(),
            asn: 0,
            city: "City".to_owned(),
            weight: 100,
            dns_disabled: false,
            cover_domain: None,
            tcp_fallback: false,
            edge_cert_sha256: None,
            exit_mlkem768_pubkey: None,
        }
    }

    fn entry(tag: u8) -> VerifiedEntry {
        VerifiedEntry {
            relay_ed25519_pubkey: [tag; 32],
            endpoint: SocketAddr::from(([198, 51, 100, tag], 443)),
            endpoint_v6: None,
            country: "DE".to_owned(),
            asn: 0,
            city: "City".to_owned(),
            weight: 100,
            cover_domain: None,
            tcp_fallback: false,
            edge_cert_sha256: None,
            exit_id: [tag; 16],
        }
    }

    /// A directory of the nodes 1, 2 and 3 beside a list naming `listed`.
    fn fleet(listed: &[u8]) -> Fleet {
        let relays = listed
            .iter()
            .map(|&tag| {
                Relay::new(
                    [tag; 32],
                    ExitId::from_bytes([tag; 16]),
                    vec![SocketAddr::from(([198, 51, 100, tag], 443))],
                    Location::new("de", "City"),
                    100,
                    true,
                )
            })
            .collect();
        Fleet {
            exits: ExitSelector::new(RelayList::new(relays)),
            directory: VerifiedDirectory {
                exits: [1, 2, 3].map(exit).to_vec(),
                entries: [1, 2, 3].map(entry).to_vec(),
                policy: CircuitPolicy::from_asns([0]),
                generation: 1,
                signed_at: 0,
                expires_at: u64::MAX,
                dropped: 0,
                node_identities: Vec::new(),
                client_floor: None,
            },
        }
    }

    /// A node the list does not name is dialed neither as an exit nor as the
    /// entry of a circuit, where it would be the hop that sees the client's
    /// address.
    #[test]
    fn a_node_only_the_directory_names_is_kept_out_as_an_exit_and_as_an_entry() {
        let fleet = fleet(&[3, 1, 9]);

        let exits: Vec<_> = fleet.vouched_exits().iter().map(|e| e.exit_id[0]).collect();
        let entries: Vec<_> = fleet
            .vouched_entries()
            .iter()
            .map(|e| e.exit_id[0])
            .collect();

        assert_eq!(exits, [1, 3]);
        assert_eq!(entries, [1, 3]);
    }

    #[test]
    fn a_list_that_names_nobody_vouches_for_nobody() {
        let fleet = fleet(&[]);

        assert!(fleet.vouched_exits().is_empty());
        assert!(fleet.vouched_entries().is_empty());
    }
}
