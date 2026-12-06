//! Exit candidates, from the two signed views to a dial list.

use warren_sdk::Circuit;
use warren_sdk::discovery::{VerifiedEntry, VerifiedExit};

use crate::env::{CircuitKind, ExitFilter};
use crate::log::Log;
use crate::select::order_exits;

/// Why no candidate list could be built.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CandidateError {
    /// The signed relay list could not be fetched or verified.
    #[error("fetching the signed relay list failed")]
    RelayList(#[source] warren_sdk::SdkError),
    /// The multihop directory could not be fetched or verified.
    #[error("fetching the multihop directory failed")]
    Directory(#[source] warren_sdk::SdkError),
    /// Nothing survived the user's filters and the cross-check.
    #[error("no exit matches WARREN_EXITS (or the directory and relay list do not intersect)")]
    NoMatch,
    /// A multi circuit was asked and no entry relay may front any matching
    /// exit under the circuit policy. Never downgraded to a single hop.
    #[error(
        "WARREN_CIRCUIT=multi: no entry relay may front the exit(s) matching WARREN_EXITS under \
         the circuit policy (a relay sits in another country than its exit, and on another \
         network when the fleet spans several); a multi circuit is never dialed as a single hop"
    )]
    NoEntry,
}

/// Fetches both signed views, cross-checks them, applies the user's filters.
///
/// # Errors
///
/// See [`CandidateError`]. A daemon treats every one of them as a startup
/// failure: with no candidate there is nothing to dial and nothing to heal.
pub async fn candidate_circuits(
    client: &warren_sdk::DefaultClient,
    filters: &[ExitFilter],
    circuit: CircuitKind,
    log: Log,
) -> Result<Vec<Circuit>, CandidateError> {
    let selector = client
        .fetch_exits()
        .await
        .map_err(CandidateError::RelayList)?;
    let directory = client
        .fetch_multihop_directory_full()
        .await
        .map_err(CandidateError::Directory)?;

    // Trust the intersection only: a node present in the directory but
    // absent from the pinned relay list (or the reverse) is not dialed, as
    // an exit or as an entry relay.
    let listed: Vec<_> = selector.relays().iter().map(|r| r.endpoint_id()).collect();
    let cross_checked = vouched(directory.exits, &listed, |e| e.exit_ed25519_pubkey);
    let entries = vouched(directory.entries, &listed, |e| e.relay_ed25519_pubkey);

    let ordered = order_exits(
        cross_checked,
        filters,
        |e| e.country.clone(),
        |e| e.city.clone(),
    );
    if ordered.is_empty() {
        return Err(CandidateError::NoMatch);
    }
    for e in &ordered {
        log.info(&format!("  candidate: {} / {}", e.country, e.city));
    }
    // Only a multi circuit ranks entries, so only it reads the advisory: a
    // best-effort, unsigned hint that biases the order among policy-legal
    // entries and can never admit one.
    let advisory = match circuit {
        CircuitKind::Single => None,
        CircuitKind::Multi => client.fetch_path_quality().await,
    };
    let policy = directory.policy;
    let circuits = circuits_for(&ordered, circuit, &entries, |entries, exit| {
        client.select_multihop_entry_among(entries, exit, &policy, advisory.as_ref(), None)
    });
    if circuits.is_empty() {
        return Err(CandidateError::NoEntry);
    }
    if circuit == CircuitKind::Multi {
        for e in without_circuit(&ordered, &circuits) {
            log.info(&format!(
                "  no entry relay may front {} / {}: it is left out, never dialed directly",
                e.country, e.city
            ));
        }
    }
    Ok(circuits)
}

/// The `nodes` of a directory view whose Ed25519 `identity` the pinned relay
/// list names too. The two views are signed by different keys, so a node only
/// one of them names is one a single key could have minted. The identity's
/// type is the relay list's own, so its length is stated there alone.
fn vouched<T, Id: PartialEq>(nodes: Vec<T>, listed: &[Id], identity: impl Fn(&T) -> Id) -> Vec<T> {
    nodes
        .into_iter()
        .filter(|node| listed.contains(&identity(node)))
        .collect()
}

/// The exits of `exits` that no circuit of `circuits` leaves the network by.
fn without_circuit<'a>(exits: &'a [VerifiedExit], circuits: &[Circuit]) -> Vec<&'a VerifiedExit> {
    // A circuit through a relay carries the relay's address and key, and
    // keeps the id of the exit it leaves by.
    let leaves_by = |exit: &VerifiedExit| {
        circuits.iter().any(|circuit| match circuit {
            Circuit::SingleHop(dialed) | Circuit::MultiHop(dialed) => {
                dialed.exit_id == exit.exit_id
            }
        })
    };
    exits.iter().filter(|exit| !leaves_by(exit)).collect()
}

/// How many entry relays each exit is offered through.
pub const RELAYS_PER_EXIT: usize = 2;

/// The dial list of `exits`, in priority order.
///
/// `single` dials each exit itself and picks no entry.
///
/// `multi` offers each exit through up to [`RELAYS_PER_EXIT`] distinct entry
/// relays and never dials one directly: dialing it directly would let the
/// exit see the client address, the one thing a multi circuit promises it
/// never does. An exit no relay may front has no circuit. Two relays per exit
/// keep an exit reachable when one relay does not answer this host; the
/// failover judges each circuit on its own, and every circuit of an exit
/// leaves the network by that exit.
///
/// `pick` chooses one relay among `entries` for an exit and composes the
/// circuit (the client's path-aware pick, gated by the directory's circuit
/// policy).
pub fn circuits_for(
    exits: &[VerifiedExit],
    circuit: CircuitKind,
    entries: &[VerifiedEntry],
    mut pick: impl FnMut(&[VerifiedEntry], &VerifiedExit) -> Option<VerifiedExit>,
) -> Vec<Circuit> {
    if circuit == CircuitKind::Single {
        return exits.iter().cloned().map(Circuit::SingleHop).collect();
    }
    let mut relayed = Vec::new();
    for exit in exits {
        let mut left: Vec<VerifiedEntry> = entries.to_vec();
        for _ in 0..RELAYS_PER_EXIT {
            let Some(via) = pick(&left, exit) else {
                break;
            };
            // The dialed hop of a circuit through a relay carries that
            // relay's key: it leaves the next pick.
            left.retain(|e| e.relay_ed25519_pubkey != via.exit_ed25519_pubkey);
            relayed.push(Circuit::MultiHop(via));
        }
    }
    relayed
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Both fetches are network calls the daemon cannot make in a unit test;
    /// what is worth pinning here is that each failure keeps its own line, so
    /// an operator reading the startup error knows which signed view was
    /// missing.
    #[test]
    fn each_startup_refusal_names_what_was_missing() {
        assert_eq!(
            CandidateError::NoMatch.to_string(),
            "no exit matches WARREN_EXITS (or the directory and relay list do not intersect)"
        );
        let relay = CandidateError::RelayList(warren_sdk::SdkError::NoMultihopExit).to_string();
        let directory = CandidateError::Directory(warren_sdk::SdkError::NoMultihopExit).to_string();
        assert_ne!(relay, directory);
        assert!(relay.contains("relay list"), "{relay}");
        assert!(directory.contains("directory"), "{directory}");
        let no_entry = CandidateError::NoEntry.to_string();
        assert_ne!(no_entry, CandidateError::NoMatch.to_string());
        assert!(no_entry.contains("WARREN_CIRCUIT=multi"), "{no_entry}");
        assert!(no_entry.contains("entry relay"), "{no_entry}");
        assert!(
            no_entry.contains("never dialed as a single hop"),
            "{no_entry}"
        );
    }

    use warren_sdk::discovery::CircuitPolicy;

    fn exit(tag: u8, country: &str) -> VerifiedExit {
        VerifiedExit {
            exit_id: [tag; 16],
            exit_ed25519_pubkey: [tag; 32],
            exit_x25519_multihop_pubkey: [tag; 32],
            endpoint: format!("198.51.100.{tag}:443").parse().unwrap(),
            endpoint_v6: None,
            country: country.to_owned(),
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

    fn entry(tag: u8, country: &str) -> VerifiedEntry {
        VerifiedEntry {
            relay_ed25519_pubkey: [tag; 32],
            endpoint: format!("198.51.100.{tag}:443").parse().unwrap(),
            endpoint_v6: None,
            country: country.to_owned(),
            asn: 0,
            city: "City".to_owned(),
            weight: 100,
            cover_domain: None,
            tcp_fallback: false,
            edge_cert_sha256: None,
            exit_id: [tag; 16],
        }
    }

    /// The directory names the nodes and so does the relay list, under another
    /// key. A node the relay list does not name is dialed neither as an exit
    /// nor as the entry relay of a circuit, where it would be the hop that
    /// sees this host's address.
    #[test]
    fn a_node_the_relay_list_does_not_name_is_kept_out_as_an_exit_and_as_a_relay() {
        let listed = [[1u8; 32], [3u8; 32]];
        let exits = vouched(
            vec![exit(1, "DE"), exit(2, "DE"), exit(3, "NL")],
            &listed,
            |e| e.exit_ed25519_pubkey,
        );
        assert_eq!(
            exits.iter().map(|e| e.exit_id).collect::<Vec<_>>(),
            vec![[1; 16], [3; 16]]
        );
        let entries = vouched(fleet().to_vec(), &listed, |e| e.relay_ed25519_pubkey);
        assert_eq!(
            entries.iter().map(|e| e.exit_id).collect::<Vec<_>>(),
            vec![[1; 16], [3; 16]],
            "an entry relay passes the same cross-check as an exit"
        );
        assert!(vouched(fleet().to_vec(), &[], |e| e.relay_ed25519_pubkey).is_empty());
    }

    /// The first entry the policy permits, as the client's path-aware pick
    /// would with no history.
    fn first_legal(
        policy: &CircuitPolicy,
    ) -> impl FnMut(&[VerifiedEntry], &VerifiedExit) -> Option<VerifiedExit> + '_ {
        move |entries, exit| entries.iter().find_map(|e| exit.via_entry(e, policy))
    }

    /// `(address dialed, exit the circuit leaves by)` of each circuit.
    fn dialed(circuits: &[Circuit]) -> Vec<(String, [u8; 16])> {
        circuits
            .iter()
            .map(|c| match c {
                Circuit::SingleHop(x) | Circuit::MultiHop(x) => (x.endpoint.to_string(), x.exit_id),
            })
            .collect()
    }

    /// The exit's own node, a node of the exit's country, then three nodes
    /// elsewhere: the policy leaves the last three.
    fn fleet() -> [VerifiedEntry; 5] {
        [
            entry(1, "DE"),
            entry(2, "DE"),
            entry(3, "NL"),
            entry(4, "FR"),
            entry(5, "PL"),
        ]
    }

    #[test]
    fn single_dials_the_exits_themselves_and_picks_no_entry() {
        let exits = [exit(1, "DE"), exit(4, "FR")];
        let circuits = circuits_for(&exits, CircuitKind::Single, &fleet(), |_, _| {
            panic!("a single-hop circuit has no entry to pick")
        });
        assert_eq!(
            dialed(&circuits),
            vec![
                ("198.51.100.1:443".to_owned(), [1; 16]),
                ("198.51.100.4:443".to_owned(), [4; 16]),
            ]
        );
        assert!(circuits.iter().all(|c| matches!(c, Circuit::SingleHop(_))));
        assert!(without_circuit(&exits, &circuits).is_empty());
    }

    /// `multi` asks for two hops: no circuit of the list lets the exit see
    /// this host's address, whatever answers and whatever does not. The
    /// address dialed is the relay's, the circuit still leaves by the exit
    /// asked for, and each exit is offered through two distinct relays of
    /// another country, so one relay that does not answer costs no exit.
    #[test]
    fn multi_dials_every_exit_through_an_entry_relay() {
        let policy = CircuitPolicy::from_asns([0]);
        let circuits = circuits_for(
            &[exit(1, "DE"), exit(4, "FR")],
            CircuitKind::Multi,
            &fleet(),
            first_legal(&policy),
        );
        assert_eq!(
            dialed(&circuits),
            vec![
                ("198.51.100.3:443".to_owned(), [1; 16]),
                ("198.51.100.4:443".to_owned(), [1; 16]),
                ("198.51.100.1:443".to_owned(), [4; 16]),
                ("198.51.100.2:443".to_owned(), [4; 16]),
            ],
            "a multi circuit must dial the entry relay, never the exit itself"
        );
        assert!(circuits.iter().all(|c| matches!(c, Circuit::MultiHop(_))));
    }

    /// Dialing the exit directly when no entry may front it would be a single
    /// hop under a multi label: the exit would see the client address, which
    /// is what `multi` promises it never does. The exit is named as left out,
    /// so the startup log lists what is dialed and nothing more.
    #[test]
    fn multi_drops_an_exit_no_entry_may_front_rather_than_dial_it_directly() {
        let policy = CircuitPolicy::from_asns([0]);
        let exits = [exit(1, "DE"), exit(4, "FR")];
        let german_relays = [entry(1, "DE"), entry(2, "DE")];
        let circuits = circuits_for(
            &exits,
            CircuitKind::Multi,
            &german_relays,
            first_legal(&policy),
        );
        assert_eq!(
            dialed(&circuits),
            vec![
                ("198.51.100.1:443".to_owned(), [4; 16]),
                ("198.51.100.2:443".to_owned(), [4; 16]),
            ],
            "the German exit has no relay abroad: it has no circuit at all"
        );
        assert_eq!(
            without_circuit(&exits, &circuits)
                .iter()
                .map(|e| e.exit_id)
                .collect::<Vec<_>>(),
            vec![[1; 16]]
        );

        let none = circuits_for(
            &exits[..1],
            CircuitKind::Multi,
            &german_relays,
            first_legal(&policy),
        );
        assert!(
            none.is_empty(),
            "a direct dial is no answer to a request for two hops"
        );
    }
}
