//! Exit candidates, from the two signed views to a dial list.

use warren_sdk::Circuit;
use warren_sdk::discovery::VerifiedExit;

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
        "no entry relay may front the exit(s) matching WARREN_EXITS under the circuit policy; \
         a multi circuit is never dialed as a single hop"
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

    // Trust the intersection only: an exit present in the directory but
    // absent from the pinned relay list (or the reverse) is not dialed.
    let cross_checked: Vec<VerifiedExit> = directory
        .exits
        .iter()
        .filter(|e| {
            selector
                .relays()
                .iter()
                .any(|r| r.endpoint_id() == e.exit_ed25519_pubkey)
        })
        .cloned()
        .collect();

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
    let dialed = dial_list(ordered, circuit, |exit| {
        client.select_multihop_entry(&directory, exit, advisory.as_ref(), None)
    });
    if dialed.is_empty() {
        return Err(CandidateError::NoEntry);
    }
    Ok(dialed
        .into_iter()
        .map(|exit| match circuit {
            CircuitKind::Single => Circuit::SingleHop(exit),
            CircuitKind::Multi => Circuit::MultiHop(exit),
        })
        .collect())
}

/// The descriptors to dial, in the candidates' order, for a circuit shape.
///
/// A single hop dials each exit itself. A multi hop dials each exit through
/// the entry relay `front` picks for it, and drops an exit no entry may
/// legally front: dialing it directly would let the exit see the client
/// address, the one thing a multi circuit promises it never does.
pub(crate) fn dial_list<T>(
    ordered: Vec<T>,
    circuit: CircuitKind,
    front: impl FnMut(&T) -> Option<T>,
) -> Vec<T> {
    match circuit {
        CircuitKind::Single => ordered,
        CircuitKind::Multi => ordered.iter().filter_map(front).collect(),
    }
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
        assert!(no_entry.contains("entry relay"), "{no_entry}");
        assert!(
            no_entry.contains("never dialed as a single hop"),
            "{no_entry}"
        );
    }

    /// `(node, fronted by)`: an exit as the directory lists it is fronted by
    /// nothing, the client dials the node itself.
    type Hop = (&'static str, Option<&'static str>);

    fn exits() -> Vec<Hop> {
        vec![("fr-par", None), ("de-fsn", None), ("nl-ams", None)]
    }

    /// Fronts every exit by an entry relay of its own, as
    /// `select_multihop_entry` does when the policy admits one.
    fn front_all(exit: &Hop) -> Option<Hop> {
        Some((exit.0, Some("entry")))
    }

    #[test]
    fn multi_dials_every_exit_through_an_entry_relay() {
        let dialed = dial_list(exits(), CircuitKind::Multi, front_all);
        assert_eq!(
            dialed,
            vec![
                ("fr-par", Some("entry")),
                ("de-fsn", Some("entry")),
                ("nl-ams", Some("entry")),
            ],
            "a multi circuit must dial the entry relay, never the exit itself"
        );
    }

    /// Dialing the exit directly when no entry may front it would be a single
    /// hop under a multi label: the exit would see the client address, which
    /// is what `multi` promises it never does.
    #[test]
    fn multi_drops_an_exit_no_entry_may_front_rather_than_dial_it_directly() {
        let dialed = dial_list(exits(), CircuitKind::Multi, |exit: &Hop| {
            (exit.0 != "de-fsn").then_some((exit.0, Some("entry")))
        });
        assert_eq!(
            dialed,
            vec![("fr-par", Some("entry")), ("nl-ams", Some("entry"))]
        );
    }

    #[test]
    fn single_dials_the_exits_themselves_and_picks_no_entry() {
        let dialed = dial_list(exits(), CircuitKind::Single, |_: &Hop| {
            panic!("a single-hop circuit has no entry to pick")
        });
        assert_eq!(dialed, exits());
    }
}
