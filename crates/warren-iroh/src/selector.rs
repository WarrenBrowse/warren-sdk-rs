//! Path selection: the Warren path first, then any other direct path, the
//! relay last.

use std::collections::HashSet;
use std::net::SocketAddrV4;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use iroh::endpoint::transports::{
    Addr, FourTuple, PathSelection, PathSelectionContext, PathSelector,
};

use crate::addr::{WARREN_TRANSPORT_ID, parse_warren_addr};

/// Within one tier, a candidate must beat the current path by this much
/// before the selection moves, so jitter does not flap it.
const STICKINESS: Duration = Duration::from_millis(5);

/// Preference order, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Tier {
    /// A path over the Warren custom transport.
    Warren,
    /// Any other direct path (another custom transport; IP when an embedder
    /// kept it).
    Direct,
    /// A relay path.
    Relay,
}

pub(crate) fn tier(path: &FourTuple) -> Tier {
    match path.remote() {
        Addr::Custom(addr) if addr.id() == WARREN_TRANSPORT_ID => Tier::Warren,
        Addr::Relay(..) => Tier::Relay,
        _ => Tier::Direct,
    }
}

/// The tier of a connection path's remote address, as a connection reports it.
pub(crate) fn tier_of_transport_addr(addr: &iroh::TransportAddr) -> Tier {
    match addr {
        iroh::TransportAddr::Custom(custom) if custom.id() == WARREN_TRANSPORT_ID => Tier::Warren,
        iroh::TransportAddr::Relay(_) => Tier::Relay,
        _ => Tier::Direct,
    }
}

/// One candidate as the choice sees it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Candidate {
    pub(crate) tier: Tier,
    pub(crate) rtt: Duration,
    pub(crate) is_current: bool,
}

/// The index of the candidate to switch to, or `None` to keep the current one.
///
/// The best tier wins outright, the relay giving way the moment a Warren path
/// carries anything; inside a tier the lowest RTT wins, by [`STICKINESS`].
pub(crate) fn choose(candidates: &[Candidate]) -> Option<usize> {
    let key = |c: &Candidate| (c.tier, c.rtt);
    let best = (0..candidates.len()).min_by_key(|&i| key(&candidates[i]))?;
    let current = candidates
        .iter()
        .filter(|c| c.is_current)
        .min_by_key(|c| key(c));
    let Some(current) = current else {
        return Some(best);
    };
    let best_c = candidates[best];
    if best_c.tier != current.tier || best_c.rtt + STICKINESS <= current.rtt {
        Some(best)
    } else {
        None
    }
}

/// Whether to keep a Warren selection whose path is gone rather than move to
/// what is left.
///
/// iroh sends a new connection's first datagrams only along the selected
/// path, and opens a path on a live connection only when a selection names it.
/// So once the relay is selected, nothing this side does reopens a Warren
/// path: only a new connection from the peer over Warren (its call-in) gives
/// the selection a Warren path to pick. Keeping
/// the lost Warren path selected (the relay still carries the data meanwhile,
/// since QUIC uses a backup path whenever no available one is validated) lets
/// the keeper's next control connection go out over Warren, and iroh then
/// reopens the path on every connection. Kept only for a peer name this
/// endpoint can dial (its forwarded address, never the mapping a peer reached
/// us from) and only while nothing but a relay remains. The keeper bounds the
/// hold: it holds a name only for a peer that ever held a control connection
/// with it (one that can take part in a regain), and withdraws it (and has the
/// peer dial back, which makes iroh select again) when the peer announces it
/// has no Warren address, or once the path has been lost for the keeper's
/// hold (8 s, whoever's tunnel lost it; the keeper says why it is short).
/// iroh 1.5 selects again only on a path event or a new connection, and sends
/// a new connection's first datagrams only along the selected path, so while
/// the hold lasts no new connection to that peer opens; a hold nobody ends
/// would keep them on a path that is gone.
pub(crate) fn keep_lost_warren(
    current: Option<&FourTuple>,
    candidates: &[Candidate],
    is_peer_name: impl Fn(SocketAddrV4) -> bool,
) -> bool {
    let Some(current) = current else {
        return false;
    };
    let Addr::Custom(addr) = current.remote() else {
        return false;
    };
    let Some(name) = parse_warren_addr(&addr) else {
        return false;
    };
    !candidates.iter().any(|c| c.is_current)
        && candidates.iter().all(|c| c.tier == Tier::Relay)
        && is_peer_name(name)
}

/// The Warren addresses peers are dialed under, shared with the keeper.
pub(crate) type PeerNames = Arc<RwLock<HashSet<SocketAddrV4>>>;

/// The [`PathSelector`] a Warren endpoint installs.
#[derive(Debug, Default, Clone)]
pub struct WarrenPathSelector {
    names: PeerNames,
}

impl WarrenPathSelector {
    pub(crate) fn with_peer_names(names: PeerNames) -> Self {
        Self { names }
    }
}

impl PathSelector for WarrenPathSelector {
    fn select(&self, ctx: &PathSelectionContext<'_>) -> PathSelection {
        let current = ctx.current();
        let paths: Vec<_> = ctx
            .paths()
            .filter_map(|path| {
                let rtt = path.stats()?.rtt;
                Some((path, rtt))
            })
            .collect();
        let candidates: Vec<Candidate> = paths
            .iter()
            .map(|(path, rtt)| Candidate {
                tier: tier(path.network_path()),
                rtt: *rtt,
                is_current: Some(path.network_path()) == current,
            })
            .collect();
        let mut selection = PathSelection::none();
        let names = &self.names;
        let is_name = |addr| {
            names
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&addr)
        };
        if keep_lost_warren(current, &candidates, is_name) {
            return selection;
        }
        if let Some(index) = choose(&candidates) {
            selection.set(&paths[index].0);
        }
        selection
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(tier: Tier, rtt_ms: u64, is_current: bool) -> Candidate {
        Candidate {
            tier,
            rtt: Duration::from_millis(rtt_ms),
            is_current,
        }
    }

    #[test]
    fn a_warren_path_beats_a_faster_relay() {
        let candidates = [cand(Tier::Relay, 20, true), cand(Tier::Warren, 80, false)];

        assert_eq!(choose(&candidates), Some(1));
    }

    #[test]
    fn a_warren_path_beats_another_direct_path() {
        let candidates = [cand(Tier::Direct, 10, true), cand(Tier::Warren, 60, false)];

        assert_eq!(choose(&candidates), Some(1));
    }

    #[test]
    fn inside_a_tier_a_small_gain_keeps_the_current_path() {
        let candidates = [cand(Tier::Warren, 50, true), cand(Tier::Warren, 47, false)];

        assert_eq!(choose(&candidates), None);
    }

    #[test]
    fn inside_a_tier_a_clear_gain_moves_the_selection() {
        let candidates = [cand(Tier::Warren, 50, true), cand(Tier::Warren, 30, false)];

        assert_eq!(choose(&candidates), Some(1));
    }

    #[test]
    fn with_no_current_path_the_best_is_taken() {
        let candidates = [cand(Tier::Relay, 20, false), cand(Tier::Warren, 90, false)];

        assert_eq!(choose(&candidates), Some(1));
    }

    fn warren_path(addr: &str) -> FourTuple {
        FourTuple::from_remote(Addr::Custom(crate::addr::warren_addr(
            addr.parse().unwrap(),
        )))
    }

    #[test]
    fn a_lost_warren_path_to_a_dialable_peer_stays_selected_over_the_relay() {
        let current = warren_path("192.0.2.1:50000");
        let left = [cand(Tier::Relay, 20, false)];

        assert!(keep_lost_warren(Some(&current), &left, |_| true));
    }

    #[test]
    fn a_lost_warren_path_to_a_mapping_gives_way_to_the_relay() {
        let current = warren_path("192.0.2.1:50000");
        let left = [cand(Tier::Relay, 20, false)];

        assert!(!keep_lost_warren(Some(&current), &left, |_| false));
    }

    #[test]
    fn a_live_selection_or_another_direct_path_is_not_held() {
        let current = warren_path("192.0.2.1:50000");

        assert!(!keep_lost_warren(
            Some(&current),
            &[cand(Tier::Warren, 20, true)],
            |_| true
        ));
        assert!(!keep_lost_warren(
            Some(&current),
            &[cand(Tier::Warren, 20, false)],
            |_| true
        ));
        assert!(!keep_lost_warren(
            None,
            &[cand(Tier::Relay, 20, false)],
            |_| true
        ));
    }

    #[test]
    fn the_relay_is_taken_when_it_is_all_there_is() {
        assert_eq!(choose(&[cand(Tier::Relay, 20, false)]), Some(0));
        assert_eq!(choose(&[]), None);
    }
}
