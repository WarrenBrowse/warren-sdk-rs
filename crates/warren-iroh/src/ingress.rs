//! Who may reach the endpoint over the Warren path.
//!
//! The forwarded address space is small (a few exits times 16384 ports), and
//! any host that sends a QUIC Initial with the keeper's ALPN to a forwarded
//! port learns the endpoint id from the TLS handshake. Under
//! [`IngressPolicy::KnownPeers`] the transport drops every datagram whose
//! source IP is not admitted, before iroh sees it, so a scanner gets no answer
//! at all. An IP is admitted for a peer only as:
//!
//! - the address the application gave for it;
//! - its own address once proven (see [`crate::keeper`]), replaced when that
//!   address changes;
//! - its hello, for a while, one slot per endpoint id, if the application's
//!   introduction policy accepts that id or already holds a connection with
//!   it.
//!
//! The match is on the IP alone, on purpose: an exit without source-stable
//! mappings sends a peer's datagrams from a fresh random port per destination.
//! The cost of that choice: a host that shares an exit IP with one of your
//! peers (another subscriber on the same exit) passes the filter and can still
//! probe. The filter does nothing against a peer you talk to, or against the
//! relay path.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use iroh::EndpointId;

use crate::bucket::Bucket;

/// Who may reach the endpoint over the Warren path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum IngressPolicy {
    /// Only admitted source IPs (the default; see the module documentation).
    /// The first contact with a peer is then introduced over the relay, so
    /// this needs a relay.
    #[default]
    KnownPeers,
    /// Anyone. Needed when no relay is configured and peers find each other
    /// only by the addresses they exchange out of band; it leaves the
    /// endpoint id open to a scan of the forwarded port.
    Open,
}

/// Most introductions held at once: one per endpoint id, and a new id is
/// refused while the table is full, so no id can evict another's.
const MAX_INTRODUCED: usize = 64;
/// How long an introduction admits its IP when no application connection
/// follows it.
pub(crate) const INTRODUCTION_TTL: Duration = Duration::from_secs(120);
/// Hellos accepted across all senders: a burst, then one per second.
const HELLO_BURST: f64 = 16.0;
const HELLO_PER_SECOND: f64 = 1.0;
/// Hellos one endpoint id may send ahead of the shared budget: a burst, then
/// one every ten seconds. A peer introduces each address it moves to, which
/// happens rarely; one that repeats itself spends its own budget only.
const PEER_HELLO_BURST: f64 = 3.0;
const PEER_HELLOS_PER_SECOND: f64 = 0.1;

struct State {
    policy: IngressPolicy,
    /// IPs admitted on behalf of peers, counted per reason that needs them.
    known: HashMap<Ipv4Addr, usize>,
    /// One introduction per endpoint id.
    introduced: HashMap<EndpointId, Slot>,
    /// How many live introductions name each IP.
    introduced_ips: HashMap<Ipv4Addr, usize>,
    hellos: Bucket,
}

/// One endpoint id's introduction: its IP, when it lapses, and that id's own
/// hello budget, which goes with the slot.
struct Slot {
    ip: Ipv4Addr,
    until: Instant,
    hellos: Bucket,
}

/// The admitted source IPs, shared by the transport and the keeper.
#[derive(Clone)]
pub(crate) struct Ingress {
    state: Arc<RwLock<State>>,
    /// Counted outside the lock, so a flood of dropped datagrams cannot
    /// serialise the receive path on it.
    dropped: Arc<AtomicU64>,
}

impl Ingress {
    pub(crate) fn new(policy: IngressPolicy) -> Self {
        Self {
            state: Arc::new(RwLock::new(State {
                policy,
                known: HashMap::new(),
                introduced: HashMap::new(),
                introduced_ips: HashMap::new(),
                hellos: Bucket::new(HELLO_BURST, HELLO_PER_SECOND),
            })),
            dropped: Arc::default(),
        }
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether a datagram from `ip` reaches iroh; counts the ones dropped.
    pub(crate) fn admits(&self, ip: Ipv4Addr) -> bool {
        let admitted = {
            let state = self.read();
            state.policy == IngressPolicy::Open
                || state.known.contains_key(&ip)
                || state.introduced_ips.contains_key(&ip)
        };
        if !admitted {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        admitted
    }

    /// Admits `ip` for one more reason.
    pub(crate) fn admit(&self, ip: Ipv4Addr) {
        *self.write().known.entry(ip).or_default() += 1;
    }

    /// Withdraws one reason to admit `ip`.
    pub(crate) fn withdraw(&self, ip: Ipv4Addr) {
        let mut state = self.write();
        if let Some(count) = state.known.get_mut(&ip) {
            *count -= 1;
            if *count == 0 {
                state.known.remove(&ip);
            }
        }
    }

    /// Admits `ip` for [`INTRODUCTION_TTL`] on behalf of `id`, replacing
    /// `id`'s previous introduction. A hello spends `id`'s own budget first,
    /// then the shared one, and is refused when either is spent. A full table
    /// makes room by dropping the introduction renewed longest ago: holders
    /// that keep renewing cannot shut a first contact out, they can only push
    /// it out after renewing every other slot, at the shared budget's rate.
    pub(crate) fn introduce(&self, id: EndpointId, ip: Ipv4Addr) -> bool {
        self.introduce_at(id, ip, Instant::now())
    }

    fn introduce_at(&self, id: EndpointId, ip: Ipv4Addr, now: Instant) -> bool {
        let mut state = self.write();
        Self::prune_locked(&mut state, now);
        let own_budget = state
            .introduced
            .get(&id)
            .is_none_or(|slot| slot.hellos.has(now));
        if !own_budget || !state.hellos.take(now) {
            return false;
        }
        if !state.introduced.contains_key(&id) && state.introduced.len() >= MAX_INTRODUCED {
            let stalest = state
                .introduced
                .iter()
                .min_by_key(|(_, slot)| slot.until)
                .map(|(id, slot)| (*id, slot.ip));
            if let Some((stalest, old_ip)) = stalest {
                state.introduced.remove(&stalest);
                Self::forget_ip(&mut state, old_ip);
            }
        }
        let mut hellos = match state.introduced.remove(&id) {
            Some(old) => {
                Self::forget_ip(&mut state, old.ip);
                old.hellos
            }
            None => Bucket::new(PEER_HELLO_BURST, PEER_HELLOS_PER_SECOND),
        };
        hellos.take(now);
        state.introduced.insert(
            id,
            Slot {
                ip,
                until: now + INTRODUCTION_TTL,
                hellos,
            },
        );
        *state.introduced_ips.entry(ip).or_default() += 1;
        true
    }

    /// Drops the introductions that lapsed.
    pub(crate) fn prune(&self) {
        let mut state = self.write();
        Self::prune_locked(&mut state, Instant::now());
    }

    fn prune_locked(state: &mut State, now: Instant) {
        let lapsed: Vec<(EndpointId, Ipv4Addr)> = state
            .introduced
            .iter()
            .filter(|(_, slot)| slot.until <= now)
            .map(|(id, slot)| (*id, slot.ip))
            .collect();
        for (id, ip) in lapsed {
            state.introduced.remove(&id);
            Self::forget_ip(state, ip);
        }
    }

    fn forget_ip(state: &mut State, ip: Ipv4Addr) {
        if let Some(count) = state.introduced_ips.get_mut(&ip) {
            *count -= 1;
            if *count == 0 {
                state.introduced_ips.remove(&ip);
            }
        }
    }

    /// Datagrams dropped so far.
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        let state = self.read();
        state.known.len() + state.introduced.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(95, 216, 30, 1);

    fn id(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    #[test]
    fn known_peers_drops_an_unknown_source_and_counts_it() {
        let ingress = Ingress::new(IngressPolicy::KnownPeers);

        assert!(!ingress.admits(IP));
        assert_eq!(ingress.dropped(), 1);
        ingress.admit(IP);
        assert!(ingress.admits(IP));
    }

    #[test]
    fn an_admission_lasts_while_one_reason_still_needs_it() {
        let ingress = Ingress::new(IngressPolicy::KnownPeers);
        ingress.admit(IP);
        ingress.admit(IP);

        ingress.withdraw(IP);
        assert!(ingress.admits(IP));
        ingress.withdraw(IP);
        assert!(!ingress.admits(IP));
    }

    #[test]
    fn open_admits_anyone() {
        assert!(Ingress::new(IngressPolicy::Open).admits(IP));
    }

    #[test]
    fn one_id_holds_one_introduction_and_cannot_evict_another() {
        let ingress = Ingress::new(IngressPolicy::KnownPeers);
        assert!(ingress.introduce(id(1), IP));
        let other = Ipv4Addr::new(46, 101, 1, 1);

        assert!(ingress.introduce(id(2), other));
        assert!(
            ingress.introduce(id(2), Ipv4Addr::new(46, 101, 1, 2)),
            "its own slot, replaced"
        );

        assert!(ingress.admits(IP), "id 1's introduction stands");
        assert!(!ingress.admits(other), "id 2's previous one is gone");
        assert_eq!(ingress.len(), 2);
    }

    #[test]
    fn one_peer_repeating_hellos_cannot_spend_the_budget_of_everyone_else() {
        let ingress = Ingress::new(IngressPolicy::KnownPeers);
        let mut accepted = 0;
        for i in 0..40u32 {
            if ingress.introduce(id(1), Ipv4Addr::from(0x2E00_0000 + i)) {
                accepted += 1;
            }
        }

        assert!(
            accepted <= PEER_HELLO_BURST as usize,
            "{accepted} hellos from one peer in one burst"
        );
        for seed in 2..12 {
            assert!(
                ingress.introduce(id(seed), Ipv4Addr::new(46, 101, 1, seed)),
                "a stranger's first hello still finds budget"
            );
        }
    }

    #[test]
    fn holders_renewing_a_full_table_cannot_shut_a_first_contact_out() {
        let ingress = Ingress::new(IngressPolicy::KnownPeers);
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        for i in 0..MAX_INTRODUCED {
            let squatter = id(u8::try_from(i).unwrap());
            assert!(ingress.introduce_at(squatter, Ipv4Addr::new(46, 101, 2, 1), at(i as u64)));
        }
        let newcomer = Ipv4Addr::new(46, 101, 3, 1);

        assert!(
            ingress.introduce_at(id(200), newcomer, at(64)),
            "a first contact finds a slot in a full table"
        );
        for s in 65..95 {
            let squatter = id(u8::try_from(s % MAX_INTRODUCED as u64).unwrap());
            let _ = ingress.introduce_at(squatter, Ipv4Addr::new(46, 101, 2, 1), at(s));
        }
        let state = ingress.read();
        assert!(
            state.introduced.contains_key(&id(200)),
            "and keeps it while the holders renew"
        );
    }

    #[test]
    fn the_table_and_the_hello_budget_are_bounded() {
        let ingress = Ingress::new(IngressPolicy::KnownPeers);
        let mut accepted = 0;
        for i in 0..200u32 {
            let seed = u8::try_from(i % 250).unwrap();
            if ingress.introduce(id(seed), Ipv4Addr::from(0x2E00_0000 + i)) {
                accepted += 1;
            }
        }

        assert!(
            accepted <= HELLO_BURST as usize + 1,
            "{accepted} hellos in one burst"
        );
        assert!(ingress.len() <= MAX_INTRODUCED);
    }
}
