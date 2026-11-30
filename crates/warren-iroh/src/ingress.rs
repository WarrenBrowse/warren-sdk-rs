//! Who may reach the endpoint over the Warren path.
//!
//! The forwarded address space is small (a few exits times 16384 ports), and
//! any host that sends a QUIC Initial with the keeper's ALPN to a forwarded
//! port learns the endpoint id from the TLS handshake. Under
//! [`IngressPolicy::KnownPeers`] the transport drops every datagram whose
//! source IP is not the IP of an address this endpoint learned from an
//! authenticated peer or was given by the application, before iroh sees it, so
//! a scanner gets no answer at all.
//!
//! The match is on the IP alone, on purpose: an exit without source-stable
//! mappings sends a peer's datagrams from a fresh random port per destination.
//! The cost of that choice: a host that shares an exit IP with one of your
//! peers (another subscriber on the same exit) passes the filter and can still
//! probe. The filter does nothing against a peer you talk to, or against the
//! relay path.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

/// Who may reach the endpoint over the Warren path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum IngressPolicy {
    /// Only source IPs of addresses learned from authenticated peers or given
    /// by the application (the default). The first contact with a peer is
    /// then introduced over the relay, so this needs a relay.
    #[default]
    KnownPeers,
    /// Anyone. Needed when no relay is configured and peers find each other
    /// only by the addresses they exchange out of band; it leaves the
    /// endpoint id open to a scan of the forwarded port.
    Open,
}

/// Most source IPs admitted by an introduction at once.
const MAX_INTRODUCED: usize = 64;
/// How long an introduction admits its IP when no application connection
/// follows it.
pub(crate) const INTRODUCTION_TTL: Duration = Duration::from_secs(120);

#[derive(Default)]
struct State {
    policy: IngressPolicy,
    /// IPs admitted on behalf of peers (by the application or an
    /// authenticated announcement), counted per peer that needs them.
    known: HashMap<Ipv4Addr, usize>,
    /// IPs admitted by an introduction, with when the admission lapses.
    introduced: VecDeque<(Ipv4Addr, Instant)>,
    dropped: u64,
}

/// The admitted source IPs, shared by the transport and the keeper.
#[derive(Clone, Default)]
pub(crate) struct Ingress(Arc<RwLock<State>>);

impl Ingress {
    pub(crate) fn new(policy: IngressPolicy) -> Self {
        let ingress = Self::default();
        ingress.write().policy = policy;
        ingress
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, State> {
        self.0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether a datagram from `ip` reaches iroh; counts the ones dropped.
    pub(crate) fn admits(&self, ip: Ipv4Addr) -> bool {
        {
            let state = self.read();
            if state.policy == IngressPolicy::Open || state.known.contains_key(&ip) {
                return true;
            }
            let now = Instant::now();
            if state
                .introduced
                .iter()
                .any(|(i, until)| *i == ip && *until > now)
            {
                return true;
            }
        }
        self.write().dropped += 1;
        false
    }

    /// Admits `ip` for one more peer.
    pub(crate) fn admit(&self, ip: Ipv4Addr) {
        *self.write().known.entry(ip).or_default() += 1;
    }

    /// Withdraws one peer's admission of `ip`.
    pub(crate) fn withdraw(&self, ip: Ipv4Addr) {
        let mut state = self.write();
        if let Some(count) = state.known.get_mut(&ip) {
            *count -= 1;
            if *count == 0 {
                state.known.remove(&ip);
            }
        }
    }

    /// Admits `ip` for [`INTRODUCTION_TTL`], evicting the oldest introduction
    /// past [`MAX_INTRODUCED`].
    pub(crate) fn introduce(&self, ip: Ipv4Addr) {
        let mut state = self.write();
        let now = Instant::now();
        state
            .introduced
            .retain(|(i, until)| *until > now && *i != ip);
        if state.introduced.len() >= MAX_INTRODUCED {
            state.introduced.pop_front();
        }
        state.introduced.push_back((ip, now + INTRODUCTION_TTL));
    }

    /// Datagrams dropped so far.
    pub(crate) fn dropped(&self) -> u64 {
        self.read().dropped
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

    #[test]
    fn known_peers_drops_an_unknown_source_and_counts_it() {
        let ingress = Ingress::new(IngressPolicy::KnownPeers);

        assert!(!ingress.admits(IP));
        assert_eq!(ingress.dropped(), 1);
        ingress.admit(IP);
        assert!(ingress.admits(IP));
    }

    #[test]
    fn an_admission_lasts_while_one_peer_still_needs_it() {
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
    fn introductions_are_bounded() {
        let ingress = Ingress::new(IngressPolicy::KnownPeers);
        for i in 0..200u32 {
            ingress.introduce(Ipv4Addr::from(0x5F00_0000 + i));
        }

        assert_eq!(ingress.len(), MAX_INTRODUCED);
        assert!(ingress.admits(Ipv4Addr::from(0x5F00_0000 + 199)));
        assert!(!ingress.admits(Ipv4Addr::from(0x5F00_0000)));
    }
}
