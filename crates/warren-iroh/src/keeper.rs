//! Keeping the Warren path across exit failover.
//!
//! iroh 1.5 opens a path to a custom address only while a connection is being
//! set up, and its NAT traversal exchanges IP candidates only. So when a
//! Warren peer's public address moves (its exit failed over, the mapping is on
//! a new exit), nothing in iroh learns the new address or opens a path to it:
//! the connection survives on its relay path and stays there.
//!
//! The keeper closes that gap with two moves over a small control protocol
//! ([`PATH_ALPN`]):
//!
//! - **Announce.** When this endpoint's own Warren address changes, it tells
//!   every peer it holds an application connection with, over a short control
//!   connection that rides whatever path is alive (the relay, typically).
//! - **Regain.** The Warren address a peer was first dialed at stays the name
//!   iroh knows it under; an announcement re-points that name at the peer's new
//!   address in the transport ([`crate::routes`]). When this endpoint is the
//!   client of an application connection with no Warren path, it dials a
//!   control connection to the peer by id: the selector has kept the lost
//!   Warren path selected, so that connection goes out over Warren, to the new
//!   address, and iroh then reopens the path on every client-side connection
//!   to the same remote, the application's included. The control connection
//!   is closed once the application connection runs over Warren.
//!
//! Only the client side of a connection can open paths in iroh, which is why a
//! peer whose address did NOT move still regains: its own address change is
//! what the other side announces, and its next regain dials it.

use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::{
    AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks, WeakConnectionHandle,
};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId, TransportAddr};
use tokio::time::Instant;

use crate::addr::{parse_warren_addr, warren_addrs, warren_transport_addr};
use crate::routes::Routes;
use crate::selector::{PeerNames, Tier, tier_of_transport_addr};

/// The control protocol's ALPN. Both peers must accept it for the path to be
/// kept across failover (see [`crate::WarrenEndpoint::path_protocol`]).
pub const PATH_ALPN: &[u8] = b"warren-iroh/path/0";

/// Version byte of an announcement.
const ANNOUNCE_VERSION: u8 = 1;
/// Most addresses one announcement carries.
const MAX_ANNOUNCED: usize = 4;
/// Largest announcement read: version, count, addresses.
const MAX_ANNOUNCE_LEN: usize = 2 + MAX_ANNOUNCED * 6;
/// How often the keeper looks for connections to regain.
pub(crate) const TICK: Duration = Duration::from_millis(500);
/// First delay between two regain attempts to one peer, doubled after each
/// attempt that does not take, up to [`MAX_BACKOFF`].
const FIRST_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// How long a control connection may take to establish. Below the path idle
/// timeout, so an announcement whose first attempt went down a path that died
/// with our exit is retried once that path is given up and the relay selected.
const DIAL_BUDGET: Duration = Duration::from_secs(4);
/// Attempts at delivering one announcement, [`ANNOUNCE_RETRY`] apart.
const ANNOUNCE_ATTEMPTS: u32 = 10;
const ANNOUNCE_RETRY: Duration = Duration::from_secs(2);
/// How long a regain control connection is held for the application
/// connection to move onto the new path.
const HOLD_BUDGET: Duration = Duration::from_secs(10);
/// How long the accepting side keeps a control connection that carries no
/// announcement (a warm-up or a regain): the dialing side closes it first.
const SERVE_HOLD: Duration = Duration::from_secs(5);

/// Encodes an announcement of `addrs` (at most [`MAX_ANNOUNCED`] are kept).
pub(crate) fn encode_announcement(addrs: &[SocketAddrV4]) -> Vec<u8> {
    let addrs = &addrs[..addrs.len().min(MAX_ANNOUNCED)];
    let mut out = Vec::with_capacity(2 + addrs.len() * 6);
    out.push(ANNOUNCE_VERSION);
    out.push(u8::try_from(addrs.len()).unwrap_or(0));
    for addr in addrs {
        out.extend_from_slice(&addr.ip().octets());
        out.extend_from_slice(&addr.port().to_be_bytes());
    }
    out
}

/// Decodes an announcement; `None` for anything malformed (a peer's bytes are
/// untrusted input). An empty list is valid: the peer has no Warren address.
pub(crate) fn decode_announcement(bytes: &[u8]) -> Option<Vec<SocketAddrV4>> {
    let (&version, rest) = bytes.split_first()?;
    let (&count, body) = rest.split_first()?;
    let count = usize::from(count);
    if version != ANNOUNCE_VERSION || count > MAX_ANNOUNCED || body.len() != count * 6 {
        return None;
    }
    Some(
        body.chunks_exact(6)
            .map(|c| {
                SocketAddrV4::new(
                    std::net::Ipv4Addr::new(c[0], c[1], c[2], c[3]),
                    u16::from_be_bytes([c[4], c[5]]),
                )
            })
            .collect(),
    )
}

/// Whether the connection's selected path is a Warren path.
#[must_use]
pub fn is_warren_direct(conn: &Connection) -> bool {
    conn.paths().iter().any(|path| {
        path.is_selected() && tier_of_transport_addr(path.remote_addr()) == Tier::Warren
    })
}

#[derive(Default)]
struct Peer {
    /// The Warren address iroh knows the peer under: the first one learned.
    name: Option<SocketAddrV4>,
    /// Application connections (never the control ones).
    conns: Vec<WeakConnectionHandle>,
    next_attempt: Option<Instant>,
    backoff: Option<Duration>,
    regaining: bool,
}

#[derive(Default)]
struct KeeperState {
    peers: HashMap<EndpointId, Peer>,
    /// Live control connections. Each rides one Warren path, so when this
    /// endpoint's own address moves they are closed at once: iroh selects
    /// among the paths of every connection to a peer and does not reselect
    /// when a connection closes, so a lingering control connection would keep
    /// a dead Warren path selected for the application connection too.
    controls: Vec<WeakConnectionHandle>,
    /// Bumped on every own-address change, so a retried announcement stops
    /// once a newer one replaces it.
    announcement: u64,
}

/// Shared between the hooks, the control-protocol handler and the loop.
#[derive(Clone, Default)]
pub(crate) struct Keeper {
    state: Arc<Mutex<KeeperState>>,
    endpoint: Arc<OnceLock<Endpoint>>,
    lookup: MemoryLookup,
    routes: Routes,
    names: PeerNames,
}

impl std::fmt::Debug for Keeper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keeper").finish_non_exhaustive()
    }
}

impl Keeper {
    pub(crate) fn new(lookup: MemoryLookup, routes: Routes, names: PeerNames) -> Self {
        Self {
            lookup,
            routes,
            names,
            ..Self::default()
        }
    }

    pub(crate) fn set_endpoint(&self, endpoint: Endpoint) {
        let _ = self.endpoint.set(endpoint);
    }

    fn with_peer<T>(&self, id: EndpointId, f: impl FnOnce(&mut Peer) -> T) -> T {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(state.peers.entry(id).or_default())
    }

    /// Records the Warren addresses a peer announced or was dialed at: the
    /// first becomes the name iroh knows it under, and that name is pointed
    /// at the newest address. Makes the next tick try it now.
    pub(crate) fn learn(&self, id: EndpointId, addrs: &[SocketAddrV4]) {
        let Some(&newest) = addrs.first() else {
            return;
        };
        let fresh_name = self.with_peer(id, |peer| {
            peer.next_attempt = None;
            peer.backoff = None;
            match peer.name {
                Some(name) => {
                    self.routes.point(name, newest);
                    None
                }
                None => {
                    peer.name = Some(newest);
                    Some(newest)
                }
            }
        });
        if let Some(name) = fresh_name {
            self.names
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(name);
            self.lookup
                .add_endpoint_info(EndpointAddr::from_parts(id, [warren_transport_addr(name)]));
        }
    }

    /// Adds an out-of-band address to the endpoint's lookup.
    pub(crate) fn lookup_add(&self, addr: EndpointAddr) {
        self.lookup.add_endpoint_info(addr);
    }

    /// Tells every peer with a live application connection about `addrs`.
    pub(crate) fn announce_all(&self, addrs: &[SocketAddrV4]) {
        let (peers, generation): (Vec<EndpointId>, u64) = {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.announcement += 1;
            let generation = state.announcement;
            for control in state.controls.drain(..).filter_map(|c| c.upgrade()) {
                control.close(0u32.into(), b"");
            }
            for peer in state.peers.values_mut() {
                peer.conns.retain(|c| c.upgrade().is_some());
                // Our address moved: whatever path we held may be gone too.
                peer.next_attempt = None;
                peer.backoff = None;
            }
            let peers = state
                .peers
                .iter()
                .filter(|(_, p)| !p.conns.is_empty())
                .map(|(id, _)| *id)
                .collect();
            (peers, generation)
        };
        let Some(endpoint) = self.endpoint.get().cloned() else {
            return;
        };
        for peer in peers {
            let endpoint = endpoint.clone();
            let message = encode_announcement(addrs);
            let keeper = self.clone();
            tokio::spawn(async move {
                for _ in 0..ANNOUNCE_ATTEMPTS {
                    if keeper.current_announcement() != generation
                        || announce(&endpoint, peer, &message).await.is_some()
                    {
                        return;
                    }
                    tokio::time::sleep(ANNOUNCE_RETRY).await;
                }
            });
        }
    }

    fn current_announcement(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .announcement
    }

    /// One pass: starts a regain toward every peer that needs one and is due.
    pub(crate) fn tick(&self, can_dial: bool) {
        let Some(endpoint) = self.endpoint.get().cloned() else {
            return;
        };
        let now = Instant::now();
        let mut due = Vec::new();
        {
            let mut state = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (id, peer) in &mut state.peers {
                peer.conns.retain(|c| c.upgrade().is_some());
                let clients: Vec<Connection> = peer
                    .conns
                    .iter()
                    .filter_map(WeakConnectionHandle::upgrade)
                    .filter(|c| c.side().is_client())
                    .collect();
                if clients.is_empty() || clients.iter().all(is_warren_direct) {
                    peer.backoff = None;
                    peer.next_attempt = None;
                    continue;
                }
                if !can_dial || peer.name.is_none() || peer.regaining {
                    continue;
                }
                if peer.next_attempt.is_some_and(|at| at > now) {
                    continue;
                }
                let backoff = peer.backoff.unwrap_or(FIRST_BACKOFF);
                peer.next_attempt = Some(now + backoff);
                peer.backoff = Some((backoff * 2).min(MAX_BACKOFF));
                peer.regaining = true;
                due.push((*id, clients));
            }
        }
        for (id, clients) in due {
            let keeper = self.clone();
            let endpoint = endpoint.clone();
            tokio::spawn(async move {
                regain(&endpoint, id, &clients).await;
                keeper.with_peer(id, |peer| peer.regaining = false);
            });
        }
    }

    /// Handles one control connection a peer opened: reads its announcement,
    /// if it carries one, then waits for the peer to close it.
    async fn serve_control(&self, conn: Connection) {
        let peer = conn.remote_id();
        if let Ok(Ok(mut stream)) = tokio::time::timeout(SERVE_HOLD, conn.accept_uni()).await
            && let Ok(bytes) = stream.read_to_end(MAX_ANNOUNCE_LEN).await
            && let Some(addrs) = decode_announcement(&bytes)
        {
            self.learn(peer, &addrs);
        }
        conn.close(0u32.into(), b"");
    }
}

/// Opens a control connection to `peer` over whatever path is alive and
/// delivers `message`.
async fn announce(endpoint: &Endpoint, peer: EndpointId, message: &[u8]) -> Option<()> {
    let conn = tokio::time::timeout(
        DIAL_BUDGET,
        endpoint.connect(
            EndpointAddr::from_parts(peer, std::iter::empty()),
            PATH_ALPN,
        ),
    )
    .await
    .ok()?
    .ok()?;
    let mut stream = conn.open_uni().await.ok()?;
    stream.write_all(message).await.ok()?;
    stream.finish().ok()?;
    let _ = tokio::time::timeout(HOLD_BUDGET, conn.closed()).await;
    Some(())
}

/// Dials a control connection to the peer by id. It goes out along the
/// remote's selected path, the lost Warren path the selector kept, now routed
/// to the peer's current address; its arrival makes iroh reopen that path on
/// `clients`. Held until one of them runs over Warren.
async fn regain(endpoint: &Endpoint, peer: EndpointId, clients: &[Connection]) {
    let target = EndpointAddr::from_parts(peer, std::iter::empty());
    let Ok(Ok(control)) =
        tokio::time::timeout(DIAL_BUDGET, endpoint.connect(target, PATH_ALPN)).await
    else {
        return;
    };
    // Landed on the relay: it opened nothing, and holding it would only keep
    // the relay selected for a later connection's first packets.
    if !is_warren_direct(&control) {
        control.close(0u32.into(), b"");
        return;
    }
    let _ = tokio::time::timeout(HOLD_BUDGET, async {
        while !clients.iter().any(is_warren_direct) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    control.close(0u32.into(), b"");
}

/// Records every application connection and the Warren addresses dialed.
#[derive(Debug, Clone)]
pub(crate) struct KeeperHooks(pub(crate) Keeper);

impl EndpointHooks for KeeperHooks {
    async fn before_connect<'a>(
        &'a self,
        remote_addr: &'a EndpointAddr,
        alpn: &'a [u8],
    ) -> BeforeConnectOutcome {
        if alpn != PATH_ALPN {
            let addrs: Vec<SocketAddrV4> = warren_addrs(&remote_addr.addrs).collect();
            if !addrs.is_empty() {
                self.0.learn(remote_addr.id, &addrs);
            }
        }
        BeforeConnectOutcome::Accept
    }

    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        let handle = conn.weak_handle();
        if conn.alpn() == PATH_ALPN {
            let mut state = self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.controls.retain(|c| c.upgrade().is_some());
            state.controls.push(handle);
        } else {
            self.0
                .with_peer(conn.remote_id(), |peer| peer.conns.push(handle));
        }
        AfterHandshakeOutcome::accept()
    }
}

/// The control protocol's handler: register it on the application's router
/// under [`PATH_ALPN`].
#[derive(Debug, Clone)]
pub struct PathProtocol(pub(crate) Keeper);

impl ProtocolHandler for PathProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        self.0.serve_control(connection).await;
        Ok(())
    }
}

/// Whether `addr` names a Warren endpoint.
#[must_use]
pub fn is_warren_addr(addr: &TransportAddr) -> bool {
    matches!(addr, TransportAddr::Custom(custom) if parse_warren_addr(custom).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_announcement_round_trips() {
        let addrs: Vec<SocketAddrV4> = vec![
            "198.51.100.7:50123".parse().unwrap(),
            "192.0.2.44:61000".parse().unwrap(),
        ];

        let bytes = encode_announcement(&addrs);

        assert_eq!(
            bytes,
            vec![1, 2, 198, 51, 100, 7, 0xC3, 0xCB, 192, 0, 2, 44, 0xEE, 0x48]
        );
        assert_eq!(decode_announcement(&bytes), Some(addrs));
    }

    #[test]
    fn an_empty_announcement_says_the_peer_has_no_warren_address() {
        assert_eq!(decode_announcement(&encode_announcement(&[])), Some(vec![]));
    }

    #[test]
    fn a_malformed_announcement_is_refused() {
        assert_eq!(decode_announcement(&[]), None);
        assert_eq!(decode_announcement(&[2, 0]), None, "unknown version");
        assert_eq!(decode_announcement(&[1, 1, 1, 2, 3]), None, "short body");
        assert_eq!(decode_announcement(&[1, 5]), None, "too many addresses");
        let mut long = encode_announcement(&["192.0.2.1:1".parse().unwrap()]);
        long.push(0);
        assert_eq!(decode_announcement(&long), None, "trailing bytes");
    }

    #[test]
    fn an_announcement_keeps_at_most_four_addresses() {
        let addrs: Vec<SocketAddrV4> = (1..=6)
            .map(|i| SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, i), 1000))
            .collect();

        let decoded = decode_announcement(&encode_announcement(&addrs)).unwrap();

        assert_eq!(decoded, addrs[..4].to_vec());
    }

    #[test]
    fn only_warren_custom_addresses_are_warren() {
        assert!(is_warren_addr(&warren_transport_addr(
            "192.0.2.1:1".parse().unwrap()
        )));
        assert!(!is_warren_addr(&TransportAddr::Ip(
            "192.0.2.1:1".parse().unwrap()
        )));
    }
}
