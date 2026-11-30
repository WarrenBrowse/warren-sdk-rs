//! Keeping the Warren path across exit failover, without letting anyone else
//! steer it.
//!
//! iroh 1.5 opens a path to a custom address only while a connection is being
//! set up, sends a new connection's first datagrams along the selected path
//! alone when there is one (`remote_state.rs`, `handle_msg_send_datagram`),
//! and exchanges IP candidates only in its NAT traversal. So when a Warren
//! peer's public address moves, nothing in iroh learns the new address or
//! opens a path to it. The keeper closes that gap over a small control
//! protocol ([`PATH_ALPN`]):
//!
//! - **One control connection per peer**, opened by the side that dialed the
//!   application, held for as long as an application connection to that peer
//!   lives. Like the application connection it holds a relay path beside the
//!   Warren one, so it survives a failover.
//! - **Announce.** Each side sends its own Warren address on the control
//!   connection when it opens and every time the address actually moves,
//!   again and again until delivered, for as long as the connection lives.
//! - **Accept, narrowly.** An announcement counts only from a peer the
//!   application holds a connection with on an application ALPN, only about
//!   that peer's own address (state is keyed by the authenticated endpoint
//!   id), and only for a global unicast IPv4 on a forwarded port. An address
//!   another peer owns is refused.
//! - **Prove before use.** The name iroh knows a peer under is re-pointed to
//!   an announced address only after a QUIC handshake with that same endpoint
//!   id completed over the new address ([`crate::probe`]).
//! - **Regain.** Once re-pointed, a control connection dialed by id goes out
//!   along the kept Warren selection to the new address, and iroh reopens the
//!   path on every client-side connection to that peer.
//! - **Release.** If the peer announces it has no Warren address, or stays
//!   unreachable over Warren past a limit, its name is withdrawn and the peer
//!   is asked to dial back, which makes iroh select again: the relay.
//! - **Introduce.** Under [`crate::IngressPolicy::KnownPeers`] a peer drops
//!   Warren datagrams from an IP it does not know, so a first contact sends a
//!   hello over the relay first. A hello only admits its sender's IP for a
//!   short while; it never touches a route.
//!
//! All state is bounded and goes with the peer's last application
//! connection.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::{
    AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks, WeakConnectionHandle,
};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId, TransportAddr};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::addr::{is_forwarded_addr, parse_warren_addr, warren_addrs, warren_transport_addr};
use crate::ingress::Ingress;
use crate::probe::{ProbeKit, reaches};
use crate::routes::Routes;
use crate::selector::{PeerNames, Tier, tier_of_transport_addr};

/// The control protocol's ALPN. Both peers must accept it for the path to be
/// kept across failover (see [`crate::WarrenEndpoint::path_protocol`]).
pub const PATH_ALPN: &[u8] = b"warren-iroh/path/0";

/// Version byte of every control message (this is v1).
const MESSAGE_VERSION: u8 = 1;
const KIND_ANNOUNCE: u8 = 1;
const KIND_HELLO: u8 = 2;
const KIND_POKE: u8 = 3;
/// Most addresses one message carries.
const MAX_ADDRS: usize = 4;
/// Largest message read: version, kind, count, addresses.
const MAX_MESSAGE_LEN: usize = 3 + MAX_ADDRS * 6;
/// Most peers tracked at once; a peer beyond it gets no keeping.
const MAX_PEERS: usize = 256;
/// How long a peer the application named but never connected to is kept.
const UNCONNECTED_GRACE: Duration = Duration::from_secs(60);

/// How often the keeper works through its peers.
pub(crate) const TICK: Duration = Duration::from_millis(500);
/// Backoff between two attempts of one kind toward one peer.
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// How long a control connection may take to establish.
pub(crate) const DIAL_BUDGET: Duration = Duration::from_secs(4);
/// How long a regain control connection is held for the application
/// connection to move onto the reopened path.
const HOLD_BUDGET: Duration = Duration::from_secs(10);
/// How long an accepted control connection waits for an application
/// connection from the same peer before it is closed.
const PENDING_HOLD: Duration = Duration::from_secs(10);
/// Probes one announced address gets before the keeper stops trying it.
const PROBE_ATTEMPTS: u32 = 3;
/// How long a lost Warren path stays selected for a peer that does not come
/// back (see [`crate::selector::keep_lost_warren`]).
#[cfg(not(test))]
const LOST_LIMIT: Duration = Duration::from_secs(60);
#[cfg(test)]
const LOST_LIMIT: Duration = Duration::from_secs(10);

/// One control message (wire format v1: version, kind, address count, then
/// each address as IPv4 and port in network order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Message {
    /// The sender's own Warren addresses, empty when it has none.
    Announce(Vec<SocketAddrV4>),
    /// A first contact: the sender's own Warren address, so the receiver
    /// admits its IP before the Warren path is tried.
    Hello(Vec<SocketAddrV4>),
    /// Asks the receiver to dial a short control connection back, which makes
    /// the sender's iroh select a path again.
    Poke,
}

/// Encodes `message` (at most [`MAX_ADDRS`] addresses are kept).
pub(crate) fn encode(message: &Message) -> Vec<u8> {
    let (kind, addrs): (u8, &[SocketAddrV4]) = match message {
        Message::Announce(addrs) => (KIND_ANNOUNCE, addrs),
        Message::Hello(addrs) => (KIND_HELLO, addrs),
        Message::Poke => (KIND_POKE, &[]),
    };
    let addrs = &addrs[..addrs.len().min(MAX_ADDRS)];
    let mut out = Vec::with_capacity(3 + addrs.len() * 6);
    out.push(MESSAGE_VERSION);
    out.push(kind);
    out.push(u8::try_from(addrs.len()).unwrap_or(0));
    for addr in addrs {
        out.extend_from_slice(&addr.ip().octets());
        out.extend_from_slice(&addr.port().to_be_bytes());
    }
    out
}

/// Decodes a control message; `None` for anything malformed (a peer's bytes
/// are untrusted input).
pub(crate) fn decode(bytes: &[u8]) -> Option<Message> {
    let [version, kind, count, body @ ..] = bytes else {
        return None;
    };
    let count = usize::from(*count);
    if *version != MESSAGE_VERSION || count > MAX_ADDRS || body.len() != count * 6 {
        return None;
    }
    let addrs: Vec<SocketAddrV4> = body
        .chunks_exact(6)
        .map(|c| {
            SocketAddrV4::new(
                Ipv4Addr::new(c[0], c[1], c[2], c[3]),
                u16::from_be_bytes([c[4], c[5]]),
            )
        })
        .collect();
    match *kind {
        KIND_ANNOUNCE => Some(Message::Announce(addrs)),
        KIND_HELLO => Some(Message::Hello(addrs)),
        KIND_POKE if addrs.is_empty() => Some(Message::Poke),
        _ => None,
    }
}

/// Encodes an announcement of `addrs`.
#[cfg(test)]
pub(crate) fn encode_announcement(addrs: &[SocketAddrV4]) -> Vec<u8> {
    encode(&Message::Announce(addrs.to_vec()))
}

/// Whether the connection's selected path is a Warren path.
#[must_use]
pub fn is_warren_direct(conn: &Connection) -> bool {
    conn.paths().iter().any(|path| {
        path.is_selected() && tier_of_transport_addr(path.remote_addr()) == Tier::Warren
    })
}

/// Whether `addr` names a Warren endpoint.
#[must_use]
pub fn is_warren_addr(addr: &TransportAddr) -> bool {
    matches!(addr, TransportAddr::Custom(custom) if parse_warren_addr(custom).is_some())
}

/// Next due time and backoff for one kind of attempt.
#[derive(Default, Clone, Copy)]
struct Retry {
    at: Option<Instant>,
    backoff: Option<Duration>,
    busy: bool,
}

impl Retry {
    fn due(&self, now: Instant) -> bool {
        !self.busy && self.at.is_none_or(|at| at <= now)
    }

    fn start(&mut self, now: Instant) {
        let backoff = self.backoff.unwrap_or(FIRST_BACKOFF);
        self.at = Some(now + backoff);
        self.backoff = Some((backoff * 2).min(MAX_BACKOFF));
        self.busy = true;
    }

    fn reset(&mut self) {
        self.at = None;
        self.backoff = None;
    }
}

struct Peer {
    created: Instant,
    /// Application connections (never the control ones).
    app: Vec<WeakConnectionHandle>,
    /// The Warren address iroh knows the peer under: the one the application
    /// gave first. Routed to `current` by the transport.
    name: Option<SocketAddrV4>,
    /// Where `name` routes now: proven to reach the peer.
    current: Option<SocketAddrV4>,
    /// The peer's latest accepted announcement (empty: it has none).
    announced: Vec<SocketAddrV4>,
    /// IPs this peer has admitted at the ingress, withdrawn with it.
    admitted: Vec<Ipv4Addr>,
    /// Since when a client-side application connection has had no Warren
    /// path.
    lost_since: Option<Instant>,
    /// The name is withdrawn and the peer must be poked until it dials back.
    release: bool,
    probe: Retry,
    /// Probes spent on the latest announced address: a probe sends QUIC
    /// Initials to an address the peer only claims, so a peer cannot make
    /// this endpoint send more than a few to a host of its choice.
    probes_spent: u32,
    regain: Retry,
    control: Retry,
    poke: Retry,
    /// Our announcement still has to reach this peer.
    announce_pending: bool,
}

impl Peer {
    fn new(now: Instant) -> Self {
        Self {
            created: now,
            app: Vec::new(),
            name: None,
            current: None,
            announced: Vec::new(),
            admitted: Vec::new(),
            lost_since: None,
            release: false,
            probe: Retry::default(),
            probes_spent: 0,
            regain: Retry::default(),
            control: Retry::default(),
            poke: Retry::default(),
            announce_pending: true,
        }
    }

    fn live_app(&mut self) -> Vec<Connection> {
        // A closed connection can still be upgraded while a handle lingers.
        self.app
            .retain(|c| c.upgrade().is_some_and(|c| c.close_reason().is_none()));
        self.app
            .iter()
            .filter_map(WeakConnectionHandle::upgrade)
            .collect()
    }
}

#[derive(Default)]
struct State {
    peers: HashMap<EndpointId, Peer>,
    /// Which peer each name belongs to: a name is never taken over by another
    /// endpoint id.
    owners: HashMap<SocketAddrV4, EndpointId>,
}

/// What the hooks and the control protocol ask of the keeper's task.
pub(crate) enum Command {
    /// A control connection a peer opened to us.
    Accepted(Connection),
    /// A control connection we opened (the connect warm-up).
    Opened(Connection),
    /// A peer's application connection closed.
    Closed(EndpointId),
    /// A live peer poked us: dial it back so its iroh selects again.
    DialBack(EndpointId),
}

/// The keeper's shared half: what the hooks and the control protocol hold.
/// It holds no endpoint (the task does), so an endpoint dropped without being
/// closed is not kept alive through its own hooks.
#[derive(Clone)]
pub(crate) struct Keeper {
    state: Arc<Mutex<State>>,
    routes: Routes,
    ingress: Ingress,
    names: PeerNames,
    lookup: MemoryLookup,
    commands: mpsc::UnboundedSender<Command>,
    /// Announcements received, refused or not (for the tests).
    received: Arc<std::sync::atomic::AtomicUsize>,
}

impl std::fmt::Debug for Keeper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keeper").finish_non_exhaustive()
    }
}

impl Keeper {
    pub(crate) fn new(
        routes: Routes,
        ingress: Ingress,
        names: PeerNames,
        lookup: MemoryLookup,
    ) -> (Self, mpsc::UnboundedReceiver<Command>) {
        let (commands, rx) = mpsc::unbounded_channel();
        (
            Self {
                state: Arc::default(),
                routes,
                ingress,
                names,
                lookup,
                commands,
                received: Arc::default(),
            },
            rx,
        )
    }

    /// Hands a command to the keeper's task; `false` once it is gone.
    pub(crate) fn send(&self, command: Command) -> bool {
        self.commands.send(command).is_ok()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Runs `f` on `id`'s entry, creating it unless the table is full.
    fn with_peer<T>(&self, id: EndpointId, f: impl FnOnce(&mut Peer) -> T) -> Option<T> {
        let mut state = self.state();
        if !state.peers.contains_key(&id) && state.peers.len() >= MAX_PEERS {
            return None;
        }
        Some(f(state
            .peers
            .entry(id)
            .or_insert_with(|| Peer::new(Instant::now()))))
    }

    /// Records Warren addresses the application gave for `id`: the first is
    /// the name iroh will know the peer under, and every one is admitted at
    /// the ingress. The application is trusted for what it passes; an address
    /// another peer already owns is still refused.
    pub(crate) fn app_supplied(&self, id: EndpointId, addrs: &[SocketAddrV4]) {
        let mut state = self.state();
        let free: Vec<SocketAddrV4> = addrs
            .iter()
            .copied()
            .filter(|a| state.owners.get(a).is_none_or(|owner| *owner == id))
            .collect();
        let Some(&first) = free.first() else {
            return;
        };
        if !state.peers.contains_key(&id) && state.peers.len() >= MAX_PEERS {
            return;
        }
        let peer = state
            .peers
            .entry(id)
            .or_insert_with(|| Peer::new(Instant::now()));
        let mut fresh_name = None;
        if peer.name.is_none() {
            peer.name = Some(first);
            peer.current = Some(first);
            fresh_name = Some(first);
        }
        let mut admit = Vec::new();
        for addr in &free {
            if !peer.admitted.contains(addr.ip()) {
                peer.admitted.push(*addr.ip());
                admit.push(*addr.ip());
            }
        }
        if let Some(name) = fresh_name {
            state.owners.insert(name, id);
        }
        drop(state);
        for ip in admit {
            self.ingress.admit(ip);
        }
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

    /// Registers an application connection, and its end.
    fn register_app(&self, conn: &Connection) {
        let id = conn.remote_id();
        let handle = conn.weak_handle();
        let watched = handle.clone();
        let registered = self.with_peer(id, |peer| {
            peer.app.push(handle);
            peer.announce_pending = true;
        });
        if registered.is_some() {
            let commands = self.commands.clone();
            tokio::spawn(async move {
                let _ = watched.closed().await;
                let _ = commands.send(Command::Closed(id));
            });
        }
    }

    /// Whether the application holds a live connection with `id`.
    pub(crate) fn has_app(&self, id: EndpointId) -> bool {
        self.state()
            .peers
            .get_mut(&id)
            .is_some_and(|p| !p.live_app().is_empty())
    }

    /// Handles one control message `from` sent us.
    fn on_message(&self, from: EndpointId, message: Message) {
        match message {
            Message::Hello(addrs) => {
                // A hello admits its sender's IP for a while and nothing else.
                if let Some(addr) = addrs.into_iter().find(|a| is_forwarded_addr(*a)) {
                    self.ingress.introduce(*addr.ip());
                }
            }
            Message::Announce(addrs) => self.on_announce(from, &addrs),
            Message::Poke => {}
        }
    }

    fn on_announce(&self, from: EndpointId, addrs: &[SocketAddrV4]) {
        self.received
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut state = self.state();
        let owners = state.owners.clone();
        let Some(peer) = state.peers.get_mut(&from) else {
            return;
        };
        if peer.live_app().is_empty() {
            return;
        }
        let accepted: Vec<SocketAddrV4> = addrs
            .iter()
            .copied()
            .filter(|a| is_forwarded_addr(*a))
            .filter(|a| owners.get(a).is_none_or(|owner| *owner == from))
            .take(MAX_ADDRS)
            .collect();
        let mut admit = Vec::new();
        for addr in &accepted {
            if !peer.admitted.contains(addr.ip()) {
                peer.admitted.push(*addr.ip());
                admit.push(*addr.ip());
            }
        }
        if peer.announced.first() != accepted.first() {
            peer.probes_spent = 0;
        }
        peer.announced = accepted;
        if addrs.is_empty() {
            // The peer has no Warren address now: stop holding its lost path.
            peer.release = peer.name.is_some();
        }
        peer.probe.reset();
        peer.regain.reset();
        drop(state);
        for ip in admit {
            self.ingress.admit(ip);
        }
        if addrs.is_empty()
            && let Some(name) = self.name_of(from)
        {
            self.withdraw_name(name);
        }
    }

    fn name_of(&self, id: EndpointId) -> Option<SocketAddrV4> {
        self.state().peers.get(&id).and_then(|p| p.name)
    }

    /// Stops holding a lost Warren selection on `name`.
    fn withdraw_name(&self, name: SocketAddrV4) {
        self.names
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&name);
    }

    /// A probe proved `addr` reaches `id`: route its name there.
    fn proven(&self, id: EndpointId, addr: SocketAddrV4) {
        let mut state = self.state();
        let Some(peer) = state.peers.get_mut(&id) else {
            return;
        };
        let Some(name) = peer.name else {
            return;
        };
        peer.current = Some(addr);
        peer.probe.reset();
        peer.regain.reset();
        peer.lost_since = None;
        peer.release = false;
        drop(state);
        self.routes.point(name, addr);
        self.names
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(name);
    }

    /// Forgets `id` once its last application connection is gone.
    fn forget_if_idle(&self, id: EndpointId, force: bool) {
        let mut state = self.state();
        let Some(peer) = state.peers.get_mut(&id) else {
            return;
        };
        if !force && (!peer.live_app().is_empty() || peer.created.elapsed() < UNCONNECTED_GRACE) {
            return;
        }
        let Some(peer) = state.peers.remove(&id) else {
            return;
        };
        if let Some(name) = peer.name {
            state.owners.remove(&name);
        }
        drop(state);
        for ip in &peer.admitted {
            self.ingress.withdraw(*ip);
        }
        if let Some(name) = peer.name {
            self.routes.point(name, name);
            self.withdraw_name(name);
        }
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.state().peers.len()
    }

    #[cfg(test)]
    pub(crate) fn received(&self) -> usize {
        self.received.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn admits(&self, ip: Ipv4Addr) -> bool {
        self.ingress.admits(ip)
    }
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
                self.0.app_supplied(remote_addr.id, &addrs);
            }
        }
        BeforeConnectOutcome::Accept
    }

    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        if conn.alpn() != PATH_ALPN {
            self.0.register_app(conn);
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
        let _ = self.0.commands.send(Command::Accepted(connection));
        Ok(())
    }
}

/// Sends one message on a fresh stream of `conn`, waiting until the peer read
/// it.
async fn send_message(conn: &Connection, message: &Message) -> bool {
    let send = async {
        let mut stream = conn.open_uni().await.ok()?;
        stream.write_all(&encode(message)).await.ok()?;
        stream.finish().ok()?;
        stream.stopped().await.ok()?;
        Some(())
    };
    matches!(tokio::time::timeout(DIAL_BUDGET, send).await, Ok(Some(())))
}

/// Reads every message the peer sends on `conn` until it closes.
async fn read_messages(conn: Connection, keeper: Keeper) {
    let from = conn.remote_id();
    while let Ok(mut stream) = conn.accept_uni().await {
        let Ok(bytes) = stream.read_to_end(MAX_MESSAGE_LEN).await else {
            continue;
        };
        let Some(message) = decode(&bytes) else {
            continue;
        };
        if message == Message::Poke && keeper.has_app(from) {
            let _ = keeper.commands.send(Command::DialBack(from));
        }
        keeper.on_message(from, message);
    }
}

/// The keeper's task: owns the endpoint handle, the control connections and
/// every dial, probe and announcement. Ends when the [`crate::WarrenEndpoint`]
/// is dropped (its handle aborts it).
pub(crate) struct KeeperTask {
    pub(crate) endpoint: Endpoint,
    pub(crate) keeper: Keeper,
    pub(crate) commands: mpsc::UnboundedReceiver<Command>,
    pub(crate) kit: ProbeKit,
    pub(crate) own: watch::Receiver<Option<SocketAddrV4>>,
    pub(crate) can_dial: watch::Receiver<bool>,
}

/// What a finished background job tells the task.
enum Done {
    Probe(EndpointId, SocketAddrV4, bool),
    Regain(EndpointId),
    Control(EndpointId, Option<Connection>),
    Announce(EndpointId, bool),
    Poke(EndpointId, bool),
    DialBack,
}

impl KeeperTask {
    pub(crate) async fn run(mut self) {
        let mut controls: HashMap<EndpointId, Connection> = HashMap::new();
        let mut pending: Vec<(Connection, Instant)> = Vec::new();
        let mut readers: JoinSet<()> = JoinSet::new();
        let mut jobs: JoinSet<Done> = JoinSet::new();
        let mut last_broadcast: Option<SocketAddrV4> = None;
        let mut tick = tokio::time::interval(TICK);
        loop {
            tokio::select! {
                command = self.commands.recv() => match command {
                    None => return,
                    Some(Command::Accepted(conn)) => {
                        readers.spawn(read_messages(conn.clone(), self.keeper.clone()));
                        pending.push((conn, Instant::now() + PENDING_HOLD));
                    }
                    Some(Command::Opened(conn)) => {
                        let id = conn.remote_id();
                        readers.spawn(read_messages(conn.clone(), self.keeper.clone()));
                        self.adopt(&mut controls, id, conn);
                    }
                    Some(Command::Closed(id)) => {
                        if !self.keeper.has_app(id) {
                            self.keeper.forget_if_idle(id, true);
                            if let Some(control) = controls.remove(&id) {
                                control.close(0u32.into(), b"");
                            }
                        }
                    }
                    Some(Command::DialBack(id)) => {
                        {
                            let endpoint = self.endpoint.clone();
                            jobs.spawn(async move {
                                if let Ok(Ok(conn)) = tokio::time::timeout(
                                    DIAL_BUDGET,
                                    endpoint.connect(EndpointAddr::from_parts(id, []), PATH_ALPN),
                                )
                                .await
                                {
                                    tokio::time::sleep(Duration::from_millis(200)).await;
                                    conn.close(0u32.into(), b"");
                                }
                                Done::DialBack
                            });
                        }
                    }
                },
                Some(done) = jobs.join_next(), if !jobs.is_empty() => {
                    if let Ok(done) = done {
                        self.on_done(&mut controls, done);
                    }
                }
                Some(_) = readers.join_next(), if !readers.is_empty() => {}
                _ = tick.tick() => {
                    let own = *self.own.borrow();
                    // Announce only a real move: the same address coming back
                    // after a tunnel gap is not one.
                    if let Some(addr) = own
                        && last_broadcast != Some(addr)
                    {
                        last_broadcast = Some(addr);
                        let mut state = self.keeper.state();
                        for peer in state.peers.values_mut() {
                            peer.announce_pending = true;
                            peer.regain.reset();
                        }
                    }
                    self.promote_pending(&mut controls, &mut pending);
                    self.work(&controls, &mut jobs, last_broadcast);
                }
            }
        }
    }

    fn adopt(
        &self,
        controls: &mut HashMap<EndpointId, Connection>,
        id: EndpointId,
        conn: Connection,
    ) {
        if let Some(old) = controls.insert(id, conn) {
            old.close(0u32.into(), b"");
        }
        self.keeper.with_peer(id, |peer| {
            peer.announce_pending = true;
            peer.control.reset();
            peer.control.busy = false;
        });
    }

    /// Keeps an accepted control connection once the same peer holds an
    /// application connection; closes it if none comes in time.
    fn promote_pending(
        &self,
        controls: &mut HashMap<EndpointId, Connection>,
        pending: &mut Vec<(Connection, Instant)>,
    ) {
        let now = Instant::now();
        let mut keep = Vec::new();
        for (conn, deadline) in pending.drain(..) {
            let id = conn.remote_id();
            if conn.close_reason().is_some() {
                continue;
            }
            if self.keeper.has_app(id) {
                if controls.get(&id).is_none_or(|c| c.close_reason().is_some()) {
                    self.adopt(controls, id, conn);
                }
            } else if deadline > now {
                keep.push((conn, deadline));
            } else {
                conn.close(0u32.into(), b"");
            }
        }
        *pending = keep;
    }

    fn on_done(&self, controls: &mut HashMap<EndpointId, Connection>, done: Done) {
        match done {
            Done::Probe(id, addr, reached) => {
                if reached {
                    self.keeper.proven(id, addr);
                }
                self.keeper.with_peer(id, |p| p.probe.busy = false);
            }
            Done::Regain(id) => {
                self.keeper.with_peer(id, |p| p.regain.busy = false);
            }
            Done::Control(id, conn) => {
                self.keeper.with_peer(id, |p| p.control.busy = false);
                if let Some(conn) = conn {
                    self.adopt(controls, id, conn);
                }
            }
            Done::Announce(id, delivered) => {
                self.keeper.with_peer(id, |p| {
                    p.announce_pending = !delivered;
                });
            }
            Done::Poke(id, delivered) => {
                self.keeper.with_peer(id, |p| {
                    p.poke.busy = false;
                    if delivered {
                        p.release = false;
                        p.lost_since = None;
                    }
                });
            }
            Done::DialBack => {}
        }
    }

    /// One pass over the peers, starting whatever is due. The table is
    /// bounded ([`MAX_PEERS`]) and the lock is held only to plan; every dial,
    /// probe and send runs outside it.
    fn work(
        &self,
        controls: &HashMap<EndpointId, Connection>,
        jobs: &mut JoinSet<Done>,
        own: Option<SocketAddrV4>,
    ) {
        let now = Instant::now();
        let can_dial = *self.can_dial.borrow();
        let mut idle = Vec::new();
        let mut plan: Vec<(EndpointId, Job)> = Vec::new();
        {
            let mut state = self.keeper.state();
            for (id, peer) in &mut state.peers {
                let app = peer.live_app();
                if app.is_empty() {
                    if peer.created.elapsed() >= UNCONNECTED_GRACE {
                        idle.push(*id);
                    }
                    continue;
                }
                let control = controls.get(id).filter(|c| c.close_reason().is_none());
                let we_dialed = app.iter().any(|c| c.side().is_client());
                if control.is_none() && we_dialed && peer.control.due(now) {
                    peer.control.start(now);
                    plan.push((*id, Job::Control));
                }
                if let Some(control) = control {
                    if peer.announce_pending {
                        peer.announce_pending = false;
                        plan.push((*id, Job::Announce(control.clone(), own)));
                    }
                    if peer.release && peer.poke.due(now) {
                        peer.poke.start(now);
                        plan.push((*id, Job::Poke(control.clone())));
                    }
                }
                let direct = app
                    .iter()
                    .filter(|c| c.side().is_client())
                    .all(is_warren_direct);
                if direct {
                    peer.lost_since = None;
                    peer.regain.reset();
                } else if we_dialed && peer.name.is_some() {
                    let since = *peer.lost_since.get_or_insert(now);
                    if since.elapsed() >= LOST_LIMIT && !peer.release {
                        peer.release = true;
                    }
                }
                if let (Some(_), Some(&announced)) = (peer.name, peer.announced.first())
                    && peer.current != Some(announced)
                    && can_dial
                    && peer.probe.due(now)
                    && peer.probes_spent < PROBE_ATTEMPTS
                {
                    peer.probe.start(now);
                    peer.probes_spent += 1;
                    plan.push((*id, Job::Probe(announced)));
                }
                if !direct
                    && we_dialed
                    && can_dial
                    && !peer.release
                    && peer.name.is_some()
                    && peer.regain.due(now)
                {
                    peer.regain.start(now);
                    let clients: Vec<Connection> =
                        app.into_iter().filter(|c| c.side().is_client()).collect();
                    plan.push((*id, Job::Regain(clients)));
                }
            }
        }
        for id in idle {
            self.keeper.forget_if_idle(id, false);
        }
        for (id, job) in plan {
            self.spawn(jobs, id, job);
        }
        // Released names are withdrawn from the selector's hold.
        let released: Vec<SocketAddrV4> = self
            .keeper
            .state()
            .peers
            .values()
            .filter(|p| p.release)
            .filter_map(|p| p.name)
            .collect();
        for name in released {
            self.keeper.withdraw_name(name);
        }
    }

    fn spawn(&self, jobs: &mut JoinSet<Done>, id: EndpointId, job: Job) {
        let endpoint = self.endpoint.clone();
        match job {
            Job::Control => {
                jobs.spawn(async move {
                    let dialed = tokio::time::timeout(
                        DIAL_BUDGET,
                        endpoint.connect(EndpointAddr::from_parts(id, []), PATH_ALPN),
                    )
                    .await;
                    Done::Control(id, dialed.ok().and_then(Result::ok))
                });
            }
            Job::Announce(control, own) => {
                jobs.spawn(async move {
                    let addrs: Vec<SocketAddrV4> = own.into_iter().collect();
                    let delivered = send_message(&control, &Message::Announce(addrs)).await;
                    Done::Announce(id, delivered)
                });
            }
            Job::Poke(control) => {
                jobs.spawn(
                    async move { Done::Poke(id, send_message(&control, &Message::Poke).await) },
                );
            }
            Job::Probe(addr) => {
                let kit = self.kit.clone();
                jobs.spawn(async move { Done::Probe(id, addr, reaches(&kit, id, addr).await) });
            }
            Job::Regain(clients) => {
                jobs.spawn(async move {
                    regain(&endpoint, id, &clients).await;
                    Done::Regain(id)
                });
            }
        }
    }
}

enum Job {
    Control,
    Announce(Connection, Option<SocketAddrV4>),
    Poke(Connection),
    Probe(SocketAddrV4),
    Regain(Vec<Connection>),
}

/// Dials a control connection to the peer by id. It goes out along the
/// remote's selected path, the lost Warren path the selector kept, routed to
/// the peer's proven address; its arrival makes iroh reopen that path on
/// `clients`. Held until one of them runs over Warren.
async fn regain(endpoint: &Endpoint, peer: EndpointId, clients: &[Connection]) {
    let target = EndpointAddr::from_parts(peer, std::iter::empty());
    let Ok(Ok(control)) =
        tokio::time::timeout(DIAL_BUDGET, endpoint.connect(target, PATH_ALPN)).await
    else {
        return;
    };
    // Landed on the relay: it opened nothing.
    if is_warren_direct(&control) {
        let _ = tokio::time::timeout(HOLD_BUDGET, async {
            while !clients.iter().any(is_warren_direct) {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await;
    }
    control.close(0u32.into(), b"");
}

/// The first-contact hello: sent over the relay before the Warren path is
/// tried, so a peer under [`crate::IngressPolicy::KnownPeers`] admits our IP.
pub(crate) async fn introduce(endpoint: &Endpoint, relay_only: EndpointAddr, own: SocketAddrV4) {
    let Ok(Ok(conn)) =
        tokio::time::timeout(DIAL_BUDGET, endpoint.connect(relay_only, PATH_ALPN)).await
    else {
        return;
    };
    let _ = send_message(&conn, &Message::Hello(vec![own])).await;
    conn.close(0u32.into(), b"");
    let _ = tokio::time::timeout(Duration::from_secs(1), conn.closed()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    #[test]
    fn the_v1_wire_form_is_version_kind_count_then_addresses() {
        let addrs = vec![a("95.216.30.1:50123"), a("51.15.20.1:61000")];

        assert_eq!(
            encode(&Message::Announce(addrs.clone())),
            vec![
                1, 1, 2, 95, 216, 30, 1, 0xC3, 0xCB, 51, 15, 20, 1, 0xEE, 0x48
            ]
        );
        assert_eq!(
            encode(&Message::Hello(vec![a("95.216.30.1:50123")])),
            vec![1, 2, 1, 95, 216, 30, 1, 0xC3, 0xCB]
        );
        assert_eq!(encode(&Message::Poke), vec![1, 3, 0]);
        assert_eq!(
            decode(&encode(&Message::Announce(addrs.clone()))),
            Some(Message::Announce(addrs))
        );
        assert_eq!(decode(&[1, 3, 0]), Some(Message::Poke));
    }

    #[test]
    fn an_empty_announcement_says_the_peer_has_no_warren_address() {
        assert_eq!(decode(&[1, 1, 0]), Some(Message::Announce(vec![])));
    }

    #[test]
    fn a_malformed_message_is_refused() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[2, 1, 0]), None, "unknown version");
        assert_eq!(decode(&[1, 9, 0]), None, "unknown kind");
        assert_eq!(decode(&[1, 1, 1, 1, 2, 3]), None, "short body");
        assert_eq!(decode(&[1, 1, 5]), None, "too many addresses");
        assert_eq!(
            decode(&[1, 3, 1, 1, 2, 3, 4, 5, 6]),
            None,
            "a poke carries no address"
        );
        let mut long = encode(&Message::Announce(vec![a("95.216.30.1:50000")]));
        long.push(0);
        assert_eq!(decode(&long), None, "trailing bytes");
    }

    #[test]
    fn a_message_keeps_at_most_four_addresses() {
        let addrs: Vec<SocketAddrV4> = (1..=6)
            .map(|i| SocketAddrV4::new(Ipv4Addr::new(95, 216, 30, i), 50_000))
            .collect();

        assert_eq!(
            decode(&encode(&Message::Announce(addrs.clone()))),
            Some(Message::Announce(addrs[..4].to_vec()))
        );
    }

    #[test]
    fn only_warren_custom_addresses_are_warren() {
        assert!(is_warren_addr(&warren_transport_addr(a(
            "95.216.30.1:50000"
        ))));
        assert!(!is_warren_addr(&TransportAddr::Ip(
            "95.216.30.1:50000".parse().unwrap()
        )));
    }
}
