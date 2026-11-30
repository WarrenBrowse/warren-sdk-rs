//! Two peers move N bytes over iroh: each behind its own Warren exit, over a
//! relay only, or as plain iroh peers for the baseline.
//!
//! Run one `listen` peer, read the `PEER` line it prints, and hand it to a
//! `dial` peer. In the `warren` mode both bring up the supervised proxy
//! datapath (userspace, no TUN, no root), a forwarded UDP socket on the exit,
//! and a leak-free iroh endpoint on it; relays are reached through the SDK's
//! own HTTP proxy, so they ride the tunnel too.
//!
//! ```text
//! WARREN_MNEMONIC_FILE=... WARREN_API_URL=https://api.beta.warrenbrowse.com \
//!   WARREN_EXITS=de WARREN_IROH_ROLE=listen \
//!   cargo run --release -p warren-iroh --example live_iroh_transfer
//! WARREN_MNEMONIC_FILE=... WARREN_API_URL=https://api.beta.warrenbrowse.com \
//!   WARREN_EXITS=fi WARREN_IROH_ROLE=dial WARREN_IROH_PEER='<PEER line>' \
//!   cargo run --release -p warren-iroh --example live_iroh_transfer
//! ```
//!
//! Environment:
//! - `WARREN_IROH_ROLE`: `listen` or `dial` (required).
//! - `WARREN_IROH_MODE`: `warren` (default: the Warren path, with the relay
//!   beside it when one is configured), `relay` (the tunnel carries the relay
//!   connection, no Warren path is ever offered or used), or `plain` (plain
//!   iroh on the host network, no Warren code path, no account: the bare
//!   baseline, or a peer behind a home NAT).
//! - `WARREN_MNEMONIC` / `WARREN_MNEMONIC_FILE`: the account (`warren` and
//!   `relay` modes).
//! - `WARREN_API_URL`: the control plane (default: this build's channel).
//! - `WARREN_SERVER_PUBKEY`: hex of the server key that signs the relay list
//!   (default: this build's production key).
//! - `WARREN_MULTIHOP_ROOT_PUBKEY`: hex of the multi-hop directory root key,
//!   comma-separated for several (default: the build's own pins).
//! - `WARREN_EXITS`: exit priority list, `cc` or `cc/city` items.
//! - `WARREN_IROH_EXIT`: exit ids (hex, a prefix is enough), comma-separated in
//!   priority order: only these exits are dialed, in this order.
//! - `WARREN_IROH_PORT`: tunnel-side UDP port (default 41641).
//! - `WARREN_IROH_RELAY`: `n0` (default), `none`, or a relay URL (a
//!   self-hosted `iroh-relay`).
//! - `WARREN_IROH_INGRESS`: `known` (default) or `open`.
//! - `WARREN_IROH_PEER`: for `dial`, the listener's `PEER` line.
//! - `WARREN_IROH_PREEXCHANGE`: `1` to exchange addresses before the dial: the
//!   dialer prints its own `PEER` line and waits for one line on stdin before
//!   dialing; the listener reads the dialer's `PEER` line on stdin, records it,
//!   and prints `READY`.
//! - `WARREN_IROH_BYTES`: payload per direction (default 20 MB).
//! - `WARREN_IROH_DIRECTION`: `down` (listener to dialer, default), `up`, or
//!   `both`.
//! - `WARREN_IROH_HOLD_SECS`: how long the listener serves (default 600).
//!
//! The dialer prints a `PROGRESS` line every second: time, bytes so far, the
//! path that carried the last second's datagrams (`path`) and the one iroh
//! selects (`selected`, `none` while iroh holds a lost Warren path for its
//! regain and the relay carries the data), smoothed RTT, and what tells a
//! stall's causes apart: packets QUIC declared lost and congestion events
//! on the carrying path, its congestion window and current MTU, the tunnel's
//! datagram budget, queue tail drops, ingress drops, forwarded-socket state
//! changes (a re-map or a new tunnel session) and supervisor reconnects,
//! each as a count since the previous line. Then a `RESULT` line, a `PATHS`
//! line (each change of the carrying path with its time), and the endpoint's
//! counts on `RESULT`, CPU time included, also as spent over the transfer
//! alone. The listener prints a `STATS` line after each connection it served,
//! with the CPU that connection cost. Paths are `warren`, `relay`, `ip` or
//! `none` (nothing moved).
//! The `PEER` line carries the peer's public address on its exit: it is the
//! rendezvous, so it is printed, and nothing else is.

use std::net::{SocketAddr, SocketAddrV4};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::{Connection, presets};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode, RelayUrl, TransportAddr};
use tokio::io::AsyncBufReadExt;
use tokio::sync::{mpsc, watch};
use warren_iroh::{
    DatagramPlane, IngressPolicy, PATH_ALPN, WarrenEndpoint, parse_warren_addr,
    warren_transport_addr,
};
use warren_sdk::net::ProxyConfig;
use warren_sdk::{Circuit, ConnectionState, SupervisedProxyHandle, WarrenClient};

const ALPN: &[u8] = b"warren-iroh/transfer/0";
const DOWN: u8 = 0;
const UP: u8 = 1;
const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Warren,
    Relay,
    Plain,
}

/// The endpoint under test, whichever mode built it.
enum Peer {
    Warren(WarrenEndpoint, Arc<Health>),
    Plain(Endpoint),
}

/// What the tunnel and the forwarded socket did, counted as it happens.
#[derive(Default)]
struct Health {
    /// The tunnel's datagram budget now (0: none).
    budget: AtomicU64,
    budget_changes: AtomicU64,
    /// Forwarded-socket state changes: down, re-mapped, a new address.
    socket_changes: AtomicU64,
    /// Supervisor reconnects (a new tunnel session).
    reconnects: AtomicU64,
}

impl Health {
    /// Follows the socket's state and budget and the supervisor's state.
    fn follow(
        self: &Arc<Self>,
        mut state: watch::Receiver<warren_sdk::UdpSocketState>,
        mut budget: watch::Receiver<Option<usize>>,
        mut tunnel: watch::Receiver<ConnectionState>,
    ) {
        let health = Arc::clone(self);
        tokio::spawn(async move {
            let set = |b: Option<usize>| {
                health
                    .budget
                    .store(b.map_or(0, |b| b as u64), Ordering::Relaxed);
            };
            set(*budget.borrow_and_update());
            state.borrow_and_update();
            tunnel.borrow_and_update();
            loop {
                tokio::select! {
                    changed = state.changed() => {
                        if changed.is_err() { return; }
                        health.socket_changes.fetch_add(1, Ordering::Relaxed);
                    }
                    changed = budget.changed() => {
                        if changed.is_err() { return; }
                        set(*budget.borrow_and_update());
                        health.budget_changes.fetch_add(1, Ordering::Relaxed);
                    }
                    changed = tunnel.changed() => {
                        if changed.is_err() { return; }
                        if *tunnel.borrow_and_update() == ConnectionState::Connected {
                            health.reconnects.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        });
    }
}

/// Counters sampled once a second, reported as differences.
#[derive(Default, Clone, Copy)]
struct Sample {
    lost: u64,
    congestion: u64,
    tail: u64,
    ingress: u64,
    socket: u64,
    budget_changes: u64,
    reconnects: u64,
}

impl Peer {
    fn endpoint(&self) -> &Endpoint {
        match self {
            Peer::Warren(ep, _) => ep.endpoint(),
            Peer::Plain(ep) => ep,
        }
    }

    fn addr(&self) -> EndpointAddr {
        match self {
            Peer::Warren(ep, _) => ep.addr(),
            Peer::Plain(ep) => ep.addr(),
        }
    }

    async fn connect(&self, addr: EndpointAddr) -> Result<Connection, Box<dyn std::error::Error>> {
        Ok(match self {
            Peer::Warren(ep, _) => ep.connect(addr, ALPN).await?,
            Peer::Plain(ep) => ep.connect(addr, ALPN).await?,
        })
    }

    fn add_peer_addr(&self, addr: EndpointAddr) {
        if let Peer::Warren(ep, _) = self {
            ep.add_peer_addr(addr);
        }
    }

    /// The endpoint's and the tunnel's counters now.
    fn sample(&self, conn: &Connection, carrying: Option<iroh::endpoint::PathId>) -> Sample {
        let mut out = Sample::default();
        if let Some(stats) = carrying.and_then(|id| path_stats(conn, id)) {
            out.lost = stats.lost_packets;
            out.congestion = stats.congestion_events;
        }
        if let Peer::Warren(ep, health) = self {
            out.tail = ep.tail_dropped();
            out.ingress = ep.ingress_dropped();
            out.socket = health.socket_changes.load(Ordering::Relaxed);
            out.budget_changes = health.budget_changes.load(Ordering::Relaxed);
            out.reconnects = health.reconnects.load(Ordering::Relaxed);
        }
        out
    }

    fn budget(&self) -> String {
        match self {
            Peer::Warren(_, health) => match health.budget.load(Ordering::Relaxed) {
                0 => "-".to_owned(),
                b => b.to_string(),
            },
            Peer::Plain(_) => "-".to_owned(),
        }
    }

    /// `dns=<n> ingress_drops=<n> tail_drops=<n> cpu_user_ms=<n> cpu_sys_ms=<n>`.
    fn counts(&self) -> String {
        let (dns, ingress, tail) = match self {
            Peer::Warren(ep, _) => (
                ep.dns_attempts().to_string(),
                ep.ingress_dropped().to_string(),
                ep.tail_dropped().to_string(),
            ),
            Peer::Plain(_) => ("-".to_owned(), "-".to_owned(), "-".to_owned()),
        };
        let (user, sys) = cpu_ms().map_or(("-".to_owned(), "-".to_owned()), |(u, s)| {
            (u.to_string(), s.to_string())
        });
        format!(
            "dns_lookups={dns} ingress_drops={ingress} tail_drops={tail} cpu_user_ms={user} \
             cpu_sys_ms={sys}"
        )
    }
}

/// User and system CPU time of this process, in milliseconds (Linux only:
/// `/proc/self/stat`, in the kernel's fixed 100 Hz user ticks).
fn cpu_ms() -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // The command name may hold spaces: the fields resume after its `)`.
    let fields: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
    let user: u64 = fields.get(11)?.parse().ok()?;
    let sys: u64 = fields.get(12)?.parse().ok()?;
    Some((user * 10, sys * 10))
}

/// `cpu_<label>_user_ms=<n> cpu_<label>_sys_ms=<n>`: what this process spent
/// since `start` was read.
fn cpu_spent(start: Option<(u64, u64)>, label: &str) -> String {
    match (start, cpu_ms()) {
        (Some((u0, s0)), Some((u1, s1))) => format!(
            "cpu_{label}_user_ms={} cpu_{label}_sys_ms={}",
            u1.saturating_sub(u0),
            s1.saturating_sub(s0)
        ),
        _ => format!("cpu_{label}_user_ms=- cpu_{label}_sys_ms=-"),
    }
}

/// A plane with no forwarded socket and a budget too small for QUIC: the
/// endpoint then offers and uses no Warren path, and the relay carries all.
struct NoWarrenPath {
    sender: mpsc::Sender<(Bytes, SocketAddrV4)>,
}

impl DatagramPlane for NoWarrenPath {
    fn sender(&self) -> mpsc::Sender<(Bytes, SocketAddrV4)> {
        self.sender.clone()
    }

    fn poll_recv_from(&mut self, _cx: &mut Context<'_>) -> Poll<Option<(Bytes, SocketAddrV4)>> {
        Poll::Pending
    }

    fn watch_public_addr(&self) -> watch::Receiver<Option<SocketAddrV4>> {
        watch::channel(None).1
    }

    fn watch_max_datagram(&self) -> watch::Receiver<Option<usize>> {
        watch::channel(Some(1)).1
    }
}

#[derive(Clone)]
struct Serve {
    bytes: u64,
    stats: Arc<dyn Fn() -> String + Send + Sync>,
}

impl std::fmt::Debug for Serve {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Serve").finish_non_exhaustive()
    }
}

impl ProtocolHandler for Serve {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let cpu_at_start = cpu_ms();
        let mut streams = tokio::task::JoinSet::new();
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let bytes = self.bytes;
            streams.spawn(async move {
                let mut ask = [0u8; 9];
                if recv.read_exact(&mut ask).await.is_err() {
                    return;
                }
                let wanted = u64::from_be_bytes(ask[1..].try_into().unwrap_or([0; 8])).min(bytes);
                if ask[0] == UP {
                    let mut buf = vec![0u8; 256 * 1024];
                    let mut got = 0u64;
                    while let Ok(Some(n)) = recv.read(&mut buf).await {
                        got += n as u64;
                    }
                    let _ = send.write_all(&got.to_be_bytes()).await;
                } else {
                    let _ = send_bytes(&mut send, wanted, None).await;
                }
                let _ = send.finish();
                let _ = send.stopped().await;
            });
        }
        while streams.join_next().await.is_some() {}
        println!(
            "STATS {} {}",
            (self.stats)(),
            cpu_spent(cpu_at_start, "connection")
        );
        Ok(())
    }
}

async fn send_bytes(
    send: &mut iroh::endpoint::SendStream,
    bytes: u64,
    counter: Option<&AtomicU64>,
) -> Result<(), iroh::endpoint::WriteError> {
    let chunk = vec![0x5Au8; CHUNK];
    let mut left = bytes;
    while left > 0 {
        let n = usize::try_from(left.min(CHUNK as u64)).unwrap_or(CHUNK);
        send.write_all(&chunk[..n]).await?;
        left -= n as u64;
        if let Some(counter) = counter {
            counter.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
    Ok(())
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn env_or<T: FromStr>(name: &str, default: T) -> T {
    env(name)
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

async fn wait_connected(handle: &SupervisedProxyHandle) -> Result<(), String> {
    let mut state = handle.watch_state();
    tokio::time::timeout(Duration::from_secs(120), async {
        while *state.borrow_and_update() != ConnectionState::Connected {
            if state.changed().await.is_err() {
                return Err("the supervisor stopped".to_owned());
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| "no tunnel after 120 s".to_owned())?
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Keeps only the exits named in `WARREN_IROH_EXIT`, in its order.
fn pin_exits(candidates: Vec<Circuit>, wanted: &str) -> Result<Vec<Circuit>, String> {
    let ids: Vec<String> = candidates
        .iter()
        .map(|c| match c {
            Circuit::SingleHop(e) | Circuit::MultiHop(e) => hex(&e.exit_id),
        })
        .collect();
    let mut slots: Vec<Option<Circuit>> = candidates.into_iter().map(Some).collect();
    let mut pinned = Vec::new();
    for prefix in wanted.split(',').map(|p| p.trim().to_ascii_lowercase()) {
        if prefix.is_empty() {
            continue;
        }
        let index = ids
            .iter()
            .position(|id| id.starts_with(&prefix))
            .ok_or_else(|| format!("no candidate exit matches {prefix}"))?;
        if let Some(circuit) = slots[index].take() {
            pinned.push(circuit);
        }
    }
    Ok(pinned)
}

/// `PEER <endpoint id> <warren ip:port | -> <relay url | -> <ip,ip | ->`.
fn peer_line(peer: &Peer) -> String {
    let addr = peer.addr();
    let mut warren = None;
    let mut relay = None;
    let mut ips = Vec::new();
    for a in &addr.addrs {
        match a {
            TransportAddr::Relay(url) => relay = Some(url.to_string()),
            TransportAddr::Ip(ip) => ips.push(ip.to_string()),
            TransportAddr::Custom(c) => warren = parse_warren_addr(c).map(|w| w.to_string()),
            _ => {}
        }
    }
    format!(
        "PEER {} {} {} {}",
        addr.id,
        warren.unwrap_or_else(|| "-".to_owned()),
        relay.unwrap_or_else(|| "-".to_owned()),
        if ips.is_empty() {
            "-".to_owned()
        } else {
            ips.join(",")
        }
    )
}

/// Reads a `PEER` line. A plain peer reaches a Warren address as the IP
/// address it is.
fn parse_peer(line: &str, mode: Mode) -> Result<EndpointAddr, String> {
    let mut parts = line.split_whitespace();
    if parts.next() != Some("PEER") {
        return Err("expected a PEER line".into());
    }
    let id = EndpointId::from_str(parts.next().ok_or("no endpoint id")?)
        .map_err(|_| "bad endpoint id")?;
    let mut addrs = Vec::new();
    if let Some(w) = parts.next().filter(|w| *w != "-") {
        let w: SocketAddrV4 = w.parse().map_err(|_| "bad warren address")?;
        match mode {
            Mode::Warren => addrs.push(warren_transport_addr(w)),
            Mode::Plain => addrs.push(TransportAddr::Ip(SocketAddr::V4(w))),
            Mode::Relay => {}
        }
    }
    if let Some(r) = parts.next().filter(|r| *r != "-") {
        addrs.push(TransportAddr::Relay(
            RelayUrl::from_str(r).map_err(|_| "bad relay url")?,
        ));
    }
    if let Some(ips) = parts.next().filter(|i| *i != "-")
        && mode == Mode::Plain
    {
        for ip in ips.split(',') {
            addrs.push(TransportAddr::Ip(ip.parse().map_err(|_| "bad ip address")?));
        }
    }
    Ok(EndpointAddr::from_parts(id, addrs))
}

fn label(addr: &TransportAddr) -> &'static str {
    match addr {
        TransportAddr::Relay(_) => "relay",
        TransportAddr::Ip(_) => "ip",
        TransportAddr::Custom(c) if parse_warren_addr(c).is_some() => "warren",
        _ => "none",
    }
}

/// The path iroh selects for this connection, `none` when it selects none
/// (it may hold a lost Warren path for the keeper's regain while the relay,
/// a backup path, carries the data).
fn path_of(conn: &Connection) -> &'static str {
    conn.paths()
        .iter()
        .find(|p| p.is_selected())
        .map_or("none", |p| label(p.remote_addr()))
}

fn path_stats(conn: &Connection, id: iroh::endpoint::PathId) -> Option<iroh::endpoint::PathStats> {
    conn.paths()
        .iter()
        .find(|p| p.id() == id)
        .map(|p| p.stats())
}

/// The path that carried datagrams since the previous call (the one with the
/// most bytes moved), or `None` when nothing moved. `moved` holds each
/// path's byte count at the previous call.
fn carrying(
    conn: &Connection,
    moved: &mut std::collections::HashMap<iroh::endpoint::PathId, u64>,
) -> Option<(iroh::endpoint::PathId, &'static str)> {
    let mut best: Option<(u64, iroh::endpoint::PathId, &'static str)> = None;
    for path in conn.paths().iter() {
        let stats = path.stats();
        let total = stats.udp_tx.bytes + stats.udp_rx.bytes;
        let delta = total.saturating_sub(moved.insert(path.id(), total).unwrap_or(0));
        if delta > 0 && best.is_none_or(|(b, _, _)| delta > b) {
            best = Some((delta, path.id(), label(path.remote_addr())));
        }
    }
    best.map(|(_, id, l)| (id, l))
}

fn smoothed_rtt(conn: &Connection, id: Option<iroh::endpoint::PathId>) -> String {
    id.and_then(|id| path_stats(conn, id))
        .map_or("-".to_owned(), |s| s.rtt.as_millis().to_string())
}

async fn stdin_line() -> Result<String, Box<dyn std::error::Error>> {
    let mut line = String::new();
    tokio::io::BufReader::new(tokio::io::stdin())
        .read_line(&mut line)
        .await?;
    Ok(line)
}

fn relay_mode(raw: Option<&str>) -> Result<Option<RelayMode>, String> {
    match raw {
        None | Some("n0") => Ok(Some(RelayMode::Default)),
        Some("none") => Ok(None),
        Some(url) => Ok(Some(RelayMode::Custom(RelayMap::from(
            RelayUrl::from_str(url).map_err(|_| "WARREN_IROH_RELAY: bad relay url")?,
        )))),
    }
}

/// Brings the tunnel up and returns its handle and the account's client.
async fn tunnel() -> Result<SupervisedProxyHandle, Box<dyn std::error::Error>> {
    let mnemonic = warren_headless::read_secret(
        &|v| std::env::var(v).ok(),
        &|p| std::fs::read_to_string(p),
        "WARREN_MNEMONIC",
    )?
    .ok_or("set WARREN_MNEMONIC_FILE (or WARREN_MNEMONIC)")?;
    let identity = warren_sdk::identity::WarrenIdentity::from_mnemonic(mnemonic.trim())?;
    drop(mnemonic);
    let filters = warren_headless::parse_exit_filters(&env("WARREN_EXITS").unwrap_or_default())?;
    let server_key = env("WARREN_SERVER_PUBKEY")
        .unwrap_or_else(|| warren_sdk::product::SERVER_PUBKEY_HEX.into());
    let mut builder = WarrenClient::builder()
        .identity(identity)
        .server_pubkey_pin(server_key.trim());
    for root in env("WARREN_MULTIHOP_ROOT_PUBKEY")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        builder = builder.multihop_root_pubkey_pin(root);
    }
    if let Some(api) = env("WARREN_API_URL") {
        builder = builder.api_base(api);
    }
    let client = builder.build()?;
    let mut candidates = warren_headless::candidate_circuits(
        &client,
        &filters,
        warren_headless::CircuitKind::Single,
        warren_headless::Log("live_iroh_transfer"),
    )
    .await?;
    if let Some(wanted) = env("WARREN_IROH_EXIT") {
        candidates = pin_exits(candidates, &wanted)?;
    }
    let started = Instant::now();
    let cfg = ProxyConfig {
        socks5: "127.0.0.1:0".parse()?,
        http: Some("127.0.0.1:0".parse()?),
        ..ProxyConfig::default()
    };
    let handle = client
        .start_proxy_supervised_failover(&candidates, &cfg)
        .await?;
    wait_connected(&handle).await?;
    eprintln!("tunnel up after {} ms", started.elapsed().as_millis());
    Ok(handle)
}

async fn build_peer(
    mode: Mode,
    relay: Option<RelayMode>,
    handle: Option<&SupervisedProxyHandle>,
) -> Result<Peer, Box<dyn std::error::Error>> {
    let Some(handle) = handle else {
        let mut builder = Endpoint::builder(presets::Minimal).alpns(vec![ALPN.to_vec()]);
        builder = builder.relay_mode(relay.unwrap_or(RelayMode::Disabled));
        return Ok(Peer::Plain(builder.bind().await?));
    };
    let health = Arc::new(Health::default());
    let mut builder = if mode == Mode::Relay {
        WarrenEndpoint::builder(NoWarrenPath {
            sender: mpsc::channel(1).0,
        })
    } else {
        let port: u16 = env_or("WARREN_IROH_PORT", 41_641);
        let socket = handle.forwarded_udp_socket(port);
        let mut public = socket.watch_public_addr();
        let _ =
            tokio::time::timeout(Duration::from_secs(60), public.wait_for(Option::is_some)).await;
        eprintln!(
            "forwarded udp socket: {} (budget {:?} bytes per datagram)",
            if socket.public_addr().is_some() {
                "mapped"
            } else {
                "NOT mapped"
            },
            socket.max_datagram()
        );
        health.follow(
            socket.watch_state(),
            socket.watch_max_datagram(),
            handle.watch_state(),
        );
        WarrenEndpoint::builder(socket)
    };
    builder = builder.alpns(vec![ALPN.to_vec()]);
    builder = builder.ingress(match env("WARREN_IROH_INGRESS").as_deref() {
        None | Some("known") => IngressPolicy::KnownPeers,
        Some("open") => IngressPolicy::Open,
        Some(_) => return Err("WARREN_IROH_INGRESS must be known or open".into()),
    });
    if let Some(mode) = relay {
        let http = handle.http_addr().ok_or("no http listener")?;
        let proxy = url::Url::parse(&handle.credentials().proxy_url("http", http))?;
        builder = builder.relay_map_through_proxy(mode, proxy);
    }
    let ep = builder.bind().await?;
    eprintln!("endpoint up, path status {:?}", ep.path_status());
    Ok(Peer::Warren(ep, health))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let role = env("WARREN_IROH_ROLE").ok_or("set WARREN_IROH_ROLE to listen or dial")?;
    let mode = match env("WARREN_IROH_MODE").as_deref() {
        None | Some("warren") => Mode::Warren,
        Some("relay") => Mode::Relay,
        Some("plain") => Mode::Plain,
        Some(_) => return Err("WARREN_IROH_MODE must be warren, relay or plain".into()),
    };
    let relay = relay_mode(env("WARREN_IROH_RELAY").as_deref())?;
    if mode == Mode::Relay && relay.is_none() {
        return Err("the relay mode needs a relay".into());
    }
    let preexchange = env("WARREN_IROH_PREEXCHANGE").as_deref() == Some("1");
    let bytes: u64 = env_or("WARREN_IROH_BYTES", 20_000_000);
    let direction = env("WARREN_IROH_DIRECTION").unwrap_or_else(|| "down".to_owned());
    if !matches!(direction.as_str(), "down" | "up" | "both") {
        return Err("WARREN_IROH_DIRECTION must be down, up or both".into());
    }

    let handle = match mode {
        Mode::Plain => None,
        Mode::Warren | Mode::Relay => Some(tunnel().await?),
    };
    let peer = Arc::new(build_peer(mode, relay.clone(), handle.as_ref()).await?);
    let stats = {
        let peer = Arc::clone(&peer);
        Arc::new(move || peer.counts()) as Arc<dyn Fn() -> String + Send + Sync>
    };
    let mut router = Router::builder(peer.endpoint().clone()).accept(ALPN, Serve { bytes, stats });
    if let Peer::Warren(ep, _) = peer.as_ref() {
        router = router.accept(PATH_ALPN, ep.path_protocol());
    }
    let router = router.spawn();
    if relay.is_some() {
        let _ = tokio::time::timeout(Duration::from_secs(30), peer.endpoint().online()).await;
    }

    match role.as_str() {
        "listen" => {
            println!("{}", peer_line(&peer));
            if preexchange {
                let dialer = parse_peer(&stdin_line().await?, mode)?;
                peer.add_peer_addr(dialer);
                println!("READY");
            }
            let hold: u64 = env_or("WARREN_IROH_HOLD_SECS", 600);
            tokio::time::sleep(Duration::from_secs(hold)).await;
            println!("STATS {}", peer.counts());
        }
        "dial" => {
            let target = parse_peer(
                &env("WARREN_IROH_PEER").ok_or("set WARREN_IROH_PEER")?,
                mode,
            )?;
            if preexchange {
                println!("{}", peer_line(&peer));
                stdin_line().await?;
            }
            dial(Arc::clone(&peer), mode, target, bytes, &direction).await?;
        }
        other => return Err(format!("unknown WARREN_IROH_ROLE {other}").into()),
    }
    router.shutdown().await?;
    if let Some(handle) = handle {
        handle.shutdown();
    }
    Ok(())
}

async fn dial(
    peer: Arc<Peer>,
    mode: Mode,
    target: EndpointAddr,
    bytes: u64,
    direction: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Under the default known-peers ingress, a Warren dialer with a relay and
    // a Warren address of its own first says hello over the relay.
    let introduced = matches!(peer.as_ref(), Peer::Warren(ep, _) if ep.warren_addr().is_some())
        && target
            .addrs
            .iter()
            .any(|a| matches!(a, TransportAddr::Relay(_)))
        && target.addrs.iter().any(warren_iroh::is_warren_addr);
    let cpu_at_start = cpu_ms();
    let t0 = Instant::now();
    let conn = peer.connect(target).await?;
    let connected = t0.elapsed();

    // The carrying path over time, sampled every 10 ms, and a progress line
    // every second.
    let moved = Arc::new(AtomicU64::new(0));
    let paths = Arc::new(std::sync::Mutex::new(Vec::<(u128, &'static str)>::new()));
    let direct_at = Arc::new(std::sync::Mutex::new(None::<Duration>));
    let watcher = {
        let (conn, moved, paths, direct_at, peer) = (
            conn.clone(),
            Arc::clone(&moved),
            Arc::clone(&paths),
            Arc::clone(&direct_at),
            Arc::clone(&peer),
        );
        tokio::spawn(async move {
            let mut last_progress = Instant::now();
            let mut per_path = std::collections::HashMap::new();
            let mut second = std::collections::HashMap::new();
            let mut previous = peer.sample(&conn, None);
            let mut last_carrying = None;
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                if let Some((id, now)) = carrying(&conn, &mut per_path) {
                    last_carrying = Some(id);
                    let mut paths = paths
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if paths.last().is_none_or(|(_, p)| *p != now) {
                        paths.push((t0.elapsed().as_millis(), now));
                    }
                    if now == "warren" {
                        direct_at
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .get_or_insert(t0.elapsed());
                    }
                }
                if last_progress.elapsed() >= Duration::from_secs(1) {
                    last_progress = Instant::now();
                    let in_second = carrying(&conn, &mut second);
                    let id = in_second.map(|(id, _)| id).or(last_carrying);
                    let now = peer.sample(&conn, id);
                    let stats = id.and_then(|id| path_stats(&conn, id));
                    println!(
                        "PROGRESS t_ms={} bytes={} path={} selected={} rtt_ms={} lost={} \
                         congestion={} cwnd={} mtu={} budget={} tail_drops={} ingress_drops={} \
                         socket_changes={} budget_changes={} reconnects={}",
                        t0.elapsed().as_millis(),
                        moved.load(Ordering::Relaxed),
                        in_second.map_or("none", |(_, l)| l),
                        path_of(&conn),
                        smoothed_rtt(&conn, id),
                        now.lost.saturating_sub(previous.lost),
                        now.congestion.saturating_sub(previous.congestion),
                        stats.as_ref().map_or(0, |s| s.cwnd),
                        stats.as_ref().map_or(0, |s| s.current_mtu),
                        peer.budget(),
                        now.tail.saturating_sub(previous.tail),
                        now.ingress.saturating_sub(previous.ingress),
                        now.socket.saturating_sub(previous.socket),
                        now.budget_changes.saturating_sub(previous.budget_changes),
                        now.reconnects.saturating_sub(previous.reconnects),
                    );
                    previous = now;
                }
            }
        })
    };

    let mut transfers = tokio::task::JoinSet::new();
    let first = Arc::new(std::sync::Mutex::new(None::<(Duration, &'static str)>));
    if direction != "up" {
        let (mut send, mut recv) = conn.open_bi().await?;
        let mut ask = vec![DOWN];
        ask.extend_from_slice(&bytes.to_be_bytes());
        send.write_all(&ask).await?;
        send.finish()?;
        let (conn, moved, first) = (conn.clone(), Arc::clone(&moved), Arc::clone(&first));
        transfers.spawn(async move {
            let mut buf = vec![0u8; 256 * 1024];
            while let Ok(Some(n)) = recv.read(&mut buf).await {
                first
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get_or_insert((t0.elapsed(), path_of(&conn)));
                moved.fetch_add(n as u64, Ordering::Relaxed);
            }
        });
    }
    if direction != "down" {
        let (mut send, mut recv) = conn.open_bi().await?;
        let mut ask = vec![UP];
        ask.extend_from_slice(&bytes.to_be_bytes());
        send.write_all(&ask).await?;
        let (conn, moved, first) = (conn.clone(), Arc::clone(&moved), Arc::clone(&first));
        transfers.spawn(async move {
            first
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_or_insert((t0.elapsed(), path_of(&conn)));
            let _ = send_bytes(&mut send, bytes, Some(&moved)).await;
            let _ = send.finish();
            // The listener answers with what it received, once all of it has.
            let mut got = [0u8; 8];
            let _ = recv.read_exact(&mut got).await;
        });
    }
    while transfers.join_next().await.is_some() {}
    let total = t0.elapsed();
    watcher.abort();

    let got = moved.load(Ordering::Relaxed);
    let end_path = {
        let mut per_path = std::collections::HashMap::new();
        let _ = carrying(&conn, &mut per_path);
        tokio::time::sleep(Duration::from_millis(100)).await;
        carrying(&conn, &mut per_path).map_or_else(|| path_of(&conn), |(_, l)| l)
    };
    let (ttfb, path_first) = first
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .unwrap_or((Duration::ZERO, "none"));
    let span = total.saturating_sub(ttfb);
    let direct = *direct_at
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    println!(
        "RESULT bytes={got} path_first={path_first} path_end={} connect_ms={} ttfb_ms={} \
         direct_ms={} throughput_mbps={:.1} rtt_ms={} introduced={introduced} mode={} \
         direction={direction} {} {}",
        end_path,
        connected.as_millis(),
        ttfb.as_millis(),
        direct.map_or("never".to_owned(), |d| d.as_millis().to_string()),
        got as f64 * 8.0 / span.as_secs_f64().max(1e-9) / 1e6,
        conn.paths()
            .iter()
            .find(|p| p.is_selected())
            .map_or("-".to_owned(), |p| p.rtt().as_millis().to_string()),
        match mode {
            Mode::Warren => "warren",
            Mode::Relay => "relay",
            Mode::Plain => "plain",
        },
        peer.counts(),
        cpu_spent(cpu_at_start, "transfer"),
    );
    let changes: Vec<String> = paths
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .map(|(t, p)| format!("{t}:{p}"))
        .collect();
    println!("PATHS {}", changes.join(","));
    conn.close(0u32.into(), b"done");
    Ok(())
}
