//! An iroh endpoint that can only speak through the tunnel.

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::Duration;

use iroh::address_lookup::MemoryLookup;
use iroh::dns::DnsResolver;
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, NetReportConfig, RelayMode, SecretKey, TransportAddr,
};
use tokio::sync::watch;
use url::Url;

use crate::addr::warren_transport_addr;
use crate::config::{QUIC_MIN_DATAGRAM, quic_transport_builder};
use crate::ingress::IngressPolicy;
use crate::keeper::{
    Command, DIAL_BUDGET, IntroductionPolicy, Keeper, KeeperHooks, KeeperTask, PATH_ALPN,
    PathProtocol, introduce, is_warren_direct,
};
use crate::plane::DatagramPlane;
use crate::probe::ProbeKit;
use crate::resolver::RefusingResolver;
use crate::selector::{PeerNames, WarrenPathSelector};
use crate::transport::{WarrenTransport, announced};

/// How long [`WarrenEndpointBuilder::bind`] waits for the tunnel to report a
/// first datagram budget, so the endpoint starts with a Warren path when the
/// tunnel is about to have one. The QUIC parameters do not depend on it (see
/// [`crate::config`]).
const BUDGET_WAIT: Duration = Duration::from_secs(10);
/// How long [`WarrenEndpoint::connect`] gives the Warren path to answer before
/// the application's connection races every path.
const WARM_BUDGET: Duration = Duration::from_millis(1500);

/// Errors from building a Warren endpoint.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WarrenIrohError {
    /// The relay proxy is not a loopback address: relay traffic sent to it
    /// would leave the host outside the tunnel.
    #[error("the relay proxy must be the SDK's loopback HTTP listener")]
    ProxyNotLoopback,
    /// iroh refused to bind the endpoint.
    #[error("iroh endpoint bind failed")]
    Bind(#[source] iroh::endpoint::BindError),
}

/// Where relay traffic goes.
#[derive(Clone)]
enum Relay {
    /// No relay: addresses are exchanged out of band, the Warren path is the
    /// only path.
    Disabled,
    /// Relays reached through the SDK's HTTP proxy, so the relay connection
    /// rides the tunnel.
    ThroughProxy { mode: RelayMode, proxy: Url },
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The proxy URL carries the proxy's password: never rendered.
        match self {
            Self::Disabled => f.write_str("Disabled"),
            Self::ThroughProxy { .. } => f.write_str("ThroughProxy"),
        }
    }
}

/// Builds a [`WarrenEndpoint`].
pub struct WarrenEndpointBuilder {
    plane: Option<Box<dyn FnOnce(IngressPolicy) -> Arc<WarrenTransport> + Send>>,
    ingress: IngressPolicy,
    introductions: IntroductionPolicy,
    secret_key: Option<SecretKey>,
    alpns: Vec<Vec<u8>>,
    relay: Relay,
    datagram_receive_buffer: Option<usize>,
    /// The in-process tests' relay has a self-signed certificate.
    #[cfg(test)]
    insecure_relay_tls: bool,
    /// The in-process tests' relay may be reached without the proxy.
    #[cfg(test)]
    relay_direct: bool,
    /// The queue bench's congestion controller.
    #[cfg(test)]
    controller: Option<std::sync::Arc<dyn iroh::endpoint::ControllerFactory + Send + Sync>>,
    /// Holds the tests' relay leg while a first connection is set up.
    #[cfg(test)]
    relay_hold: Option<watch::Sender<bool>>,
    calls_in: bool,
    restarts_after_gap: bool,
}

impl std::fmt::Debug for WarrenEndpointBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarrenEndpointBuilder")
            .field("ingress", &self.ingress)
            .field("relay", &self.relay)
            .finish_non_exhaustive()
    }
}

impl WarrenEndpointBuilder {
    /// A builder over `plane` (a [`warren_sdk::SupervisedUdpSocket`] in
    /// production), admitting known peers only, with no relay until one is
    /// configured.
    #[must_use]
    pub fn new(plane: impl DatagramPlane) -> Self {
        Self {
            plane: Some(Box::new(move |policy| {
                WarrenTransport::with_ingress(plane, policy)
            })),
            ingress: IngressPolicy::KnownPeers,
            introductions: Arc::new(|_| true),
            secret_key: None,
            alpns: Vec::new(),
            relay: Relay::Disabled,
            datagram_receive_buffer: None,
            #[cfg(test)]
            insecure_relay_tls: false,
            #[cfg(test)]
            relay_direct: false,
            #[cfg(test)]
            controller: None,
            #[cfg(test)]
            relay_hold: None,
            calls_in: true,
            restarts_after_gap: false,
        }
    }

    /// Whether the endpoint calls in to a peer whose connection it only
    /// accepted (on by default).
    ///
    /// A connection the peer dialed comes back on the Warren path, after a
    /// gap that let it go onto the relay, only when this endpoint dials the
    /// peer over Warren under its own identity (see [`PATH_ALPN`] and the
    /// crate documentation). Turned off, the endpoint never sends that
    /// handshake, and a connection the peer dialed stays on the relay until
    /// the peer's application restarts it
    /// ([`WarrenEndpoint::warren_regainable`] on the peer's side), as with a
    /// peer of an earlier version.
    #[must_use]
    pub fn call_in(mut self, on: bool) -> Self {
        self.calls_in = on;
        self
    }

    /// Whether the endpoint closes a connection that carries again after a
    /// silent gap with a stream that may stay stalled for long (off by
    /// default), so the application connects again instead of waiting.
    ///
    /// After a gap that idled out a connection's Warren path, the bytes that
    /// were in flight on it are sent again only after noq's drain of that
    /// path, about 3.4 times the gap (see the crate documentation and
    /// [`WarrenEndpoint::warren_returned`]). For an application whose
    /// protocol resumes a transfer by itself, a new connection is the
    /// shorter way. Turned on, the keeper closes such a connection with
    /// [`RESTART_AFTER_GAP`] as soon as it carries again, once per gap,
    /// and [`WarrenEndpoint::warren_returned`] resolves with
    /// [`WarrenReturn::Restarted`] on both sides: the side that dialed
    /// connects again, and the new connection starts on the Warren path when
    /// it answers, the relay otherwise. A connection whose Warren path never idled out
    /// (a gap shorter than [`crate::PATH_IDLE_TIMEOUT`]), or whose idled
    /// path's drain ended or never ran long, is never closed.
    #[must_use]
    pub fn restart_after_gap(mut self, on: bool) -> Self {
        self.restarts_after_gap = on;
        self
    }

    /// Another congestion controller, for the queue bench.
    #[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
    pub(crate) fn test_controller(
        mut self,
        controller: std::sync::Arc<dyn iroh::endpoint::ControllerFactory + Send + Sync>,
    ) -> Self {
        self.controller = Some(controller);
        self
    }

    /// Who may reach the endpoint over the Warren path (see
    /// [`IngressPolicy`]). [`IngressPolicy::KnownPeers`] needs a relay for
    /// first contacts.
    #[must_use]
    pub fn ingress(mut self, policy: IngressPolicy) -> Self {
        self.ingress = policy;
        self
    }

    /// Which endpoint ids may introduce themselves under
    /// [`IngressPolicy::KnownPeers`]: a peer the policy accepts gets its
    /// Warren IP admitted for a while by one hello over the relay, so it can
    /// reach this endpoint before the application ever talked to it.
    ///
    /// The same policy decides which accepted application connections the
    /// keeper keeps: an id it refuses is never announced this endpoint's
    /// Warren address and holds no state here.
    ///
    /// The default accepts any authenticated endpoint id. Under it, a party
    /// that knows this endpoint's id and can reach its relay can have an IP of
    /// its choice admitted (nothing proves the IP a hello names), then learn
    /// this endpoint's Warren address by dialing it from there. An application
    /// that knows its peers in advance should accept only their ids.
    ///
    /// The policy is asked when a connection is accepted and when a hello
    /// arrives, never again for what it already let in. To revoke an id, make
    /// the policy refuse it and close every connection with it: the keeper
    /// forgets a peer, and closes its control connections, when its last
    /// application connection ends, and an introduction already admitted
    /// lapses within 120 s.
    #[must_use]
    pub fn introductions(
        mut self,
        accept: impl Fn(EndpointId) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.introductions = Arc::new(accept);
        self
    }

    /// The endpoint's identity; a fresh one when unset.
    #[must_use]
    pub fn secret_key(mut self, secret_key: SecretKey) -> Self {
        self.secret_key = Some(secret_key);
        self
    }

    /// The application ALPNs the endpoint accepts. [`PATH_ALPN`] is always
    /// added.
    #[must_use]
    pub fn alpns(mut self, alpns: Vec<Vec<u8>>) -> Self {
        self.alpns = alpns;
        self
    }

    /// Use QUIC datagrams on every connection, buffering at most `bytes` of
    /// received ones unread per connection.
    ///
    /// Off by default, which also refuses to send them: the stack's default
    /// lets a peer park 1.25 MB of datagrams on each connection nobody reads
    /// them from. The setting is
    /// endpoint-wide (QUIC fixes it in the handshake, before the ALPN is
    /// known), so with it on, the keeper's control connections read and drop
    /// theirs, and every application connection must read its own.
    #[must_use]
    pub fn datagram_receive_buffer(mut self, bytes: usize) -> Self {
        self.datagram_receive_buffer = Some(bytes);
        self
    }

    /// Use number 0's public relays, reached through `proxy`: the SDK's HTTP
    /// proxy listener with its credentials (for example
    /// `handle.credentials().proxy_url("http", http_addr)`). The relay then
    /// carries the connection whenever the Warren path cannot.
    #[must_use]
    pub fn relay_through_proxy(self, proxy: Url) -> Self {
        self.relay_map_through_proxy(RelayMode::Default, proxy)
    }

    /// Like [`Self::relay_through_proxy`] with an explicit relay set.
    #[must_use]
    pub fn relay_map_through_proxy(mut self, mode: RelayMode, proxy: Url) -> Self {
        self.relay = Relay::ThroughProxy { mode, proxy };
        self
    }

    /// A relay map reached directly, for the in-process tests whose relay is
    /// on loopback with a self-signed certificate.
    #[cfg(test)]
    pub(crate) fn test_relay(mut self, map: iroh::RelayMap) -> Self {
        self.relay = Relay::ThroughProxy {
            mode: RelayMode::Custom(map),
            proxy: Url::parse("http://127.0.0.1:1").expect("static url"),
        };
        self.insecure_relay_tls = true;
        self.relay_direct = true;
        self
    }

    /// A relay map reached through `proxy`, with the tests' self-signed
    /// certificate accepted.
    #[cfg(test)]
    pub(crate) fn test_relay_through_proxy(mut self, map: iroh::RelayMap, proxy: Url) -> Self {
        self.relay = Relay::ThroughProxy {
            mode: RelayMode::Custom(map),
            proxy,
        };
        self.insecure_relay_tls = true;
        self
    }

    /// Raises `hold` while [`WarrenEndpoint::connect`] sets up a first
    /// connection to a peer, from the end of the introduction until the
    /// application's connection is up: a relay leg that honours it cannot win
    /// the handshake race the Warren path wins on real exits, however loaded
    /// the test host is. Its peers must be reachable over Warren: a warm-up
    /// that runs out of budget on a loaded host is no proof they are not.
    #[cfg(test)]
    pub(crate) fn test_hold_relay_while_connecting(mut self, hold: watch::Sender<bool>) -> Self {
        self.relay_hold = Some(hold);
        self
    }

    /// Binds the endpoint.
    ///
    /// Leak-free by construction: no IP transport (iroh opens no OS socket for
    /// peers), no port mapping, no address lookup service but the in-memory
    /// one this endpoint feeds, a DNS resolver that refuses every query, and
    /// relay traffic only through a loopback proxy. Waits (bounded) for the
    /// tunnel's first datagram budget.
    ///
    /// # Errors
    ///
    /// [`WarrenIrohError::ProxyNotLoopback`] for a relay proxy that is not on
    /// loopback, [`WarrenIrohError::Bind`] when iroh refuses to bind.
    pub async fn bind(mut self) -> Result<WarrenEndpoint, WarrenIrohError> {
        let make = self.plane.take().expect("a builder binds once");
        let transport = make(self.ingress);
        {
            let mut rx = transport.watch_max_datagram();
            let _ = tokio::time::timeout(BUDGET_WAIT, rx.wait_for(Option::is_some)).await;
        }
        let resolver = RefusingResolver::default();
        let lookup = MemoryLookup::new();
        let names = PeerNames::default();
        let (keeper, commands) = Keeper::new(
            transport.routes(),
            transport.ingress(),
            names.clone(),
            lookup.clone(),
            self.introductions,
        );
        let mut alpns = self.alpns;
        alpns.push(PATH_ALPN.to_vec());
        let mut net_report = NetReportConfig::default();
        // Relay latency is still probed over HTTPS (through the proxy): with
        // no IP transport it is the only way to pick a home relay. The
        // captive-portal check would only add requests.
        net_report.captive_portal_check = false;

        let mut builder = Endpoint::builder(presets::Minimal)
            .clear_ip_transports()
            .clear_address_lookup()
            .address_lookup(lookup)
            .portmapper_config(PortmapperConfig::Disabled)
            .dns_resolver(DnsResolver::custom(resolver.clone()))
            .net_report_config(net_report)
            .add_custom_transport(Arc::clone(&transport) as Arc<_>)
            .path_selector(Arc::new(WarrenPathSelector::with_peer_names(names)))
            .transport_config({
                let config = quic_transport_builder()
                    .datagram_receive_buffer_size(self.datagram_receive_buffer);
                #[cfg(test)]
                let config = match self.controller.take() {
                    Some(c) => config.congestion_controller_factory(c),
                    None => config,
                };
                config.build()
            })
            .hooks(KeeperHooks(keeper.clone()))
            .alpns(alpns);
        if let Some(key) = self.secret_key {
            builder = builder.secret_key(key);
        }
        let has_relay = !matches!(self.relay, Relay::Disabled);
        builder = match self.relay {
            Relay::Disabled => builder.relay_mode(RelayMode::Disabled),
            Relay::ThroughProxy { mode, proxy } => {
                #[cfg(test)]
                if self.insecure_relay_tls {
                    builder = builder.ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify());
                }
                #[cfg(test)]
                let direct = self.relay_direct;
                #[cfg(not(test))]
                let direct = false;
                if direct {
                    builder.relay_mode(mode)
                } else {
                    if !is_loopback_proxy(&proxy) {
                        return Err(WarrenIrohError::ProxyNotLoopback);
                    }
                    builder.relay_mode(mode).proxy_url(proxy)
                }
            }
        };
        let endpoint = builder.bind().await.map_err(WarrenIrohError::Bind)?;
        let (warren_tx, warren_rx) = watch::channel(transport.local_addr());
        let (can_dial_tx, can_dial_rx) = watch::channel(false);
        let follower = tokio::spawn(follow_socket(
            Arc::clone(&transport),
            warren_tx,
            can_dial_tx,
        ));
        let kit = ProbeKit::of(&transport);
        let task = KeeperTask {
            endpoint: endpoint.clone(),
            keeper: keeper.clone(),
            commands,
            #[cfg(test)]
            kit: kit.clone(),
            #[cfg(not(test))]
            kit,
            own: warren_rx.clone(),
            can_dial: can_dial_rx,
            calls_in: self.calls_in,
            restarts_after_gap: self.restarts_after_gap,
        };
        let keeper_task = tokio::spawn(task.run());
        Ok(WarrenEndpoint {
            endpoint,
            transport,
            keeper,
            resolver,
            warren_rx,
            has_relay,
            ingress: self.ingress,
            tasks: vec![follower, keeper_task],
            #[cfg(test)]
            relay_hold: self.relay_hold,
            #[cfg(test)]
            kit,
        })
    }
}

/// A proxy URL naming a loopback IP literal: the only place relay traffic may
/// be handed to, since the SDK's proxy listens there.
fn is_loopback_proxy(proxy: &Url) -> bool {
    match proxy.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        _ => false,
    }
}

/// Publishes the announced Warren address and whether the tunnel can carry a
/// Warren path, as the socket's address and budget move.
async fn follow_socket(
    transport: Arc<WarrenTransport>,
    warren_tx: watch::Sender<Option<SocketAddrV4>>,
    can_dial_tx: watch::Sender<bool>,
) {
    let mut public_rx = transport.watch_public_addr();
    let mut max_rx = transport.watch_max_datagram();
    loop {
        let public = *public_rx.borrow_and_update();
        let max = *max_rx.borrow_and_update();
        warren_tx.send_if_modified(|current| {
            let next = announced(public, max);
            let changed = *current != next;
            *current = next;
            changed
        });
        can_dial_tx.send_if_modified(|current| {
            let next = max.is_some_and(|m| m >= QUIC_MIN_DATAGRAM);
            let changed = *current != next;
            *current = next;
            changed
        });
        tokio::select! {
            changed = public_rx.changed() => if changed.is_err() { return },
            changed = max_rx.changed() => if changed.is_err() { return },
        }
    }
}

/// What the Warren path can do right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WarrenPathStatus {
    /// Dialable and dialing: the socket has a public address and the tunnel
    /// carries QUIC.
    Ready {
        /// The UDP payload one tunnel datagram carries.
        max_datagram: usize,
    },
    /// The tunnel carries QUIC but the socket has no public address (the exit
    /// refused or has not granted the mapping): this endpoint can dial peers
    /// that have one, nobody can dial it over Warren.
    OutboundOnly {
        /// The UDP payload one tunnel datagram carries.
        max_datagram: usize,
    },
    /// The tunnel is up but too narrow for QUIC: relay only.
    TooNarrow {
        /// The UDP payload one tunnel datagram carries.
        max_datagram: usize,
    },
    /// The tunnel is down.
    Down,
}

impl WarrenPathStatus {
    pub(crate) fn of(public: Option<SocketAddrV4>, max_datagram: Option<usize>) -> Self {
        match max_datagram {
            None => Self::Down,
            Some(m) if m < QUIC_MIN_DATAGRAM => Self::TooNarrow { max_datagram: m },
            Some(m) if public.is_some() => Self::Ready { max_datagram: m },
            Some(m) => Self::OutboundOnly { max_datagram: m },
        }
    }
}

/// An iroh endpoint whose every peer, relay and lookup byte goes through the
/// Warren tunnel.
///
/// Dropping it releases the forwarded socket's mapping at the exit and stops
/// its keeper, whether or not the iroh endpoint was closed.
pub struct WarrenEndpoint {
    endpoint: Endpoint,
    transport: Arc<WarrenTransport>,
    keeper: Keeper,
    resolver: RefusingResolver,
    warren_rx: watch::Receiver<Option<SocketAddrV4>>,
    has_relay: bool,
    ingress: IngressPolicy,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    #[cfg(test)]
    relay_hold: Option<watch::Sender<bool>>,
    /// The keeper's probe kit, for the tests that run a call-in themselves
    /// or count what probes took from iroh.
    #[cfg(test)]
    kit: ProbeKit,
}

/// Lowers the tests' relay hold however the connect it covers ends.
#[cfg(test)]
struct RelayHeld<'a>(&'a watch::Sender<bool>);

#[cfg(test)]
impl<'a> RelayHeld<'a> {
    fn raise(hold: &'a watch::Sender<bool>) -> Self {
        hold.send_replace(true);
        Self(hold)
    }
}

#[cfg(test)]
impl Drop for RelayHeld<'_> {
    fn drop(&mut self) {
        self.0.send_replace(false);
    }
}

impl std::fmt::Debug for WarrenEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarrenEndpoint")
            .field("status", &self.path_status())
            .finish_non_exhaustive()
    }
}

impl Drop for WarrenEndpoint {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        self.transport.close_socket();
    }
}

/// What [`WarrenEndpoint::warren_regainable`] resolved with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WarrenRegain {
    /// A Warren path to the peer is obtainable again: close the application's
    /// connections, [`WarrenEndpoint::restart_peer`], connect again.
    Obtainable,
    /// The endpoint holds no entry for the peer.
    Forgotten,
    /// The endpoint is closed.
    Closed,
}

/// The QUIC application error code a connection is closed with when it is
/// restarted after a gap ([`WarrenEndpointBuilder::restart_after_gap`]). An
/// application that closes its own connections uses other codes.
pub const RESTART_AFTER_GAP: u32 = 0x5752_4741;

/// What [`WarrenEndpoint::warren_returned`] resolved with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WarrenReturn {
    /// The connection carries again, on the Warren path or the relay, after
    /// a silent gap that idled out the Warren path it ran on: a stream whose
    /// bytes this endpoint sent were in flight on that path may deliver
    /// nothing more to the peer for about `stall` from now, while a stream
    /// opened now carries at once. The figure is three of the idled path's
    /// probe timeouts, estimated from the silence and, while noq still
    /// drains the path, its RTT as iroh exposes it (see the crate
    /// documentation). It is an estimate: on real exits the stream resumed
    /// within 3 s of it after 20 s gaps, and up to 20 % past it after 40 s
    /// gaps that came back on the relay. Only the sending side's drain holds
    /// those bytes, so only the sending side learns it; the peer's keeper
    /// reports the bytes the peer sent.
    Stalled {
        /// How long a stream with bytes in flight on the idled path may wait.
        stall: Duration,
    },
    /// The connection was closed with [`RESTART_AFTER_GAP`], by this
    /// endpoint or by the peer: the side that dialed connects again.
    Restarted,
    /// The connection or the endpoint closed otherwise.
    Closed,
}

/// What [`WarrenEndpoint::restart_peer`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerRestart {
    /// The peer's entry and control connections are gone; the next connection
    /// to it starts fresh.
    Restarted,
    /// The endpoint holds no entry for the peer: nothing to restart.
    Unknown,
    /// The peer was not let go onto the relay: its entry is kept.
    NotReleased,
    /// An application connection with the peer is still open: close it first.
    StillConnected,
    /// A [`WarrenEndpoint::connect`] to the peer is in flight: its handshake
    /// relies on the entry a restart would remove. Wait for it, or drop it.
    Connecting,
}

/// Whether the peer closed the connection to restart it after a gap.
fn restarted_by_peer(reason: &iroh::endpoint::ConnectionError) -> bool {
    matches!(
        reason,
        iroh::endpoint::ConnectionError::ApplicationClosed(close)
            if close.error_code == iroh::endpoint::VarInt::from_u32(RESTART_AFTER_GAP)
    )
}

impl WarrenEndpoint {
    /// A builder over `plane`.
    #[must_use]
    pub fn builder(plane: impl DatagramPlane) -> WarrenEndpointBuilder {
        WarrenEndpointBuilder::new(plane)
    }

    /// The iroh endpoint: accept and route protocols with it, and prefer
    /// [`Self::connect`] to its own `connect`.
    ///
    /// The handle is the raw iroh endpoint, so what an application adds to it
    /// is outside this crate's guarantee. These iroh APIs reach the network
    /// from the host, outside the tunnel, and must not be used on it: an
    /// address lookup service built with `.build()`
    /// (`address_lookup::PkarrPublisher`, `PkarrResolver`,
    /// `DnsAddressLookup`), [`Endpoint::dns_resolver`] used to resolve
    /// anything, `Endpoint::add_external_addr`, and any relay inserted with
    /// [`Endpoint::insert_relay`] while no proxy is configured. iroh also logs
    /// endpoint ids at `debug` and transport addresses at `trace` (and in its
    /// `dropped transmit` lines): filter the `iroh*` log targets.
    #[must_use]
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// This endpoint's identity.
    #[must_use]
    pub fn id(&self) -> EndpointId {
        self.endpoint.id()
    }

    /// The address to hand a peer: iroh's own (relay URL) plus the Warren
    /// address, which iroh 1.5 neither lists nor publishes for a custom
    /// transport.
    #[must_use]
    pub fn addr(&self) -> EndpointAddr {
        let base = self.endpoint.addr();
        let id = base.id;
        EndpointAddr::from_parts(
            id,
            base.addrs
                .into_iter()
                .chain(self.warren_addr().map(warren_transport_addr)),
        )
    }

    /// This endpoint's Warren address, while it is dialable.
    #[must_use]
    pub fn warren_addr(&self) -> Option<SocketAddrV4> {
        *self.warren_rx.borrow()
    }

    /// A watch receiver for [`Self::warren_addr`].
    #[must_use]
    pub fn watch_warren_addr(&self) -> watch::Receiver<Option<SocketAddrV4>> {
        self.warren_rx.clone()
    }

    /// What the Warren path can do right now.
    #[must_use]
    pub fn path_status(&self) -> WarrenPathStatus {
        WarrenPathStatus::of(
            *self.transport.watch_public_addr().borrow(),
            *self.transport.watch_max_datagram().borrow(),
        )
    }

    /// The control protocol's handler, to register on the application's
    /// router under [`PATH_ALPN`]; without it the Warren path is not regained
    /// after an exit failover and no peer can introduce itself.
    #[must_use]
    pub fn path_protocol(&self) -> PathProtocol {
        PathProtocol(self.keeper.clone())
    }

    /// Resolves once `id` was let go onto the relay and a Warren path to it is
    /// obtainable again ([`WarrenRegain::Obtainable`]): the peer announced a
    /// Warren address after the release, or the release came from our own
    /// tunnel's gap and that gap ended, its connections are not back on Warren
    /// meanwhile, and our own tunnel carries QUIC (otherwise the reconnect
    /// would get no warm-up and land on the relay). Resolves with [`WarrenRegain::Forgotten`] when the
    /// endpoint holds no entry for the peer (never known, or forgotten with
    /// its last connection), and with [`WarrenRegain::Closed`] once the
    /// endpoint is closed, so it never waits on a peer that cannot come back
    /// through it. Cancel-safe: it holds only a watch receiver, and the state
    /// it reads is set before the watch moves.
    ///
    /// iroh 1.5 does not move a live connection back onto a path it gave up
    /// by itself. A peer of this version brings it back once both tunnels
    /// carry QUIC: it calls in, a new connection from it over Warren that
    /// makes iroh select the path again, and the connection is then direct,
    /// so this resolves only if the peer has not called in yet. A peer of an
    /// earlier version stays on the relay for the life of its connections:
    /// an application that wants the direct path back closes every
    /// connection it holds with the peer, calls [`Self::restart_peer`], and
    /// connects again; the new connection warms up on Warren alone.
    pub async fn warren_regainable(&self, id: EndpointId) -> WarrenRegain {
        let mut rejoin = self.keeper.watch_rejoin();
        loop {
            if self.endpoint.is_closed() {
                return WarrenRegain::Closed;
            }
            let can_dial = matches!(
                self.path_status(),
                WarrenPathStatus::Ready { .. } | WarrenPathStatus::OutboundOnly { .. }
            );
            match self.keeper.rejoinable(id) {
                None => return WarrenRegain::Forgotten,
                // While our own tunnel cannot carry QUIC a reconnect would get
                // no warm-up and land on the relay: wait for the tunnel too.
                Some(true) if can_dial => return WarrenRegain::Obtainable,
                Some(_) => {}
            }
            // The watch wakes on every rejoin and every forgotten entry; the
            // endpoint's close has no such signal, so a tick checks it.
            tokio::select! {
                changed = rejoin.changed() => if changed.is_err() {
                    return WarrenRegain::Closed;
                },
                () = tokio::time::sleep(crate::keeper::TICK) => {}
            }
        }
    }

    /// Resolves once `conn` carries again, on the Warren path or the relay,
    /// after a silent gap that idled out the Warren path it ran on, whose
    /// drain may hold bytes this endpoint sent ([`WarrenReturn::Stalled`]), or once the connection was restarted
    /// after such a gap ([`WarrenReturn::Restarted`], see
    /// [`WarrenEndpointBuilder::restart_after_gap`]), or closed otherwise
    /// ([`WarrenReturn::Closed`]). Each return is reported once: a waiter
    /// takes it, and the next call waits for the next gap. A connection whose
    /// Warren path never idled out during a gap never resolves with
    /// [`WarrenReturn::Stalled`]. Cancel-safe: it holds only a watch
    /// receiver, and the state it takes is set before the watch moves.
    ///
    /// The keeper reads the connection's paths every 500 ms, so the return
    /// is reported within about a second of the connection hearing again. A connection opened on [`Self::endpoint`] directly is tracked
    /// once its handshake completed.
    pub async fn warren_returned(&self, conn: &iroh::endpoint::Connection) -> WarrenReturn {
        let mut rejoin = self.keeper.watch_rejoin();
        loop {
            if let Some(found) = self.keeper.take_return(conn) {
                return found;
            }
            if let Some(reason) = conn.close_reason() {
                return if restarted_by_peer(&reason) {
                    WarrenReturn::Restarted
                } else {
                    WarrenReturn::Closed
                };
            }
            if self.endpoint.is_closed() {
                return WarrenReturn::Closed;
            }
            tokio::select! {
                changed = rejoin.changed() => if changed.is_err() {
                    return WarrenReturn::Closed;
                },
                () = tokio::time::sleep(crate::keeper::TICK) => {}
            }
        }
    }

    /// Ends this endpoint's side of a peer it let go onto the relay, once the
    /// application holds no connection with it: the keeper's control
    /// connections to it close and its entry is forgotten, so the next
    /// [`Self::connect`] to it starts fresh and warms up on Warren. The second
    /// half of the cycle [`Self::warren_regainable`] opens. Nothing is done
    /// unless it returns [`PeerRestart::Restarted`]: a peer the endpoint holds
    /// no entry for is [`PeerRestart::Unknown`] (its next connection starts
    /// fresh anyway; this is also what follows the close of the last
    /// connection with a peer, which the endpoint forgets on its own, so after
    /// closing either outcome completes the cycle), a peer that was not let go is
    /// [`PeerRestart::NotReleased`] (a peer named or being connected to keeps
    /// its entry), a peer with a live application connection is
    /// [`PeerRestart::StillConnected`], and a peer with a [`Self::connect`] in
    /// flight is [`PeerRestart::Connecting`] (a connect dropped before it
    /// completes stops counting at once). A connection opened on
    /// [`Self::endpoint`] directly is not seen until its handshake completes:
    /// restart only after such connects returned.
    #[must_use]
    pub fn restart_peer(&self, id: EndpointId) -> PeerRestart {
        self.keeper.restart(id)
    }

    /// Connects to `addr` for `alpn`, landing on the Warren path whenever the
    /// peer answers on it.
    ///
    /// iroh routes a new connection's first packets along the remote's
    /// selected path when it has one, and races every known path only when it
    /// has none; it never opens a Warren path on a connection that started on
    /// the relay. So when no connection to the peer exists yet, this first
    /// introduces this endpoint over the relay (under
    /// [`IngressPolicy::KnownPeers`] the peer drops Warren datagrams from an
    /// IP it does not know), then dials a control connection to the peer's
    /// Warren addresses alone for at most 1.5 s. If it lands, the Warren path
    /// is the remote's selected path, the application's connection starts on
    /// it, and the control connection stays as the keeper's channel to the
    /// peer. If not, the application's connection races every path.
    ///
    /// # Errors
    ///
    /// The application connection's [`iroh::endpoint::ConnectError`].
    pub async fn connect(
        &self,
        addr: impl Into<EndpointAddr>,
        alpn: &[u8],
    ) -> Result<iroh::endpoint::Connection, iroh::endpoint::ConnectError> {
        let addr = addr.into();
        // Counts this connect as in flight until it returns or is dropped.
        let _connecting = self.keeper.connecting(addr.id);
        let warren: Vec<SocketAddrV4> = crate::addr::warren_addrs(&addr.addrs).collect();
        let can_dial = matches!(
            self.path_status(),
            WarrenPathStatus::Ready { .. } | WarrenPathStatus::OutboundOnly { .. }
        );
        if !warren.is_empty() {
            self.keeper.app_supplied(addr.id, &warren);
        }
        // A remote with a live connection has a selected path, which every
        // new connection's first packets follow: nothing to warm up.
        let fresh = !self.keeper.has_app(addr.id);
        #[cfg(test)]
        let mut _relay_held = None;
        if !warren.is_empty() && can_dial && fresh {
            if self.ingress == IngressPolicy::KnownPeers
                && self.has_relay
                && let Some(own) = self.warren_addr()
            {
                let relays: Vec<TransportAddr> = addr
                    .addrs
                    .iter()
                    .filter(|a| matches!(a, TransportAddr::Relay(_)))
                    .cloned()
                    .collect();
                let _ = introduce(
                    &self.endpoint,
                    EndpointAddr::from_parts(addr.id, relays),
                    own,
                )
                .await;
            }
            #[cfg(test)]
            {
                _relay_held = self.relay_hold.as_ref().map(RelayHeld::raise);
            }
            let target = EndpointAddr::from_parts(
                addr.id,
                warren.iter().copied().map(warren_transport_addr),
            );
            if let Some(warm) = self.warm_up(target).await {
                // Handed over before the application's connection exists, so
                // the keeper never dials a second control connection of its
                // own for this peer.
                let _ = self.keeper_send(Command::Opened(warm));
                return self.endpoint.connect(addr, alpn).await;
            }
        }
        self.endpoint.connect(addr, alpn).await
    }

    /// Dials a control connection to the peer's Warren addresses, again and
    /// again within the warm-up budget until one lands on the Warren path.
    /// iroh races every path it knows for a remote without a selected path,
    /// the relay included, and a connection whose handshake ran over the
    /// relay never gets a Warren path, nor does any later one while a
    /// connection to that peer lives: a Warren path slower than the relay
    /// (a loaded host, a first packet lost) must win a retry, never be given
    /// up on the first race.
    async fn warm_up(&self, target: EndpointAddr) -> Option<iroh::endpoint::Connection> {
        let deadline = tokio::time::Instant::now() + WARM_BUDGET.min(DIAL_BUDGET);
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return None;
            }
            match tokio::time::timeout(left, self.endpoint.connect(target.clone(), PATH_ALPN)).await
            {
                Ok(Ok(warm)) if is_warren_direct(&warm) => return Some(warm),
                // A local close ends the connection at once, and iroh clears
                // the remote's selected path when its actor takes that event,
                // which it does after any message already queued: an attempt
                // that still follows the relay selection lands on the relay
                // and is retried within the budget.
                Ok(Ok(warm)) => warm.close(0u32.into(), b""),
                Ok(Err(_)) | Err(_) => return None,
            }
        }
    }

    fn keeper_send(&self, command: Command) -> bool {
        self.keeper.send(command)
    }

    /// Records a peer's address learned out of band, so a connect by id alone
    /// finds its Warren and relay addresses.
    pub fn add_peer_addr(&self, addr: EndpointAddr) {
        let warren: Vec<SocketAddrV4> = crate::addr::warren_addrs(&addr.addrs).collect();
        if !warren.is_empty() {
            self.keeper.app_supplied(addr.id, &warren);
        }
        self.keeper.lookup_add(addr);
    }

    /// How many DNS lookups anything inside the endpoint attempted. Each was
    /// refused; a non-zero count names a code path that wanted the host
    /// resolver.
    #[must_use]
    pub fn dns_attempts(&self) -> usize {
        self.resolver.attempts()
    }

    /// Datagrams the ingress policy dropped before iroh saw them.
    #[must_use]
    pub fn ingress_dropped(&self) -> u64 {
        self.transport.ingress_dropped()
    }

    /// Datagrams dropped because the forwarded socket's send queue was full.
    #[must_use]
    pub fn tail_dropped(&self) -> u64 {
        self.transport.tail_dropped()
    }

    /// Whether the application holds a live connection with `id`.
    #[cfg(test)]
    pub(crate) fn has_app_with(&self, id: EndpointId) -> bool {
        self.keeper.has_app(id)
    }

    #[cfg(test)]
    pub(crate) fn tracked_peers(&self) -> usize {
        self.keeper.tracked()
    }

    #[cfg(test)]
    pub(crate) fn announcements_received(&self) -> usize {
        self.keeper.received()
    }

    #[cfg(test)]
    pub(crate) fn admits(&self, ip: std::net::Ipv4Addr) -> bool {
        self.keeper.admits(ip)
    }

    #[cfg(test)]
    pub(crate) fn regain_backoff(&self, id: EndpointId) -> Option<Duration> {
        self.keeper.regain_backoff(id)
    }

    #[cfg(test)]
    pub(crate) fn rejoin_events(&self) -> u64 {
        self.keeper.rejoin_events()
    }

    #[cfg(test)]
    pub(crate) fn proven_of(&self, id: EndpointId) -> Option<SocketAddrV4> {
        self.keeper.proven_of(id)
    }

    #[cfg(test)]
    pub(crate) fn ingress_len(&self) -> usize {
        self.keeper.ingress_len()
    }

    #[cfg(test)]
    pub(crate) fn probes_started(&self) -> Vec<(EndpointId, SocketAddrV4)> {
        self.keeper
            .started
            .probes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Every announcement the keeper accepted, in the order it applied them.
    #[cfg(test)]
    pub(crate) fn announcements_applied(&self) -> Vec<(EndpointId, Option<SocketAddrV4>)> {
        self.keeper
            .started
            .announced
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether no probe of `claim` for `id` runs and none can start.
    #[cfg(test)]
    pub(crate) fn probing_settled(&self, id: EndpointId, claim: SocketAddrV4) -> bool {
        self.keeper.probing_settled(id, claim)
    }

    /// Every call-in started, with its peer and target.
    #[cfg(test)]
    pub(crate) fn call_ins_started(&self) -> Vec<(EndpointId, SocketAddrV4)> {
        self.keeper
            .started
            .call_ins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    pub(crate) fn dial_backs_started(&self) -> usize {
        self.keeper
            .started
            .dial_backs
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The keeper's dial-back job toward `id`, to run as a task of the test.
    #[cfg(test)]
    pub(crate) fn dial_back_job(&self, id: EndpointId) -> impl Future<Output = ()> + use<> {
        let job = crate::keeper::dial_back(self.endpoint.clone(), self.keeper.clone(), id);
        async move {
            let _ = job.await;
        }
    }

    /// Whether the probe budget of the dialed peers holds its whole burst.
    #[cfg(test)]
    pub(crate) fn probe_budget_full(&self) -> bool {
        self.keeper.probe_budget_full()
    }

    /// Datagrams from `addr` that a probe or a call-in took instead of iroh.
    #[cfg(test)]
    pub(crate) fn diverted_from(&self, addr: SocketAddrV4) -> u64 {
        self.kit
            .diverted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&addr)
            .copied()
            .unwrap_or(0)
    }

    /// A call-in to `id` over `addr` alone, run by the test: whether it
    /// reached a host holding `id`'s key.
    #[cfg(test)]
    pub(crate) async fn call_in_once(&self, id: EndpointId, addr: SocketAddrV4) -> bool {
        let verdict =
            crate::probe::call_in(&self.kit, self.endpoint.secret_key().clone(), id, addr).await;
        let reached = verdict.reached;
        verdict.close().await;
        reached
    }

    /// The Warren addresses the paths of `id`'s application connections run
    /// on, as this endpoint sees them.
    #[cfg(test)]
    pub(crate) fn warren_paths_of(&self, id: EndpointId) -> Vec<SocketAddrV4> {
        self.keeper.warren_paths_of(id)
    }

    /// The live application connections with `id`, as the keeper holds them.
    #[cfg(test)]
    pub(crate) fn app_connections_with(&self, id: EndpointId) -> Vec<iroh::endpoint::Connection> {
        self.keeper.app_connections_with(id)
    }

    #[cfg(test)]
    pub(crate) fn control_datagrams_dropped(&self) -> usize {
        self.keeper
            .started
            .datagrams_dropped
            .load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_loopback_literal_is_an_acceptable_proxy() {
        assert!(is_loopback_proxy(
            &Url::parse("http://u:p@127.0.0.1:8080").unwrap()
        ));
        assert!(is_loopback_proxy(&Url::parse("http://[::1]:8080").unwrap()));
        assert!(!is_loopback_proxy(
            &Url::parse("http://192.0.2.1:8080").unwrap()
        ));
        assert!(
            !is_loopback_proxy(&Url::parse("http://localhost:8080").unwrap()),
            "a name would need the host resolver"
        );
    }

    #[test]
    fn the_status_reads_the_budget_and_the_address() {
        let public = Some("95.216.30.1:50123".parse().unwrap());
        assert_eq!(WarrenPathStatus::of(public, None), WarrenPathStatus::Down);
        assert_eq!(
            WarrenPathStatus::of(public, Some(1072)),
            WarrenPathStatus::TooNarrow { max_datagram: 1072 }
        );
        assert_eq!(
            WarrenPathStatus::of(public, Some(1252)),
            WarrenPathStatus::Ready { max_datagram: 1252 }
        );
        assert_eq!(
            WarrenPathStatus::of(None, Some(1252)),
            WarrenPathStatus::OutboundOnly { max_datagram: 1252 }
        );
    }

    #[test]
    fn the_builder_never_renders_the_proxy_password() {
        struct Nothing;
        impl DatagramPlane for Nothing {
            fn sender(&self) -> tokio::sync::mpsc::Sender<(bytes::Bytes, SocketAddrV4)> {
                tokio::sync::mpsc::channel(1).0
            }
            fn poll_recv_from(
                &mut self,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<(bytes::Bytes, SocketAddrV4)>> {
                std::task::Poll::Pending
            }
            fn watch_public_addr(&self) -> watch::Receiver<Option<SocketAddrV4>> {
                watch::channel(None).1
            }
            fn watch_max_datagram(&self) -> watch::Receiver<Option<usize>> {
                watch::channel(None).1
            }
        }
        let builder = WarrenEndpointBuilder::new(Nothing)
            .relay_through_proxy(Url::parse("http://warren:s3cr3t-pass@127.0.0.1:8080").unwrap());

        let rendered = format!("{builder:?}");

        assert!(!rendered.contains("s3cr3t-pass"), "{rendered}");
    }
}
