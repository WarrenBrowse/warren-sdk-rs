//! An iroh endpoint that can only speak through the tunnel.

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::Duration;

use iroh::address_lookup::MemoryLookup;
use iroh::dns::DnsResolver;
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, NetReportConfig, RelayMode, SecretKey};
use tokio::sync::watch;
use url::Url;

use crate::addr::warren_transport_addr;
use crate::config::{QUIC_MIN_DATAGRAM, quic_transport_config};
use crate::keeper::{Keeper, KeeperHooks, PATH_ALPN, PathProtocol};
use crate::plane::DatagramPlane;
use crate::resolver::RefusingResolver;
use crate::selector::WarrenPathSelector;
use crate::transport::WarrenTransport;

/// How long [`WarrenEndpointBuilder::bind`] waits for the tunnel to report a
/// datagram budget, which the QUIC configuration is derived from.
const BUDGET_WAIT: Duration = Duration::from_secs(10);
/// How long [`WarrenEndpoint::connect`] gives the Warren path to answer before
/// it lets the application's connection race every path.
const WARM_BUDGET: Duration = Duration::from_millis(1500);
/// How long the warm-up connection outlives the application's, so the path
/// it opened stays selected while the application's handshake completes.
const WARM_LINGER: Duration = Duration::from_secs(3);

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
#[derive(Debug, Clone)]
enum Relay {
    /// No relay: addresses are exchanged out of band, the Warren path is the
    /// only path.
    Disabled,
    /// Relays reached through the SDK's HTTP proxy, so the relay connection
    /// rides the tunnel.
    ThroughProxy { mode: RelayMode, proxy: Url },
}

/// Builds a [`WarrenEndpoint`].
#[derive(Debug)]
pub struct WarrenEndpointBuilder {
    transport: Arc<WarrenTransport>,
    secret_key: Option<SecretKey>,
    alpns: Vec<Vec<u8>>,
    relay: Relay,
    /// The in-process tests' relay has a self-signed certificate.
    #[cfg(test)]
    insecure_relay_tls: bool,
    /// The in-process tests' relay may be reached without the proxy.
    #[cfg(test)]
    relay_direct: bool,
}

impl WarrenEndpointBuilder {
    /// A builder over `plane` (a [`warren_sdk::SupervisedUdpSocket`] in
    /// production), with no relay until one is configured.
    #[must_use]
    pub fn new(plane: impl DatagramPlane) -> Self {
        Self {
            transport: WarrenTransport::new(plane),
            secret_key: None,
            alpns: Vec::new(),
            relay: Relay::Disabled,
            #[cfg(test)]
            insecure_relay_tls: false,
            #[cfg(test)]
            relay_direct: false,
        }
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
    /// certificate accepted (the leak test, which samples sockets on macOS
    /// and Linux only).
    #[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
    pub(crate) fn test_relay_through_proxy(mut self, map: iroh::RelayMap, proxy: Url) -> Self {
        self.relay = Relay::ThroughProxy {
            mode: RelayMode::Custom(map),
            proxy,
        };
        self.insecure_relay_tls = true;
        self
    }

    /// Binds the endpoint.
    ///
    /// Leak-free by construction: no IP transport (iroh opens no OS socket for
    /// peers), no port mapping, no address lookup service but the in-memory
    /// one this endpoint feeds, a DNS resolver that refuses every query, and
    /// relay traffic only through a loopback proxy.
    ///
    /// # Errors
    ///
    /// [`WarrenIrohError::ProxyNotLoopback`] for a relay proxy that is not on
    /// loopback, [`WarrenIrohError::Bind`] when iroh refuses to bind.
    pub async fn bind(self) -> Result<WarrenEndpoint, WarrenIrohError> {
        let budget = {
            let mut rx = self.transport.watch_max_datagram();
            let _ = tokio::time::timeout(BUDGET_WAIT, rx.wait_for(Option::is_some)).await;
            *rx.borrow()
        };
        let resolver = RefusingResolver::default();
        let lookup = MemoryLookup::new();
        let names = crate::selector::PeerNames::default();
        let keeper = Keeper::new(lookup.clone(), self.transport.routes(), names.clone());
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
            .address_lookup(lookup.clone())
            .portmapper_config(PortmapperConfig::Disabled)
            .dns_resolver(DnsResolver::custom(resolver.clone()))
            .net_report_config(net_report)
            .add_custom_transport(Arc::clone(&self.transport) as Arc<_>)
            .path_selector(Arc::new(WarrenPathSelector::with_peer_names(names)))
            .transport_config(quic_transport_config(budget))
            .hooks(KeeperHooks(keeper.clone()))
            .alpns(alpns);
        if let Some(key) = self.secret_key {
            builder = builder.secret_key(key);
        }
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
        keeper.set_endpoint(endpoint.clone());
        let (warren_tx, warren_rx) = watch::channel(self.transport.local_addr());
        let watcher = tokio::spawn(run_keeper(
            Arc::clone(&self.transport),
            keeper.clone(),
            warren_tx,
        ));
        Ok(WarrenEndpoint {
            endpoint,
            transport: self.transport,
            keeper,
            resolver,
            warren_rx,
            watcher,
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

/// Follows the transport's announced address, telling peers when it moves,
/// and drives the keeper's regains.
async fn run_keeper(
    transport: Arc<WarrenTransport>,
    keeper: Keeper,
    warren_tx: watch::Sender<Option<SocketAddrV4>>,
) {
    let mut public_rx = transport.watch_public_addr();
    let mut max_rx = transport.watch_max_datagram();
    let mut tick = tokio::time::interval(crate::keeper::TICK);
    loop {
        tokio::select! {
            changed = public_rx.changed() => if changed.is_err() { return },
            changed = max_rx.changed() => if changed.is_err() { return },
            _ = tick.tick() => {
                let can_dial = max_rx.borrow().is_some_and(|m| m >= QUIC_MIN_DATAGRAM);
                keeper.tick(can_dial);
                continue;
            }
        }
        let now = transport.local_addr();
        let moved = warren_tx.send_if_modified(|current| {
            let changed = *current != now;
            *current = now;
            changed
        });
        if moved && let Some(addr) = now {
            keeper.announce_all(&[addr]);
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
pub struct WarrenEndpoint {
    endpoint: Endpoint,
    transport: Arc<WarrenTransport>,
    keeper: Keeper,
    resolver: RefusingResolver,
    warren_rx: watch::Receiver<Option<SocketAddrV4>>,
    watcher: tokio::task::JoinHandle<()>,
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
        self.watcher.abort();
    }
}

impl WarrenEndpoint {
    /// A builder over `plane`.
    #[must_use]
    pub fn builder(plane: impl DatagramPlane) -> WarrenEndpointBuilder {
        WarrenEndpointBuilder::new(plane)
    }

    /// The iroh endpoint: connect, accept and route protocols with it.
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
    /// after an exit failover.
    #[must_use]
    pub fn path_protocol(&self) -> PathProtocol {
        PathProtocol(self.keeper.clone())
    }

    /// Connects to `addr` for `alpn`, landing on the Warren path whenever the
    /// peer answers on it.
    ///
    /// iroh races a new connection's first packets over every known path and
    /// keeps whichever answers first, and in 1.5 it never opens a Warren path
    /// on a connection that started on the relay. So before the application's
    /// connection, a control connection is dialed to the peer's Warren
    /// addresses alone, for at most 1.5 s: if it lands, the Warren path is the
    /// remote's selected path and the application's connection starts on it;
    /// if not, the application's connection races every path as usual.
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
        let warren: Vec<SocketAddrV4> = crate::addr::warren_addrs(&addr.addrs).collect();
        let can_dial = matches!(
            self.path_status(),
            WarrenPathStatus::Ready { .. } | WarrenPathStatus::OutboundOnly { .. }
        );
        let warm = if !warren.is_empty() && can_dial {
            self.keeper.learn(addr.id, &warren);
            let target = EndpointAddr::from_parts(
                addr.id,
                warren.iter().copied().map(warren_transport_addr),
            );
            tokio::time::timeout(WARM_BUDGET, self.endpoint.connect(target, PATH_ALPN))
                .await
                .ok()
                .and_then(Result::ok)
        } else {
            None
        };
        let conn = self.endpoint.connect(addr, alpn).await;
        if let Some(warm) = warm {
            tokio::spawn(async move {
                tokio::time::sleep(WARM_LINGER).await;
                warm.close(0u32.into(), b"");
            });
        }
        conn
    }

    /// Records a peer's address learned out of band, so a connect by id alone
    /// finds its Warren and relay addresses.
    pub fn add_peer_addr(&self, addr: EndpointAddr) {
        let warren: Vec<SocketAddrV4> = crate::addr::warren_addrs(&addr.addrs).collect();
        if !warren.is_empty() {
            self.keeper.learn(addr.id, &warren);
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
        let public = Some("198.51.100.7:50123".parse().unwrap());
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
}
