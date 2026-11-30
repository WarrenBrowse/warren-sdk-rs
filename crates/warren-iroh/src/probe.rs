//! Proving that a peer is reachable at an address it announced.
//!
//! An announcement is a claim. Before the transport routes a peer's name to
//! a new address (see [`crate::routes`]), a throwaway iroh endpoint completes
//! a QUIC handshake with the peer's endpoint id over that address alone: the
//! handshake proves the address reaches a host holding the peer's key, so a
//! peer cannot aim this endpoint's traffic at a host that is not it, and an
//! address nobody answers on is never used.
//!
//! The probe rides the same forwarded socket: it sends through the socket's
//! queue, and while it runs the transport hands it the datagrams from the
//! probed address instead of iroh. Its own identity is fresh and discarded, so
//! the peer learns nothing it did not already know.

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use iroh::dns::DnsResolver;
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode};
use tokio::sync::{mpsc, watch};

use crate::addr::warren_transport_addr;
use crate::ingress::IngressPolicy;
use crate::keeper::PATH_ALPN;
use crate::plane::DatagramPlane;
use crate::resolver::RefusingResolver;
use crate::transport::{Probes, WarrenTransport};

/// How long a probe handshake may take.
const PROBE_BUDGET: Duration = Duration::from_secs(4);
/// Datagrams from the probed address queued for the probe.
const PROBE_QUEUE: usize = 64;

/// The probe's view of the socket: the shared send queue, and only what the
/// probed address sends.
struct ProbePlane {
    sender: mpsc::Sender<(Bytes, SocketAddrV4)>,
    inbound: mpsc::Receiver<(Bytes, SocketAddrV4)>,
    public: watch::Receiver<Option<SocketAddrV4>>,
    budget: watch::Receiver<Option<usize>>,
}

impl DatagramPlane for ProbePlane {
    fn sender(&self) -> mpsc::Sender<(Bytes, SocketAddrV4)> {
        self.sender.clone()
    }

    fn poll_recv_from(&mut self, cx: &mut Context<'_>) -> Poll<Option<(Bytes, SocketAddrV4)>> {
        self.inbound.poll_recv(cx)
    }

    fn watch_public_addr(&self) -> watch::Receiver<Option<SocketAddrV4>> {
        self.public.clone()
    }

    fn watch_max_datagram(&self) -> watch::Receiver<Option<usize>> {
        self.budget.clone()
    }
}

/// What a probe needs from the main transport.
#[derive(Clone)]
pub(crate) struct ProbeKit {
    pub(crate) sender: mpsc::Sender<(Bytes, SocketAddrV4)>,
    pub(crate) probes: Probes,
    pub(crate) public: watch::Receiver<Option<SocketAddrV4>>,
    pub(crate) budget: watch::Receiver<Option<usize>>,
}

impl ProbeKit {
    pub(crate) fn of(transport: &WarrenTransport) -> Self {
        Self {
            sender: transport.sender(),
            probes: transport.probes(),
            public: transport.watch_public_addr(),
            budget: transport.watch_max_datagram(),
        }
    }
}

/// Removes the probe's registration however the probe ends.
struct Registration(Probes, SocketAddrV4);

impl Drop for Registration {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.1);
    }
}

/// Whether a QUIC handshake with `peer` completes over `addr` alone.
pub(crate) async fn reaches(kit: &ProbeKit, peer: EndpointId, addr: SocketAddrV4) -> bool {
    let (tx, inbound) = mpsc::channel(PROBE_QUEUE);
    {
        let mut probes = kit
            .probes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if probes.contains_key(&addr) {
            return false;
        }
        probes.insert(addr, tx);
    }
    let _registration = Registration(Arc::clone(&kit.probes), addr);
    let plane = ProbePlane {
        sender: kit.sender.clone(),
        inbound,
        public: kit.public.clone(),
        budget: kit.budget.clone(),
    };
    let Ok(endpoint) = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .clear_address_lookup()
        .portmapper_config(PortmapperConfig::Disabled)
        .dns_resolver(DnsResolver::custom(RefusingResolver::default()))
        .relay_mode(RelayMode::Disabled)
        .add_custom_transport(WarrenTransport::with_ingress(plane, IngressPolicy::Open))
        .bind()
        .await
    else {
        return false;
    };
    let target = EndpointAddr::from_parts(peer, [warren_transport_addr(addr)]);
    let reached = matches!(
        tokio::time::timeout(PROBE_BUDGET, endpoint.connect(target, PATH_ALPN)).await,
        Ok(Ok(conn)) if conn.remote_id() == peer
    );
    endpoint.close().await;
    reached
}
