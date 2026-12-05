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
//!
//! A call-in ([`call_in`]) is the same handshake under this endpoint's own
//! identity: to the peer it is a new connection from us over Warren, which
//! makes the peer's iroh select the Warren path again and open it on the
//! connections it dialed to us (see [`crate::keeper`]).

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use iroh::dns::DnsResolver;
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use tokio::sync::{mpsc, watch};

use crate::addr::warren_transport_addr;
use crate::ingress::IngressPolicy;
use crate::keeper::PATH_ALPN;
use crate::plane::DatagramPlane;
use crate::resolver::RefusingResolver;
use crate::transport::{Probes, WarrenTransport};

/// How long a probe handshake may take.
pub(crate) const PROBE_BUDGET: Duration = Duration::from_secs(4);
/// How long a call-in keeps its connection open once the handshake completed:
/// the peer completes its side half a round trip later, and takes the
/// connection in when its runtime gets to it, which a loaded host delays;
/// closed before that, the connection opens no path there. The datagrams from
/// the peer's address go back to iroh as soon as the handshake completed,
/// since the path the peer then opens toward us starts from that address.
const CALL_IN_HOLD: Duration = Duration::from_secs(2);
/// Datagrams from the probed address queued for the probe.
const PROBE_QUEUE: usize = 64;

/// The probe's view of the socket: the shared send queue, and only what the
/// probed address sends.
struct ProbePlane {
    sender: mpsc::Sender<(Bytes, SocketAddrV4)>,
    inbound: mpsc::Receiver<(Bytes, SocketAddrV4)>,
    /// Keeps `inbound` open once the registration is gone, so the endpoint
    /// closing after the verdict reads silence, not a closed socket.
    _open: mpsc::Sender<(Bytes, SocketAddrV4)>,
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

/// A probe's verdict, and its throwaway endpoint still to close.
pub(crate) struct Verdict {
    pub(crate) reached: bool,
    endpoint: Option<Endpoint>,
}

impl Verdict {
    const UNREACHED: Self = Self {
        reached: false,
        endpoint: None,
    };

    /// Closes the probe's endpoint, which waits out its handshake's drain:
    /// 3 s for an unanswered one, more on a loaded host.
    pub(crate) async fn close(self) {
        if let Some(endpoint) = self.endpoint {
            endpoint.close().await;
        }
    }
}

/// Whether a QUIC handshake with `peer` completes over `addr` alone. The
/// verdict comes with the handshake: the endpoint that ran it is closed
/// apart, so that the drain does not hold the peer's probe slot.
pub(crate) async fn reaches(kit: &ProbeKit, peer: EndpointId, addr: SocketAddrV4) -> Verdict {
    handshake(kit, None, peer, addr).await
}

/// A call-in: the handshake of [`reaches`] under this endpoint's identity,
/// held a moment so the peer takes the connection in. Our identity is shown
/// to a host only once it proved it holds `peer`'s key (the client
/// authenticates after the server); a host that does not sees what a probe
/// shows it.
pub(crate) async fn call_in(
    kit: &ProbeKit,
    identity: SecretKey,
    peer: EndpointId,
    addr: SocketAddrV4,
) -> Verdict {
    handshake(kit, Some(identity), peer, addr).await
}

async fn handshake(
    kit: &ProbeKit,
    identity: Option<SecretKey>,
    peer: EndpointId,
    addr: SocketAddrV4,
) -> Verdict {
    let (tx, inbound) = mpsc::channel(PROBE_QUEUE);
    {
        let mut probes = kit
            .probes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if probes.contains_key(&addr) {
            return Verdict::UNREACHED;
        }
        probes.insert(addr, tx.clone());
    }
    let registration = Registration(Arc::clone(&kit.probes), addr);
    let plane = ProbePlane {
        sender: kit.sender.clone(),
        inbound,
        _open: tx,
        public: kit.public.clone(),
        budget: kit.budget.clone(),
    };
    let hold = identity.is_some();
    let mut builder = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .clear_address_lookup()
        .portmapper_config(PortmapperConfig::Disabled)
        .dns_resolver(DnsResolver::custom(RefusingResolver::default()))
        .relay_mode(RelayMode::Disabled)
        .add_custom_transport(WarrenTransport::with_ingress(plane, IngressPolicy::Open));
    if let Some(identity) = identity {
        builder = builder.secret_key(identity);
    }
    let Ok(endpoint) = builder.bind().await else {
        return Verdict::UNREACHED;
    };
    let target = EndpointAddr::from_parts(peer, [warren_transport_addr(addr)]);
    let conn = match tokio::time::timeout(PROBE_BUDGET, endpoint.connect(target, PATH_ALPN)).await {
        Ok(Ok(conn)) if conn.remote_id() == peer => Some(conn),
        _ => None,
    };
    // The probed address's datagrams go back to iroh at once, which a
    // proven route needs, and so does the path a call-in makes the peer open.
    drop(registration);
    if hold && conn.is_some() {
        tokio::time::sleep(CALL_IN_HOLD).await;
    }
    let reached = conn.is_some();
    drop(conn);
    Verdict {
        reached,
        endpoint: Some(endpoint),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::{PROBE_BUDGET, ProbeKit, reaches};
    use crate::plane::DatagramPlane;
    use crate::sim::{FULL_BUDGET, SimNet};
    use crate::transport::WarrenTransport;

    #[tokio::test(flavor = "multi_thread")]
    async fn a_probe_nobody_answers_gives_its_verdict_when_its_budget_runs_out() {
        let net = SimNet::new();
        let (socket, _handle) = net.socket(Ipv4Addr::new(51, 15, 20, 1), true, FULL_BUDGET);
        let transport = WarrenTransport::new(socket);
        let kit = ProbeKit::of(&transport);
        // A host that reads the probe's handshake and never answers it.
        let (mut silent, _silent_handle) =
            net.socket(Ipv4Addr::new(95, 216, 30, 1), true, FULL_BUDGET);
        let silent_addr = (*silent.watch_public_addr().borrow()).expect("silent address");
        let first_heard = Arc::new(Mutex::new(None));
        let heard = Arc::clone(&first_heard);
        tokio::spawn(async move {
            while std::future::poll_fn(|cx| silent.poll_recv_from(cx))
                .await
                .is_some()
            {
                heard.lock().unwrap().get_or_insert_with(Instant::now);
            }
        });
        let peer = iroh::SecretKey::generate().public();

        let verdict = reaches(&kit, peer, silent_addr).await;
        let given = Instant::now();

        assert!(!verdict.reached);
        let started = first_heard.lock().unwrap().expect("the probe dialed");
        // The keeper holds the peer's probe slot until the verdict: closing
        // the throwaway endpoint, which waits out the unanswered handshake's
        // drain (3 s), is no part of it. Timed from the first datagram, as
        // binding the endpoint takes seconds on a loaded host.
        let took = given - started;
        assert!(
            took < PROBE_BUDGET + Duration::from_secs(1),
            "the verdict came {took:?} after the handshake started"
        );
    }
}
