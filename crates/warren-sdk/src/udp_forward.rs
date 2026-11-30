//! A UDP socket on a forwarded tunnel port that survives reconnects.
//!
//! A peer-to-peer protocol that rides the tunnel (QUIC, for one) needs a
//! socket that a remote host can reach and that answers from the same place:
//! one tunnel-side port, mapped at the exit by NAT-PMP, carrying both the
//! forwarded inbound and every outbound datagram. The supervised datapath
//! replaces its netstack on every reconnect and exit failover, so the socket
//! here is rebound on each epoch's netstack behind one stable handle, and the
//! public address it is reached on is re-learned and republished each time.

use std::net::{SocketAddr, SocketAddrV4};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{mpsc, watch};

use crate::portfollow::{PortFollowConfig, PortFollowOutcome};
use crate::proxy::ProxyForwarder;
use crate::supervisor::{AbortOnDrop, ExternalPort, PortRelease, ReleaseGate, supervise_forward};

/// IPv4 and UDP headers: what an inner packet spends before the payload.
const IPV4_UDP_HEADERS: usize = 28;
/// Datagrams queued per direction between the handle and the epoch socket.
const QUEUE_DEPTH: usize = 256;
/// How often the live tunnel budget is re-read while an epoch serves.
const BUDGET_POLL: Duration = Duration::from_secs(1);
/// How long [`SupervisedUdpSocket::release_and_shutdown`] waits for the exit
/// to acknowledge the delete.
const RELEASE_BUDGET: Duration = Duration::from_secs(3);

/// A UDP socket on a forwarded tunnel-side port, kept across reconnects and
/// exit failover (see
/// [`SupervisedProxyHandle::forwarded_udp_socket`](crate::SupervisedProxyHandle::forwarded_udp_socket)).
///
/// Datagrams sent through [`Self::sender`] leave the exit from the forwarded
/// port; datagrams a remote host sends to [`Self::public_addr`] arrive on
/// [`Self::recv_from`]. While the tunnel is down, sends are dropped (as a UDP
/// socket on a network that is gone would lose them) and nothing arrives.
///
/// Dropping the handle tears it down and leaves the mapping at the exit to
/// lapse with its lease; [`Self::release_and_shutdown`] deletes it now.
pub struct SupervisedUdpSocket {
    internal_port: u16,
    outgoing: mpsc::Sender<(Bytes, SocketAddrV4)>,
    incoming: mpsc::Receiver<(Bytes, SocketAddrV4)>,
    public_rx: watch::Receiver<Option<SocketAddrV4>>,
    max_datagram_rx: watch::Receiver<Option<usize>>,
    outcome_rx: watch::Receiver<Option<PortFollowOutcome>>,
    release: ReleaseGate,
    socket_task: tokio::task::JoinHandle<()>,
    mapping_task: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for SupervisedUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The public address and the port are session-bound: rendered as a
        // flag only, so a debug log cannot carry them.
        f.debug_struct("SupervisedUdpSocket")
            .field("mapped", &self.public_rx.borrow().is_some())
            .field("up", &self.max_datagram_rx.borrow().is_some())
            .finish()
    }
}

impl SupervisedUdpSocket {
    /// Starts the socket and its mapping over the epochs `forwarder_rx`
    /// publishes.
    pub(crate) fn spawn(
        forwarder_rx: watch::Receiver<Option<ProxyForwarder>>,
        internal_port: u16,
        config: PortFollowConfig,
    ) -> Self {
        let (outgoing, outgoing_rx) = mpsc::channel(QUEUE_DEPTH);
        let (incoming_tx, incoming) = mpsc::channel(QUEUE_DEPTH);
        let (max_datagram_tx, max_datagram_rx) = watch::channel(None);
        let (public_tx, public_rx) = watch::channel(None);
        let (outcome_tx, outcome_rx) = watch::channel(None);
        let release = ReleaseGate::default();

        let socket_task = tokio::spawn(serve_socket_epochs(
            forwarder_rx.clone(),
            internal_port,
            outgoing_rx,
            incoming_tx,
            max_datagram_tx,
        ));
        let mapping_task = tokio::spawn(supervise_mapping(
            forwarder_rx,
            internal_port,
            config,
            public_tx,
            outcome_tx,
            release.clone(),
        ));
        Self {
            internal_port,
            outgoing,
            incoming,
            public_rx,
            max_datagram_rx,
            outcome_rx,
            release,
            socket_task,
            mapping_task,
        }
    }

    /// The tunnel-side port, stable for the life of the handle.
    #[must_use]
    pub fn internal_port(&self) -> u16 {
        self.internal_port
    }

    /// A cloneable sender: each `(payload, destination)` leaves the exit from
    /// the forwarded port. A full queue makes `send` wait, which is the
    /// backpressure a paced sender wants rather than a silent local drop.
    #[must_use]
    pub fn sender(&self) -> mpsc::Sender<(Bytes, SocketAddrV4)> {
        self.outgoing.clone()
    }

    /// The next datagram a remote host sent to the forwarded port, with its
    /// source, or `None` once the socket's supervisor has stopped.
    pub async fn recv_from(&mut self) -> Option<(Bytes, SocketAddrV4)> {
        self.incoming.recv().await
    }

    /// Poll form of [`Self::recv_from`], for a poll-driven transport.
    pub fn poll_recv_from(&mut self, cx: &mut Context<'_>) -> Poll<Option<(Bytes, SocketAddrV4)>> {
        self.incoming.poll_recv(cx)
    }

    /// The public address remote hosts reach this socket on: the exit's
    /// public IPv4 and the external port it granted. `None` while the tunnel
    /// is down, before the first grant, when the exit refused the mapping, or
    /// when it advertises no public address. It changes across failover, so
    /// read it fresh or watch it.
    #[must_use]
    pub fn public_addr(&self) -> Option<SocketAddrV4> {
        *self.public_rx.borrow()
    }

    /// A watch receiver for [`Self::public_addr`].
    #[must_use]
    pub fn watch_public_addr(&self) -> watch::Receiver<Option<SocketAddrV4>> {
        self.public_rx.clone()
    }

    /// The largest UDP payload the current tunnel carries in one datagram
    /// (its live inner budget less the IPv4 and UDP headers), or `None` while
    /// the tunnel is down.
    #[must_use]
    pub fn max_datagram(&self) -> Option<usize> {
        *self.max_datagram_rx.borrow()
    }

    /// A watch receiver for [`Self::max_datagram`].
    #[must_use]
    pub fn watch_max_datagram(&self) -> watch::Receiver<Option<usize>> {
        self.max_datagram_rx.clone()
    }

    /// What happened to the external port on the latest (re)establish.
    #[must_use]
    pub fn watch_outcome(&self) -> watch::Receiver<Option<PortFollowOutcome>> {
        self.outcome_rx.clone()
    }

    /// Deletes the mapping at the exit, then tears the socket down, reporting
    /// what happened to the public port.
    pub async fn release_and_shutdown(self) -> PortRelease {
        self.release.release(RELEASE_BUDGET).await
    }
}

impl Drop for SupervisedUdpSocket {
    fn drop(&mut self) {
        self.socket_task.abort();
        self.mapping_task.abort();
    }
}

/// One epoch's mapping: the NAT-PMP lease, renewed until dropped.
struct UdpMapping(warren_net::RawForwardedPort);

impl ExternalPort for UdpMapping {
    fn external_port(&self) -> u16 {
        self.0.external_port()
    }

    fn shutdown(self) -> impl std::future::Future<Output = ()> + Send {
        self.0.shutdown()
    }
}

/// Keeps the UDP mapping across epochs with the shared follow policy, and
/// publishes the whole public address each grant names.
async fn supervise_mapping(
    forwarder_rx: watch::Receiver<Option<ProxyForwarder>>,
    internal_port: u16,
    config: PortFollowConfig,
    public_tx: watch::Sender<Option<SocketAddrV4>>,
    outcome_tx: watch::Sender<Option<PortFollowOutcome>>,
    release: ReleaseGate,
) {
    let public_tx = std::sync::Arc::new(public_tx);
    let (external_tx, mut external_rx) = watch::channel(None);
    // The follow loop clears the port when an epoch ends; the address that
    // named it goes with it.
    let clearing = std::sync::Arc::clone(&public_tx);
    let _clear = AbortOnDrop(tokio::spawn(async move {
        while external_rx.changed().await.is_ok() {
            if external_rx.borrow_and_update().is_none() {
                clearing.send_replace(None);
            }
        }
    }));
    let rule = crate::entitlements::RuleSlot::default();
    supervise_forward(
        forwarder_rx,
        external_tx,
        outcome_tx,
        config,
        release,
        move |forwarder: ProxyForwarder, suggested| {
            let rule = rule.clone();
            let public_tx = std::sync::Arc::clone(&public_tx);
            async move {
                let (port, ip) = forwarder
                    .map_udp_for_rule(internal_port, suggested, &rule)
                    .await?;
                public_tx.send_replace(ip.map(|ip| SocketAddrV4::new(ip, port.external_port())));
                Ok(UdpMapping(port))
            }
        },
    )
    .await;
}

/// Binds the socket on each epoch's netstack and moves datagrams between it
/// and the handle until the supervisor stops.
async fn serve_socket_epochs(
    mut forwarder_rx: watch::Receiver<Option<ProxyForwarder>>,
    internal_port: u16,
    mut outgoing: mpsc::Receiver<(Bytes, SocketAddrV4)>,
    incoming: mpsc::Sender<(Bytes, SocketAddrV4)>,
    max_datagram_tx: watch::Sender<Option<usize>>,
) {
    loop {
        let current = forwarder_rx.borrow_and_update().clone();
        if let Some(forwarder) = current
            && let Ok(socket) = forwarder.connector.bind_udp(internal_port).await
        {
            let end = serve_epoch(
                &mut forwarder_rx,
                &forwarder.connector,
                socket,
                &mut outgoing,
                &incoming,
                &max_datagram_tx,
            )
            .await;
            max_datagram_tx.send_replace(None);
            match end {
                EpochEnd::Replaced => continue,
                EpochEnd::Stopped => return,
                EpochEnd::DatapathGone => {}
            }
        }
        // No usable epoch: drop what the app sends until the next one.
        loop {
            tokio::select! {
                changed = forwarder_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    break;
                }
                datagram = outgoing.recv() => {
                    if datagram.is_none() {
                        return;
                    }
                }
            }
        }
    }
}

/// Why one epoch's socket stopped serving.
enum EpochEnd {
    /// The supervisor published another epoch (or none).
    Replaced,
    /// The epoch's netstack stopped before the supervisor noticed.
    DatapathGone,
    /// The handle or the supervisor is gone.
    Stopped,
}

async fn serve_epoch(
    forwarder_rx: &mut watch::Receiver<Option<ProxyForwarder>>,
    connector: &warren_net::TunnelConnector,
    mut socket: warren_net::NetstackUdpSocket,
    outgoing: &mut mpsc::Receiver<(Bytes, SocketAddrV4)>,
    incoming: &mpsc::Sender<(Bytes, SocketAddrV4)>,
    max_datagram_tx: &watch::Sender<Option<usize>>,
) -> EpochEnd {
    let budget = || Some(connector.inner_mtu().saturating_sub(IPV4_UDP_HEADERS));
    max_datagram_tx.send_replace(budget());
    let mut poll = tokio::time::interval(BUDGET_POLL);
    loop {
        tokio::select! {
            changed = forwarder_rx.changed() => {
                return if changed.is_err() { EpochEnd::Stopped } else { EpochEnd::Replaced };
            }
            datagram = outgoing.recv() => match datagram {
                Some((data, dst)) => {
                    if socket.send_to(data, SocketAddr::V4(dst)).await.is_err() {
                        return EpochEnd::DatapathGone;
                    }
                }
                None => return EpochEnd::Stopped,
            },
            received = socket.recv_from() => match received {
                Some((data, SocketAddr::V4(src))) => {
                    // Lossy, as a socket receive buffer is: a reader that
                    // falls behind loses datagrams, never stalls the epoch.
                    let _ = incoming.try_send((data, src));
                }
                Some(_) => {}
                None => return EpochEnd::DatapathGone,
            },
            _ = poll.tick() => {
                max_datagram_tx.send_if_modified(|current| {
                    let next = budget();
                    let changed = *current != next;
                    *current = next;
                    changed
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    use warrenguard_natpmp_protocol::{
        Request, Response, ResultCode, parse_request, serialize_response,
    };

    const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 2);
    const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);
    const PORT: u16 = 41_641;

    /// One datagram the client sent past the gateway, as the exit saw it.
    #[derive(Debug, PartialEq, Eq)]
    struct Egress {
        src: SocketAddrV4,
        dst: SocketAddrV4,
        payload: Vec<u8>,
    }

    /// An exit in one process: it answers NAT-PMP on the gateway like a real
    /// exit (public IPv4, a UDP grant), hands every other datagram to the
    /// test, and delivers what the test injects as if its DNAT had forwarded
    /// it to the client's port.
    struct FakeExit {
        to_client: mpsc::Sender<Bytes>,
        egress: tokio::sync::Mutex<mpsc::Receiver<Egress>>,
        maps: Arc<Mutex<Vec<Request>>>,
    }

    struct ExitSink {
        to_exit: mpsc::Sender<Bytes>,
        from_exit: tokio::sync::Mutex<mpsc::Receiver<Bytes>>,
        budget: usize,
    }

    impl warren_net::PacketSink for ExitSink {
        async fn send_packet(&self, packet: &[u8]) -> Result<(), warren_net::NetError> {
            self.to_exit
                .send(Bytes::copy_from_slice(packet))
                .await
                .map_err(|_| warren_net::NetError::EngineStopped)
        }

        async fn recv_packet(&self) -> Result<Bytes, warren_net::NetError> {
            self.from_exit
                .lock()
                .await
                .recv()
                .await
                .ok_or(warren_net::NetError::EngineStopped)
        }

        fn max_payload(&self) -> usize {
            self.budget
        }
    }

    fn parse_udp(packet: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, Vec<u8>)> {
        let ihl = usize::from(packet.first()? & 0x0F) * 4;
        if packet.get(9) != Some(&17) || packet.len() < ihl + 8 {
            return None;
        }
        let ip =
            |at: usize| Ipv4Addr::new(packet[at], packet[at + 1], packet[at + 2], packet[at + 3]);
        let port = |at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
        Some((
            SocketAddrV4::new(ip(12), port(ihl)),
            SocketAddrV4::new(ip(16), port(ihl + 2)),
            packet[ihl + 8..].to_vec(),
        ))
    }

    impl FakeExit {
        /// An exit whose gateway answers Map with `answer` (a grant of
        /// `granted_port`, or a refusal), and a forwarder over it whose tunnel
        /// carries `budget` bytes per inner packet.
        fn spawn(
            public_ip: Ipv4Addr,
            granted_port: u16,
            answer: ResultCode,
            budget: usize,
        ) -> (Arc<Self>, ProxyForwarder) {
            let (to_exit, mut at_exit) = mpsc::channel::<Bytes>(512);
            let (to_client, from_exit) = mpsc::channel::<Bytes>(512);
            let (egress_tx, egress) = mpsc::channel(512);
            let maps = Arc::new(Mutex::new(Vec::new()));
            let exit = Arc::new(Self {
                to_client: to_client.clone(),
                egress: tokio::sync::Mutex::new(egress),
                maps: Arc::clone(&maps),
            });
            let gateway = SocketAddrV4::new(GATEWAY, 5351);
            tokio::spawn(async move {
                while let Some(packet) = at_exit.recv().await {
                    let Some((src, dst, payload)) = parse_udp(&packet) else {
                        continue;
                    };
                    if dst != gateway {
                        let _ = egress_tx.try_send(Egress { src, dst, payload });
                        continue;
                    }
                    let Ok(request) = parse_request(&payload) else {
                        continue;
                    };
                    let response = match request {
                        Request::ExternalAddress => Response::ExternalAddress {
                            result_code: ResultCode::Success,
                            epoch_secs: 1,
                            external_ip: public_ip,
                        },
                        Request::Map {
                            proto,
                            internal_port,
                            lifetime_secs,
                            ..
                        } => {
                            maps.lock().unwrap().push(request);
                            Response::Map {
                                proto,
                                result_code: answer,
                                epoch_secs: 1,
                                internal_port,
                                external_port: granted_port,
                                lifetime_secs,
                                rate_limit: None,
                            }
                        }
                    };
                    let reply = warren_net::build_udp_packet(
                        SocketAddr::V4(gateway),
                        SocketAddr::V4(src),
                        &serialize_response(&response),
                    )
                    .unwrap();
                    let _ = to_client.send(Bytes::from(reply)).await;
                }
            });
            let sink = ExitSink {
                to_exit,
                from_exit: tokio::sync::Mutex::new(from_exit),
                budget,
            };
            let config = warren_net::NetstackConfig::new(CLIENT, 16, GATEWAY, budget);
            let (connector, _alive) = warren_net::spawn_over_sink(Arc::new(sink), config);
            let forwarder = ProxyForwarder {
                connector,
                gateway: GATEWAY,
                port_forward_supported: true,
                entitlements: None,
            };
            (exit, forwarder)
        }

        /// Delivers `payload` from `from` to the client's forwarded port.
        async fn inject(&self, from: SocketAddrV4, payload: &[u8]) {
            let packet = warren_net::build_udp_packet(
                SocketAddr::V4(from),
                SocketAddr::V4(SocketAddrV4::new(CLIENT, PORT)),
                payload,
            )
            .unwrap();
            self.to_client.send(Bytes::from(packet)).await.unwrap();
        }

        async fn next_egress(&self) -> Egress {
            tokio::time::timeout(Duration::from_secs(5), self.egress.lock().await.recv())
                .await
                .expect("an egress datagram in time")
                .expect("exit alive")
        }

        fn maps_where(&self, keep: impl Fn(&Request) -> bool) -> usize {
            self.maps.lock().unwrap().iter().filter(|r| keep(r)).count()
        }
    }

    fn udp_map_of_port(request: &Request) -> bool {
        matches!(request, Request::Map { proto, internal_port, lifetime_secs, .. }
            if *proto == warren_net::MapProto::Udp && *internal_port == PORT && *lifetime_secs > 0)
    }

    async fn wait_public(
        socket: &SupervisedUdpSocket,
        want: Option<SocketAddrV4>,
    ) -> Option<SocketAddrV4> {
        let mut rx = socket.watch_public_addr();
        let _ = tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|a| *a == want)).await;
        socket.public_addr()
    }

    async fn recv(socket: &mut SupervisedUdpSocket) -> (Bytes, SocketAddrV4) {
        tokio::time::timeout(Duration::from_secs(5), socket.recv_from())
            .await
            .expect("an inbound datagram in time")
            .expect("socket alive")
    }

    const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 7777);

    #[tokio::test(flavor = "multi_thread")]
    async fn the_socket_publishes_its_public_address_and_serves_both_directions() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::spawn(public, 50_123, ResultCode::Success, 1280);
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let mut socket =
            SupervisedUdpSocket::spawn(forwarder_rx, PORT, PortFollowConfig::default());

        let announced = wait_public(&socket, Some(SocketAddrV4::new(public, 50_123))).await;
        assert_eq!(announced, Some(SocketAddrV4::new(public, 50_123)));
        assert_eq!(socket.internal_port(), PORT);
        // At least one: a loaded host can outlast the 250 ms first
        // retransmission timeout, and the gateway then sees the request twice.
        assert!(
            exit.maps_where(udp_map_of_port) >= 1,
            "a UDP map for the socket's port reached the gateway"
        );
        assert_eq!(
            exit.maps_where(|_| true),
            exit.maps_where(udp_map_of_port),
            "every map was for the socket's port"
        );

        exit.inject(PEER, b"hello").await;
        assert_eq!(
            recv(&mut socket).await,
            (Bytes::from_static(b"hello"), PEER)
        );

        socket
            .sender()
            .send((Bytes::from_static(b"back"), PEER))
            .await
            .unwrap();
        assert_eq!(
            exit.next_egress().await,
            Egress {
                src: SocketAddrV4::new(CLIENT, PORT),
                dst: PEER,
                payload: b"back".to_vec(),
            },
            "the answer leaves from the forwarded port"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_exit_moves_the_public_address_and_the_socket_with_it() {
        let first_ip = Ipv4Addr::new(198, 51, 100, 7);
        let second_ip = Ipv4Addr::new(192, 0, 2, 44);
        let (_first, first_fwd) = FakeExit::spawn(first_ip, 50_123, ResultCode::Success, 1280);
        let (second, second_fwd) = FakeExit::spawn(second_ip, 50_123, ResultCode::Success, 1280);
        let (forwarder_tx, forwarder_rx) = watch::channel(Some(first_fwd));
        let mut socket =
            SupervisedUdpSocket::spawn(forwarder_rx, PORT, PortFollowConfig::default());
        wait_public(&socket, Some(SocketAddrV4::new(first_ip, 50_123))).await;

        forwarder_tx.send_replace(None);
        assert_eq!(
            wait_public(&socket, None).await,
            None,
            "no address while down"
        );
        forwarder_tx.send_replace(Some(second_fwd));

        let moved = wait_public(&socket, Some(SocketAddrV4::new(second_ip, 50_123))).await;
        assert_eq!(moved, Some(SocketAddrV4::new(second_ip, 50_123)));
        second.inject(PEER, b"after").await;
        assert_eq!(
            recv(&mut socket).await,
            (Bytes::from_static(b"after"), PEER)
        );
        socket
            .sender()
            .send((Bytes::from_static(b"via second"), PEER))
            .await
            .unwrap();
        assert_eq!(second.next_egress().await.payload, b"via second".to_vec());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_mapping_announces_nothing_but_still_sends() {
        let (exit, forwarder) = FakeExit::spawn(
            Ipv4Addr::new(198, 51, 100, 7),
            50_123,
            ResultCode::NotAuthorized,
            1280,
        );
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT, PortFollowConfig::default());
        let mut outcome = socket.watch_outcome();
        let _ =
            tokio::time::timeout(Duration::from_secs(5), outcome.wait_for(Option::is_some)).await;

        assert!(matches!(
            *outcome.borrow(),
            Some(PortFollowOutcome::NotAuthorized { .. })
        ));
        assert_eq!(socket.public_addr(), None);
        socket
            .sender()
            .send((Bytes::from_static(b"out"), PEER))
            .await
            .unwrap();
        assert_eq!(exit.next_egress().await.payload, b"out".to_vec());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_datagram_budget_is_the_tunnel_budget_less_the_headers() {
        let (_exit, forwarder) = FakeExit::spawn(
            Ipv4Addr::new(198, 51, 100, 7),
            50_123,
            ResultCode::Success,
            1180,
        );
        let (forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT, PortFollowConfig::default());
        let mut budget = socket.watch_max_datagram();
        let _ =
            tokio::time::timeout(Duration::from_secs(5), budget.wait_for(Option::is_some)).await;

        assert_eq!(socket.max_datagram(), Some(1180 - 28));
        forwarder_tx.send_replace(None);
        let _ =
            tokio::time::timeout(Duration::from_secs(5), budget.wait_for(Option::is_none)).await;
        assert_eq!(
            socket.max_datagram(),
            None,
            "no budget while the tunnel is down"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn release_deletes_the_mapping_at_the_exit() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::spawn(public, 50_123, ResultCode::Success, 1280);
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT, PortFollowConfig::default());
        wait_public(&socket, Some(SocketAddrV4::new(public, 50_123))).await;

        let outcome = socket.release_and_shutdown().await;

        assert_eq!(outcome, PortRelease::Deleted);
        let deletes = exit.maps_where(|r| {
            matches!(
                r,
                Request::Map {
                    lifetime_secs: 0,
                    ..
                }
            )
        });
        assert_eq!(deletes, 1, "a delete (lifetime 0) reached the gateway");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_supervised_proxy_handle_hands_out_a_forwarded_socket_on_its_epochs() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::spawn(public, 50_123, ResultCode::Success, 1280);
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let handle = crate::SupervisedProxyHandle {
            local_addr: "127.0.0.1:1".parse().unwrap(),
            http_addr: None,
            credentials: warren_net::ProxyCredentials::generate(),
            state_rx: watch::channel(warren_transport::ConnectionState::Connected).1,
            forwarder_rx,
            metrics_rx: watch::channel(None).1,
            migration_rx: watch::channel(None).1,
            fatal_rx: watch::channel(None).1,
            epoch_end_rx: watch::channel(None).1,
            reconnect_request: Arc::new(tokio::sync::Notify::new()),
            system_exit_rx: watch::channel(None).1,
            task: tokio::spawn(async {}),
        };

        let mut socket = handle.forwarded_udp_socket(PORT);

        assert_eq!(
            wait_public(&socket, Some(SocketAddrV4::new(public, 50_123))).await,
            Some(SocketAddrV4::new(public, 50_123))
        );
        exit.inject(PEER, b"through the handle").await;
        assert_eq!(
            recv(&mut socket).await.0,
            Bytes::from_static(b"through the handle")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn poll_recv_from_yields_what_the_exit_delivers() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::spawn(public, 50_123, ResultCode::Success, 1280);
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let mut socket =
            SupervisedUdpSocket::spawn(forwarder_rx, PORT, PortFollowConfig::default());
        wait_public(&socket, Some(SocketAddrV4::new(public, 50_123))).await;

        exit.inject(PEER, b"polled").await;
        let got = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| socket.poll_recv_from(cx)),
        )
        .await
        .expect("in time");

        assert_eq!(got, Some((Bytes::from_static(b"polled"), PEER)));
    }
}
