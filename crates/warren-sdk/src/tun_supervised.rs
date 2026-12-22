//! The privileged TUN datapath, supervised.
//!
//! [`WarrenClient::start_tun_multihop`] brings one session up behind a kernel
//! TUN device and nothing watches it afterwards: when the exit restarts or
//! goes away the pump just returns, and the host keeps its routes and its kill
//! switch over a tunnel that carries nothing. The entry points here run the
//! same device and the same host capture under the SDK's supervisor (the one
//! every supervised datapath shares, [`crate::supervisor::supervise_datapath`]):
//! the session's own liveness ends an epoch, the redial follows the engine's
//! backoff, a fatal refusal stops it with its cause, and the device follows
//! every epoch's assignment.
//!
//! What lives for the handle's whole life: the TUN device and its bridge, the
//! split-default routes, the DNS push and the kill switch. They depend on
//! neither the inner address nor (on Linux) the exit, so a new session finds
//! them in place. What each epoch brings: the inner addresses the exit hands
//! out (an exit that restarts hands new ones) and the packet budget of its
//! path, both applied to the device before the epoch is published connected.
//! Between two epochs the device has no pump: what the host sends into it is
//! dropped, and the kill switch lets only the datapath's own marked sockets
//! out (the redial, the control plane), so nothing leaves outside a tunnel.
//! A flow bound to the old inner address does not survive a new one.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use warren_api::HttpTransport;
use warren_discovery::VerifiedExit;
use warren_net::{MultihopPacketSink, NetError, PacketSink, UdpFlow, UdpOpener};
use warren_transport::{ConnectionState, FatalCause, SocketBypass};

use crate::client::{Circuit, WarrenClient};
use crate::error::SdkError;
use crate::supervisor::{
    AbortOnDrop, EpochDatapath, EpochEnd, EpochRun, EstablishedTunnel, FirstSessionError,
    PacketForwarder, SupervisedPacketHandle,
};
use crate::tun_setup::Assigned;

/// The largest packet the device bridge reads. Every epoch's budget is capped
/// to it, so a path whose budget grows past it never truncates a read.
const BRIDGE_MTU: u16 = 1500;

/// How the device follows an epoch's assignment. The production interface
/// runs `ip` (Linux) or `ifconfig` (macOS); the tests record the moves.
pub(crate) trait TunInterface: Send + 'static {
    /// Moves the device from the last epoch's assignment (`None` for the
    /// first epoch) to `to`.
    ///
    /// # Errors
    ///
    /// The first system command that fails.
    fn apply(&mut self, from: Option<Assigned>, to: Assigned) -> std::io::Result<()>;
}

/// The kernel device, by name.
pub(crate) struct SystemTunInterface {
    name: String,
}

impl TunInterface for SystemTunInterface {
    fn apply(&mut self, from: Option<Assigned>, to: Assigned) -> std::io::Result<()> {
        crate::tun_setup::readdress(&self.name, from, to)
    }
}

/// The epochs of one TUN device under the supervisor: each epoch's sink is
/// pumped against the device, after the device took the epoch's addresses and
/// budget.
pub(crate) struct TunEpochs<D, I> {
    /// The device side, shared by every epoch for the device's life.
    device: Arc<D>,
    /// The epoch the device serves; a sink of another one is inert.
    current: Arc<AtomicU64>,
    /// What the device carries now.
    assigned: Option<Assigned>,
    iface: I,
    /// Raised once the host's routes send the gateway into the device: until
    /// then the egress probe opens nothing (a probe socket would leave by
    /// the physical route).
    captured: Arc<AtomicBool>,
    addressing_tx: tokio::sync::watch::Sender<Option<warren_net::EpochAddressing>>,
    stats: Arc<warren_net::PumpStats>,
    entitlements: Option<crate::entitlements::PortEntitlements>,
}

impl<D, I> TunEpochs<D, I> {
    pub(crate) fn new(
        device: Arc<D>,
        iface: I,
        captured: Arc<AtomicBool>,
        addressing_tx: tokio::sync::watch::Sender<Option<warren_net::EpochAddressing>>,
        stats: Arc<warren_net::PumpStats>,
        entitlements: Option<crate::entitlements::PortEntitlements>,
    ) -> Self {
        Self {
            device,
            current: Arc::new(AtomicU64::new(0)),
            assigned: None,
            iface,
            captured,
            addressing_tx,
            stats,
            entitlements,
        }
    }
}

impl<S, D, I> EpochDatapath<S> for TunEpochs<D, I>
where
    S: PacketSink + 'static,
    D: PacketSink + Send + Sync + 'static,
    I: TunInterface,
{
    type Forwarder = PacketForwarder;

    fn start(
        &mut self,
        sink: Arc<S>,
        addressing: &warren_net::EpochAddressing,
    ) -> EpochRun<PacketForwarder> {
        let budget = u16::try_from(sink.max_payload()).unwrap_or(u16::MAX);
        let to = Assigned {
            ipv4: addressing.ipv4,
            ipv6: addressing.ipv6_address(),
            mtu: budget.min(BRIDGE_MTU),
        };
        let applied = self.assigned == Some(to)
            || match self.iface.apply(self.assigned, to) {
                Ok(()) => {
                    self.assigned = Some(to);
                    true
                }
                Err(error) => {
                    // The device would carry packets the exit drops (the old
                    // source address): end the epoch, the supervisor redials.
                    tracing::warn!(%error, "the TUN device did not take the epoch's assignment");
                    false
                }
            };
        let generation = self.current.fetch_add(1, Ordering::SeqCst) + 1;
        let device_sink = TunEpochSink {
            device: Arc::clone(&self.device),
            generation,
            current: Arc::clone(&self.current),
        };
        let udp = KernelUdp {
            captured: Arc::clone(&self.captured),
        };
        let gateway = addressing.gateway;
        let forwarder = PacketForwarder {
            udp: Arc::new(udp.clone()),
            gateway,
            entitlements: self.entitlements.clone(),
            session: sink
                .multihop_session()
                .as_ref()
                .map(Arc::downgrade)
                .unwrap_or_default(),
        };
        if applied {
            // Published once the device carries it, as the packet datapath does.
            let _ = self.addressing_tx.send(Some(*addressing));
        }
        let stats = Arc::clone(&self.stats);
        EpochRun {
            forwarder,
            probe: Box::new(move |escalate, acks, rtt, rx| {
                crate::egress_probe::spawn_egress_probe(udp, gateway, escalate, acks, rtt, rx)
            }),
            served: Box::pin(async move {
                if applied {
                    let _ = warren_net::forward_bidirectional_with_stats(device_sink, sink, &stats)
                        .await;
                }
            }),
        }
    }

    fn end_epoch(&mut self) {
        let _ = self.addressing_tx.send(None);
    }
}

/// One epoch's view of the device. Once another epoch began it is inert: it
/// drops what it is given and ends the pump that still holds it.
struct TunEpochSink<D> {
    device: Arc<D>,
    generation: u64,
    current: Arc<AtomicU64>,
}

impl<D> TunEpochSink<D> {
    fn stale(&self) -> bool {
        self.current.load(Ordering::SeqCst) != self.generation
    }
}

impl<D: PacketSink + Send + Sync> PacketSink for TunEpochSink<D> {
    async fn send_packet(&self, packet: &[u8]) -> Result<(), NetError> {
        if self.stale() {
            return Ok(());
        }
        self.device.send_packet(packet).await
    }

    async fn recv_packet(&self) -> Result<Bytes, NetError> {
        if self.stale() {
            return Err(NetError::EngineStopped);
        }
        let packet = self.device.recv_packet().await?;
        if self.stale() {
            return Err(NetError::EngineStopped);
        }
        Ok(packet)
    }

    fn max_payload(&self) -> usize {
        self.device.max_payload()
    }
}

/// The egress probe's UDP path: a kernel socket toward the in-tunnel gateway,
/// which the host's routes send into the device. Opens nothing before those
/// routes are in (the probe reads that as inconclusive).
#[derive(Clone)]
pub(crate) struct KernelUdp {
    captured: Arc<AtomicBool>,
}

impl UdpOpener for KernelUdp {
    type Flow = KernelUdpFlow;

    async fn open_udp(&self) -> Result<KernelUdpFlow, NetError> {
        if !self.captured.load(Ordering::SeqCst) {
            return Err(NetError::EngineStopped);
        }
        tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .await
            .map(KernelUdpFlow)
            .map_err(|_| NetError::EngineStopped)
    }
}

/// One kernel UDP flow of [`KernelUdp`].
pub(crate) struct KernelUdpFlow(tokio::net::UdpSocket);

impl UdpFlow for KernelUdpFlow {
    async fn send_to(&self, data: Bytes, dst: SocketAddr) -> Result<(), NetError> {
        // Lossy, like UDP: a datagram the kernel refuses is a lost probe.
        let _ = self.0.send_to(&data, dst).await;
        Ok(())
    }

    async fn recv_from(&mut self) -> Option<(Bytes, SocketAddr)> {
        let mut buf = vec![0u8; 2048];
        let (n, from) = self.0.recv_from(&mut buf).await.ok()?;
        buf.truncate(n);
        Some((Bytes::from(buf), from))
    }
}

/// The carrier escape of the host capture, as each dial needs it.
///
/// Linux keys the escape on the carrier socket's mark, whatever the exit: any
/// candidate is dialable. macOS keys it on the exit's endpoint (a host route
/// and a pf pass installed with the first session), so a candidate at another
/// endpoint would loop into the device; it is refused at the dial, which the
/// handle reports ([`SupervisedTunHandle::watch_endpoint_refused`]).
pub(crate) struct Escape {
    /// The endpoint the last dial reached.
    connected: Mutex<Option<IpAddr>>,
    /// The endpoint the host escape is keyed on (macOS), once installed.
    keyed: Mutex<Option<IpAddr>>,
    refused: tokio::sync::watch::Sender<bool>,
}

impl Default for Escape {
    fn default() -> Self {
        Self {
            connected: Mutex::new(None),
            keyed: Mutex::new(None),
            refused: tokio::sync::watch::channel(false).0,
        }
    }
}

impl Escape {
    fn admits(&self, endpoint: IpAddr) -> Result<(), SdkError> {
        let keyed = *self.keyed.lock().unwrap_or_else(PoisonError::into_inner);
        match keyed {
            Some(ip) if ip != endpoint => {
                self.refused.send_replace(true);
                Err(SdkError::Tun(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "this exit leaves by another endpoint than the one the host escape is keyed on",
                )))
            }
            _ => Ok(()),
        }
    }

    fn connected(&self, endpoint: IpAddr) {
        *self
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(endpoint);
        self.refused.send_replace(false);
    }

    fn connected_endpoint(&self) -> Option<IpAddr> {
        *self
            .connected
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(target_os = "macos")]
    fn key_on(&self, endpoint: IpAddr) {
        *self.keyed.lock().unwrap_or_else(PoisonError::into_inner) = Some(endpoint);
    }
}

/// Everything one dial of a supervised TUN datapath needs, cloned into each.
#[derive(Clone)]
pub(crate) struct TunDialer {
    auth: crate::session_tokens::DialAuth,
    auto_local_ip: bool,
    wants_ipv6: bool,
    transport_config: Option<Arc<warren_transport::TransportConfig>>,
    rtt_cache: Arc<Mutex<warren_discovery::RttCache>>,
    /// The carrier's escape from the host capture: the mark on Linux, none on
    /// macOS (the endpoint host route). Every dial carries it, so a redial
    /// with the routes and the kill switch in place leaves by the physical
    /// link and is let out. A supervised TUN never nests in a system Warren
    /// tunnel: it is the system tunnel.
    bypass: Option<SocketBypass>,
    escape: Arc<Escape>,
}

impl TunDialer {
    /// The bypass every dial of a supervised TUN carries.
    pub(crate) fn carrier_bypass() -> Option<SocketBypass> {
        #[cfg(target_os = "linux")]
        return Some(crate::client::socket_bypass_from_ifindex(0));
        #[cfg(not(target_os = "linux"))]
        return None;
    }

    async fn dial(
        self,
        exit: VerifiedExit,
    ) -> Result<EstablishedTunnel<MultihopPacketSink>, SdkError> {
        let endpoint = exit.endpoint.ip();
        self.escape.admits(endpoint)?;
        let established = crate::supervisor::establish_multihop_with_bypass(
            self.auth,
            &exit,
            self.auto_local_ip,
            self.wants_ipv6,
            self.transport_config,
            self.rtt_cache,
            self.bypass,
        )
        .await?;
        self.escape.connected(endpoint);
        Ok(established)
    }
}

/// The host capture a supervised TUN datapath holds for its whole life, torn
/// down in field order: the routes, the DNS push, the macOS carrier route,
/// the kill switch last.
#[allow(dead_code)]
struct TunHost {
    route_guard: Option<warrenguard_route_split::platform_net::RouteSplitGuard>,
    dns_guard: Option<warrenguard_route_split::platform_net::DnsPushGuard>,
    #[cfg(target_os = "macos")]
    carrier_route: crate::client::CarrierHostRoute,
    killswitch: crate::client::KsBackend,
}

/// Handle to a running supervised TUN datapath (see
/// [`WarrenClient::start_tun_supervised`]).
///
/// [`Self::close`] is the end a host owes the exit: the supervisor stopped,
/// the current session ended at its exit (1.25 s at most when the exit does
/// not answer) while the kill switch holds, then the routes, the DNS push and
/// the kill switch reverted, the kill switch last. [`Self::end_session`] is
/// the same end with the host capture kept (a lockdown stop). Dropping the
/// handle ends the session in the background and reverts at once.
///
/// EXPERIMENTAL, Unix-only, behind the `experimental-tun` feature.
pub struct SupervisedTunHandle {
    inner: Option<SupervisedPacketHandle>,
    state_rx: tokio::sync::watch::Receiver<ConnectionState>,
    fatal_rx: tokio::sync::watch::Receiver<Option<FatalCause>>,
    epoch_end_rx: tokio::sync::watch::Receiver<Option<EpochEnd>>,
    addressing_rx: tokio::sync::watch::Receiver<Option<warren_net::EpochAddressing>>,
    pin_state_rx: tokio::sync::watch::Receiver<crate::PinState>,
    refused_rx: tokio::sync::watch::Receiver<bool>,
    reconnect_request: Arc<tokio::sync::Notify>,
    pin_task: Option<tokio::task::JoinHandle<()>>,
    bridge: Option<AbortOnDrop>,
    host: Option<TunHost>,
}

impl std::fmt::Debug for SupervisedTunHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SupervisedTunHandle")
            .field("state", &*self.state_rx.borrow())
            .finish_non_exhaustive()
    }
}

impl SupervisedTunHandle {
    /// The current connection state: `Connected` while a session carries the
    /// device, `Reconnecting` while the supervisor redials (the kill switch
    /// holding), `Failed` once it stopped on a fatal refusal.
    #[must_use]
    pub fn state(&self) -> ConnectionState {
        *self.state_rx.borrow()
    }

    /// Watches [`Self::state`].
    #[must_use]
    pub fn watch_state(&self) -> tokio::sync::watch::Receiver<ConnectionState> {
        self.state_rx.clone()
    }

    /// Where the datapath stands against its pin (see
    /// [`WarrenClient::start_tun_supervised_pinned`]). One not pinned through
    /// the signed list is `OnPin` while a session is up, `Connecting`
    /// otherwise.
    #[must_use]
    pub fn pin_state(&self) -> crate::PinState {
        *self.pin_state_rx.borrow()
    }

    /// Watches [`Self::pin_state`].
    #[must_use]
    pub fn watch_pin_state(&self) -> tokio::sync::watch::Receiver<crate::PinState> {
        self.pin_state_rx.clone()
    }

    /// The fatal cause the supervisor stopped on, set once with the terminal
    /// `Failed` state.
    #[must_use]
    pub fn last_fatal(&self) -> Option<FatalCause> {
        *self.fatal_rx.borrow()
    }

    /// Watches [`Self::last_fatal`].
    #[must_use]
    pub fn watch_fatal(&self) -> tokio::sync::watch::Receiver<Option<FatalCause>> {
        self.fatal_rx.clone()
    }

    /// Why the last epoch ended, published before the `Reconnecting` state
    /// that follows it.
    #[must_use]
    pub fn last_epoch_end(&self) -> Option<EpochEnd> {
        *self.epoch_end_rx.borrow()
    }

    /// Watches [`Self::last_epoch_end`].
    #[must_use]
    pub fn watch_epoch_end(&self) -> tokio::sync::watch::Receiver<Option<EpochEnd>> {
        self.epoch_end_rx.clone()
    }

    /// The current epoch's assignment, `None` between epochs. It carries the
    /// exit's id (to tell which candidate carries the session) and the inner
    /// addresses, which identify this client at its exit: keep them out of
    /// every log.
    #[must_use]
    pub fn addressing(&self) -> Option<warren_net::EpochAddressing> {
        *self.addressing_rx.borrow()
    }

    /// Watches [`Self::addressing`].
    #[must_use]
    pub fn watch_addressing(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<warren_net::EpochAddressing>> {
        self.addressing_rx.clone()
    }

    /// Whether the last dial was refused because its exit leaves by another
    /// endpoint than the one the host escape is keyed on. Only macOS keys
    /// the escape on the endpoint; a datapath that keeps redialing with this
    /// raised has no candidate it can reach until its pinned endpoint comes
    /// back, and a host tells its user so.
    #[must_use]
    pub fn watch_endpoint_refused(&self) -> tokio::sync::watch::Receiver<bool> {
        self.refused_rx.clone()
    }

    /// Asks the supervisor to end the current epoch and redial.
    pub fn request_reconnect(&self) {
        self.reconnect_request.notify_one();
    }

    /// Ends the session at its exit, then reverts the host (see the type).
    pub async fn close(mut self) {
        self.end_session().await;
        // The device, then the host capture, go with `self`.
    }

    /// Ends the session at its exit and stops the datapath, leaving the
    /// routes, the DNS push and the kill switch installed: the host stays
    /// fail-closed with nothing forwarding. Dropping the handle afterwards
    /// reverts them; forgetting it keeps the kill switch past the process.
    pub async fn end_session(&mut self) {
        if let Some(pins) = self.pin_task.take() {
            pins.abort();
        }
        if let Some(inner) = self.inner.take() {
            inner.close().await;
        }
        self.bridge = None;
    }

    /// [`Self::close`] without an `.await`, as
    /// [`SupervisedPacketHandle::shutdown`] does.
    pub fn shutdown(mut self) {
        if let Some(pins) = self.pin_task.take() {
            pins.abort();
        }
        if let Some(inner) = self.inner.take() {
            inner.shutdown();
        }
    }
}

impl Drop for SupervisedTunHandle {
    fn drop(&mut self) {
        if let Some(pins) = self.pin_task.take() {
            pins.abort();
        }
        // The supervisor and its session first, the device next, the host
        // capture (kill switch last) after them.
        drop(self.inner.take());
        drop(self.bridge.take());
        drop(self.host.take());
    }
}

/// A pinned datapath's connector and the epoch ends its dials read.
type Pinned = (Arc<crate::pin::PinnedConnector>, crate::pin::EpochEnds);

impl<T: HttpTransport + 'static> WarrenClient<T> {
    /// Starts the privileged TUN datapath over one exit, supervised: the
    /// session is redialed to the same exit whenever it ends (a restart of
    /// the exit, a dead path its own liveness convicted), at the engine's
    /// redial pace, and stops only on a refusal no redial heals. The routes,
    /// the DNS push and the kill switch stay for the handle's whole life, so
    /// nothing leaves outside a tunnel between two sessions.
    ///
    /// Returns once the first session forwards and the kill switch is armed,
    /// as [`Self::start_tun_multihop`] does; a first session that does not
    /// come up within [`crate::FIRST_SESSION_WITHIN`] or that does not forward
    /// leaves the host as found.
    ///
    /// EXPERIMENTAL, Unix-only (Linux + macOS), requires root /
    /// `CAP_NET_ADMIN`. Behind the `experimental-tun` feature.
    ///
    /// # Errors
    ///
    /// [`SdkError::FirstSession`] when no first session came up (with the
    /// engine's cause when it was refused for good), [`SdkError::Tun`] when
    /// the device, the routes, the DNS push or the kill switch cannot be set
    /// up or the first session does not forward.
    pub async fn start_tun_supervised(
        &self,
        circuit: &Circuit,
        tun_name: &str,
    ) -> Result<SupervisedTunHandle, SdkError> {
        let exit = circuit.dialed_exit().clone();
        let escape = Arc::new(Escape::default());
        let dialer = self.tun_dialer(&escape);
        self.start_tun_with(
            tun_name,
            escape,
            move || dialer.clone().dial(exit.clone()),
            || {},
            None,
        )
        .await
    }

    /// [`Self::start_tun_supervised`] with exit FAILOVER over `circuits` in
    /// priority order, with the dial order of
    /// [`Self::start_proxy_supervised_failover`]: the circuit that carried the
    /// last session is redialed for the restart grace (an exit that restarts
    /// keeps its session), and only then does a failed redial move to the
    /// next one. Candidates whose exit runs no in-tunnel resolver are left
    /// out: the host's DNS is pushed to it.
    ///
    /// # Errors
    ///
    /// [`SdkError::NoMultihopExit`] if `circuits` is empty,
    /// [`SdkError::ExitDnsDisabled`] if no candidate runs a resolver, and the
    /// errors of [`Self::start_tun_supervised`].
    pub async fn start_tun_supervised_failover(
        &self,
        circuits: &[Circuit],
        tun_name: &str,
    ) -> Result<SupervisedTunHandle, SdkError> {
        if circuits.is_empty() {
            return Err(SdkError::NoMultihopExit);
        }
        let exits: Vec<VerifiedExit> = circuits.iter().map(|c| c.dialed_exit().clone()).collect();
        let exits = crate::client::dns_capable_candidates(&exits, false);
        if exits.is_empty() {
            return Err(SdkError::ExitDnsDisabled);
        }
        let exits = crate::client::seal_capable_candidates(&exits, self.auth.seal_floor());
        if exits.is_empty() {
            return Err(SdkError::Multihop(
                warren_transport::MultihopError::PostQuantumUnavailable,
            ));
        }
        let rotation =
            crate::rotation::SharedRotation::new(exits.iter().map(|e| e.exit_id).collect());
        let leaving = rotation.clone();
        let escape = Arc::new(Escape::default());
        let dialer = self.tun_dialer(&escape);
        let exits = Arc::new(exits);
        self.start_tun_with(
            tun_name,
            escape,
            move || {
                let rotation = rotation.clone();
                let dialer = dialer.clone();
                let exits = Arc::clone(&exits);
                async move {
                    rotation
                        .dial(|idx| dialer.clone().dial(exits[idx].clone()))
                        .await
                }
            },
            move || leaving.leave_exit(),
            None,
        )
        .await
    }

    /// [`Self::start_tun_supervised`] pinned to an exit or a location under
    /// `policy`, with the pin rules of
    /// [`Self::start_proxy_supervised_pinned`]: every (re)connect picks its
    /// exit from the signed exit list, a withdrawn pin is waited for
    /// ([`crate::PinPolicy::Strict`]) or left for another exit until it is
    /// back ([`crate::PinPolicy::Prefer`]), and
    /// [`SupervisedTunHandle::watch_pin_state`] says which.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::start_tun_supervised`].
    pub async fn start_tun_supervised_pinned(
        self: Arc<Self>,
        pin: crate::ExitPin,
        policy: crate::PinPolicy,
        tun_name: &str,
    ) -> Result<SupervisedTunHandle, SdkError> {
        let connector = Arc::new(
            crate::pin::PinnedConnector::new(
                pin,
                policy,
                // The host's DNS is pushed to the exit's resolver.
                true,
                self.auth.seal_floor(),
                self.roster_fetch(),
            )
            .with_signed_floors(self.auth.floors.clone())
            .starting_from(self.held_fleet()),
        );
        let epoch_ends = crate::pin::EpochEnds::default();
        let escape = Arc::new(Escape::default());
        let dialer = self.tun_dialer(&escape);
        let connect = crate::pin::pinned_dials(
            Arc::clone(&connector),
            Arc::clone(&epoch_ends),
            move |exit: VerifiedExit| dialer.clone().dial(exit),
        );
        let drained = Arc::clone(&connector);
        self.start_tun_with(
            tun_name,
            escape,
            connect,
            move || drained.read_asked("the exit is being left"),
            Some((connector, epoch_ends)),
        )
        .await
    }

    fn tun_dialer(&self, escape: &Arc<Escape>) -> TunDialer {
        TunDialer {
            auth: self.auth.clone(),
            auto_local_ip: self.auto_local_ip,
            wants_ipv6: self.wants_ipv6,
            transport_config: self.transport_config.clone(),
            rtt_cache: Arc::clone(&self.rtt_cache),
            bypass: TunDialer::carrier_bypass(),
            escape: Arc::clone(escape),
        }
    }

    /// Opens the device, spawns the supervisor over it, waits for the first
    /// session, then captures the host (routes, DNS, verified egress, kill
    /// switch) in the order of [`Self::start_tun_multihop`].
    async fn start_tun_with<F, Fut, DR>(
        &self,
        tun_name: &str,
        escape: Arc<Escape>,
        connect: F,
        on_drain: DR,
        pinned: Option<Pinned>,
    ) -> Result<SupervisedTunHandle, SdkError>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<EstablishedTunnel<MultihopPacketSink>, SdkError>>
            + Send,
        DR: Fn() + Send + 'static,
    {
        #[cfg(target_os = "linux")]
        let tun_name = crate::tun_setup::linux_tun_name(tun_name);
        let device = warren_tun::device::open_tun(tun_name).map_err(SdkError::Tun)?;
        #[cfg(target_os = "macos")]
        let dev_name = device.name().map_err(SdkError::Tun)?;
        #[cfg(not(target_os = "macos"))]
        let dev_name = tun_name.to_owned();
        let (device_sink, bridge) =
            warren_net::tun_channels(device, warren_tun::Framing::for_target_os(), BRIDGE_MTU);
        let bridge = AbortOnDrop(tokio::spawn(async move {
            let _ = bridge.run().await;
        }));
        let captured = Arc::new(AtomicBool::new(false));
        let iface = SystemTunInterface {
            name: dev_name.clone(),
        };
        let device_sink = Arc::new(device_sink);
        let epochs_captured = Arc::clone(&captured);
        let inner = self
            .spawn_supervised_raw(
                move |addressing_tx, stats, entitlements| {
                    TunEpochs::new(
                        device_sink,
                        iface,
                        epochs_captured,
                        addressing_tx,
                        stats,
                        entitlements,
                    )
                },
                // A moved default path migrates the session with the same
                // escape as its dial (the mark on Linux); macOS redials.
                crate::supervisor::MigrationPolicy {
                    bypass: TunDialer::carrier_bypass(),
                    carrier_host_route: None,
                    nest: None,
                },
                connect,
                on_drain,
            )
            .await?;
        let (pin_state_rx, pin_task) = match pinned {
            Some((connector, ends)) => {
                let _ = ends.set(Mutex::new(inner.watch_epoch_end()));
                let reconnect = Arc::clone(&inner.reconnect_request);
                (
                    connector.watch_state(),
                    crate::pin::spawn_pin_followers(connector, inner.watch_state(), move || {
                        reconnect.notify_one();
                    }),
                )
            }
            None => {
                let (rx, follow) = crate::pin::follow_unpinned(inner.watch_state());
                (rx, tokio::spawn(follow))
            }
        };
        let handle = SupervisedTunHandle {
            state_rx: inner.watch_state(),
            fatal_rx: inner.watch_fatal(),
            epoch_end_rx: inner.watch_epoch_end(),
            addressing_rx: inner.watch_addressing(),
            refused_rx: escape.refused.subscribe(),
            reconnect_request: Arc::clone(&inner.reconnect_request),
            pin_state_rx,
            pin_task: Some(pin_task),
            inner: Some(inner),
            bridge: Some(bridge),
            host: None,
        };
        if let Err(error) = crate::supervisor::wait_first_session(
            handle.watch_pin_state(),
            handle.watch_state(),
            handle.watch_fatal(),
            crate::FIRST_SESSION_WITHIN,
        )
        .await
        {
            handle.close().await;
            return Err(error.into());
        }
        match capture_host(&dev_name, &escape, &captured).await {
            Ok(host) => {
                let mut handle = handle;
                handle.host = Some(host);
                Ok(handle)
            }
            Err(error) => {
                // Fail open: the session ended at its exit, the guards
                // installed so far reverted on their drops.
                handle.close().await;
                Err(error)
            }
        }
    }
}

/// Captures the host for the first session: the split-default routes, the
/// macOS carrier escape, the DNS push, then (only once the tunnel is proven to
/// forward) the kill switch. Any failure returns before the kill switch, and
/// the guards installed so far revert on their drops: the host fails open.
async fn capture_host(
    dev_name: &str,
    escape: &Escape,
    captured: &AtomicBool,
) -> Result<TunHost, SdkError> {
    use warrenguard_killswitch_os::KillswitchBackend;
    use warrenguard_route_split::platform_net::{PlatformNet, current_platform};

    let exit_ip = escape
        .connected_endpoint()
        .ok_or(SdkError::FirstSession(FirstSessionError::Stopped))?;
    let IpAddr::V4(exit_ip_v4) = exit_ip else {
        return Err(SdkError::Tun(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "the privileged TUN datapath dials the exit over IPv4 only",
        )));
    };
    #[cfg(target_os = "macos")]
    let phys_gateway =
        crate::tun_setup::discover_physical_gateway_macos().map_err(SdkError::Tun)?;
    let route_guard = current_platform()
        .install_default_route_split(Some(exit_ip_v4), dev_name)
        .await
        .map_err(|e| SdkError::Tun(std::io::Error::other(format!("route split: {e}"))))?;
    #[cfg(target_os = "macos")]
    let carrier_route = {
        crate::tun_setup::add_carrier_host_route_macos(exit_ip, &phys_gateway)
            .map_err(SdkError::Tun)?;
        escape.key_on(exit_ip);
        crate::client::CarrierHostRoute { exit_ip }
    };
    let dns_guard = current_platform()
        .install_dns_push(&[warrenguard_config::TUNNEL_GATEWAY_IP])
        .await
        .map_err(|e| SdkError::Tun(std::io::Error::other(format!("dns push: {e}"))))?;
    captured.store(true, Ordering::SeqCst);
    let bypass = TunDialer::carrier_bypass();
    let killswitch = crate::client::arm_killswitch_on_verified_egress(
        crate::client::verify_tunnel_egress,
        move || async move {
            crate::client::KsBackend::install_with(&crate::client::build_killswitch_opts(
                exit_ip, dev_name, bypass,
            ))
            .await
            .map_err(|e| SdkError::Tun(std::io::Error::other(format!("killswitch: {e}"))))
        },
        || captured.store(false, Ordering::SeqCst),
    )
    .await?;
    Ok(TunHost {
        route_guard,
        dns_guard,
        #[cfg(target_os = "macos")]
        carrier_route,
        killswitch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One move of the device: from the last assignment to the next.
    type Move = (Option<Assigned>, Assigned);

    /// The moves the device was asked to make, shared with the test.
    #[derive(Clone, Default)]
    struct FakeIface {
        moves: Arc<Mutex<Vec<Move>>>,
        fail: bool,
    }

    impl TunInterface for FakeIface {
        fn apply(&mut self, from: Option<Assigned>, to: Assigned) -> std::io::Result<()> {
            if self.fail {
                return Err(std::io::Error::other("ip refused"));
            }
            self.moves.lock().unwrap().push((from, to));
            Ok(())
        }
    }

    /// The device side: records what the tunnel delivered, sends nothing.
    #[derive(Default)]
    struct MemDevice {
        delivered: Mutex<Vec<Vec<u8>>>,
    }

    impl PacketSink for MemDevice {
        async fn send_packet(&self, packet: &[u8]) -> Result<(), NetError> {
            self.delivered.lock().unwrap().push(packet.to_vec());
            Ok(())
        }

        async fn recv_packet(&self) -> Result<Bytes, NetError> {
            std::future::pending().await
        }

        fn max_payload(&self) -> usize {
            usize::from(BRIDGE_MTU)
        }
    }

    /// A tunnel sink of a given packet budget, carrying nothing.
    struct Budget(usize);

    impl PacketSink for Budget {
        async fn send_packet(&self, _packet: &[u8]) -> Result<(), NetError> {
            Ok(())
        }

        async fn recv_packet(&self) -> Result<Bytes, NetError> {
            std::future::pending().await
        }

        fn max_payload(&self) -> usize {
            self.0
        }
    }

    fn addressing(generation: u64, v4: [u8; 4]) -> warren_net::EpochAddressing {
        warren_net::EpochAddressing {
            epoch: warren_net::EpochId {
                exit: warren_net::ExitId::UNKNOWN,
                generation,
            },
            ipv4: Ipv4Addr::from(v4),
            prefix: 32,
            gateway: warrenguard_config::TUNNEL_GATEWAY_IP,
            ipv6: None,
        }
    }

    type Addressing = tokio::sync::watch::Receiver<Option<warren_net::EpochAddressing>>;

    fn epochs(iface: FakeIface) -> (TunEpochs<MemDevice, FakeIface>, Arc<MemDevice>, Addressing) {
        let device = Arc::new(MemDevice::default());
        let (tx, rx) = tokio::sync::watch::channel(None);
        let epochs = TunEpochs::new(
            Arc::clone(&device),
            iface,
            Arc::new(AtomicBool::new(false)),
            tx,
            Arc::default(),
            None,
        );
        (epochs, device, rx)
    }

    /// An exit that restarts hands the client another inner address, and a
    /// session can come back over a carrier of a smaller budget: each epoch
    /// moves the device to what it was assigned before the epoch is
    /// published, so no packet leaves with the old source or a size the path
    /// cannot carry.
    #[tokio::test]
    async fn each_epoch_moves_the_device_to_its_assignment_before_it_is_published() {
        let iface = FakeIface::default();
        let (mut tun, _device, addressing_rx) = epochs(iface.clone());

        let first = addressing(1, [10, 66, 0, 2]);
        let _run1 = EpochDatapath::start(&mut tun, Arc::new(Budget(1280)), &first);
        assert_eq!(*addressing_rx.borrow(), Some(first));
        let restarted = addressing(2, [10, 66, 0, 7]);
        let _run2 = EpochDatapath::start(&mut tun, Arc::new(Budget(1048)), &restarted);
        assert_eq!(*addressing_rx.borrow(), Some(restarted));

        let moves = iface.moves.lock().unwrap().clone();
        let assigned = |v4: [u8; 4], mtu| Assigned {
            ipv4: Ipv4Addr::from(v4),
            ipv6: None,
            mtu,
        };
        assert!(
            moves
                == vec![
                    (None, assigned([10, 66, 0, 2], 1280)),
                    (
                        Some(assigned([10, 66, 0, 2], 1280)),
                        assigned([10, 66, 0, 7], 1048)
                    ),
                ],
            "the device must follow each epoch's address and budget"
        );

        let _run3 = EpochDatapath::start(
            &mut tun,
            Arc::new(Budget(1048)),
            &addressing(3, [10, 66, 0, 7]),
        );
        assert_eq!(
            iface.moves.lock().unwrap().len(),
            2,
            "an epoch with the same assignment moves nothing"
        );

        // A redial to the same exit whose path search has gone further: the
        // same addresses, another budget. Only the MTU moves.
        let _run4 = EpochDatapath::start(
            &mut tun,
            Arc::new(Budget(1331)),
            &addressing(4, [10, 66, 0, 7]),
        );
        assert!(
            iface.moves.lock().unwrap().last()
                == Some(&(
                    Some(assigned([10, 66, 0, 7], 1048)),
                    assigned([10, 66, 0, 7], 1331)
                )),
            "a budget change alone keeps the addresses and moves the MTU"
        );
    }

    /// A device that cannot take an epoch's assignment would carry packets
    /// with an address the exit drops: the epoch ends at once (the supervisor
    /// redials) and is never published.
    #[tokio::test]
    async fn an_epoch_the_device_cannot_take_ends_unpublished() {
        let (mut tun, _device, addressing_rx) = epochs(FakeIface {
            fail: true,
            ..FakeIface::default()
        });
        let run = EpochDatapath::start(
            &mut tun,
            Arc::new(Budget(1280)),
            &addressing(1, [10, 66, 0, 2]),
        );
        tokio::time::timeout(std::time::Duration::from_secs(1), run.served)
            .await
            .expect("the epoch must end by itself");
        assert_eq!(*addressing_rx.borrow(), None);
    }

    /// The supervisor may drop a replaced epoch's sink after the next one
    /// started: that sink delivers nothing and ends the pump holding it.
    #[tokio::test]
    async fn a_replaced_epochs_sink_is_inert() {
        let device = Arc::new(MemDevice::default());
        let current = Arc::new(AtomicU64::new(1));
        let sink = |generation| TunEpochSink {
            device: Arc::clone(&device),
            generation,
            current: Arc::clone(&current),
        };
        let (old, live) = (sink(1), sink(2));
        current.store(2, Ordering::SeqCst);
        old.send_packet(b"from the ended epoch").await.unwrap();
        live.send_packet(b"from the live epoch").await.unwrap();
        assert_eq!(
            *device.delivered.lock().unwrap(),
            vec![b"from the live epoch".to_vec()]
        );
        assert!(matches!(
            old.recv_packet().await,
            Err(NetError::EngineStopped)
        ));
    }

    /// Until the host's routes send the gateway into the device, a kernel
    /// socket toward it would leave by the physical route: the probe's path
    /// opens nothing then.
    #[tokio::test]
    async fn the_egress_probe_opens_nothing_before_the_host_is_captured() {
        let captured = Arc::new(AtomicBool::new(false));
        let udp = KernelUdp {
            captured: Arc::clone(&captured),
        };
        assert!(matches!(udp.open_udp().await, Err(NetError::EngineStopped)));
        captured.store(true, Ordering::SeqCst);
        assert!(
            udp.open_udp().await.is_ok(),
            "once captured, the probe opens"
        );
    }

    /// macOS keys the host escape on the endpoint of the first session: a
    /// candidate at another endpoint is refused at its dial, the handle
    /// says so, and a dial that connects clears it.
    #[test]
    fn a_dial_to_another_endpoint_than_the_escape_is_refused_and_reported() {
        let escape = Escape::default();
        let mut refused = escape.refused.subscribe();
        let keyed: IpAddr = "198.51.100.7".parse().unwrap();
        let other: IpAddr = "198.51.100.8".parse().unwrap();
        assert!(
            escape.admits(other).is_ok(),
            "nothing keyed: every endpoint"
        );
        *escape.keyed.lock().unwrap() = Some(keyed);
        assert!(escape.admits(keyed).is_ok());
        assert!(!*refused.borrow_and_update());
        assert!(matches!(escape.admits(other), Err(SdkError::Tun(_))));
        assert!(*refused.borrow_and_update(), "the refusal is reported");
        escape.connected(keyed);
        assert!(!*refused.borrow_and_update(), "a connected dial clears it");
        assert_eq!(escape.connected_endpoint(), Some(keyed));
    }

    /// Every dial and every migration rebind of a supervised TUN leaves by
    /// the carrier's own escape (the fwmark the kill switch lets out and the
    /// policy routing sends to the physical table), never into the device:
    /// a redial under the routes and the kill switch reaches the exit.
    #[cfg(target_os = "linux")]
    #[test]
    fn every_dial_of_a_supervised_tun_carries_the_carrier_mark() {
        assert_eq!(
            TunDialer::carrier_bypass(),
            Some(warrenguard_route_split::socket_bypass::tunnel_socket_bypass(0))
        );
    }

    #[test]
    fn a_first_session_refused_for_good_carries_its_cause() {
        let error = SdkError::from(FirstSessionError::Refused(FatalCause::DeviceLimit));
        assert_eq!(
            error.retryability(),
            warren_transport::Retryability::Fatal(FatalCause::DeviceLimit)
        );
        assert_eq!(
            SdkError::from(FirstSessionError::Stopped).retryability(),
            warren_transport::Retryability::RetrySameTarget
        );
    }

    /// The whole loop over a real sealed session: the supervisor dials the
    /// exit, the device takes the epoch, a session that ends is redialed on
    /// the same exit and the device serves the new epoch, the old one inert.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_that_ends_is_redialed_and_the_device_serves_the_new_epoch() {
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let (addr, keys, observer) =
            warren_test_support::spawn_migratable_multihop_exit(exit_key, true).await;
        let exit = crate::tests::fake_verified_exit(addr, &keys);
        let client = crate::tests::test_client();
        let escape = Arc::new(Escape::default());
        let mut dialer = client.tun_dialer(&escape);
        // Loopback: an unprivileged test cannot mark a socket.
        dialer.bypass = None;
        let iface = FakeIface::default();
        let device = Arc::new(MemDevice::default());
        let captured = Arc::new(AtomicBool::new(false));
        let handle = client
            .spawn_supervised_raw(
                {
                    let iface = iface.clone();
                    move |tx, stats, entitlements| {
                        TunEpochs::new(device, iface, captured, tx, stats, entitlements)
                    }
                },
                crate::supervisor::MigrationPolicy::default(),
                move || dialer.clone().dial(exit.clone()),
                || {},
            )
            .await
            .expect("the supervisor starts");
        let mut state = handle.watch_state();
        crate::tests::await_connected(&mut state, std::time::Duration::from_secs(10)).await;
        assert_eq!(escape.connected_endpoint(), Some(addr.ip()));

        handle.request_reconnect();
        let mut addressing = handle.watch_addressing();
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            loop {
                if addressing
                    .borrow_and_update()
                    .is_some_and(|a| a.epoch.generation == 2)
                {
                    return;
                }
                addressing.changed().await.expect("the supervisor runs");
            }
        })
        .await
        .expect("the session is back");
        assert_eq!(observer.accepts(), 2, "a fresh dial to the same exit");
        // The same exit hands the same addresses again, so the redial never
        // moves the device to other addresses. Its MTU may still move: each
        // epoch takes the session's live budget, which the path's MTU search
        // keeps moving after the handshake, so two dials sample it at
        // different points (values ranging 1245 to 1331, up or down, on
        // loopback under a loaded test run). The deterministic test above
        // pins that a budget change alone moves only the MTU.
        let moves = iface.moves.lock().unwrap().clone();
        assert!(
            moves.first().is_some_and(|(from, _)| from.is_none()),
            "the first epoch brought the device up"
        );
        assert!(
            moves
                .iter()
                .skip(1)
                .all(|(from, to)| from
                    .is_some_and(|from| from.ipv4 == to.ipv4 && from.ipv6 == to.ipv6)),
            "the same exit again leaves the device's addresses where they were"
        );
        handle.close().await;
    }
}
