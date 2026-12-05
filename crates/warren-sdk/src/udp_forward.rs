//! A UDP socket on a forwarded tunnel port that survives reconnects.
//!
//! A peer-to-peer protocol that rides the tunnel (QUIC, for one) needs a
//! socket that a remote host can reach and that answers from the same place:
//! one tunnel-side port, mapped at the exit by NAT-PMP, carrying both the
//! forwarded inbound and every outbound datagram. The supervised datapath
//! replaces its netstack on every reconnect and exit failover, so the socket
//! here is rebound on each epoch's netstack behind one stable handle, and the
//! public address it is reached on is re-learned and republished each time.
//!
//! The mapping's NAT-PMP requests (map, renew, delete) leave from the bound
//! socket itself, to the gateway's port 5351, and the gateway's replies are
//! taken out of the socket's receive path before the application sees them.
//! A request whose UDP source port equals the internal port it maps is the
//! consent signal an exit that supports source-stable mappings reads: the
//! requester proves it holds the socket, and the exit then lets the socket
//! leave from its public port for every destination. Exits without the
//! feature ignore it; no byte of the request or its credential changes.
//!
//! The external port does not follow the user from exit to exit
//! ([`crate::PortFollowPolicy::Disabled`]): each epoch takes whatever the new
//! exit grants, so two exits never see the same port on one user. Within an
//! epoch, renewals keep the granted port.
//!
//! When an epoch is replaced while its tunnel still answers (a planned
//! switch), the old mapping is deleted through the old socket. When the old
//! exit is already gone there is nothing to reach: its mapping lapses with
//! its lease there.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use warren_net::portforward::{CredentialProvider, delete, external_address, map_cycle};
use warren_net::{MapProto, NetError, UdpFlow};

use crate::portfollow::PortFollowOutcome;
use crate::proxy::ProxyForwarder;
use crate::supervisor::PortRelease;

/// IPv4 and UDP headers: what an inner packet spends before the payload.
const IPV4_UDP_HEADERS: usize = 28;
/// Datagrams queued per direction between the handle and the epoch socket.
const QUEUE_DEPTH: usize = 256;
/// How often the live tunnel budget is re-read while an epoch serves.
const BUDGET_POLL: Duration = Duration::from_secs(1);
/// How long a release waits for the exit to acknowledge the delete.
const RELEASE_BUDGET: Duration = Duration::from_secs(3);
/// Standard NAT-PMP server port on the gateway (RFC 6886).
const NATPMP_PORT: u16 = 5351;
/// Lifetime asked for each map and renewal (the RFC 6886 suggestion).
const MAP_LIFETIME_SECS: u32 = 7200;
/// Bounds of the retry backoff after a refused or failed map.
const RETRY_BASE: Duration = Duration::from_millis(500);
/// A refusal often names a lease the exit is about to free (a departed
/// predecessor's mapping goes with the orphan reaper, about a minute after its
/// client vanished), so no wait runs past a few seconds of it.
const RETRY_MAX: Duration = Duration::from_secs(8);

/// When a refused or failed map is asked again: at once the first time (a
/// refused entitlement has just moved to another place of the batch), then on
/// the engine's full-jitter schedule up to [`RETRY_MAX`], so the clients of
/// one exit never retry in step and one rule never asks more than about once
/// every four seconds.
struct RetrySchedule(warren_transport::JitterBackoff);

impl RetrySchedule {
    fn new() -> Self {
        Self(
            warren_transport::Backoff {
                base: RETRY_BASE,
                max: RETRY_MAX,
            }
            .forever(),
        )
    }

    /// The wait before the next request.
    fn next(&mut self) -> Duration {
        self.0.next_delay()
    }

    /// A grant: the next refusal starts the schedule over.
    fn reset(&mut self) {
        self.0.reset();
    }
}
/// Gateway replies queued for the mapping before the rest are dropped.
const NATPMP_QUEUE: usize = 16;

/// What the socket can do right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UdpSocketState {
    /// The tunnel is down: sends are dropped and nothing arrives.
    Down,
    /// The epoch's netstack refused the internal port (already bound there):
    /// nothing is sent or received until the next epoch.
    PortInUse,
    /// Bound and carrying datagrams, but not mapped at the exit (refused, or
    /// not granted yet): outbound works, inbound to a public port does not.
    Unmapped,
    /// Bound and mapped: remote hosts reach it on this public address.
    Mapped(SocketAddrV4),
}

/// Asks the socket's task to release the mapping and stop.
#[derive(Default)]
struct Stop {
    requested: std::sync::atomic::AtomicBool,
    notify: Notify,
    answer: Mutex<Option<oneshot::Sender<PortRelease>>>,
}

impl Stop {
    fn request(&self, answer: Option<oneshot::Sender<PortRelease>>) {
        if let Some(answer) = answer {
            *self
                .answer
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(answer);
        }
        self.requested
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.notify.notify_one();
    }

    async fn requested(&self) {
        while !self.requested.load(std::sync::atomic::Ordering::SeqCst) {
            self.notify.notified().await;
        }
    }

    fn answer(&self, outcome: PortRelease) {
        if let Some(answer) = self
            .answer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = answer.send(outcome);
        }
    }
}

/// A handle that releases a [`SupervisedUdpSocket`]'s mapping and stops it,
/// for an owner that hands the socket itself to someone else (an iroh
/// transport, for one) but must still end it when it goes away.
#[derive(Clone)]
pub struct UdpSocketCloser(Arc<Stop>);

impl UdpSocketCloser {
    /// Deletes the mapping at the exit (best effort, bounded) and stops the
    /// socket. Idempotent.
    pub fn close(&self) {
        self.0.request(None);
    }
}

impl std::fmt::Debug for UdpSocketCloser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpSocketCloser").finish_non_exhaustive()
    }
}

/// A UDP socket on a forwarded tunnel-side port, kept across reconnects and
/// exit failover (see
/// [`SupervisedProxyHandle::forwarded_udp_socket`](crate::SupervisedProxyHandle::forwarded_udp_socket)).
///
/// Datagrams sent through [`Self::sender`] leave the exit from the forwarded
/// port; datagrams a remote host sends to [`Self::public_addr`] arrive on
/// [`Self::recv_from`]. While the tunnel is down, sends are dropped (as a UDP
/// socket on a network that is gone would lose them) and nothing arrives.
///
/// Dropping the handle deletes the mapping at the exit (best effort) and stops
/// the socket; [`Self::release_and_shutdown`] does the same and reports what
/// happened to the public port.
pub struct SupervisedUdpSocket {
    internal_port: u16,
    outgoing: mpsc::Sender<(Bytes, SocketAddrV4)>,
    incoming: mpsc::Receiver<(Bytes, SocketAddrV4)>,
    public_rx: watch::Receiver<Option<SocketAddrV4>>,
    max_datagram_rx: watch::Receiver<Option<usize>>,
    outcome_rx: watch::Receiver<Option<PortFollowOutcome>>,
    state_rx: watch::Receiver<UdpSocketState>,
    stop: Arc<Stop>,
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

/// The watches the socket's task publishes into.
struct Outputs {
    incoming: mpsc::Sender<(Bytes, SocketAddrV4)>,
    public: watch::Sender<Option<SocketAddrV4>>,
    max_datagram: watch::Sender<Option<usize>>,
    outcome: watch::Sender<Option<PortFollowOutcome>>,
    state: watch::Sender<UdpSocketState>,
}

/// Aborts the task it holds when dropped, so an epoch's helpers end with it.
struct Guard<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for Guard<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The handle's send queue, read by one epoch at a time.
type SharedOutgoing = Arc<tokio::sync::Mutex<mpsc::Receiver<(Bytes, SocketAddrV4)>>>;

/// One epoch of a datapath the socket can ride: its netstack and the
/// exit-side gateway that answers NAT-PMP.
#[derive(Clone)]
pub struct UdpEpoch {
    /// The epoch's netstack.
    pub connector: warren_net::TunnelConnector,
    /// The exit-side gateway (NAT-PMP server) of the epoch.
    pub gateway: Ipv4Addr,
}

impl std::fmt::Debug for UdpEpoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The gateway is the exit-side half of this client's tunnel addressing.
        f.debug_struct("UdpEpoch").finish_non_exhaustive()
    }
}

impl SupervisedUdpSocket {
    /// A socket over epochs a caller supervises itself (a custom datapath, or
    /// a test harness): each `Some` is a new epoch, `None` the tunnel down.
    /// Presents no port entitlement, so an exit that requires one refuses the
    /// mapping (the socket still sends); the SDK's own datapaths use
    /// [`SupervisedProxyHandle::forwarded_udp_socket`](crate::SupervisedProxyHandle::forwarded_udp_socket),
    /// which does.
    #[must_use]
    pub fn over_netstack_epochs(
        mut epochs: watch::Receiver<Option<UdpEpoch>>,
        internal_port: u16,
    ) -> Self {
        let to_forwarder = |epoch: Option<UdpEpoch>| {
            epoch.map(|e| ProxyForwarder {
                connector: e.connector,
                gateway: e.gateway,
                port_forward_supported: true,
                entitlements: None,
                session: std::sync::Weak::new(),
            })
        };
        let (forwarder_tx, forwarder_rx) =
            watch::channel(to_forwarder(epochs.borrow_and_update().clone()));
        tokio::spawn(async move {
            while epochs.changed().await.is_ok() {
                let next = to_forwarder(epochs.borrow_and_update().clone());
                if forwarder_tx.send(next).is_err() {
                    return;
                }
            }
        });
        Self::spawn(forwarder_rx, internal_port)
    }

    /// Starts the socket and its mapping over the epochs `forwarder_rx`
    /// publishes.
    pub(crate) fn spawn(
        forwarder_rx: watch::Receiver<Option<ProxyForwarder>>,
        internal_port: u16,
    ) -> Self {
        let (outgoing, outgoing_rx) = mpsc::channel(QUEUE_DEPTH);
        let (incoming_tx, incoming) = mpsc::channel(QUEUE_DEPTH);
        let (max_datagram_tx, max_datagram_rx) = watch::channel(None);
        let (public_tx, public_rx) = watch::channel(None);
        let (outcome_tx, outcome_rx) = watch::channel(None);
        let (state_tx, state_rx) = watch::channel(UdpSocketState::Down);
        let stop = Arc::new(Stop::default());
        let outputs = Outputs {
            incoming: incoming_tx,
            public: public_tx,
            max_datagram: max_datagram_tx,
            outcome: outcome_tx,
            state: state_tx,
        };
        tokio::spawn(run(
            forwarder_rx,
            internal_port,
            outgoing_rx,
            outputs,
            Arc::clone(&stop),
        ));
        Self {
            internal_port,
            outgoing,
            incoming,
            public_rx,
            max_datagram_rx,
            outcome_rx,
            state_rx,
            stop,
        }
    }

    /// The tunnel-side port, stable for the life of the handle.
    #[must_use]
    pub fn internal_port(&self) -> u16 {
        self.internal_port
    }

    /// A cloneable sender: each `(payload, destination)` leaves the exit from
    /// the forwarded port. The queue is bounded: `send` waits while it is
    /// full, and `try_send` fails instead, which is how a datagram transport
    /// that cannot wait (QUIC) tail-drops and reads the loss as congestion.
    #[must_use]
    pub fn sender(&self) -> mpsc::Sender<(Bytes, SocketAddrV4)> {
        self.outgoing.clone()
    }

    /// The next datagram a remote host sent to the forwarded port, with its
    /// source, or `None` once the socket has stopped. The gateway's NAT-PMP
    /// replies never appear here.
    pub async fn recv_from(&mut self) -> Option<(Bytes, SocketAddrV4)> {
        self.incoming.recv().await
    }

    /// Poll form of [`Self::recv_from`], for a poll-driven transport.
    pub fn poll_recv_from(&mut self, cx: &mut Context<'_>) -> Poll<Option<(Bytes, SocketAddrV4)>> {
        self.incoming.poll_recv(cx)
    }

    /// The public address remote hosts reach this socket on: the exit's
    /// public IPv4 and the external port it granted. `None` while the tunnel
    /// is down, before the first grant, when the exit refused or lost the
    /// mapping, or when it advertises no public address. It changes across
    /// failover and when a renewal is answered with another port, so read it
    /// fresh or watch it.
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

    /// What happened to the mapping on the latest map or renewal.
    #[must_use]
    pub fn watch_outcome(&self) -> watch::Receiver<Option<PortFollowOutcome>> {
        self.outcome_rx.clone()
    }

    /// What the socket can do right now, including a port the epoch's
    /// netstack refused.
    #[must_use]
    pub fn watch_state(&self) -> watch::Receiver<UdpSocketState> {
        self.state_rx.clone()
    }

    /// A handle that releases the mapping and stops the socket, for an owner
    /// that hands the socket on.
    #[must_use]
    pub fn closer(&self) -> UdpSocketCloser {
        UdpSocketCloser(Arc::clone(&self.stop))
    }

    /// Lets `handed_out` (the handle that made this socket) ask it for its
    /// release while it runs, without keeping it alive.
    pub(crate) fn hand_out(&self, handed_out: &crate::supervisor::HandedOut) {
        let stop = Arc::downgrade(&self.stop);
        let alive = stop.clone();
        handed_out.register(
            move || alive.strong_count() > 0,
            move || {
                let stop = stop.upgrade()?;
                let (tx, rx) = oneshot::channel();
                stop.request(Some(tx));
                Some(Box::pin(async move {
                    rx.await.unwrap_or(PortRelease::TimedOut)
                }))
            },
        );
    }

    /// Deletes the mapping at the exit, then stops the socket, reporting what
    /// happened to the public port.
    pub async fn release_and_shutdown(self) -> PortRelease {
        let (tx, rx) = oneshot::channel();
        self.stop.request(Some(tx));
        tokio::time::timeout(RELEASE_BUDGET * 2, rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(PortRelease::TimedOut)
    }
}

impl Drop for SupervisedUdpSocket {
    fn drop(&mut self) {
        // Not an abort: the task deletes the mapping first, so a dropped
        // socket stops holding one of the wallet's port entitlements.
        self.stop.request(None);
    }
}

/// The socket's supervisor: one bound socket per epoch, until stopped.
async fn run(
    mut forwarder_rx: watch::Receiver<Option<ProxyForwarder>>,
    internal_port: u16,
    outgoing: mpsc::Receiver<(Bytes, SocketAddrV4)>,
    outputs: Outputs,
    stop: Arc<Stop>,
) {
    let outgoing: SharedOutgoing = Arc::new(tokio::sync::Mutex::new(outgoing));
    let rule = crate::entitlements::RuleSlot::default();
    loop {
        let current = forwarder_rx.borrow_and_update().clone();
        let end = match current {
            Some(forwarder) => {
                serve_epoch(
                    &mut forwarder_rx,
                    &forwarder,
                    internal_port,
                    &rule,
                    &outgoing,
                    &outputs,
                    &stop,
                )
                .await
            }
            None => {
                outputs.state.send_replace(UdpSocketState::Down);
                idle(&mut forwarder_rx, &outgoing, &stop).await
            }
        };
        outputs.public.send_replace(None);
        outputs.max_datagram.send_replace(None);
        match end {
            EpochEnd::Replaced => {}
            EpochEnd::Gone => {
                outputs.state.send_replace(UdpSocketState::Down);
                if idle(&mut forwarder_rx, &outgoing, &stop).await != EpochEnd::Replaced {
                    stop.answer(PortRelease::NoMapping);
                    return;
                }
            }
            EpochEnd::Stopped => {
                stop.answer(PortRelease::NoMapping);
                return;
            }
        }
    }
}

/// Why one epoch (or a wait for one) ended.
#[derive(Debug, PartialEq, Eq)]
enum EpochEnd {
    /// The supervisor published another epoch (or none).
    Replaced,
    /// The epoch's netstack stopped, or the port could not be bound, before
    /// the supervisor moved on.
    Gone,
    /// The handle asked to stop, or the supervisor is gone.
    Stopped,
}

/// Drops what the app sends until the epoch changes or a stop is asked.
async fn idle(
    forwarder_rx: &mut watch::Receiver<Option<ProxyForwarder>>,
    outgoing: &SharedOutgoing,
    stop: &Stop,
) -> EpochEnd {
    let mut outgoing = outgoing.lock().await;
    loop {
        tokio::select! {
            changed = forwarder_rx.changed() => {
                return if changed.is_err() { EpochEnd::Stopped } else { EpochEnd::Replaced };
            }
            () = stop.requested() => return EpochEnd::Stopped,
            datagram = outgoing.recv() => {
                if datagram.is_none() {
                    return EpochEnd::Stopped;
                }
            }
        }
    }
}

/// The NAT-PMP flow over the bound socket: requests leave from the socket's
/// own port, replies are the gateway's datagrams the receive loop set aside.
struct GatewayFlow {
    sender: warren_net::NetstackUdpSender,
    replies: mpsc::Receiver<(Bytes, SocketAddr)>,
}

impl UdpFlow for GatewayFlow {
    async fn send_to(&self, data: Bytes, dst: SocketAddr) -> Result<(), NetError> {
        self.sender.send_to(data, dst).await
    }

    async fn recv_from(&mut self) -> Option<(Bytes, SocketAddr)> {
        self.replies.recv().await
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_epoch(
    forwarder_rx: &mut watch::Receiver<Option<ProxyForwarder>>,
    forwarder: &ProxyForwarder,
    internal_port: u16,
    rule: &crate::entitlements::RuleSlot,
    outgoing: &SharedOutgoing,
    outputs: &Outputs,
    stop: &Stop,
) -> EpochEnd {
    let mut socket = match forwarder.connector.bind_udp(internal_port).await {
        Ok(socket) => socket,
        Err(_) => {
            // Surfaced, not swallowed: nothing will be sent or received on this
            // epoch, and no address may stay published for it.
            outputs.state.send_replace(UdpSocketState::PortInUse);
            outputs.public.send_replace(None);
            return idle(forwarder_rx, outgoing, stop).await;
        }
    };
    outputs.state.send_replace(UdpSocketState::Unmapped);
    let gateway = SocketAddr::from((forwarder.gateway, NATPMP_PORT));
    let budget = || {
        Some(
            forwarder
                .connector
                .inner_mtu()
                .saturating_sub(IPV4_UDP_HEADERS),
        )
    };
    outputs.max_datagram.send_replace(budget());

    // Receive: the gateway's replies to the mapping, everything else to the app.
    let (replies_tx, replies) = mpsc::channel(NATPMP_QUEUE);
    let incoming = outputs.incoming.clone();
    let sender = socket.sender();
    let receive = Guard(tokio::spawn(async move {
        while let Some((data, src)) = socket.recv_from().await {
            match src {
                _ if src == gateway => {
                    let _ = replies_tx.try_send((data, src));
                }
                SocketAddr::V4(src) => {
                    // Lossy, as a socket receive buffer is: a reader that
                    // falls behind loses datagrams, never stalls the epoch.
                    let _ = incoming.try_send((data, src));
                }
                SocketAddr::V6(_) => {}
            }
        }
    }));
    let mut receive = receive;

    let (stop_map_tx, stop_map_rx) = oneshot::channel();
    let (mapped_tx, mut mapped_rx) = watch::channel(None);
    let mapping = tokio::spawn(keep_mapped(
        GatewayFlow {
            sender: sender.clone(),
            replies,
        },
        forwarder.clone(),
        internal_port,
        rule.clone(),
        mapped_tx,
        outputs.outcome.clone(),
        stop_map_rx,
    ));
    let mut mapping = Guard(mapping);

    // Send: its own task, so a full netstack queue holds back only the
    // sends, never the receive path, the epoch watch or a stop.
    let mut send = Guard(tokio::spawn({
        let outgoing = Arc::clone(outgoing);
        let sender = sender.clone();
        async move {
            let mut outgoing = outgoing.lock().await;
            while let Some((data, dst)) = outgoing.recv().await {
                if sender.send_to(data, SocketAddr::V4(dst)).await.is_err() {
                    return EpochEnd::Gone;
                }
            }
            EpochEnd::Stopped
        }
    }));

    let mut poll = tokio::time::interval(BUDGET_POLL);
    let mut mapping_reports = true;
    loop {
        tokio::select! {
            // A stop wins a tie: an owner that closes the socket and drops the
            // epoch watch at once gets the outcome of the delete. A supervisor
            // that went away is a stop too: the mapping still holds one of the
            // wallet's port entitlements until it is deleted.
            biased;
            () = stop.requested() => {
                stop.answer(release(stop_map_tx, &mut mapping).await);
                return EpochEnd::Stopped;
            }
            changed = forwarder_rx.changed() => {
                if changed.is_err() {
                    stop.answer(release(stop_map_tx, &mut mapping).await);
                    return EpochEnd::Stopped;
                }
                break;
            }
            _ = &mut receive.0 => return EpochEnd::Gone,
            changed = mapped_rx.changed(), if mapping_reports => {
                mapping_reports = changed.is_ok();
                if mapping_reports {
                    let addr = *mapped_rx.borrow_and_update();
                    outputs.public.send_replace(addr);
                    outputs
                        .state
                        .send_replace(addr.map_or(UdpSocketState::Unmapped, UdpSocketState::Mapped));
                }
            }
            sent = &mut send.0 => {
                let end = sent.unwrap_or(EpochEnd::Gone);
                if end == EpochEnd::Stopped {
                    release(stop_map_tx, &mut mapping).await;
                }
                return end;
            }
            _ = poll.tick() => {
                outputs.max_datagram.send_if_modified(|current| {
                    let next = budget();
                    let changed = *current != next;
                    *current = next;
                    changed
                });
            }
        }
    }
    // Replaced by another epoch. The old tunnel may still answer (a planned
    // switch): delete its mapping in the background, through the old socket,
    // rather than leave it held until its lease lapses. When the old exit is
    // already gone the delete times out and nothing is left to do.
    drop(send);
    let _ = stop_map_tx.send(());
    tokio::spawn(async move {
        let _receive = receive;
        let _ = tokio::time::timeout(RELEASE_BUDGET, &mut mapping.0).await;
    });
    EpochEnd::Replaced
}

/// Tells the mapping task to delete the mapping and waits, bounded, for its
/// outcome.
async fn release(stop_map: oneshot::Sender<()>, mapping: &mut Guard<PortRelease>) -> PortRelease {
    let _ = stop_map.send(());
    tokio::time::timeout(RELEASE_BUDGET, &mut mapping.0)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(PortRelease::TimedOut)
}

/// Maps the port and keeps it mapped for the epoch: renews at half the
/// granted lifetime, follows a renewal that is answered with another port,
/// clears the address and re-maps when one is refused or fails, and deletes
/// the mapping when told to stop.
#[allow(clippy::too_many_arguments)]
async fn keep_mapped(
    mut flow: GatewayFlow,
    forwarder: ProxyForwarder,
    internal_port: u16,
    rule: crate::entitlements::RuleSlot,
    mapped: watch::Sender<Option<SocketAddrV4>>,
    outcome: watch::Sender<Option<PortFollowOutcome>>,
    mut stop: oneshot::Receiver<()>,
) -> PortRelease {
    let gateway = forwarder.gateway;
    // The epoch publishes what this reports, and only while it is the
    // current epoch: a task that outlives it can never publish.
    let set_mapping = |addr: Option<SocketAddrV4>| {
        mapped.send_replace(addr);
    };
    let mut previous: Option<u16> = None;
    let mut retry = RetrySchedule::new();
    loop {
        if !forwarder.port_forward_supported {
            outcome.send_replace(Some(PortFollowOutcome::Failed));
            let _ = (&mut stop).await;
            return PortRelease::NoMapping;
        }
        let public_ip = tokio::select! {
            biased;
            _ = &mut stop => return PortRelease::NoMapping,
            ip = external_address(&mut flow, gateway) => ip.ok().filter(|ip| !ip.is_unspecified()),
        };
        let (credential, lease) = rule.provider(forwarder.entitlements.as_ref()).await.unzip();
        // Each epoch takes whatever this exit grants (no port follow);
        // renewals inside it ask for the port already granted.
        let mut granted = match map_once(
            &mut flow,
            gateway,
            internal_port,
            0,
            credential.as_ref(),
            &mut stop,
        )
        .await
        {
            None => return PortRelease::NoMapping,
            Some(Ok(port)) => port,
            Some(Err(e)) => {
                let err = crate::entitlements::forward_error(
                    e,
                    forwarder.entitlements.as_ref(),
                    lease.as_deref(),
                );
                outcome.send_replace(Some(PortFollowOutcome::from_failure(&err)));
                set_mapping(None);
                tokio::select! {
                    () = tokio::time::sleep(retry.next()) => {}
                    _ = &mut stop => return PortRelease::NoMapping,
                }
                continue;
            }
        };
        retry.reset();
        let announce = |port: u16, previous: &mut Option<u16>| {
            outcome.send_replace(Some(if *previous == Some(port) {
                PortFollowOutcome::Kept { port }
            } else {
                PortFollowOutcome::Changed {
                    previous: *previous,
                    port,
                }
            }));
            *previous = Some(port);
            set_mapping(public_ip.map(|ip| SocketAddrV4::new(ip, port)));
        };
        announce(granted.0, &mut previous);
        loop {
            tokio::select! {
                () = tokio::time::sleep(warren_net::portforward::refresh_after(granted.1)) => {}
                _ = &mut stop => {
                    let deleted = tokio::time::timeout(
                        RELEASE_BUDGET,
                        delete(&mut flow, gateway, MapProto::Udp, internal_port),
                    )
                    .await;
                    return match deleted {
                        Ok(Ok(())) => PortRelease::Deleted,
                        _ => PortRelease::TimedOut,
                    };
                }
            }
            match map_once(
                &mut flow,
                gateway,
                internal_port,
                granted.0,
                credential.as_ref(),
                &mut stop,
            )
            .await
            {
                None => return PortRelease::NoMapping,
                Some(Ok(renewed)) => {
                    if renewed.0 != granted.0 {
                        announce(renewed.0, &mut previous);
                    }
                    granted = renewed;
                }
                Some(Err(e)) => {
                    let err = crate::entitlements::forward_error(
                        e,
                        forwarder.entitlements.as_ref(),
                        lease.as_deref(),
                    );
                    outcome.send_replace(Some(PortFollowOutcome::from_failure(&err)));
                    set_mapping(None);
                    break;
                }
            }
        }
    }
}

/// One map (or renewal) of the UDP leg; `None` when told to stop meanwhile.
/// Returns the granted external port and lifetime.
async fn map_once<F: UdpFlow>(
    flow: &mut F,
    gateway: Ipv4Addr,
    internal_port: u16,
    suggested: u16,
    credential: Option<&CredentialProvider>,
    stop: &mut oneshot::Receiver<()>,
) -> Option<Result<(u16, u32), warren_net::PortForwardError>> {
    // The stop wins a tie: a reply that arrives with it must not publish an
    // address the supervisor has just cleared.
    tokio::select! {
        biased;
        _ = stop => None,
        mapped = map_cycle(flow, gateway, &[MapProto::Udp], internal_port, suggested, MAP_LIFETIME_SECS, credential) => {
            Some(mapped.and_then(|legs| {
                legs.first()
                    .map(|m| (m.external_port, m.lifetime_secs))
                    .ok_or(warren_net::PortForwardError::UnexpectedReply)
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};

    use warrenguard_natpmp_protocol::{
        Request, Response, ResultCode, parse_request, serialize_response,
    };

    /// A gateway flow whose reply is already waiting.
    struct Answered(Option<Bytes>);

    impl UdpFlow for Answered {
        async fn send_to(&self, _data: Bytes, _dst: SocketAddr) -> Result<(), NetError> {
            Ok(())
        }

        async fn recv_from(&mut self) -> Option<(Bytes, SocketAddr)> {
            match self.0.take() {
                Some(reply) => Some((reply, SocketAddr::from((GATEWAY, 5351)))),
                None => std::future::pending().await,
            }
        }
    }

    #[tokio::test]
    async fn a_reply_that_arrives_with_the_stop_publishes_nothing() {
        for _ in 0..64 {
            let reply = serialize_response(&Response::Map {
                proto: MapProto::Udp,
                result_code: ResultCode::Success,
                epoch_secs: 1,
                internal_port: PORT,
                external_port: 50_000,
                lifetime_secs: 60,
                rate_limit: None,
            });
            let mut flow = Answered(Some(Bytes::from(reply)));
            let (tx, mut stop) = oneshot::channel();
            tx.send(()).unwrap();

            let mapped = map_once(&mut flow, GATEWAY, PORT, 0, None, &mut stop).await;

            assert!(mapped.is_none(), "the stop wins over a waiting reply");
        }
    }

    const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 2);
    const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);
    const PORT: u16 = 41_641;
    const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 7777);

    /// One datagram the client sent past the gateway, as the exit saw it.
    #[derive(Debug, PartialEq, Eq)]
    struct Egress {
        src: SocketAddrV4,
        dst: SocketAddrV4,
        payload: Vec<u8>,
    }

    /// How the gateway answers the next Map request.
    #[derive(Debug, Clone, Copy)]
    enum Answer {
        Grant(u16),
        Refuse(ResultCode),
        /// Refuses, then answers nothing more until the test clears
        /// `stalled`: what the client publishes between a refusal and its
        /// next grant stays observable for as long as the test needs.
        RefuseThenHold(ResultCode),
    }

    /// A Map request as the gateway received it, with the UDP source it came
    /// from.
    #[derive(Debug, Clone, Copy)]
    struct Seen {
        src: SocketAddrV4,
        request: Request,
    }

    /// An exit in one process: it answers NAT-PMP on the gateway like a real
    /// exit (public IPv4, a UDP grant or a refusal, the lifetime it chooses),
    /// hands every other datagram to the test, and delivers what the test
    /// injects as if its DNAT had forwarded it to the client's port.
    struct FakeExit {
        to_client: mpsc::Sender<Bytes>,
        egress: tokio::sync::Mutex<mpsc::Receiver<Egress>>,
        maps: Arc<Mutex<Vec<Seen>>>,
        stalled: Arc<AtomicBool>,
        /// Set: the tunnel to this exit is gone, and every packet sent on it
        /// is lost.
        gone: Arc<AtomicBool>,
        connector: warren_net::TunnelConnector,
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
        /// An exit answering Map requests from `answers` in turn (the last one
        /// repeats), granting `lifetime` seconds, and a forwarder over it whose
        /// tunnel carries `budget` bytes per inner packet.
        fn spawn(
            public_ip: Ipv4Addr,
            answers: &[Answer],
            lifetime: u32,
            budget: usize,
        ) -> (Arc<Self>, ProxyForwarder) {
            let (to_exit, mut at_exit) = mpsc::channel::<Bytes>(512);
            let (to_client, from_exit) = mpsc::channel::<Bytes>(512);
            let (egress_tx, egress) = mpsc::channel(512);
            let maps = Arc::new(Mutex::new(Vec::new()));
            let answers = Arc::new(Mutex::new(answers.iter().copied().collect::<VecDeque<_>>()));
            let stalled = Arc::new(AtomicBool::new(false));
            let gone = Arc::new(AtomicBool::new(false));
            let task_gone = Arc::clone(&gone);
            let gateway = SocketAddrV4::new(GATEWAY, NATPMP_PORT);
            let task_maps = Arc::clone(&maps);
            let task_answers = Arc::clone(&answers);
            let task_stalled = Arc::clone(&stalled);
            let task_to_client = to_client.clone();
            tokio::spawn(async move {
                loop {
                    while task_stalled.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    let Some(packet) = at_exit.recv().await else {
                        return;
                    };
                    if task_gone.load(Ordering::SeqCst) {
                        continue;
                    }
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
                            task_maps.lock().unwrap().push(Seen { src, request });
                            let answer = {
                                let mut answers = task_answers.lock().unwrap();
                                if answers.len() > 1 {
                                    answers.pop_front().unwrap()
                                } else {
                                    *answers.front().unwrap()
                                }
                            };
                            let (result_code, external_port) = match answer {
                                _ if lifetime_secs == 0 => (ResultCode::Success, 0),
                                Answer::Grant(port) => (ResultCode::Success, port),
                                Answer::Refuse(code) => (code, 0),
                                Answer::RefuseThenHold(code) => {
                                    task_stalled.store(true, Ordering::SeqCst);
                                    (code, 0)
                                }
                            };
                            Response::Map {
                                proto,
                                result_code,
                                epoch_secs: 1,
                                internal_port,
                                external_port,
                                lifetime_secs: if lifetime_secs == 0 { 0 } else { lifetime },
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
                    let _ = task_to_client.send(Bytes::from(reply)).await;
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
                connector: connector.clone(),
                gateway: GATEWAY,
                port_forward_supported: true,
                entitlements: None,
                session: std::sync::Weak::new(),
            };
            let exit = Arc::new(Self {
                to_client,
                egress: tokio::sync::Mutex::new(egress),
                maps,
                stalled,
                gone,
                connector,
            });
            (exit, forwarder)
        }

        fn granting(public_ip: Ipv4Addr, port: u16) -> (Arc<Self>, ProxyForwarder) {
            Self::spawn(public_ip, &[Answer::Grant(port)], 7200, 1280)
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

        fn seen(&self) -> Vec<Seen> {
            self.maps.lock().unwrap().clone()
        }

        fn deletes(&self) -> usize {
            self.seen()
                .iter()
                .filter(|s| {
                    matches!(
                        s.request,
                        Request::Map {
                            lifetime_secs: 0,
                            ..
                        }
                    )
                })
                .count()
        }
    }

    async fn wait_public(
        socket: &SupervisedUdpSocket,
        want: Option<SocketAddrV4>,
    ) -> Option<SocketAddrV4> {
        let mut rx = socket.watch_public_addr();
        let _ = tokio::time::timeout(Duration::from_secs(8), rx.wait_for(|a| *a == want)).await;
        socket.public_addr()
    }

    async fn recv(socket: &mut SupervisedUdpSocket) -> (Bytes, SocketAddrV4) {
        tokio::time::timeout(Duration::from_secs(5), socket.recv_from())
            .await
            .expect("an inbound datagram in time")
            .expect("socket alive")
    }

    fn mapped(ip: Ipv4Addr, port: u16) -> Option<SocketAddrV4> {
        Some(SocketAddrV4::new(ip, port))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_socket_publishes_its_public_address_and_serves_both_directions() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::granting(public, 50_123);
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let mut socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);

        assert_eq!(
            wait_public(&socket, mapped(public, 50_123)).await,
            mapped(public, 50_123)
        );
        assert_eq!(
            *socket.watch_state().borrow(),
            UdpSocketState::Mapped(SocketAddrV4::new(public, 50_123))
        );
        assert_eq!(socket.internal_port(), PORT);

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
    async fn every_nat_pmp_request_leaves_from_the_bound_port_and_no_reply_reaches_the_app() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::spawn(public, &[Answer::Grant(50_123)], 2, 1280);
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let mut socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        wait_public(&socket, mapped(public, 50_123)).await;
        // A renewal falls due after half the 2 s lifetime.
        tokio::time::sleep(Duration::from_millis(1500)).await;

        exit.inject(PEER, b"only this").await;
        let first = recv(&mut socket).await;
        let release = socket.release_and_shutdown().await;

        assert_eq!(first, (Bytes::from_static(b"only this"), PEER));
        assert_eq!(release, PortRelease::Deleted);
        let seen = exit.seen();
        assert!(seen.len() >= 3, "map, renewal and delete: {seen:?}");
        assert!(
            seen.iter()
                .all(|s| s.src == SocketAddrV4::new(CLIENT, PORT)),
            "the consent signal: source port equals the internal port: {seen:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_old_exit_answering_late_never_publishes_on_an_epoch_without_forwarding() {
        let first_ip = Ipv4Addr::new(198, 51, 100, 7);
        let (first, first_fwd) = FakeExit::granting(first_ip, 50_123);
        let (_second, mut second_fwd) = FakeExit::granting(Ipv4Addr::new(192, 0, 2, 44), 61_000);
        second_fwd.port_forward_supported = false;
        let (forwarder_tx, forwarder_rx) = watch::channel(Some(first_fwd));
        // The first exit holds its answers until the epoch has moved on.
        first.stalled.store(true, Ordering::SeqCst);
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        tokio::time::sleep(Duration::from_millis(200)).await;

        forwarder_tx.send_replace(Some(second_fwd));
        tokio::time::sleep(Duration::from_millis(200)).await;
        first.stalled.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(1)).await;

        assert_eq!(
            socket.public_addr(),
            None,
            "nothing published for the new epoch"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_planned_switch_deletes_the_old_mapping_while_the_old_exit_answers() {
        let first_ip = Ipv4Addr::new(198, 51, 100, 7);
        let (first, first_fwd) = FakeExit::granting(first_ip, 50_123);
        let (_second, second_fwd) = FakeExit::granting(Ipv4Addr::new(192, 0, 2, 44), 61_000);
        let (forwarder_tx, forwarder_rx) = watch::channel(Some(first_fwd));
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        wait_public(&socket, mapped(first_ip, 50_123)).await;

        // Straight to the next epoch: the first tunnel still carries packets.
        forwarder_tx.send_replace(Some(second_fwd));
        tokio::time::sleep(Duration::from_secs(2)).await;

        assert_eq!(first.deletes(), 1, "the old exit's mapping is released");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_exit_moves_the_public_address_and_the_port_does_not_follow() {
        let first_ip = Ipv4Addr::new(198, 51, 100, 7);
        let second_ip = Ipv4Addr::new(192, 0, 2, 44);
        let (_first, first_fwd) = FakeExit::granting(first_ip, 50_123);
        let (second, second_fwd) = FakeExit::granting(second_ip, 61_000);
        let (forwarder_tx, forwarder_rx) = watch::channel(Some(first_fwd));
        let mut socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        wait_public(&socket, mapped(first_ip, 50_123)).await;

        forwarder_tx.send_replace(None);
        assert_eq!(
            wait_public(&socket, None).await,
            None,
            "no address while down"
        );
        forwarder_tx.send_replace(Some(second_fwd));

        assert_eq!(
            wait_public(&socket, mapped(second_ip, 61_000)).await,
            mapped(second_ip, 61_000)
        );
        assert!(
            second.seen().iter().all(|s| matches!(
                s.request,
                Request::Map {
                    suggested_external_port: 0,
                    ..
                }
            )),
            "the new exit is not asked for the old port"
        );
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
            &[Answer::Refuse(ResultCode::NotAuthorized)],
            7200,
            1280,
        );
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        let mut outcome = socket.watch_outcome();
        let _ =
            tokio::time::timeout(Duration::from_secs(5), outcome.wait_for(Option::is_some)).await;

        assert!(matches!(
            *outcome.borrow(),
            Some(PortFollowOutcome::NotAuthorized { .. })
        ));
        assert_eq!(socket.public_addr(), None);
        assert_eq!(*socket.watch_state().borrow(), UdpSocketState::Unmapped);
        socket
            .sender()
            .send((Bytes::from_static(b"out"), PEER))
            .await
            .unwrap();
        assert_eq!(exit.next_egress().await.payload, b"out".to_vec());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_renewal_answered_with_another_port_moves_the_published_address() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (_exit, forwarder) = FakeExit::spawn(
            public,
            &[Answer::Grant(50_123), Answer::Grant(50_999)],
            2,
            1280,
        );
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        wait_public(&socket, mapped(public, 50_123)).await;

        let moved = wait_public(&socket, mapped(public, 50_999)).await;

        assert_eq!(moved, mapped(public, 50_999));
        assert_eq!(
            *socket.watch_outcome().borrow(),
            Some(PortFollowOutcome::Changed {
                previous: Some(50_123),
                port: 50_999,
            })
        );
    }

    /// A refusal is often a lease the exit is about to release (a departed
    /// predecessor's, an orphan the reaper takes about a minute after its
    /// client vanished): the next request must come soon after it is freed,
    /// whatever the refusal lasted, and never in a burst every client of an
    /// exit shares.
    #[test]
    fn a_refused_mapping_is_asked_again_within_the_retry_ceiling_and_never_faster_than_half_of_it()
    {
        let mut retry = RetrySchedule::new();
        let delays: Vec<Duration> = (0..40).map(|_| retry.next()).collect();

        assert_eq!(
            delays[0],
            Duration::ZERO,
            "the first retry is at once, on a new place"
        );
        assert!(
            delays.iter().all(|d| *d <= RETRY_MAX),
            "no wait past the ceiling: {delays:?}"
        );
        assert!(
            RETRY_MAX <= Duration::from_secs(10),
            "a freed lease is found within seconds, not half a minute"
        );
        assert!(
            delays[10..].iter().all(|d| *d >= RETRY_MAX / 2),
            "steady state stays at least half the ceiling apart: {delays:?}"
        );
        let distinct: std::collections::HashSet<Duration> = delays[10..].iter().copied().collect();
        assert!(
            distinct.len() > 1,
            "jittered, so a fleet of clients spreads out"
        );
        retry.reset();
        assert_eq!(
            retry.next(),
            Duration::ZERO,
            "a grant starts the schedule over"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_refused_renewal_clears_the_address_and_the_socket_maps_again() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::spawn(
            public,
            &[
                Answer::Grant(50_123),
                Answer::RefuseThenHold(ResultCode::NotAuthorized),
                Answer::Grant(50_777),
            ],
            2,
            1280,
        );
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        assert_eq!(
            wait_public(&socket, mapped(public, 50_123)).await,
            mapped(public, 50_123)
        );

        // The socket re-maps at once after a refused renewal, and the watches
        // keep only the latest value: the exit holds its next answer, so the
        // refusal and the cleared address are what the socket shows until it
        // is released.
        let mut outcome = socket.watch_outcome();
        let refused = tokio::time::timeout(
            Duration::from_secs(8),
            outcome.wait_for(|o| matches!(o, Some(PortFollowOutcome::NotAuthorized { .. }))),
        )
        .await
        .is_ok();
        assert!(refused, "the refusal reaches the outcome");
        assert_eq!(
            wait_public(&socket, None).await,
            None,
            "the refused port is no longer published"
        );
        let mut state = socket.watch_state();
        let unmapped = tokio::time::timeout(
            Duration::from_secs(8),
            state.wait_for(|s| *s == UdpSocketState::Unmapped),
        )
        .await
        .is_ok();
        assert!(unmapped, "the socket says it is unmapped");

        exit.stalled.store(false, Ordering::SeqCst);

        assert_eq!(
            wait_public(&socket, mapped(public, 50_777)).await,
            mapped(public, 50_777),
            "mapped again"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_full_tunnel_queue_holds_back_sends_but_not_receive_or_the_epoch() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::granting(public, 50_123);
        let (forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let mut socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        wait_public(&socket, mapped(public, 50_123)).await;

        exit.stalled.store(true, Ordering::SeqCst);
        let sender = socket.sender();
        for _ in 0..2048 {
            let _ = sender.try_send((Bytes::from(vec![0u8; 1000]), PEER));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        exit.inject(PEER, b"still heard").await;
        assert_eq!(
            recv(&mut socket).await.0,
            Bytes::from_static(b"still heard")
        );

        forwarder_tx.send_replace(None);
        let mut state = socket.watch_state();
        let down = tokio::time::timeout(
            Duration::from_secs(2),
            state.wait_for(|s| *s == UdpSocketState::Down),
        )
        .await
        .is_ok();
        assert!(down, "the epoch change is seen while sends are held back");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_port_the_netstack_refuses_is_surfaced_and_nothing_is_published() {
        let (exit, forwarder) = FakeExit::granting(Ipv4Addr::new(198, 51, 100, 7), 50_123);
        let _squatter = exit.connector.bind_udp(PORT).await.expect("squat the port");
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        let mut state = socket.watch_state();

        let surfaced = tokio::time::timeout(
            Duration::from_secs(5),
            state.wait_for(|s| *s == UdpSocketState::PortInUse),
        )
        .await
        .is_ok();

        assert!(surfaced);
        assert_eq!(socket.public_addr(), None);
        assert!(
            exit.seen().is_empty(),
            "nothing mapped for a port it cannot hold"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_datagram_budget_is_the_tunnel_budget_less_the_headers() {
        let (_exit, forwarder) = FakeExit::spawn(
            Ipv4Addr::new(198, 51, 100, 7),
            &[Answer::Grant(50_123)],
            7200,
            1180,
        );
        let (forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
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
    async fn dropping_the_socket_deletes_the_mapping_and_stops_renewing() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::spawn(public, &[Answer::Grant(50_123)], 2, 1280);
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        wait_public(&socket, mapped(public, 50_123)).await;

        drop(socket);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let after_drop = exit.seen().len();
        tokio::time::sleep(Duration::from_secs(3)).await;

        assert_eq!(exit.deletes(), 1, "the mapping was deleted");
        assert_eq!(exit.seen().len(), after_drop, "no renewal after the drop");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_supervisor_going_away_deletes_the_mapping() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::granting(public, 50_123);
        let (forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        wait_public(&socket, mapped(public, 50_123)).await;

        drop(forwarder_tx);
        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(exit.deletes(), 1, "the mapping was deleted");
        drop(socket);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_closer_releases_the_mapping_of_a_socket_handed_on() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::granting(public, 50_123);
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        wait_public(&socket, mapped(public, 50_123)).await;
        let closer = socket.closer();
        let _held_elsewhere = socket;

        closer.close();
        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(exit.deletes(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_socket_over_bare_netstack_epochs_maps_and_follows_them() {
        let first_ip = Ipv4Addr::new(198, 51, 100, 7);
        let second_ip = Ipv4Addr::new(192, 0, 2, 44);
        let (_first, first_fwd) = FakeExit::granting(first_ip, 50_123);
        let (second, second_fwd) = FakeExit::granting(second_ip, 61_000);
        let epoch = |f: &ProxyForwarder| UdpEpoch {
            connector: f.connector.clone(),
            gateway: f.gateway,
        };
        let (epochs_tx, epochs_rx) = watch::channel(Some(epoch(&first_fwd)));
        let mut socket = SupervisedUdpSocket::over_netstack_epochs(epochs_rx, PORT);
        assert_eq!(
            wait_public(&socket, mapped(first_ip, 50_123)).await,
            mapped(first_ip, 50_123)
        );

        epochs_tx.send_replace(Some(epoch(&second_fwd)));

        assert_eq!(
            wait_public(&socket, mapped(second_ip, 61_000)).await,
            mapped(second_ip, 61_000)
        );
        second.inject(PEER, b"second").await;
        assert_eq!(recv(&mut socket).await.0, Bytes::from_static(b"second"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn poll_recv_from_yields_what_the_exit_delivers() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::granting(public, 50_123);
        let (_forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let mut socket = SupervisedUdpSocket::spawn(forwarder_rx, PORT);
        wait_public(&socket, mapped(public, 50_123)).await;

        exit.inject(PEER, b"polled").await;
        let got = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| socket.poll_recv_from(cx)),
        )
        .await
        .expect("in time");

        assert_eq!(got, Some((Bytes::from_static(b"polled"), PEER)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_supervised_proxy_handle_hands_out_a_forwarded_socket_on_its_epochs() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::granting(public, 50_123);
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
            pin_state_rx: watch::channel(crate::PinState::OnPin).1,
            exit_rx: watch::channel(None).1,
            pin_task: None,
            handed_out: crate::supervisor::HandedOut::default(),
            task: tokio::spawn(async {}),
        };

        let mut socket = handle.forwarded_udp_socket(PORT);

        assert_eq!(
            wait_public(&socket, mapped(public, 50_123)).await,
            mapped(public, 50_123)
        );
        exit.inject(PEER, b"through the handle").await;
        assert_eq!(
            recv(&mut socket).await.0,
            Bytes::from_static(b"through the handle")
        );
    }

    /// A supervisor's epoch: the tunnel it carries stops carrying anything the
    /// moment the epoch is gone, as a real session does when the supervisor
    /// is stopped.
    struct TunnelOfTheEpoch {
        exit: Arc<FakeExit>,
        _forwarder: watch::Sender<Option<ProxyForwarder>>,
    }

    impl Drop for TunnelOfTheEpoch {
        fn drop(&mut self) {
            self.exit.gone.store(true, Ordering::SeqCst);
        }
    }

    fn handle_over(
        exit: &Arc<FakeExit>,
        forwarder: ProxyForwarder,
    ) -> crate::SupervisedProxyHandle {
        let (forwarder_tx, forwarder_rx) = watch::channel(Some(forwarder));
        let epoch = TunnelOfTheEpoch {
            exit: Arc::clone(exit),
            _forwarder: forwarder_tx,
        };
        crate::SupervisedProxyHandle {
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
            pin_state_rx: watch::channel(crate::PinState::OnPin).1,
            exit_rx: watch::channel(None).1,
            pin_task: None,
            handed_out: crate::supervisor::HandedOut::default(),
            task: tokio::spawn(async move {
                let _epoch = epoch;
                std::future::pending::<()>().await;
            }),
        }
    }

    /// A socket handed on to a transport (an iroh endpoint holds it) is
    /// released by closing the handle, through the tunnel that is still up:
    /// stopping the supervisor first would leave the delete nothing to travel
    /// on, and the mapping to its lease.
    #[tokio::test(flavor = "multi_thread")]
    async fn closing_the_handle_deletes_a_socket_s_mapping_before_its_tunnel_goes() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::granting(public, 50_123);
        let handle = handle_over(&exit, forwarder);
        let socket = handle.forwarded_udp_socket(PORT);
        wait_public(&socket, mapped(public, 50_123)).await;
        let _held_by_a_transport = socket;

        handle.close().await;
        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(exit.deletes(), 1, "the mapping was deleted at the exit");
    }

    /// Dropping the handle without closing it is a best effort with the same
    /// order: the release first, then the tunnel.
    #[tokio::test(flavor = "multi_thread")]
    async fn dropping_the_handle_deletes_a_socket_s_mapping_before_its_tunnel_goes() {
        let public = Ipv4Addr::new(198, 51, 100, 7);
        let (exit, forwarder) = FakeExit::granting(public, 50_123);
        let handle = handle_over(&exit, forwarder);
        let socket = handle.forwarded_udp_socket(PORT);
        wait_public(&socket, mapped(public, 50_123)).await;
        let _held_by_a_transport = socket;

        drop(handle);
        tokio::time::sleep(Duration::from_secs(2)).await;

        assert_eq!(exit.deletes(), 1, "the mapping was deleted at the exit");
    }
}
