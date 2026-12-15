use std::net::SocketAddr;
use std::sync::Arc;

use warren_discovery::VerifiedExit;
use warren_net::{ForwardedPort, MapProto, MultihopPacketSink};
use warren_transport::{Backoff, ConnectionState, FatalCause, MultihopClientTunnel, Retryability};

use crate::error::SdkError;
use crate::proxy::{ProxyForwarder, addressing_from_session, build_netstack_config};

/// An established tunnel plus the netstack addressing derived from its `IpAssign`.
/// Generic over the sink so the supervisor loop is unit-testable with a fake sink.
pub(crate) struct EstablishedTunnel<S> {
    pub(crate) sink: S,
    pub(crate) local_ip: std::net::Ipv4Addr,
    pub(crate) prefix: u8,
    pub(crate) gateway: std::net::Ipv4Addr,
    pub(crate) ipv6: Option<warren_net::Ipv6Addressing>,
}

/// Reads the current epoch's datapath counters on demand.
///
/// Type-erased so the non-generic handle can hold it, and it captures a `Weak`
/// to the datapath rather than the datapath itself: a strong reference would
/// keep the QUIC connection alive past the epoch that owns it (quinn closes a
/// connection when its last handle drops), so an observability feature would
/// silently change the tunnel's lifetime. It returns `None` once the epoch is
/// gone, which is the truthful answer.
pub(crate) type MetricsProbe =
    Arc<dyn Fn() -> Option<warren_transport::MultihopMetricsSnapshot> + Send + Sync>;

/// A cheap, cloneable reader of a supervised datapath's live metrics.
///
/// [`SupervisedProxyHandle::metrics`] needs the handle in scope, which a
/// background task (a health probe, a support-report collector) does not have.
/// This detaches the read: clone it into the task and poll it for the life of
/// the session, across reconnects. Like the handle's accessor it observes
/// without owning, so a reader kept forever never extends a datapath's life.
#[derive(Clone)]
pub struct MetricsReader {
    rx: tokio::sync::watch::Receiver<Option<MetricsProbe>>,
}

impl MetricsReader {
    /// The current epoch's counters and path quality, or `None` while the tunnel
    /// is down (or once the session it came from has ended).
    #[must_use]
    pub fn read(&self) -> Option<warren_transport::MultihopMetricsSnapshot> {
        self.rx.borrow().as_ref().and_then(|probe| probe())
    }
}

impl std::fmt::Debug for MetricsReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsReader")
            .field("live", &self.rx.borrow().is_some())
            .finish()
    }
}

/// A self-healing proxy datapath (see
/// [`WarrenClient::start_proxy_supervised`](crate::WarrenClient::start_proxy_supervised)).
/// The local proxy
/// address(es) stay stable while the supervisor rebuilds the tunnel across drops.
/// Dropping the handle stops the supervisor and the datapath.
pub struct SupervisedProxyHandle {
    pub(crate) local_addr: std::net::SocketAddr,
    pub(crate) http_addr: Option<std::net::SocketAddr>,
    pub(crate) credentials: warren_net::ProxyCredentials,
    pub(crate) state_rx: tokio::sync::watch::Receiver<ConnectionState>,
    /// The forwarder for the current epoch, republished by the supervisor on
    /// every (re)connect and cleared (`None`) while the tunnel is down. Drives
    /// the self-healing port forwards.
    pub(crate) forwarder_rx: tokio::sync::watch::Receiver<Option<ProxyForwarder>>,
    /// Reads the current epoch's datapath counters, republished on every
    /// (re)connect and cleared while the tunnel is down.
    pub(crate) metrics_rx: tokio::sync::watch::Receiver<Option<MetricsProbe>>,
    pub(crate) migration_rx:
        tokio::sync::watch::Receiver<Option<crate::portfollow::MigrationEvent>>,
    /// Set once, to the fatal cause, when the supervisor gives up on a fatal
    /// engine verdict (and drives `state` to [`ConnectionState::Failed`]). `None`
    /// while the datapath is healing normally.
    pub(crate) fatal_rx: tokio::sync::watch::Receiver<Option<FatalCause>>,
    /// Why the most recent epoch ended, published just before the
    /// `Reconnecting` state it precedes.
    pub(crate) epoch_end_rx: tokio::sync::watch::Receiver<Option<EpochEnd>>,
    /// Raised by [`SupervisedProxyHandle::request_reconnect`], raced against the
    /// supervisor's own epoch enders. Handle-level rather than per-epoch: a host
    /// holds it for the life of the datapath, across every rebuild.
    pub(crate) reconnect_request: Arc<tokio::sync::Notify>,
    /// Where the system Warren tunnel comes out while the proxy stands aside
    /// behind it, `None` while the proxy carries its clients itself.
    pub(crate) system_exit_rx: tokio::sync::watch::Receiver<Option<crate::SystemExit>>,
    /// Where a pinned datapath stands. A datapath that is not pinned through
    /// the signed exit list may exit anywhere: `OnPin` while a session is up,
    /// `Connecting` otherwise.
    pub(crate) pin_state_rx: tokio::sync::watch::Receiver<crate::PinState>,
    /// Where a pinned datapath's live session leaves through; `None` with no
    /// session, and always for a datapath that is not pinned.
    pub(crate) exit_rx: tokio::sync::watch::Receiver<Option<crate::ExitPlace>>,
    /// Asks a preferring pinned datapath back onto its pin; aborted with it.
    pub(crate) pin_task: Option<tokio::task::JoinHandle<()>>,
    /// The forwards this handle handed out, released when it ends.
    pub(crate) handed_out: HandedOut,
    pub(crate) task: tokio::task::JoinHandle<()>,
}

impl SupervisedProxyHandle {
    /// Where a pinned datapath stands (see
    /// [`WarrenClient::start_proxy_supervised_pinned`](crate::WarrenClient::start_proxy_supervised_pinned)).
    /// An unpinned one may exit anywhere: `OnPin` while a session is up,
    /// `Connecting` otherwise.
    #[must_use]
    pub fn pin_state(&self) -> crate::PinState {
        *self.pin_state_rx.borrow()
    }

    /// Watches [`Self::pin_state`], for a host that shows "your location is
    /// under maintenance" while it lasts.
    #[must_use]
    pub fn watch_pin_state(&self) -> tokio::sync::watch::Receiver<crate::PinState> {
        self.pin_state_rx.clone()
    }

    /// Where a pinned datapath's live session leaves the fleet (see
    /// [`WarrenClient::start_proxy_supervised_pinned`](crate::WarrenClient::start_proxy_supervised_pinned)):
    /// the pinned exit while [`crate::PinState::OnPin`], the fallback while
    /// [`crate::PinState::OutsidePin`], `None` with no session. Always `None`
    /// for a datapath that is not pinned, whose caller chose its exit.
    #[must_use]
    pub fn exit_in_use(&self) -> Option<crate::ExitPlace> {
        self.exit_rx.borrow().clone()
    }

    /// Watches [`Self::exit_in_use`], for a host that shows where traffic
    /// leaves.
    #[must_use]
    pub fn watch_exit_in_use(&self) -> tokio::sync::watch::Receiver<Option<crate::ExitPlace>> {
        self.exit_rx.clone()
    }

    /// The stable SOCKS5 listener address the app points at across reconnects.
    #[must_use]
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.local_addr
    }

    /// The stable HTTP CONNECT listener address, if one was configured.
    #[must_use]
    pub fn http_addr(&self) -> Option<std::net::SocketAddr> {
        self.http_addr
    }

    /// The credentials every client of the listeners must present. They stay
    /// the same across reconnects, like the addresses.
    #[must_use]
    pub fn credentials(&self) -> &warren_net::ProxyCredentials {
        &self.credentials
    }

    /// The current connection state ([`ConnectionState::Connecting`] until the
    /// first tunnel is up, then `Connected`/`Reconnecting` as it heals).
    #[must_use]
    pub fn state(&self) -> ConnectionState {
        *self.state_rx.borrow()
    }

    /// A watch receiver for state changes, so an app can await transitions
    /// (`state_rx.changed().await`) rather than poll [`Self::state`].
    #[must_use]
    pub fn watch_state(&self) -> tokio::sync::watch::Receiver<ConnectionState> {
        self.state_rx.clone()
    }

    /// Where the traffic of this proxy's clients comes out while the proxy
    /// stands aside behind a system Warren tunnel (see
    /// [`WarrenClientBuilder::stand_aside_behind_system_warren`](crate::WarrenClientBuilder::stand_aside_behind_system_warren)),
    /// and `None` while the proxy carries them over its own tunnel. The state
    /// reads `Connected` either way: this says whose tunnel, and so which exit,
    /// a host should name.
    #[must_use]
    pub fn watch_system_exit(&self) -> tokio::sync::watch::Receiver<Option<crate::SystemExit>> {
        self.system_exit_rx.clone()
    }

    /// Why the most recent serving epoch ended, or `None` while the first one is
    /// still running. Published before the `Reconnecting` transition it
    /// precedes, so a host that journals the transition can attach the cause and
    /// stop recording every tunnel death as the same opaque reconnect.
    #[must_use]
    pub fn last_epoch_end(&self) -> Option<EpochEnd> {
        *self.epoch_end_rx.borrow()
    }

    /// A watch receiver for the epoch-end reports, for a host that would rather
    /// await them than sample [`Self::last_epoch_end`].
    #[must_use]
    pub fn watch_epoch_end(&self) -> tokio::sync::watch::Receiver<Option<EpochEnd>> {
        self.epoch_end_rx.clone()
    }

    /// The fatal cause the supervisor stopped on, or `None` while it is healing
    /// normally. Set exactly once, alongside the terminal
    /// [`ConnectionState::Failed`], when a (re)connect failed with a fatal engine
    /// verdict (unauthorized account, device cap, opaque policy refusal): a
    /// rejected user then sees WHY instead of an endless `Reconnecting`.
    #[must_use]
    pub fn last_fatal(&self) -> Option<FatalCause> {
        *self.fatal_rx.borrow()
    }

    /// A watch receiver for the fatal cause, so an app can await the terminal
    /// failure (`rx.changed().await`) and surface the specific reason.
    #[must_use]
    pub fn watch_fatal(&self) -> tokio::sync::watch::Receiver<Option<FatalCause>> {
        self.fatal_rx.clone()
    }

    /// A snapshot of the current epoch's datapath counters and live path quality
    /// (carrier, RTT, PMTU, black holes), or `None` while the tunnel is down.
    ///
    /// The unsupervised [`ProxyHandle::metrics`](crate::ProxyHandle::metrics) is
    /// unreachable for any app that needs reconnection, which is every real one,
    /// so this is the accessor that actually gets used. Read it fresh rather than
    /// caching it: the value belongs to one epoch, and a reconnect replaces the
    /// session it describes.
    #[must_use]
    pub fn metrics(&self) -> Option<warren_transport::MultihopMetricsSnapshot> {
        self.metrics_rx.borrow().as_ref().and_then(|probe| probe())
    }

    /// Asks the supervisor to end the current epoch and rebuild, keeping the
    /// stable listeners bound throughout.
    ///
    /// For a host that has its own evidence the datapath carries nothing while
    /// the supervisor's enders have not fired. The alternative, dropping the
    /// handle and building a fresh one, unbinds the proxy for the whole dial,
    /// and an application pointed at those ports gets connections REFUSED for
    /// as long as it takes (18 s to 857 s, measured across a member fleet
    /// 2026-08-10). Through here the listeners stay up and a fresh connection
    /// waits for the rebuilt datapath instead.
    ///
    /// Idempotent: one permit is stored, so a request raised between two epochs
    /// is honoured by the next one rather than lost, and several requests
    /// collapse into a single rebuild. It never overrides a terminal
    /// [`ConnectionState::Failed`].
    pub fn request_reconnect(&self) {
        self.reconnect_request.notify_one();
    }

    /// A detached [`MetricsReader`] for a background task that cannot hold this
    /// handle. Follows reconnects: it always reads the current epoch.
    #[must_use]
    pub fn metrics_reader(&self) -> MetricsReader {
        MetricsReader {
            rx: self.metrics_rx.clone(),
        }
    }

    /// The latest maintenance-migration event
    /// ([`MigrationEvent`](crate::MigrationEvent)), or `None` while no drain has
    /// been seen. Richer than the bare `Draining` state: it carries the drain
    /// advisory's deadline and reason plus the outcome (migrating, completed,
    /// or cancelled because every candidate conflicted with a pinned port).
    #[must_use]
    pub fn last_migration(&self) -> Option<crate::portfollow::MigrationEvent> {
        *self.migration_rx.borrow()
    }

    /// A watch receiver for migration events, so an app can surface
    /// "switching server for maintenance" / "migration postponed, port kept"
    /// as they happen.
    #[must_use]
    pub fn watch_migration(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<crate::portfollow::MigrationEvent>> {
        self.migration_rx.clone()
    }

    /// Forwards a tunnel-side port that survives reconnects: maps `internal_port`
    /// at the exit via NAT-PMP and relays inbound connections to `local_target`,
    /// re-establishing the mapping on every tunnel rebuild. The returned
    /// [`SupervisedForwardedPort`] keeps it alive until dropped.
    ///
    /// The forward asks the exit to re-grant the previously-allocated external
    /// port on every rebuild, so the public port "follows" the client and stays
    /// stable across reconnects/exit-changes. If the new exit already has that
    /// port taken it answers strictly (no silent random fallback) and the
    /// mapping stays unset for that epoch, so still read the live value from
    /// [`SupervisedForwardedPort::external_port`] rather than caching it. It is
    /// `None` while the tunnel is down or before the first mapping is granted.
    ///
    /// Needs an exit that runs a NAT-PMP gateway; not every exit does.
    #[must_use]
    pub fn forward_port(
        &self,
        proto: MapProto,
        internal_port: u16,
        local_target: SocketAddr,
    ) -> SupervisedForwardedPort {
        self.forward_port_with_policy(
            proto,
            internal_port,
            local_target,
            crate::portfollow::PortFollowConfig::default(),
        )
    }

    /// Like [`Self::forward_port`], with an explicit follow policy and knobs
    /// (see [`PortFollowConfig`](crate::PortFollowConfig)): pin the external
    /// port (`KeepPortOrStay`, never degrades), follow it best-effort (the
    /// default; a conflict degrades to a server-assigned port), or disable the
    /// follow. Observe what happened to the port on each rebuild via
    /// [`SupervisedForwardedPort::watch_outcome`].
    #[must_use]
    pub fn forward_port_with_policy(
        &self,
        proto: MapProto,
        internal_port: u16,
        local_target: SocketAddr,
        config: crate::portfollow::PortFollowConfig,
    ) -> SupervisedForwardedPort {
        let (external_tx, external_rx) = tokio::sync::watch::channel(None);
        let (outcome_tx, outcome_rx) = tokio::sync::watch::channel(None);
        let forwarder_rx = self.forwarder_rx.clone();
        let release = ReleaseGate::default();
        release.hand_out(&self.handed_out);
        // Held by the rule for its whole life: every rebuild presents the
        // entitlement of the same slot.
        let rule = crate::entitlements::RuleSlot::default();
        let task = tokio::spawn({
            let release = release.clone();
            async move {
                supervise_forward(
                    forwarder_rx,
                    external_tx,
                    outcome_tx,
                    config,
                    release,
                    move |forwarder: ProxyForwarder, suggested| {
                        let rule = rule.clone();
                        async move {
                            forwarder
                                .forward_port_for_rule(
                                    proto,
                                    internal_port,
                                    local_target,
                                    suggested,
                                    &rule,
                                )
                                .await
                        }
                    },
                )
                .await;
            }
        });
        SupervisedForwardedPort {
            internal_port,
            external_rx,
            outcome_rx,
            release,
            task,
        }
    }

    /// A UDP socket on forwarded tunnel-side `internal_port` that survives
    /// reconnects and exit failover: the exit maps the port by NAT-PMP, the
    /// socket is rebound on every epoch's netstack, and its public address is
    /// re-learned and republished each time (see [`SupervisedUdpSocket`]).
    ///
    /// The mapping holds one of the wallet's port entitlements for as long
    /// as the socket lives, like [`Self::forward_port`]. The external port
    /// does not follow the user from exit to exit (it would link the user's
    /// sessions across exits): each exit grants its own.
    ///
    /// [`SupervisedUdpSocket`]: crate::SupervisedUdpSocket
    #[must_use]
    pub fn forwarded_udp_socket(&self, internal_port: u16) -> crate::SupervisedUdpSocket {
        let socket = crate::SupervisedUdpSocket::spawn(self.forwarder_rx.clone(), internal_port);
        socket.hand_out(&self.handed_out);
        socket
    }

    /// Waits, at most `within`, for the first session that carries the
    /// listeners' clients: a session up on the pin or, under
    /// [`PinPolicy::Prefer`](crate::PinPolicy::Prefer), outside it while the
    /// pin is withdrawn. A request sent once this returns `Ok` is carried.
    ///
    /// Every `start_proxy_supervised*` entry point returns as soon as its
    /// listeners are bound and dials in the background: a host that tells
    /// its user "connected" on that return says it while nothing can flow
    /// yet, and while a refusal that will never heal is still on its way.
    /// [`FIRST_SESSION_WITHIN`] is the bound the hosts of this SDK use.
    ///
    /// # Errors
    ///
    /// [`FirstSessionError::Refused`] as soon as the supervisor stops on a
    /// fatal verdict, [`FirstSessionError::NotWithin`] when no session came
    /// up within `within` (with where the datapath stood then), and
    /// [`FirstSessionError::Stopped`] when the supervisor ended without one.
    /// The datapath keeps running after an error: the caller drops the handle
    /// to tear it down.
    pub async fn first_session(
        &self,
        within: std::time::Duration,
    ) -> Result<(), FirstSessionError> {
        wait_first_session(
            self.watch_pin_state(),
            self.watch_state(),
            self.watch_fatal(),
            within,
        )
        .await
    }

    /// Stops the supervisor and ends the datapath at its exit, without an
    /// `.await`: the end of [`Self::close`], run to completion before this
    /// returns when the caller is on a multi-thread tokio runtime (bounded as
    /// `close` is), so a host that returns from `main` next has told its exit.
    /// On a current-thread runtime the end runs in the background, as a drop's
    /// does, and a host that ends there owes its exit `close().await`.
    ///
    /// A session left open holds its token serial at the exit until the idle
    /// timeout: five such ends of one wallet within it and the wallet's next
    /// session is refused as the device limit.
    pub fn shutdown(mut self) {
        if let Some(pin_task) = self.pin_task.take() {
            pin_task.abort();
        }
        let session = current_session(&self.forwarder_rx, |f| &f.session);
        end_before_returning(&self.handed_out, &mut self.task, session);
    }

    /// Ends the datapath at its exit, then stops it: deletes the mapping of
    /// every forwarded port and forwarded UDP socket this handle handed out
    /// that still runs, while the tunnel that carries the deletes is up, then
    /// closes the tunnel's session and waits for its close to leave. Bounded:
    /// 4.25 s at most when the exit does not answer (3 s for the deletes,
    /// 0.25 s for the supervisor to stop, 1 s for the close).
    ///
    /// The end a client process owes its exit before it goes: an exit learns
    /// that a client vanished without a close only at the idle timeout, and
    /// frees what its session held (its inner address, its forwarded ports
    /// and the port entitlements they hold) only after the orphan reaper's
    /// grace on top, about a minute in all, during which the same client
    /// started again has no inbound port. Dropping the handle does the same
    /// on a best-effort basis, in the background of a runtime that may not
    /// live long enough to finish it.
    pub async fn close(mut self) {
        let session = current_session(&self.forwarder_rx, |f| &f.session);
        if let Some(pin_task) = self.pin_task.take() {
            pin_task.abort();
        }
        let task = std::mem::replace(&mut self.task, tokio::spawn(async {}));
        end_gracefully(self.handed_out.end(), vec![task], session).await;
    }
}

/// Waits, at most `within`, for a supervised datapath's first session: a
/// session up on its pin or, under a preferring pin, outside it. The shared
/// body of every `first_session` (see
/// [`SupervisedProxyHandle::first_session`]).
pub(crate) async fn wait_first_session(
    mut pins: tokio::sync::watch::Receiver<crate::PinState>,
    mut states: tokio::sync::watch::Receiver<ConnectionState>,
    fatal: tokio::sync::watch::Receiver<Option<FatalCause>>,
    within: std::time::Duration,
) -> Result<(), FirstSessionError> {
    let last_fatal = || *fatal.borrow();
    let settled = async {
        loop {
            if matches!(
                *pins.borrow_and_update(),
                crate::PinState::OnPin | crate::PinState::OutsidePin
            ) {
                return Ok(());
            }
            if *states.borrow_and_update() == ConnectionState::Failed {
                return Err(
                    last_fatal().map_or(FirstSessionError::Stopped, FirstSessionError::Refused)
                );
            }
            let closed = tokio::select! {
                changed = pins.changed() => changed.is_err(),
                changed = states.changed() => changed.is_err(),
            };
            if closed {
                // The supervisor is gone: whatever it left says why.
                return Err(match last_fatal() {
                    Some(cause) => FirstSessionError::Refused(cause),
                    None => FirstSessionError::Stopped,
                });
            }
        }
    };
    match tokio::time::timeout(within, settled).await {
        Ok(settled) => settled,
        Err(_) => Err(FirstSessionError::NotWithin {
            within,
            pin: *pins.borrow(),
        }),
    }
}

/// How long a host waits for a supervised proxy's first session before it
/// answers its user with the failure (see
/// [`SupervisedProxyHandle::first_session`]). A healthy first session comes up
/// in well under a second (0.2 to 0.6 s through the beta exits, measured from
/// a home line on 2026-12-05), and a slow warm-up in about 15 s: twice that
/// still leaves a browser's own bound of a minute room for the list reads
/// that precede the dial.
pub const FIRST_SESSION_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);

/// Why a supervised proxy's first session did not come up (see
/// [`SupervisedProxyHandle::first_session`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FirstSessionError {
    /// The exit refused for good, with the engine's cause: no redial helps
    /// (no subscription, the device cap, a ban, a clock two exits refused, a
    /// suite this build cannot seal, a network that reaches no entry).
    #[error("the session was refused for good ({0:?})")]
    Refused(FatalCause),
    /// No session came up within the bound. `pin` says where the datapath
    /// stood: [`Connecting`](crate::PinState::Connecting) for an exit that
    /// does not answer, or refuses for now;
    /// [`PinnedLocationUnavailable`](crate::PinState::PinnedLocationUnavailable)
    /// for a pinned location the signed exit list withdraws, with nothing
    /// else allowed or able to carry the session.
    #[error("no session came up within {} s", within.as_secs())]
    NotWithin {
        /// The bound that passed.
        within: std::time::Duration,
        /// Where the datapath stood when it passed.
        pin: crate::PinState,
    },
    /// The supervisor ended without a session and without a verdict.
    #[error("the datapath stopped before its first session")]
    Stopped,
}

impl Drop for SupervisedProxyHandle {
    fn drop(&mut self) {
        if let Some(pin_task) = self.pin_task.take() {
            pin_task.abort();
        }
        let session = current_session(&self.forwarder_rx, |f| &f.session);
        end_in_background(&self.handed_out, &mut self.task, session);
    }
}

/// A self-healing raw-IP datapath (see
/// [`WarrenClient::start_packet_datapath_supervised`](crate::WarrenClient::start_packet_datapath_supervised)).
///
/// The device keeps serving its own clients while the supervisor rebuilds the
/// tunnel under it, and learns each fresh assignment through
/// [`Self::watch_addressing`]. Dropping the handle stops the supervisor and the
/// datapath.
pub struct SupervisedPacketHandle {
    pub(crate) state_rx: tokio::sync::watch::Receiver<ConnectionState>,
    pub(crate) forwarder_rx: tokio::sync::watch::Receiver<Option<PacketForwarder>>,
    /// The addresses of the current epoch, republished on every (re)connect and
    /// cleared while the tunnel is down.
    pub(crate) addressing_rx: tokio::sync::watch::Receiver<Option<warren_net::EpochAddressing>>,
    pub(crate) metrics_rx: tokio::sync::watch::Receiver<Option<MetricsProbe>>,
    pub(crate) migration_rx:
        tokio::sync::watch::Receiver<Option<crate::portfollow::MigrationEvent>>,
    pub(crate) fatal_rx: tokio::sync::watch::Receiver<Option<FatalCause>>,
    pub(crate) epoch_end_rx: tokio::sync::watch::Receiver<Option<EpochEnd>>,
    pub(crate) reconnect_request: Arc<tokio::sync::Notify>,
    /// The counters of the pump under every epoch of this datapath.
    pub(crate) pump_stats: Arc<warren_net::PumpStats>,
    /// The forwards this handle handed out, released when it ends.
    pub(crate) handed_out: HandedOut,
    pub(crate) task: tokio::task::JoinHandle<()>,
}

impl SupervisedPacketHandle {
    /// The current connection state ([`ConnectionState::Connecting`] until the
    /// first tunnel is up, then `Connected`/`Reconnecting` as it heals).
    #[must_use]
    pub fn state(&self) -> ConnectionState {
        *self.state_rx.borrow()
    }

    /// A watch receiver for state changes, so a host can await transitions
    /// rather than poll [`Self::state`].
    #[must_use]
    pub fn watch_state(&self) -> tokio::sync::watch::Receiver<ConnectionState> {
        self.state_rx.clone()
    }

    /// The addresses the exit assigned to the current epoch, or `None` while
    /// the tunnel is down. They change on every reconnect, so read them fresh
    /// rather than caching them.
    #[must_use]
    pub fn addressing(&self) -> Option<warren_net::EpochAddressing> {
        *self.addressing_rx.borrow()
    }

    /// A watch receiver for the per-epoch addressing, which is how a device
    /// learns it has been renumbered.
    #[must_use]
    pub fn watch_addressing(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<warren_net::EpochAddressing>> {
        self.addressing_rx.clone()
    }

    /// Why the most recent serving epoch ended, or `None` while the first one
    /// is still running.
    #[must_use]
    pub fn last_epoch_end(&self) -> Option<EpochEnd> {
        *self.epoch_end_rx.borrow()
    }

    /// A watch receiver for the epoch-end reports.
    #[must_use]
    pub fn watch_epoch_end(&self) -> tokio::sync::watch::Receiver<Option<EpochEnd>> {
        self.epoch_end_rx.clone()
    }

    /// The fatal cause the supervisor stopped on, or `None` while it is healing
    /// normally. Set exactly once, alongside the terminal
    /// [`ConnectionState::Failed`].
    #[must_use]
    pub fn last_fatal(&self) -> Option<FatalCause> {
        *self.fatal_rx.borrow()
    }

    /// A watch receiver for the fatal cause.
    #[must_use]
    pub fn watch_fatal(&self) -> tokio::sync::watch::Receiver<Option<FatalCause>> {
        self.fatal_rx.clone()
    }

    /// A snapshot of the current epoch's counters and live path quality, or
    /// `None` while the tunnel is down.
    #[must_use]
    pub fn metrics(&self) -> Option<warren_transport::MultihopMetricsSnapshot> {
        self.metrics_rx.borrow().as_ref().and_then(|probe| probe())
    }

    /// A detached [`MetricsReader`] for a background task that cannot hold this
    /// handle. Follows reconnects.
    #[must_use]
    pub fn metrics_reader(&self) -> MetricsReader {
        MetricsReader {
            rx: self.metrics_rx.clone(),
        }
    }

    /// Uplink packets this datapath dropped because the tunnel refused them
    /// one at a time (an over-budget datagram against a live session), summed
    /// over every epoch it has served.
    ///
    /// A drop is invisible to the sender, so this count is what separates an
    /// uplink shedding packets here from an exit losing them out there.
    #[must_use]
    pub fn uplink_send_dropped(&self) -> u64 {
        self.pump_stats.uplink_send_dropped()
    }

    /// The latest maintenance-migration event, or `None` while no drain has
    /// been seen.
    #[must_use]
    pub fn last_migration(&self) -> Option<crate::portfollow::MigrationEvent> {
        *self.migration_rx.borrow()
    }

    /// A watch receiver for migration events.
    #[must_use]
    pub fn watch_migration(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<crate::portfollow::MigrationEvent>> {
        self.migration_rx.clone()
    }

    /// Asks the supervisor to end the current epoch and rebuild. The device
    /// keeps its clients throughout; it is told about the fresh assignment
    /// through [`Self::watch_addressing`].
    ///
    /// Idempotent: one permit is stored, so a request raised between two epochs
    /// is honoured by the next one rather than lost.
    pub fn request_reconnect(&self) {
        self.reconnect_request.notify_one();
    }

    /// Forwards a tunnel-side port that survives reconnects: maps
    /// `internal_port` at the exit via NAT-PMP and re-establishes the mapping on
    /// every rebuild, re-suggesting the granted port so it follows the client.
    ///
    /// Delivering what arrives on it is the device's business: a raw datapath
    /// has no local relay target. Needs an exit that runs a NAT-PMP gateway;
    /// not every exit does.
    #[must_use]
    pub fn forward_port(&self, proto: MapProto, internal_port: u16) -> SupervisedForwardedPort {
        self.forward_port_with_policy(
            proto,
            internal_port,
            crate::portfollow::PortFollowConfig::default(),
        )
    }

    /// Like [`Self::forward_port`], with an explicit follow policy (see
    /// [`PortFollowConfig`](crate::PortFollowConfig)).
    #[must_use]
    pub fn forward_port_with_policy(
        &self,
        proto: MapProto,
        internal_port: u16,
        config: crate::portfollow::PortFollowConfig,
    ) -> SupervisedForwardedPort {
        let (external_tx, external_rx) = tokio::sync::watch::channel(None);
        let (outcome_tx, outcome_rx) = tokio::sync::watch::channel(None);
        let forwarder_rx = self.forwarder_rx.clone();
        let release = ReleaseGate::default();
        release.hand_out(&self.handed_out);
        let rule = crate::entitlements::RuleSlot::default();
        let task = tokio::spawn({
            let release = release.clone();
            async move {
                supervise_forward(
                    forwarder_rx,
                    external_tx,
                    outcome_tx,
                    config,
                    release,
                    move |forwarder: PacketForwarder, suggested| {
                        let rule = rule.clone();
                        async move {
                            forwarder
                                .forward_port_for_rule(proto, internal_port, suggested, &rule)
                                .await
                        }
                    },
                )
                .await;
            }
        });
        SupervisedForwardedPort {
            internal_port,
            external_rx,
            outcome_rx,
            release,
            task,
        }
    }

    /// Stops the supervisor and ends the datapath at its exit without an
    /// `.await`, as [`SupervisedProxyHandle::shutdown`] does.
    pub fn shutdown(mut self) {
        let session = current_session(&self.forwarder_rx, |f| &f.session);
        end_before_returning(&self.handed_out, &mut self.task, session);
    }

    /// Ends the datapath at its exit, then stops it: the same graceful end as
    /// [`SupervisedProxyHandle::close`], for the forwarded ports of this
    /// handle and its tunnel's session.
    pub async fn close(mut self) {
        let session = current_session(&self.forwarder_rx, |f| &f.session);
        let task = std::mem::replace(&mut self.task, tokio::spawn(async {}));
        end_gracefully(self.handed_out.end(), vec![task], session).await;
    }
}

impl Drop for SupervisedPacketHandle {
    fn drop(&mut self) {
        let session = current_session(&self.forwarder_rx, |f| &f.session);
        end_in_background(&self.handed_out, &mut self.task, session);
    }
}

/// A tunnel-side forwarded port that re-establishes itself across reconnects
/// (see [`SupervisedProxyHandle::forward_port`]). Dropping it tears the mapping
/// down (the exit reclaims the port when the lease lapses).
pub struct SupervisedForwardedPort {
    internal_port: u16,
    external_rx: tokio::sync::watch::Receiver<Option<u16>>,
    outcome_rx: tokio::sync::watch::Receiver<Option<crate::portfollow::PortFollowOutcome>>,
    release: ReleaseGate,
    task: tokio::task::JoinHandle<()>,
}

/// How long [`SupervisedForwardedPort::release_and_shutdown`] waits for the
/// exit to acknowledge the delete. The exchange is one round trip through the tunnel;
/// past that the tunnel is gone and the lease has to lapse on its own.
const PORT_RELEASE_BUDGET: std::time::Duration = std::time::Duration::from_secs(3);

impl SupervisedForwardedPort {
    /// The local internal port being forwarded (stable for the life of this
    /// handle).
    #[must_use]
    pub fn internal_port(&self) -> u16 {
        self.internal_port
    }

    /// The currently-granted external port remote peers reach the app on, or
    /// `None` while the tunnel is down or the first mapping is not yet granted.
    /// This can change across reconnects, so do not cache it.
    #[must_use]
    pub fn external_port(&self) -> Option<u16> {
        *self.external_rx.borrow()
    }

    /// A watch receiver for external-port changes, so an app can react to a
    /// re-mapping (`rx.changed().await`) rather than poll [`Self::external_port`].
    #[must_use]
    pub fn watch_external_port(&self) -> tokio::sync::watch::Receiver<Option<u16>> {
        self.external_rx.clone()
    }

    /// What happened to this rule's external port on the latest (re)establish
    /// ([`PortFollowOutcome`](crate::PortFollowOutcome)): kept, changed to a new
    /// server pick, held back by a conflict, or failed. `None` before the first
    /// establish attempt completes.
    #[must_use]
    pub fn last_outcome(&self) -> Option<crate::portfollow::PortFollowOutcome> {
        *self.outcome_rx.borrow()
    }

    /// A watch receiver for follow outcomes, so an app can surface "port
    /// re-mapped" / "new auto port" / "conflict, port held" as they happen.
    #[must_use]
    pub fn watch_outcome(
        &self,
    ) -> tokio::sync::watch::Receiver<Option<crate::portfollow::PortFollowOutcome>> {
        self.outcome_rx.clone()
    }

    /// Tears the forward down, leaving the mapping at the exit to lapse with
    /// its lease (up to two hours), which strands the public port for anyone
    /// restarting on a different internal port or protocol.
    /// [`Self::release_and_shutdown`] is the graceful stop. Dropping the handle
    /// does the same as this.
    ///
    /// Synchronous on purpose: the sibling-language SDKs bind it from
    /// non-async teardown paths, so making the graceful release the additive
    /// method keeps them compiling across an SDK bump.
    pub fn shutdown(self) {
        self.task.abort();
    }

    /// Releases the forward at the exit, then tears it down, reporting what
    /// actually happened to the public port ([`PortRelease`]). Only
    /// [`PortRelease::Deleted`] frees it now; on the other outcomes the exit
    /// holds the mapping until its lease lapses.
    pub async fn release_and_shutdown(self) -> PortRelease {
        let outcome = self.release.release(PORT_RELEASE_BUDGET).await;
        self.task.abort();
        outcome
    }
}

impl Drop for SupervisedForwardedPort {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// An established forwarded port whose granted external port can be read, and
/// whose mapping can be released at the gateway. Lets [`supervise_forward`] be
/// unit-tested with a fake port (the production type is [`ForwardedPort`]).
pub(crate) trait ExternalPort {
    fn external_port(&self) -> u16;

    /// Releases the mapping at the exit and returns once it is gone. Declared
    /// as an explicit `impl Future + Send` rather than `async fn` so the
    /// supervising task stays `Send` for `tokio::spawn`.
    fn shutdown(self) -> impl std::future::Future<Output = ()> + Send;
}

impl ExternalPort for ForwardedPort {
    fn external_port(&self) -> u16 {
        ForwardedPort::external_port(self)
    }

    fn shutdown(self) -> impl std::future::Future<Output = ()> + Send {
        ForwardedPort::shutdown(self)
    }
}

/// The graceful-stop rendezvous between a [`SupervisedForwardedPort`] and the
/// task that owns its live mapping: the handle asks, the task deletes the
/// mapping at the gateway and answers. Dropping the handle alone cannot do it,
/// because the NAT-PMP flow lives inside that task.
#[derive(Clone, Default)]
pub(crate) struct ReleaseGate {
    requested: Arc<tokio::sync::Notify>,
    answered: Arc<tokio::sync::Notify>,
    /// Whether the answer deleted a mapping. An epoch that has already ended
    /// leaves nothing to delete, and that answer arrives just as fast as a
    /// real delete, so the flag is the only thing that tells them apart.
    deleted: Arc<std::sync::atomic::AtomicBool>,
}

impl ReleaseGate {
    /// Asks for the release and waits for it, giving up after `budget` (the
    /// gateway is reached through the tunnel, which may already be gone).
    pub(crate) async fn release(&self, budget: std::time::Duration) -> PortRelease {
        self.requested.notify_one();
        if tokio::time::timeout(budget, self.answered.notified())
            .await
            .is_err()
        {
            return PortRelease::TimedOut;
        }
        if self.deleted.load(std::sync::atomic::Ordering::SeqCst) {
            PortRelease::Deleted
        } else {
            PortRelease::NoMapping
        }
    }

    /// Resolves when a release has been asked for.
    async fn requested(&self) {
        self.requested.notified().await;
    }

    /// Reports the release as done, `deleted` saying whether a live mapping
    /// was removed at the exit. Stored before the notify, so the waiter it
    /// wakes reads the answer that belongs to its own request.
    fn ack(&self, deleted: bool) {
        self.deleted
            .store(deleted, std::sync::atomic::Ordering::SeqCst);
        self.answered.notify_one();
    }
}

impl ReleaseGate {
    /// Lets `handed_out` ask this forward for its release while it runs,
    /// without keeping it alive.
    pub(crate) fn hand_out(&self, handed_out: &HandedOut) {
        let requested = Arc::downgrade(&self.requested);
        let answered = Arc::downgrade(&self.answered);
        let deleted = Arc::downgrade(&self.deleted);
        let alive = requested.clone();
        handed_out.register(
            move || alive.strong_count() > 0,
            move || {
                let gate = ReleaseGate {
                    requested: requested.upgrade()?,
                    answered: answered.upgrade()?,
                    deleted: deleted.upgrade()?,
                };
                Some(Box::pin(
                    async move { gate.release(PORT_RELEASE_BUDGET).await },
                ))
            },
        );
    }
}

/// One forward's release at the exit, as [`HandedOut`] asks for it.
pub(crate) type ReleaseFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = PortRelease> + Send>>;

/// One entry of [`HandedOut`]: whether its forward still runs, and how to ask
/// it for its release (`None` once it is gone).
type HandedOutEntry = (
    Box<dyn Fn() -> bool + Send>,
    Box<dyn Fn() -> Option<ReleaseFuture> + Send>,
);

/// The forwards a supervised handle handed out (its forwarded ports and
/// forwarded UDP sockets), so that ending the handle releases their mappings
/// at the exit while the tunnel that carries the deletes is still up.
/// Holds nothing alive: an entry answers only while its forward runs, and a
/// gone one is dropped at the next registration.
#[derive(Clone, Default)]
pub(crate) struct HandedOut(Arc<std::sync::Mutex<HandedOutState>>);

#[derive(Default)]
pub(crate) struct HandedOutState {
    entries: Vec<HandedOutEntry>,
    /// Set by the handle's end, so the drop that follows a graceful end does
    /// nothing twice.
    ended: bool,
}

impl HandedOut {
    pub(crate) fn register(
        &self,
        alive: impl Fn() -> bool + Send + 'static,
        release: impl Fn() -> Option<ReleaseFuture> + Send + 'static,
    ) {
        let mut state = self.lock();
        state.entries.retain(|(alive, _)| alive());
        state.entries.push((Box::new(alive), Box::new(release)));
    }

    /// Asks every forward still running for its release, once: `None` when
    /// the handle already ended.
    pub(crate) fn end(&self) -> Option<Vec<ReleaseFuture>> {
        let mut state = self.lock();
        if state.ended {
            return None;
        }
        state.ended = true;
        let entries = std::mem::take(&mut state.entries);
        drop(state);
        Some(
            entries
                .iter()
                .filter_map(|(_, release)| release())
                .collect(),
        )
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HandedOutState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// How long a supervised handle's end waits for its forwards' deletes: one
/// round trip through the tunnel each, side by side.
const END_RELEASE_BUDGET: std::time::Duration = PORT_RELEASE_BUDGET;

/// How long it waits for its session's close to leave.
pub(crate) const END_CLOSE_BUDGET: std::time::Duration = std::time::Duration::from_secs(1);

/// How long it waits for the datapath's tasks to finish once aborted. A task
/// that waits stops within a scheduler turn; this bounds only one caught in a
/// synchronous section, whose known cases (the short file stores, the route
/// probe) take milliseconds, with room for a loaded host, and keeps a
/// system VPN's whole stop under 1.25 s when its exit answers nothing.
pub(crate) const END_JOIN_BUDGET: std::time::Duration = std::time::Duration::from_millis(250);

/// The current epoch's session, as its forwarder names it.
fn current_session<F>(
    forwarder_rx: &tokio::sync::watch::Receiver<Option<F>>,
    session: impl Fn(&F) -> &std::sync::Weak<warren_transport::MultihopSession>,
) -> Option<Arc<warren_transport::MultihopSession>> {
    forwarder_rx
        .borrow()
        .as_ref()
        .and_then(|forwarder| session(forwarder).upgrade())
}

/// A datapath's end, in the one order that reaches the exit: the forwards'
/// deletes while the tunnel carries them, then the datapath's tasks stopped
/// (so nothing redials or migrates the session), then the session closed and
/// its close sent. `releases` is `None` when the handle already ended. Each
/// step is bounded ([`END_RELEASE_BUDGET`], [`END_JOIN_BUDGET`],
/// [`END_CLOSE_BUDGET`]), and the close is sent whichever bound passed.
///
/// The end of the supervised handles and of the system VPN's TUN datapath
/// ([`crate::TunDatapathHandle`]), which hands out no forwards.
pub(crate) async fn end_gracefully(
    releases: Option<Vec<ReleaseFuture>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    session: Option<Arc<warren_transport::MultihopSession>>,
) {
    let Some(releases) = releases else {
        for task in &tasks {
            task.abort();
        }
        return;
    };
    let mut pending = tokio::task::JoinSet::new();
    for release in releases {
        pending.spawn(release);
    }
    let _ = tokio::time::timeout(END_RELEASE_BUDGET, async {
        while pending.join_next().await.is_some() {}
    })
    .await;
    for task in &tasks {
        task.abort();
    }
    // Bounded: an aborted task stops at once when it waits, but one caught in
    // a synchronous section (a file store, the route probe) holds its worker
    // until that section ends. Past the bound the close goes out anyway. The
    // task left running is never polled again once its current poll waits
    // (tokio cancels an aborted task at its next pending `.await`), so it ends
    // the section it is in and whatever that same poll runs before its next
    // wait, and nothing after: a redial or a re-open needs the round trips it
    // would wait on.
    let _ = tokio::time::timeout(END_JOIN_BUDGET, async {
        for task in tasks {
            let _ = task.await;
        }
    })
    .await;
    if let Some(session) = session {
        let _ = session.close_gracefully(END_CLOSE_BUDGET).await;
    }
}

/// When a synchronous stop or a drop runs a datapath's end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndTiming {
    /// Before the stop returns, on a multi-thread runtime: a stop is called by
    /// the host, so it can wait, and `block_in_place` hands this worker's
    /// queue to another thread meanwhile, so the end never waits on a task
    /// stuck behind it. In the background on a current-thread runtime.
    BeforeReturning,
    /// In the background: a drop does not block, since it can run while its
    /// runtime shuts down, whose drivers would then never finish the end.
    InBackground,
}

/// Runs the end `end` builds on the caller's tokio runtime, as `timing` asks.
/// Returns `false`, building nothing, outside a runtime: nothing could drive
/// the end there, and the caller stops what it can at once.
pub(crate) fn run_end<F>(timing: EndTiming, end: impl FnOnce(&tokio::runtime::Handle) -> F) -> bool
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return false;
    };
    let end = end(&runtime);
    if timing == EndTiming::BeforeReturning
        && runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
    {
        tokio::task::block_in_place(|| runtime.block_on(end));
    } else {
        runtime.spawn(end);
    }
    true
}

/// A supervised handle's end without an `.await`: [`end_gracefully`] run as
/// `timing` asks, or the supervisor aborted at once outside a runtime.
fn end_on_runtime(
    timing: EndTiming,
    handed_out: &HandedOut,
    task: &mut tokio::task::JoinHandle<()>,
    session: Option<Arc<warren_transport::MultihopSession>>,
) {
    let ran = run_end(timing, |runtime| {
        let task = std::mem::replace(&mut *task, runtime.spawn(async {}));
        end_gracefully(handed_out.end(), vec![task], session)
    });
    if !ran {
        task.abort();
    }
}

/// The end a synchronous stop makes: [`end_gracefully`] run to completion
/// before it returns on a multi-thread runtime, the background end of a drop
/// elsewhere.
fn end_before_returning(
    handed_out: &HandedOut,
    task: &mut tokio::task::JoinHandle<()>,
    session: Option<Arc<warren_transport::MultihopSession>>,
) {
    end_on_runtime(EndTiming::BeforeReturning, handed_out, task, session);
}

/// The best effort a dropped handle makes: [`end_gracefully`] on the runtime
/// it is dropped in, or the supervisor aborted at once outside one.
fn end_in_background(
    handed_out: &HandedOut,
    task: &mut tokio::task::JoinHandle<()>,
    session: Option<Arc<warren_transport::MultihopSession>>,
) {
    end_on_runtime(EndTiming::InBackground, handed_out, task, session);
}

/// What a graceful stop did to a forwarded port's mapping at the exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PortRelease {
    /// The mapping was deleted at the exit: the public port is free now.
    Deleted,
    /// There was no live mapping to delete, so the exit keeps the port bound
    /// until the lease lapses (up to two hours).
    NoMapping,
    /// The delete did not complete inside its budget; the tunnel it travels
    /// through is gone and the lease lapses on its own.
    TimedOut,
}

/// Releases the live mapping (if any) and answers the handle waiting on it.
///
/// The external-port channel is deliberately NOT cleared: the caller is
/// stopping and has already retired the port it published, so announcing a
/// change here would fire its down hook a second time.
async fn release_and_ack<P: ExternalPort>(current: Option<P>, gate: &ReleaseGate) {
    let deleted = if let Some(port) = current {
        port.shutdown().await;
        true
    } else {
        // Nothing to delete: the epoch that owned the mapping already ended and
        // dropping a `ForwardedPort` deliberately leaves the lease standing.
        false
    };
    gate.ack(deleted);
}

/// Drives one forwarded port across tunnel rebuilds: when a forwarder appears
/// (re)connect, it establishes the mapping per the follow policy and publishes
/// the granted external port and a [`PortFollowOutcome`]; when the tunnel goes
/// away (`None`), it drops the mapping and clears the port. Generic over the
/// forwarder and established-port types so the state machine is testable
/// without a real NAT-PMP gateway.
///
/// Conflict semantics (the maintenance-migration service contract): a strict
/// suggestion refusal on a best-effort rule degrades ONCE to a server pick
/// (`suggested = 0`, the stale sticky is forgotten); on a pinned rule it holds
/// with no mapping for the epoch. Either way the loop stays alive. Transient
/// failures retry within the epoch with a jittered backoff.
pub(crate) async fn supervise_forward<F, P, E, Fut>(
    mut forwarder_rx: tokio::sync::watch::Receiver<Option<F>>,
    external_tx: tokio::sync::watch::Sender<Option<u16>>,
    outcome_tx: tokio::sync::watch::Sender<Option<crate::portfollow::PortFollowOutcome>>,
    config: crate::portfollow::PortFollowConfig,
    release: ReleaseGate,
    mut establish: E,
) where
    F: Clone,
    P: ExternalPort,
    E: FnMut(F, u16) -> Fut,
    Fut: std::future::Future<Output = Result<P, SdkError>>,
{
    use crate::portfollow::{PortFollowOutcome, PortFollowPolicy};

    // Holding `current` keeps the established port alive; replacing or clearing
    // it drops the previous one, which tears its mapping/relay tasks down.
    let mut current: Option<P> = None;
    // The last granted external port, re-suggested so the public port follows
    // the client across reconnects/exit-changes (policy permitting).
    let mut sticky: Option<u16> = None;
    // A pinned conflict parks the rule until the next epoch: the port is held
    // by another client on THIS exit, so re-asking before an exit change would
    // only hammer the gateway.
    let mut conflicted_epoch = false;
    let mut backoff = Backoff {
        base: config.retry_base,
        max: config.retry_max,
    }
    .forever();
    loop {
        let snapshot = forwarder_rx.borrow_and_update().clone();
        match snapshot {
            Some(forwarder) if current.is_none() && !conflicted_epoch => {
                let suggested = match config.policy {
                    PortFollowPolicy::Disabled => 0,
                    PortFollowPolicy::KeepPortOrStay => {
                        config.pinned_external_port.or(sticky).unwrap_or(0)
                    }
                    PortFollowPolicy::FollowBestEffort => sticky.unwrap_or(0),
                };
                // No identity material is logged on any of these paths.
                match establish(forwarder.clone(), suggested).await {
                    Ok(port) => {
                        let granted = port.external_port();
                        let outcome = if sticky == Some(granted) {
                            PortFollowOutcome::Kept { port: granted }
                        } else {
                            PortFollowOutcome::Changed {
                                previous: sticky,
                                port: granted,
                            }
                        };
                        sticky = Some(granted);
                        let _ = outcome_tx.send(Some(outcome));
                        let _ = external_tx.send(Some(granted));
                        current = Some(port);
                        backoff.reset();
                    }
                    Err(e) if e.is_port_conflict() && suggested != 0 => {
                        if config.policy == PortFollowPolicy::KeepPortOrStay {
                            // Never degrade a pinned rule: no mapping this
                            // epoch, the pin stays requested on the next one.
                            let _ = outcome_tx.send(Some(PortFollowOutcome::ConflictStayed {
                                pinned: suggested,
                            }));
                            conflicted_epoch = true;
                        } else {
                            // Best-effort: the sticky port is gone on this exit.
                            // Forget it and take a server-assigned port instead
                            // of killing the rule.
                            sticky = None;
                            match establish(forwarder, 0).await {
                                Ok(port) => {
                                    let granted = port.external_port();
                                    sticky = Some(granted);
                                    let _ = outcome_tx.send(Some(PortFollowOutcome::Changed {
                                        previous: Some(suggested),
                                        port: granted,
                                    }));
                                    let _ = external_tx.send(Some(granted));
                                    current = Some(port);
                                    backoff.reset();
                                }
                                Err(e) => {
                                    let _ =
                                        outcome_tx.send(Some(PortFollowOutcome::from_failure(&e)));
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let _ = outcome_tx.send(Some(PortFollowOutcome::from_failure(&e)));
                    }
                }
                if current.is_none() && !conflicted_epoch {
                    // Transient failure: retry within the epoch after a jittered
                    // delay, yielding immediately if the epoch changes first.
                    tokio::select! {
                        () = tokio::time::sleep(backoff.next_delay()) => {}
                        changed = forwarder_rx.changed() => {
                            if changed.is_err() {
                                return;
                            }
                        }
                        () = release.requested() => {
                            release_and_ack(current.take(), &release).await;
                            return;
                        }
                    }
                    continue;
                }
            }
            Some(_) => {}
            None => {
                conflicted_epoch = false;
                if current.take().is_some() {
                    let _ = external_tx.send(None);
                }
            }
        }
        tokio::select! {
            changed = forwarder_rx.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            () = release.requested() => {
                release_and_ack(current.take(), &release).await;
                return;
            }
        }
    }
}

/// Resolves once the datapath's tunnel read side closes (or the engine is gone),
/// the signal a supervisor uses to tear the serve loops down and reconnect.
pub(crate) async fn wait_until_dead(mut alive_rx: tokio::sync::watch::Receiver<bool>) {
    while *alive_rx.borrow_and_update() {
        if alive_rx.changed().await.is_err() {
            return;
        }
    }
}

/// Aborts the wrapped task when dropped, so a spawned helper cannot outlive the
/// scope that owns it (even if that scope is itself cancelled).
pub(crate) struct AbortOnDrop(pub(crate) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Serves SOCKS5 (and optional HTTP CONNECT) on the *borrowed* stable listeners
/// using `connector`, until the tunnel dies (or an accept loop fails). Returns so
/// the supervisor can rebuild and resume on the same listeners.
///
/// While `accepting` reads `false` (the proxy stands aside behind a system
/// Warren tunnel) the epoch takes no new connection and drains: what it already
/// relays goes on over its tunnel, which the migration watchdog has moved inside
/// the system tunnel, and the epoch ends once the last of it closes. Accepting
/// again resumes serving on the same tunnel.
pub(crate) async fn serve_epoch<C>(
    socks_listener: &tokio::net::TcpListener,
    http_listener: Option<&tokio::net::TcpListener>,
    credentials: &warren_net::ProxyCredentials,
    handover: &warren_net::Handover,
    connector: C,
    alive_rx: tokio::sync::watch::Receiver<bool>,
    accepting: tokio::sync::watch::Receiver<bool>,
) where
    C: warren_net::UdpConnector + Clone,
{
    serve_epoch_draining_within(
        socks_listener,
        http_listener,
        credentials,
        handover,
        connector,
        alive_rx,
        accepting,
        DRAIN_LIMIT,
    )
    .await;
}

/// The longest an epoch of the proxy's own tunnel keeps relaying once the proxy
/// stands aside. Long enough for the page loads and downloads in flight at the
/// switch to finish; bounded so that one long-lived connection (a socket, a
/// stream) cannot keep the own tunnel, its exit and its forwards alive under an
/// exit the host no longer names for as long as the system tunnel stays up.
pub(crate) const DRAIN_LIMIT: std::time::Duration = std::time::Duration::from_secs(300);

/// [`serve_epoch`] with the drain bounded by `drain_limit`.
#[allow(clippy::too_many_arguments)]
async fn serve_epoch_draining_within<C>(
    socks_listener: &tokio::net::TcpListener,
    http_listener: Option<&tokio::net::TcpListener>,
    credentials: &warren_net::ProxyCredentials,
    handover: &warren_net::Handover,
    connector: C,
    alive_rx: tokio::sync::watch::Receiver<bool>,
    mut accepting: tokio::sync::watch::Receiver<bool>,
    drain_limit: std::time::Duration,
) where
    C: warren_net::UdpConnector + Clone,
{
    // `path` ends every relay of the epoch when the tunnel dies. Wrapped in
    // `AbortOnDrop` so cancelling this future (handle dropped mid-epoch) does
    // not leak the bridge task, and dropping `path_tx` with it closes every
    // relay still open.
    let (path_tx, path_rx) = tokio::sync::watch::channel(true);
    let _bridge = AbortOnDrop(tokio::spawn(async move {
        wait_until_dead(alive_rx).await;
        let _ = path_tx.send(false);
    }));
    let live = warren_net::LiveConnections::new();
    let socks = warren_net::Socks5Proxy::new(connector.clone(), credentials.clone())
        .with_handover(handover.clone())
        .with_path(path_rx.clone())
        .counting(live.clone());
    let http = http_listener.map(|_| {
        warren_net::HttpConnectProxy::new(connector, credentials.clone())
            .with_handover(handover.clone())
            .with_path(path_rx.clone())
            .counting(live.clone())
    });
    loop {
        if *accepting.borrow_and_update() {
            // `run` gates both accept loops for as long as the epoch accepts.
            let (run_tx, run_rx) = tokio::sync::watch::channel(true);
            // `select!`, not `join!`: an accept loop that fails on its own ends
            // the epoch (a `join!` would hang on the still-running sibling).
            let serving = async {
                match (&http, http_listener) {
                    (Some(http), Some(listener)) => {
                        tokio::select! {
                            _ = socks.serve_with_udp_until(socks_listener, run_rx.clone()) => {}
                            _ = http.serve_until(listener, run_rx.clone()) => {}
                        }
                    }
                    _ => {
                        let _ = socks
                            .serve_with_udp_until(socks_listener, run_rx.clone())
                            .await;
                    }
                }
            };
            let mut path = path_rx.clone();
            let stop_accepting = async {
                while *accepting.borrow_and_update() {
                    if accepting.changed().await.is_err() {
                        // Nobody will ever say otherwise: keep accepting.
                        std::future::pending::<()>().await;
                    }
                }
            };
            let ends = tokio::select! {
                () = serving => true,
                () = stopped(&mut path) => true,
                () = stop_accepting => false,
            };
            let _ = run_tx.send(false);
            if ends {
                return;
            }
        }
        let mut path = path_rx.clone();
        let limit = tokio::time::sleep(drain_limit);
        tokio::pin!(limit);
        tokio::select! {
            () = live.drained() => return,
            () = stopped(&mut path) => return,
            // Returning drops `path_tx` with the bridge, which closes every
            // relay still open.
            () = &mut limit => return,
            changed = accepting.changed() => {
                if changed.is_err() {
                    // Drain to the end: nothing will ask this epoch back.
                    tokio::select! {
                        () = live.drained() => return,
                        () = stopped(&mut path) => return,
                        () = &mut limit => return,
                    }
                }
            }
        }
    }
}

/// Resolves once `run` goes `false` or its sender is dropped.
async fn stopped(run: &mut tokio::sync::watch::Receiver<bool>) {
    while *run.borrow_and_update() {
        if run.changed().await.is_err() {
            return;
        }
    }
}

/// Serves the stable listeners through the host route while `verdict` names a
/// source proven to exit through Warren (see [`crate::host_route`]), every flow
/// bound to that source and every name resolved by `resolver` from it. The own
/// tunnel's epochs take no new connection meanwhile and drain (see
/// [`serve_epoch`]); this stops accepting the moment the verdict changes, hands
/// new connections back to the own tunnel, and raises `wake` so it redials at
/// once if it had drained. Returns when the verdict's sender is gone.
pub(crate) async fn serve_through_host_route(
    listeners: crate::proxy::ProxyListeners,
    mut verdict: tokio::sync::watch::Receiver<Option<crate::host_route::HostRoute>>,
    resolver: std::net::SocketAddr,
    wake: Arc<tokio::sync::Notify>,
) {
    let socks_listener = listeners.socks_listener();
    let http_listener = listeners.http_listener();
    let credentials = listeners.credentials().clone();
    let handover = listeners.handover();
    // However this server ends (cancelled with its supervisor too), the
    // listeners go back to the own tunnel: a later proxy on them must accept.
    let _give_back = GiveBackListeners(&listeners);
    loop {
        let route = loop {
            if let Some(route) = verdict.borrow_and_update().clone() {
                break route;
            }
            if verdict.changed().await.is_err() {
                return;
            }
        };
        listeners.set_own_accepting(false);
        let (run_tx, run_rx) = tokio::sync::watch::channel(true);
        let connector = warren_net::BoundHostConnector::new(route.source, resolver)
            .on_interface(route.interface);
        let socks = warren_net::Socks5Proxy::new(connector, credentials.clone())
            .with_handover(handover.clone());
        let http = http_listener.as_ref().map(|_| {
            warren_net::HttpConnectProxy::new(connector, credentials.clone())
                .with_handover(handover.clone())
        });
        let serving = async {
            match (&http, http_listener.as_deref()) {
                (Some(http), Some(listener)) => {
                    tokio::select! {
                        _ = socks.serve_until(&socks_listener, run_rx.clone()) => {}
                        _ = http.serve_until(listener, run_rx.clone()) => {}
                    }
                }
                _ => {
                    let _ = socks.serve_until(&socks_listener, run_rx.clone()).await;
                }
            }
        };
        let withdrawn = async {
            loop {
                if verdict.changed().await.is_err() || verdict.borrow().as_ref() != Some(&route) {
                    return;
                }
            }
        };
        let accept_failed = tokio::select! {
            () = serving => true,
            () = withdrawn => false,
        };
        let _ = run_tx.send(false);
        listeners.set_own_accepting(true);
        if !accept_failed {
            // The system tunnel is gone: the proxy's own tunnel must come back
            // now, not after a backoff earned while it stood aside.
            wake.notify_one();
        }
        if accept_failed {
            // A listener that fails to accept would spin this loop: wait for
            // the verdict to move before serving again.
            if verdict.changed().await.is_err() {
                return;
            }
        }
    }
}

/// Hands the listeners back to the proxy's own tunnel when dropped.
struct GiveBackListeners<'a>(&'a crate::proxy::ProxyListeners);

impl Drop for GiveBackListeners<'_> {
    fn drop(&mut self) {
        self.0.set_own_accepting(true);
    }
}

/// Holds a (re)connect of the proxy's own tunnel while `verdict` says the host
/// route already exits through Warren, reporting the proxy connected meanwhile
/// (its clients are served through that route) and reconnecting once the
/// verdict is withdrawn.
pub(crate) async fn stand_aside_while_host_route_is_warren(
    mut verdict: tokio::sync::watch::Receiver<Option<crate::host_route::HostRoute>>,
    state_tx: &tokio::sync::watch::Sender<ConnectionState>,
) {
    if verdict.borrow_and_update().is_none() {
        return;
    }
    let _ = state_tx.send(ConnectionState::Connected);
    while verdict.borrow_and_update().is_some() {
        if verdict.changed().await.is_err() {
            break;
        }
    }
    let _ = state_tx.send(ConnectionState::Reconnecting);
}

/// The async reserve-then-switch gate the supervisor consults when a drain
/// advisory arrives, BEFORE tearing the current session down: it pre-flights
/// the migration candidates (reserving every pinned forwarded port) and
/// resolves `true` to proceed or `false` to cancel the migration (all
/// candidates conflicted), in which case the client stays on the draining exit
/// and keeps its ports. The pattern is ported from the engine supervisor's
/// `pre_swap_check`; here the gate runs before the SDK's break-before-make
/// reconnect (the SDK userland datapath has no overlap bundle).
pub(crate) type PreMigrateGate = Box<
    dyn FnMut(
            warren_transport::DrainAdvisory,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>
        + Send,
>;

/// Upper bound on the pre-migrate gate. Past it the migration is CANCELLED
/// (fail-safe: an unresponsive pre-flight counts as a conflict, so a pinned
/// port is never abandoned on a hung check), mirroring the engine supervisor's
/// pre-swap timeout.
const PRE_MIGRATE_TIMEOUT: std::time::Duration = crate::portfollow::DEFAULT_PREFLIGHT_TIMEOUT;

/// Applies the optional pre-migrate gate: no gate = proceed, a verdict is
/// honoured, exceeding `timeout` cancels. Free function so the timeout
/// semantics are testable without a supervisor.
async fn pre_migrate_allows(
    gate: Option<&mut PreMigrateGate>,
    advisory: warren_transport::DrainAdvisory,
    timeout: std::time::Duration,
) -> bool {
    let Some(gate) = gate else {
        return true;
    };
    (tokio::time::timeout(timeout, gate(advisory)).await).unwrap_or(false)
}

/// Local network-path watcher armed for each connected epoch: when the host's
/// preferred route toward the exit moves to a live new path (Wi-Fi to Ethernet
/// handover, DHCP renumbering, connectivity recovery), the epoch ends and the
/// supervisor redials immediately from the new path instead of waiting for
/// idle-timeout/dead-path detection. Detection is the engine's
/// `network_monitor` home; this is only its arming seam (injectable for
/// tests).
pub(crate) struct NetworkWatch {
    pub(crate) probe: Box<dyn FnMut() -> Option<std::net::IpAddr> + Send>,
    pub(crate) interval: std::time::Duration,
}

impl NetworkWatch {
    /// The production watcher: the kernel's own route decision toward the
    /// engine probe anchor, at the engine poll cadence.
    pub(crate) fn system() -> Self {
        Self {
            probe: Box::new(|| {
                warren_transport::network_monitor::preferred_source_ip(
                    warren_transport::network_monitor::PROBE_ANCHOR,
                )
            }),
            interval: warren_transport::network_monitor::POLL_INTERVAL,
        }
    }
}

/// How the fresh socket of a migration rebind is kept out of the tunnel it
/// carries, per datapath.
///
/// The userland proxy captures nothing, so its socket needs no escape at all.
/// The privileged TUN datapath does, and the mechanism differs per OS: Linux
/// marks the socket itself (the fwmark the split-default rule matches), macOS
/// deliberately leaves the carrier unbound and escapes it with a
/// destination-keyed `<exit>/32` host route, because binding it black-holes
/// egress on multi-interface hosts.
#[derive(Debug, Clone, Default)]
pub(crate) struct MigrationPolicy {
    /// Bypass to reapply to the fresh socket before quinn can send on it;
    /// `None` when the host carries the escape by route instead.
    pub(crate) bypass: Option<warren_transport::SocketBypass>,
    /// The `<exit>/32` escape to (re)install before a rebind, as the exit IP
    /// and the PHYSICAL gateway resolved at connect time (macOS privileged
    /// TUN); `None` when nothing captures the host's routes.
    ///
    /// The connect-time gateway is the fallback, not a frozen pin:
    /// `ensure_route_escape` re-resolves the current physical default through
    /// the engine's tunnel-resistant discovery
    /// (`warrenguard_route_split::default_route_split_macos::discover_physical_default`),
    /// which refuses a tunnel source rather than guessing and falls back to
    /// `scutil` when the split capture shadows `route get default`, so
    /// re-resolving after the capture is safe and a genuine interface
    /// hand-off migrates. When the re-resolution fails, this value still
    /// recovers a flap on the same interface; when neither yields an
    /// installable route the rebind is refused and the cycle redials:
    /// fail-closed, never nested.
    pub(crate) carrier_host_route: Option<(std::net::IpAddr, String)>,
    /// A userland datapath beside a system Warren tunnel: the tunnel the host
    /// routes through, read at rebind time, whose binding carries a fresh
    /// migration socket inside it. Unset, answering `None`, or a tunnel the
    /// routing table already sends the socket into, leaves the rebind to the
    /// other fields.
    pub(crate) nest: Option<fn() -> Option<crate::host_route::SystemTunnel>>,
}

impl MigrationPolicy {
    /// The rebind policy this datapath hands the engine: its own escape when
    /// it has one, which nothing replaces; else the binding into the system
    /// Warren tunnel when the datapath nests and the host routes through one;
    /// the plain wildcard bind otherwise.
    pub(crate) fn rebind_policy(&self) -> warren_transport::RebindPolicy {
        if let Some(escape) = self.bypass {
            return warren_transport::RebindPolicy::Bypass(escape);
        }
        let nested = self.nest.and_then(|nest| nest());
        match nested.and_then(|tunnel| tunnel.binding) {
            Some(binding) => warren_transport::RebindPolicy::Bypass(binding),
            None => warren_transport::RebindPolicy::Plain,
        }
    }
}

/// The SDK's platform bindings for the engine migration watchdog
/// ([`warren_transport::migration_watchdog`]), armed for one connected epoch.
///
/// The decision loop, its timings and its fallback ladder are the engine's, one
/// home for every client surface. What is SDK-specific lives here: the
/// route-event source (the same preferred-path probe [`NetworkWatch`] already
/// polls), the live session reached through the epoch's sink, the per-datapath
/// escape policy, and the verdict channel.
///
/// The verdict channel is what keeps this fallback-safe: `force_reconnect` and
/// `escalate` both end the epoch, which is exactly what a network change did
/// before the watchdog existed. A migration that does not take therefore
/// degrades to today's redial, never to a stuck session.
struct EpochMigrationIo<'a> {
    watch: Option<&'a mut NetworkWatch>,
    /// Weak, like the metrics probe: the watchdog observes the datapath, it
    /// must never keep a torn-down QUIC connection alive. An empty `Weak` (a
    /// datapath with no sealed session, as the in-process fakes have) simply
    /// never upgrades.
    session: std::sync::Weak<warren_transport::MultihopSession>,
    /// Fired when the watchdog decides the session must be rebuilt; the
    /// supervisor's epoch race consumes it and redials.
    rebuild: Arc<tokio::sync::Notify>,
    policy: MigrationPolicy,
}

impl EpochMigrationIo<'_> {
    /// The epoch's live multihop session, or `None` once the datapath is gone.
    fn session(&self) -> Option<Arc<warren_transport::MultihopSession>> {
        self.session.upgrade()
    }
}

/// Sample identity for the watchdog's RX progress probe: the session's `Arc`
/// address with the local port mixed in, because the allocator can reuse a
/// freed `Arc` address for the very next session (ABA) while the wildcard
/// bind's ephemeral port cannot within any realistic window. The port is
/// rotated in, not shifted: a shift wide enough to clear a 64-bit pointer's
/// low bits overflows `usize` on the 32-bit ABIs the Dart SDK builds
/// (armeabi-v7a, x86), which the compiler rejects outright.
fn sample_identity(session_addr: usize, port: u16) -> usize {
    session_addr ^ usize::from(port).rotate_left(17)
}

/// Which gateway the migration escape pins to, in preference order: the
/// freshly re-resolved physical default when the engine discovery could name
/// one, else the connect-time value (which still recovers a flap on the same
/// interface), else nothing installable and the rebind is refused.
#[cfg(any(test, all(target_os = "macos", feature = "experimental-tun")))]
fn escape_gateway(fresh: Option<String>, connect_time: Option<String>) -> Option<String> {
    fresh.or(connect_time)
}

impl warren_transport::migration_watchdog::MigrationIo for EpochMigrationIo<'_> {
    async fn next_route_event(&mut self) -> bool {
        match self.watch.as_deref_mut() {
            Some(watch) => {
                // The engine's own preferred-path watcher, which is the SDK's
                // route-event source: it polls the kernel's routing decision
                // rather than subscribing to a platform listener the SDK has
                // no privilege to open. No address is logged from the change.
                warren_transport::network_monitor::wait_for_path_change(
                    &mut *watch.probe,
                    watch.interval,
                )
                .await;
                true
            }
            // Unarmed: nothing will ever wake the watchdog, and parking (rather
            // than reporting a closed source) keeps the epoch race owned by the
            // serve loops.
            None => std::future::pending().await,
        }
    }

    async fn has_v4_default_route(&mut self) -> bool {
        match self.watch.as_deref_mut() {
            // The probe IS "which local source would a fresh socket toward the
            // anchor bind": `None` means no usable default route.
            Some(watch) => (watch.probe)().is_some(),
            None => true,
        }
    }

    async fn nudge_bypass(&mut self) {
        // Nothing to re-point: the proxy datapath escapes nothing, the Linux
        // TUN datapath's fwmark follows the main table on its own, and the
        // macOS host route is (re)installed by `ensure_route_escape`.
    }

    fn session_can_migrate(&mut self) -> bool {
        // No published session counts as NOT migratable, so the cycle redials
        // straight away instead of spending the probe window on a datapath
        // that has no QUIC path to move. That is the pre-watchdog behavior,
        // which is the fallback this whole binding is built to preserve.
        match self.session() {
            // Distinguished from the over-carrier case the engine reports: a
            // gone session is not a TCP-carried one.
            None => {
                tracing::debug!("no live session to migrate; the cycle redials");
                false
            }
            Some(s) => !s.is_over_carrier(),
        }
    }

    async fn ensure_route_escape(&mut self) -> bool {
        let Some((exit_ip, gateway)) = self.policy.carrier_host_route.clone() else {
            // Either nothing captures the host's routes (userland proxy) or the
            // escape rides the socket itself (Linux fwmark, reapplied by the
            // rebind policy): there is no destination-keyed route to establish.
            return true;
        };
        #[cfg(all(target_os = "macos", feature = "experimental-tun"))]
        {
            // The rebind hands quinn a socket with no bind of its own, so this
            // destination-keyed route is the only thing left keeping the
            // carrier off the tunnel it carries. Install it BEFORE the rebind
            // and report whether it took: no escape, no rebind.
            //
            // Re-resolve the physical default first: the engine discovery
            // refuses a tunnel source rather than guessing (and falls back to
            // scutil when the split capture shadows `route get default`), so
            // a genuine interface hand-off pins the escape to the CURRENT
            // gateway instead of the one the host had at connect time.
            let fresh =
                match warrenguard_route_split::default_route_split_macos::discover_physical_default(
                )
                .await
                {
                    Ok((_iface, gateway)) => gateway,
                    Err(_) => {
                        // The discovery's anyhow chain can carry raw `route`
                        // output (addresses), so it is never rendered.
                        tracing::debug!(
                            "physical-default re-resolution failed; falling back to the connect-time \
                         gateway"
                        );
                        None
                    }
                };
            match escape_gateway(fresh, Some(gateway)) {
                Some(gw) => match crate::tun_setup::add_carrier_host_route_macos(exit_ip, &gw) {
                    Ok(()) => true,
                    Err(error) => {
                        // The install error is an errno; the route's addresses
                        // never enter the trace.
                        tracing::info!(
                            %error,
                            "carrier escape install failed; refusing the rebind, the cycle redials"
                        );
                        false
                    }
                },
                None => {
                    tracing::info!(
                        "no gateway to pin the carrier escape to; refusing the rebind, the cycle \
                         redials"
                    );
                    false
                }
            }
        }
        #[cfg(not(all(target_os = "macos", feature = "experimental-tun")))]
        {
            let _ = (exit_ip, gateway);
            // Only the macOS TUN datapath keys its escape on the destination.
            // A policy asking for one elsewhere cannot be honoured, and
            // fail-closed means refusing the rebind (the cycle redials) rather
            // than handing quinn a socket with no escape at all.
            tracing::info!(
                "no destination-keyed escape on this datapath; refusing the rebind, the cycle \
                 redials"
            );
            false
        }
    }

    async fn rebind_endpoint(&mut self) {
        if let Some(session) = self.session() {
            // A failed rebind leaves the session on its current socket, so the
            // probe window simply proves the old path dead and the cycle
            // redials. The engine logs "rebound socket" unconditionally, so
            // without this line a failed rebind is indistinguishable from a
            // successful one. The error is an errno or the carrier kind,
            // never an address.
            if let Err(error) = session.rebind_wildcard(self.policy.rebind_policy()) {
                tracing::info!(%error, "endpoint rebind failed; the session stays on its socket");
            }
        }
    }

    async fn send_probe(&mut self) {
        if let Some(session) = self.session() {
            let _ = session.send_daita_padding().await;
        }
    }

    fn rx_sample(&mut self) -> Option<warren_transport::migration_watchdog::RxSample> {
        let session = self.session()?;
        let port = session.local_addr().map(|a| a.port()).unwrap_or(0);
        Some(warren_transport::migration_watchdog::RxSample {
            id: sample_identity(Arc::as_ptr(&session) as usize, port),
            rx_datagrams: session.connection().stats().udp_rx.datagrams,
        })
    }

    fn force_reconnect(&mut self) -> bool {
        let had_session = match self.session() {
            Some(session) => {
                // Close with the forced-reconnect code so the datapath reads it
                // as a transient loss and the epoch ends through the ordinary
                // dead-tunnel path too.
                session.force_close_for_reconnect();
                true
            }
            None => false,
        };
        // The engine logs WHY it forced the reconnect at each call site; this
        // line records that the SDK acted on the verdict and ended the epoch.
        tracing::debug!(
            had_session,
            "watchdog verdict applied: epoch ends, supervisor redials"
        );
        self.rebuild.notify_one();
        had_session
    }

    fn escalate(&mut self, msg: String) {
        // The engine's escalation reasons are static, address-free strings.
        // Beyond the trace, the reaction is the report: the epoch ends, the
        // supervisor republishes `Reconnecting`, and the host sees it on the
        // state watch.
        tracing::warn!(reason = %msg, "watchdog escalated; ending the epoch");
        self.rebuild.notify_one();
    }
}

/// Runs the migration watchdog over a datapath that has NO supervisor of its
/// own: the privileged TUN facade, which owns a device, routing, DNS and a
/// killswitch that only its caller may rebuild.
///
/// Same engine loop and same escape contract as the supervised proxy, but the
/// fallback stops at the session close the watchdog asks for: the caller sees
/// its datapath die (as it already does on any tunnel loss) and decides whether
/// to rebuild. Resolves once the watchdog has given its verdict, so the caller
/// can drop the task with the datapath.
// Present in test builds on every platform (the loopback datapath tests need no
// TUN device), and in the privileged builds that actually own such a datapath.
#[cfg(any(test, all(unix, feature = "experimental-tun")))]
pub(crate) async fn watch_datapath_migration(
    mut watch: NetworkWatch,
    session: std::sync::Weak<warren_transport::MultihopSession>,
    policy: MigrationPolicy,
) {
    let rebuild = Arc::new(tokio::sync::Notify::new());
    let mut io = EpochMigrationIo {
        watch: Some(&mut watch),
        session,
        rebuild: Arc::clone(&rebuild),
        policy,
    };
    migration_epoch(&mut io, &rebuild).await;
}

/// Runs the migration watchdog and resolves when it decides the session must be
/// rebuilt: the engine loop itself only returns on an escalation, so the
/// verdict channel is what turns it into "this datapath is finished".
async fn migration_epoch(io: &mut EpochMigrationIo<'_>, rebuild: &tokio::sync::Notify) {
    tokio::select! {
        // Returns only on an escalation or a closed event source; both mean the
        // epoch cannot be kept.
        () = warren_transport::migration_watchdog::run_watchdog(io) => {}
        () = rebuild.notified() => {}
    }
}

/// Optional guards the supervisor arms around each connected epoch: the
/// reserve-then-switch pre-migrate gate, the network-path watcher, and the
/// escape contract the watchdog's rebind must honour on this datapath.
/// Grouped so the supervisor signature stays readable as the seams grow.
#[derive(Default)]
pub(crate) struct EpochGuards {
    pub(crate) pre_migrate: Option<PreMigrateGate>,
    pub(crate) network_watch: Option<NetworkWatch>,
    pub(crate) migration: MigrationPolicy,
    pub(crate) drain_fraction: DrainFraction,
}

/// The draw that spreads a drain reconnect over its window: the engine's
/// anti-stampede jitter, which a test pins to see the whole spread.
#[derive(Clone, Copy)]
pub(crate) struct DrainFraction(pub(crate) fn() -> f64);

impl EpochGuards {
    /// The guards of a userland proxy's epoch: no pre-migrate gate (it needs
    /// the candidate pre-flight of the transactional-migration rollout, so a
    /// drain migrates unconditionally), a moved default path migrates the
    /// live session and, failing that, redials at once, and the rebind goes
    /// where the dial goes (`nesting`), standing aside or not.
    pub(crate) fn userland_proxy(nesting: DialNesting, drain_fraction: DrainFraction) -> Self {
        Self {
            pre_migrate: None,
            network_watch: Some(NetworkWatch::system()),
            migration: nesting.migration_policy(None),
            drain_fraction,
        }
    }
}

impl Default for DrainFraction {
    fn default() -> Self {
        Self(warren_transport::drain_policy::stampede_fraction)
    }
}

/// Which of the supervisor's four independent epoch enders won the race.
///
/// The supervisor used to publish only THAT an epoch ended, so every tunnel
/// death in the fleet reached the host as an identical `Reconnecting` and none
/// of them could be attributed. The four causes call for opposite remedies (a
/// dead exit must be reselected; a healthy tunnel torn down by a probe verdict
/// is a client defect), so they are published apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EpochEndCause {
    /// The datapath itself died: the QUIC session closed or the netstack
    /// stopped. [`EpochEnd::close`] carries the transport verdict.
    SessionClosed,
    /// The in-tunnel egress probe convicted the exit of forwarding nothing over
    /// a session the transport still considered alive.
    EgressDead,
    /// The migration watchdog could not keep the session on a moved network
    /// path, so it ended the epoch for a redial.
    PathMoved,
    /// The exit published a planned maintenance drain (ADR 36).
    Drained,
    /// The host asked for a rebuild ([`SupervisedProxyHandle::request_reconnect`]).
    ///
    /// The host has evidence of its own that this datapath is not carrying
    /// traffic, and the supervisor's own enders have not fired. Distinct from
    /// the others because it says nothing about the exit: it is the host's
    /// verdict, and only the host knows what it was based on.
    HostRequested,
}

/// Whether an epoch's end is the signature of a network that lets the QUIC
/// handshake through and kills the flow afterwards: the session died on its own
/// (idle timeout, nothing came back) or the in-tunnel probe convicted a session
/// the transport still considered alive. A peer that closed deliberately, a
/// drain, a network move or a host request say nothing about the network and
/// must not count towards the carrier-first verdict.
pub(crate) fn post_handshake_kill(cause: EpochEndCause, close: Option<&'static str>) -> bool {
    match cause {
        EpochEndCause::EgressDead => true,
        EpochEndCause::SessionClosed => matches!(close, Some("timed_out")),
        EpochEndCause::PathMoved | EpochEndCause::Drained | EpochEndCause::HostRequested => false,
    }
}

/// Why one supervised epoch ended, published before the `Reconnecting` state
/// that follows it so a host can journal the two together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct EpochEnd {
    /// Which epoch ender fired.
    pub cause: EpochEndCause,
    /// The QUIC close verdict at the moment the epoch ended
    /// ([`warren_transport::close_label`]), or `None` when the connection was
    /// still open (which is itself the signal: the transport was fine and
    /// something above it ended the epoch). Carries no identity material.
    pub close: Option<&'static str>,
    /// How long the epoch served, in seconds.
    pub up_s: u64,
}

impl EpochEnd {
    /// Builds a report. The struct is `#[non_exhaustive]` so it can grow a field
    /// without breaking consumers, which also means a host cannot build one with
    /// a struct expression: this constructor is how a consumer's own tests pin
    /// what they do with each cause.
    #[must_use]
    pub fn new(cause: EpochEndCause, close: Option<&'static str>, up_s: u64) -> Self {
        Self { cause, close, up_s }
    }

    /// Whether the exit closed the session with its drain code: it is
    /// draining, and a redial to it is refused.
    #[must_use]
    pub fn closed_for_drain(&self) -> bool {
        self.close == Some(warren_transport::DRAIN_CLOSE_LABEL)
    }
}

/// How a supervisor arms the per-epoch in-tunnel egress probe. Production only
/// ever spawns it; the other two arms exist because the in-process fake
/// datapaths have no resolver behind them to answer a real probe.
pub(crate) enum EgressProbeArm {
    /// Spawn the probe over this epoch's connector.
    Spawn,
    /// Do not arm it at all.
    #[cfg(test)]
    Off,
    /// Publish each epoch's escalation notifier instead of spawning a probe, so
    /// the conviction path is drivable without a real exit.
    #[cfg(test)]
    Publish(tokio::sync::mpsc::UnboundedSender<Arc<tokio::sync::Notify>>),
}

/// The watch senders a supervisor publishes on: connection state, the
/// per-epoch forwarder driving self-healing port forwards, and the structured
/// maintenance-migration events. Grouped so the supervisor signature stays
/// readable as its outputs grow.
pub(crate) struct SupervisorOutputs<Fw> {
    pub(crate) state_tx: tokio::sync::watch::Sender<ConnectionState>,
    pub(crate) forwarder_tx: tokio::sync::watch::Sender<Option<Fw>>,
    /// Reads the current epoch's datapath counters without owning the datapath,
    /// republished per epoch like `forwarder_tx` and cleared when it ends.
    pub(crate) metrics_tx: tokio::sync::watch::Sender<Option<MetricsProbe>>,
    pub(crate) migration_tx: tokio::sync::watch::Sender<Option<crate::portfollow::MigrationEvent>>,
    /// Latches the [`FatalCause`] when a (re)connect fails with a fatal engine
    /// verdict (unauthorized account, device cap, opaque policy refusal): the
    /// supervisor then stops, so this carries WHY the terminal
    /// [`ConnectionState::Failed`] was reached, distinct from a transient
    /// `Reconnecting`.
    pub(crate) fatal_tx: tokio::sync::watch::Sender<Option<FatalCause>>,
    /// Arms the in-tunnel egress-liveness probe for each connected epoch: a
    /// periodic DNS query through the tunnel catches an exit that ACKs keep-alives
    /// but forwards nothing, escalating a reselect. Off for the in-process tests
    /// (whose fake datapaths have no real exit resolver to answer), on in prod.
    pub(crate) egress_probe: EgressProbeArm,
    /// The host's own rebuild request
    /// ([`SupervisedProxyHandle::request_reconnect`]), raced against the
    /// supervisor's enders so the listeners never leave the air for it.
    pub(crate) reconnect_request: Arc<tokio::sync::Notify>,
    /// Why the epoch that just ended ended, published BEFORE the `Reconnecting`
    /// transition it precedes so a host reading both sees the cause of the
    /// death it is about to record.
    pub(crate) epoch_end_tx: tokio::sync::watch::Sender<Option<EpochEnd>>,
    /// Cuts a redial backoff short and resets it: raised when the network the
    /// failures were measured on is gone (a proxy that stood aside behind a
    /// system Warren tunnel sees it disconnect), so the next dial does not sit
    /// out a delay earned on a network that no longer exists.
    pub(crate) wake: Arc<tokio::sync::Notify>,
}

/// What one epoch's datapath hands back to the supervisor.
pub(crate) struct EpochRun<Fw> {
    /// Published on `forwarder_tx` for the life of the epoch.
    pub(crate) forwarder: Fw,
    /// Arms the in-tunnel egress probe over this datapath's own UDP path (the
    /// netstack connector, or a device's raw-UDP control plane). A `FnOnce`
    /// because the probe is armed at most once per epoch, and only when the
    /// supervisor is configured to spawn one.
    pub(crate) probe: Box<
        dyn FnOnce(
                Arc<tokio::sync::Notify>,
                crate::egress_probe::AckReader,
                crate::egress_probe::RttReader,
                crate::egress_probe::RxReader,
            ) -> AbortOnDrop
            + Send,
    >,
    /// Resolves when the datapath dies (the netstack liveness flips, or the
    /// packet forwarder returns).
    pub(crate) served: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
}

/// The datapath one epoch runs, behind the lifecycle the supervisor owns.
///
/// Everything that makes a supervised datapath self-healing (the states, the
/// four epoch enders, the drain gate, the migration watchdog, the redial
/// policy, the fatal verdicts, the epoch-end reports and the metrics probe) is
/// the same whatever rides the tunnel. This is the part that is not: what the
/// epoch's sink is pumped against, and what a host can ask of it while it runs.
pub(crate) trait EpochDatapath<S: warren_net::PacketSink + 'static>: Send {
    /// The per-epoch capability published to the host (port forwards).
    type Forwarder: Clone + Send + Sync + 'static;

    /// Starts the datapath over this epoch's sink.
    fn start(
        &mut self,
        sink: Arc<S>,
        addressing: &warren_net::EpochAddressing,
    ) -> EpochRun<Self::Forwarder>;

    /// Called once the epoch's `served` future has resolved, so a datapath can
    /// retire what it published for that epoch. The proxy datapath publishes
    /// nothing of its own, hence the no-op default.
    fn end_epoch(&mut self) {}
}

/// The proxy shape: the stable SOCKS5 (and optional HTTP CONNECT) listeners,
/// served over a fresh netstack for each epoch.
pub(crate) struct ProxyDatapath {
    listeners: crate::proxy::ProxyListeners,
    dns_server: Option<std::net::Ipv4Addr>,
    entitlements: Option<crate::entitlements::PortEntitlements>,
}

impl ProxyDatapath {
    pub(crate) fn new(
        listeners: crate::proxy::ProxyListeners,
        dns_server: Option<std::net::Ipv4Addr>,
        entitlements: Option<crate::entitlements::PortEntitlements>,
    ) -> Self {
        Self {
            listeners,
            dns_server,
            entitlements,
        }
    }
}

impl<S: warren_net::PacketSink + 'static> EpochDatapath<S> for ProxyDatapath {
    type Forwarder = ProxyForwarder;

    fn start(
        &mut self,
        sink: Arc<S>,
        addressing: &warren_net::EpochAddressing,
    ) -> EpochRun<ProxyForwarder> {
        let config = build_netstack_config(
            sink.as_ref(),
            addressing.ipv4,
            addressing.prefix,
            addressing.gateway,
            addressing.ipv6,
            self.dns_server,
        );
        let gateway = addressing.gateway;
        let session = sink
            .multihop_session()
            .as_ref()
            .map(Arc::downgrade)
            .unwrap_or_default();
        let (connector, alive_rx) = warren_net::spawn_over_sink(sink, config);
        let probe_connector = connector.clone();
        let forwarder = ProxyForwarder {
            connector: connector.clone(),
            gateway,
            // Supervised path is multihop, which carries no per-exit NAT-PMP
            // flag yet; stay permissive (doc 79).
            port_forward_supported: true,
            entitlements: self.entitlements.clone(),
            session,
        };
        let socks = self.listeners.socks_listener();
        let http = self.listeners.http_listener();
        let credentials = self.listeners.credentials().clone();
        let handover = self.listeners.handover();
        let own_accepting = self.listeners.own_accepting();
        EpochRun {
            forwarder,
            probe: Box::new(move |escalate, acks, rtt, rx| {
                crate::egress_probe::spawn_egress_probe(
                    probe_connector,
                    gateway,
                    escalate,
                    acks,
                    rtt,
                    rx,
                )
            }),
            served: Box::pin(async move {
                serve_epoch(
                    &socks,
                    http.as_deref(),
                    &credentials,
                    &handover,
                    connector,
                    alive_rx,
                    own_accepting,
                )
                .await;
            }),
        }
    }
}

/// The raw shape: a device that owns its own packet plane receives one sink per
/// epoch and is pumped against the tunnel.
pub(crate) struct PacketDatapath<D: warren_net::EpochPacketDevice> {
    device: Arc<D>,
    addressing_tx: tokio::sync::watch::Sender<Option<warren_net::EpochAddressing>>,
    /// Shared with the handle above: the uplink drops a refused packet in
    /// silence, so the count is the only evidence it happened, and it has to
    /// outlive the epoch it happened in.
    stats: Arc<warren_net::PumpStats>,
    entitlements: Option<crate::entitlements::PortEntitlements>,
}

impl<D: warren_net::EpochPacketDevice> PacketDatapath<D> {
    pub(crate) fn new(
        device: D,
        addressing_tx: tokio::sync::watch::Sender<Option<warren_net::EpochAddressing>>,
        stats: Arc<warren_net::PumpStats>,
        entitlements: Option<crate::entitlements::PortEntitlements>,
    ) -> Self {
        Self {
            device: Arc::new(device),
            addressing_tx,
            stats,
            entitlements,
        }
    }
}

impl<S: warren_net::PacketSink + 'static, D: warren_net::EpochPacketDevice> EpochDatapath<S>
    for PacketDatapath<D>
{
    type Forwarder = PacketForwarder;

    fn start(
        &mut self,
        sink: Arc<S>,
        addressing: &warren_net::EpochAddressing,
    ) -> EpochRun<PacketForwarder> {
        let (device_sink, udp) = self.device.begin_epoch(*addressing);
        let gateway = addressing.gateway;
        let stats = Arc::clone(&self.stats);
        let probe_udp = udp.clone();
        let forwarder = PacketForwarder {
            udp: Arc::new(udp),
            gateway,
            entitlements: self.entitlements.clone(),
            session: sink
                .multihop_session()
                .as_ref()
                .map(Arc::downgrade)
                .unwrap_or_default(),
        };
        // Published after the device has begun the epoch, so a host reading the
        // addressing knows the device is already serving it.
        let _ = self.addressing_tx.send(Some(*addressing));
        EpochRun {
            forwarder,
            probe: Box::new(move |escalate, acks, rtt, rx| {
                crate::egress_probe::spawn_egress_probe(probe_udp, gateway, escalate, acks, rtt, rx)
            }),
            served: Box::pin(async move {
                // A pump error IS the epoch ending; the supervisor reads the
                // transport verdict itself for the epoch-end report.
                let _ =
                    warren_net::forward_bidirectional_with_stats(device_sink, sink, &stats).await;
            }),
        }
    }

    fn end_epoch(&mut self) {
        // The addresses belonged to the epoch that just ended; a host must see
        // "down", never a stale assignment.
        let _ = self.addressing_tx.send(None);
    }
}

/// A detached, cloneable capability to request NAT-PMP port forwards over a
/// raw-IP datapath (see [`SupervisedPacketHandle::forward_port`]).
///
/// The opener is type-erased so the handle above it stays one type whatever
/// device is under it.
#[derive(Clone)]
pub struct PacketForwarder {
    pub(crate) udp: Arc<dyn warren_net::DynUdpOpener>,
    pub(crate) gateway: std::net::Ipv4Addr,
    pub(crate) entitlements: Option<crate::entitlements::PortEntitlements>,
    /// The epoch's tunnel session, weakly (see [`ProxyForwarder`]).
    pub(crate) session: std::sync::Weak<warren_transport::MultihopSession>,
}

impl std::fmt::Debug for PacketForwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The gateway address is the exit-side half of this client's
        // assignment; the type alone is what a diagnosis needs.
        f.write_str("PacketForwarder")
    }
}

impl PacketForwarder {
    /// Maps `internal_port` at the exit, asking for `suggested_external_port`
    /// (`0` lets the exit choose). Delivery of what arrives on the mapped port
    /// is the device's own business: a raw datapath has no local relay target.
    ///
    /// The mapping presents a port entitlement from its own slot of the
    /// wallet's batch, held for the life of the returned port and freed with
    /// it (warren-core doc 105).
    ///
    /// # Errors
    ///
    /// [`SdkError::PortForward`] if the epoch's UDP path is gone or the exit
    /// refuses the mapping; [`SdkError::PortForwardRefused`] when the exit
    /// refuses it for want of an entitlement it would spend; [`SdkError::Api`]
    /// with [`ClientError::Banned`](warren_api::ClientError::Banned) when that
    /// refusal is explained by the issuer banning the wallet.
    pub async fn forward_port_with_suggested(
        &self,
        proto: MapProto,
        internal_port: u16,
        suggested_external_port: u16,
    ) -> Result<warren_net::RawForwardedPort, SdkError> {
        self.forward_port_for_rule(
            proto,
            internal_port,
            suggested_external_port,
            &crate::entitlements::RuleSlot::default(),
        )
        .await
    }

    /// [`Self::forward_port_with_suggested`] for a rule that keeps `rule`'s
    /// slot across the mappings it re-establishes.
    pub(crate) async fn forward_port_for_rule(
        &self,
        proto: MapProto,
        internal_port: u16,
        suggested_external_port: u16,
        rule: &crate::entitlements::RuleSlot,
    ) -> Result<warren_net::RawForwardedPort, SdkError> {
        let flow = self
            .udp
            .open_udp_boxed()
            .await
            .map_err(|e| SdkError::PortForward(warren_net::PortForwardError::Transport(e)))?;
        let (credential, lease) = rule.provider(self.entitlements.as_ref()).await.unzip();
        warren_net::forward_port_raw(
            flow,
            self.gateway,
            proto,
            internal_port,
            suggested_external_port,
            credential,
        )
        .await
        .map_err(|e| {
            crate::entitlements::forward_error(e, self.entitlements.as_ref(), lease.as_deref())
        })
    }

    /// [`Self::forward_port_with_suggested`] letting the exit choose the port.
    ///
    /// # Errors
    ///
    /// Same as [`Self::forward_port_with_suggested`].
    pub async fn forward_port(
        &self,
        proto: MapProto,
        internal_port: u16,
    ) -> Result<warren_net::RawForwardedPort, SdkError> {
        self.forward_port_with_suggested(proto, internal_port, 0)
            .await
    }
}

impl ExternalPort for warren_net::RawForwardedPort {
    fn external_port(&self) -> u16 {
        warren_net::RawForwardedPort::external_port(self)
    }

    fn shutdown(self) -> impl std::future::Future<Output = ()> + Send {
        warren_net::RawForwardedPort::shutdown(self)
    }
}

/// Supervises a proxy datapath across tunnel rebuilds, keeping the local
/// listeners (and thus the app-facing proxy addresses) stable.
///
/// One line over [`supervise_datapath`]: the lifecycle is shared with every
/// other datapath, the listeners are what makes this one the proxy.
pub(crate) async fn supervise_proxy<S, F, Fut, D>(
    listeners: crate::proxy::ProxyListeners,
    dns_server: Option<std::net::Ipv4Addr>,
    entitlements: Option<crate::entitlements::PortEntitlements>,
    outputs: SupervisorOutputs<ProxyForwarder>,
    guards: EpochGuards,
    connect: F,
    on_drain: D,
) where
    S: warren_net::PacketSink + 'static,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<EstablishedTunnel<S>, SdkError>>,
    D: Fn(),
{
    // Held for the life of this supervisor: a second datapath handed the same
    // listeners waits here rather than racing this one for their connections.
    let _serving = listeners.serve_lease().await;
    supervise_datapath(
        ProxyDatapath::new(listeners, dns_server, entitlements),
        outputs,
        guards,
        connect,
        on_drain,
    )
    .await;
}

/// Supervises a datapath across tunnel rebuilds: it establishes a tunnel, runs
/// `datapath` over it until it dies, then reconnects (immediately after a drop,
/// with capped exponential backoff between failed attempts), reporting each
/// [`ConnectionState`] transition and each maintenance-migration event.
/// `connect` is the (re)establish closure; it is generic so the loop is
/// testable with a fake sink and a fake datapath.
pub(crate) async fn supervise_datapath<S, P, F, Fut, D>(
    mut datapath: P,
    outputs: SupervisorOutputs<P::Forwarder>,
    guards: EpochGuards,
    mut connect: F,
    on_drain: D,
) where
    S: warren_net::PacketSink + 'static,
    P: EpochDatapath<S>,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<EstablishedTunnel<S>, SdkError>>,
    // Invoked when the exit of the last dial is to be left, BEFORE the redial:
    // once per drain advisory (ADR 36), on an egress-dead conviction, and on a
    // refusal that asks for another exit. The failover datapath wires this to
    // its rotation, which sets every circuit of that exit aside so the redial
    // goes elsewhere; the single-exit datapath passes a no-op (one pinned
    // exit, nowhere else to go).
    D: Fn(),
{
    let EpochGuards {
        mut pre_migrate,
        mut network_watch,
        migration,
        drain_fraction,
    } = guards;
    // The engine redial policy: the shared full-jitter schedule (so many
    // clients losing the same exit at once do not reconnect in a synchronized
    // wave) plus the healthy-vs-flapping session verdict, both single-homed in
    // `warren_transport::redial_policy`.
    let mut backoff = warren_transport::redial_policy::REDIAL_BACKOFF.forever();
    let mut first = true;
    // Bumped for every epoch, so a device that keeps state across reconnects can
    // tell this epoch's sink from the one it replaced. Starts at 1: generation
    // zero is "no epoch has run".
    let mut generation: u64 = 0;
    // Handle-level, so a request survives the epoch it was raised against and
    // the next one honours it.
    let host_reconnect = Arc::clone(&outputs.reconnect_request);
    // The advisory of an in-flight drain migration; consumed by the next
    // successful connect to emit the `Completed` migration event.
    let mut migrating: Option<warren_transport::DrainAdvisory> = None;
    // The session the last epoch ran on, closed when the next dial starts, and
    // when the supervisor stops in between (the guard closes it on drop).
    let mut left_session = LeftSession::default();
    loop {
        let state = if first {
            ConnectionState::Connecting
        } else {
            ConnectionState::Reconnecting
        };
        // A dead epoch already said Reconnecting: say it once.
        outputs.state_tx.send_if_modified(|current| {
            let changed = *current != state;
            *current = state;
            changed
        });
        first = false;
        // The ended epoch's flows ran through the drain spread or the
        // backoff, until its `served` went at the end of that epoch's arm;
        // what is left is its QUIC session, idle. It goes before the dial,
        // which may wait a long time (a strict pin waiting for the list), and
        // anything still holding the sink (a host's forwarder clone, a TCP
        // socket the netstack has not freed) would otherwise keep its
        // keep-alives reaching the exit that was left.
        left_session.close();
        match connect().await {
            Ok(est) => {
                let gateway = est.gateway;
                // ADR 36: grab the drain watch before the sink is moved into the
                // datapath. `None` for paths that emit no drain signal.
                let drain_rx = est.sink.drain_watch();
                let sink = Arc::new(est.sink);
                // Publish a NON-owning reader of this epoch's counters. The weak
                // reference is load-bearing: the datapath owns the sink for the
                // epoch, and a strong clone here would hold the QUIC connection
                // open past its teardown.
                let weak_sink = Arc::downgrade(&sink);
                // Taken before the sink moves into the datapath, and held
                // weakly: the session it points at dies with the epoch.
                let watchdog_session = sink
                    .multihop_session()
                    .as_ref()
                    .map(Arc::downgrade)
                    .unwrap_or_default();
                generation += 1;
                let addressing = warren_net::EpochAddressing {
                    epoch: warren_net::EpochId {
                        // The identifier of the exit actually reached, so a
                        // device can key cross-epoch state on it. A datapath
                        // with no sealed session (the in-process fakes) has
                        // none to report.
                        exit: sink
                            .multihop_session()
                            .map_or(warren_net::ExitId::UNKNOWN, |s| {
                                warren_net::ExitId::from_bytes(s.exit_id())
                            }),
                        generation,
                    },
                    ipv4: est.local_ip,
                    prefix: est.prefix,
                    gateway,
                    ipv6: est.ipv6,
                };
                let _ = outputs.metrics_tx.send(Some(Arc::new(move || {
                    weak_sink.upgrade().and_then(|s| s.metrics_snapshot())
                })));
                let run = datapath.start(sink, &addressing);
                // Arm the in-tunnel egress probe for this epoch: it rides the same
                // netstack UDP path and, on a debounced dead verdict (the exit ACKs
                // keep-alives but forwards nothing), fires `egress_dead` so the
                // serve races below end the epoch and the loop reselects a fresh
                // exit. Held as an `AbortOnDrop` for the epoch, so the probe is torn
                // down with the session and never outlives it.
                let egress_dead = Arc::new(tokio::sync::Notify::new());
                let _egress_probe = match &outputs.egress_probe {
                    EgressProbeArm::Spawn => Some((run.probe)(
                        Arc::clone(&egress_dead),
                        // The probe's verdict is only about the exit while the
                        // transport underneath is carrying traffic, so it reads
                        // this epoch's ACK counter before it convicts.
                        crate::egress_probe::AckReader::over(std::sync::Weak::clone(
                            &watchdog_session,
                        )),
                        // And its deadline is only meaningful against the delay
                        // the path is actually carrying, so it sizes the probe
                        // schedule from this epoch's smoothed round trip.
                        crate::egress_probe::RttReader::over(std::sync::Weak::clone(
                            &watchdog_session,
                        )),
                        // And a conviction is only about the exit while the exit
                        // has stopped delivering: this counter is the one thing
                        // only the exit can move.
                        crate::egress_probe::RxReader::over(std::sync::Weak::clone(
                            &watchdog_session,
                        )),
                    )),
                    #[cfg(test)]
                    EgressProbeArm::Off => None,
                    #[cfg(test)]
                    EgressProbeArm::Publish(tx) => {
                        let _ = tx.send(Arc::clone(&egress_dead));
                        None
                    }
                };
                // Publish this epoch's forwarder so self-healing port forwards
                // can re-map on the fresh datapath; cleared to `None` below when
                // the tunnel dies.
                let _ = outputs.forwarder_tx.send(Some(run.forwarder));
                let served = run.served;
                tokio::pin!(served);
                let _ = outputs.state_tx.send(ConnectionState::Connected);
                // A reconnect that follows a drain completes that migration:
                // tell the host (forwards re-map immediately on the fresh
                // forwarder published above).
                if let Some(advisory) = migrating.take() {
                    let _ = outputs
                        .migration_tx
                        .send(Some(crate::portfollow::MigrationEvent {
                            deadline_unix_secs: advisory.deadline_unix_secs,
                            reason_code: advisory.reason_code,
                            outcome: crate::portfollow::MigrationOutcome::Completed,
                        }));
                }
                let up_since = std::time::Instant::now();
                // Serve until the tunnel dies OR (ADR 36) the exit signals a
                // maintenance drain. A drain wins the race so we reconnect
                // proactively before the exit's hard close, and `on_drain`
                // (below) sets the draining exit aside in the failover rotation
                // so the reconnect goes PAST it directly (no waiting for its
                // hard-close `Err`). Single-exit `on_drain` is a no-op (one
                // pinned exit).
                // With a pre-migrate gate wired, the drain first consults it: a
                // refusal (all candidates conflicted with a pinned port) CANCELS
                // the migration and the current session keeps serving; the exit
                // is left to hard-close at its drain deadline, and the port
                // survives its swap server-side.
                // The migration watchdog races the whole epoch: a moved
                // preferred path first tries to MIGRATE the live QUIC session
                // (rebind onto a fresh socket, let the relay revalidate the
                // path in about one RTT), and only ends the epoch when that
                // does not take. The epoch end is the old, proven behavior, so
                // a migration that fails costs a redial and nothing more.
                // Same exit either way: the network moved, the exit is fine.
                let rebuild = Arc::new(tokio::sync::Notify::new());
                // Kept for the epoch-end report: the watchdog takes the other
                // clone, and reading the QUIC close verdict after the race is
                // what separates a path that timed out from one the peer closed.
                // Weak, like the watchdog's: a strong handle here would keep the
                // connection alive past the epoch that owns it.
                let closing_session = std::sync::Weak::clone(&watchdog_session);
                let mut migration_io = EpochMigrationIo {
                    watch: network_watch.as_mut(),
                    session: watchdog_session,
                    rebuild: Arc::clone(&rebuild),
                    policy: migration.clone(),
                };
                let path_moved = migration_epoch(&mut migration_io, &rebuild);
                tokio::pin!(path_moved);
                // Which arm ended the epoch. Assigned in every arm, so a future
                // arm that forgets to set it is a compile error, not a silent
                // misattribution.
                let cause;
                let drained = match drain_rx {
                    Some(mut rx) => {
                        // The serve future was pinned OUTSIDE this loop so a
                        // cancelled migration resumes it (active connections
                        // survive the refusal) instead of restarting the
                        // datapath.
                        let mut drain_armed = true;
                        loop {
                            tokio::select! {
                                () = &mut served => {
                                    cause = EpochEndCause::SessionClosed;
                                    break None;
                                }
                                () = &mut path_moved => {
                                    cause = EpochEndCause::PathMoved;
                                    break None;
                                }
                                () = egress_dead.notified() => {
                                    // The exit forwards nothing over a live QUIC
                                    // session: reselect a fresh exit, exactly as
                                    // for a dead session. Not a planned drain, so
                                    // no advisory is carried out of this epoch.
                                    on_drain();
                                    cause = EpochEndCause::EgressDead;
                                    break None;
                                }
                                () = host_reconnect.notified() => {
                                    // The host's own verdict. It says nothing
                                    // about the exit, so the failover rotation
                                    // is left as it is and the rebuild stays on
                                    // the same exit.
                                    cause = EpochEndCause::HostRequested;
                                    break None;
                                }
                                advisory = wait_for_drain(&mut rx), if drain_armed => {
                                    if pre_migrate_allows(
                                        pre_migrate.as_mut(), advisory, PRE_MIGRATE_TIMEOUT,
                                    )
                                    .await
                                    {
                                        cause = EpochEndCause::Drained;
                                        break Some(advisory);
                                    }
                                    let _ = outputs.migration_tx.send(Some(
                                        crate::portfollow::MigrationEvent {
                                            deadline_unix_secs: advisory.deadline_unix_secs,
                                            reason_code: advisory.reason_code,
                                            outcome: crate::portfollow::MigrationOutcome::CancelledPortConflict,
                                        },
                                    ));
                                    // One verdict per epoch: disarm the drain
                                    // arm so the still-Some advisory does not
                                    // re-fire in a tight loop.
                                    drain_armed = false;
                                }
                            }
                        }
                    }
                    None => {
                        tokio::select! {
                            () = &mut served => { cause = EpochEndCause::SessionClosed; }
                            () = &mut path_moved => { cause = EpochEndCause::PathMoved; }
                            () = egress_dead.notified() => {
                                // The exit forwards nothing over a live QUIC
                                // session: reselect a fresh exit, exactly as for a
                                // dead session.
                                on_drain();
                                cause = EpochEndCause::EgressDead;
                            }
                            () = host_reconnect.notified() => {
                                // The host's own verdict: rebuild on this exit,
                                // and leave the failover rotation alone.
                                cause = EpochEndCause::HostRequested;
                            }
                        }
                        None
                    }
                };
                // Read the transport verdict BEFORE dropping the epoch's
                // handles: `None` here means the QUIC connection was still open
                // when something above it ended the epoch, which is exactly the
                // shape a probe conviction leaves behind.
                let closing = closing_session.upgrade();
                let close = closing
                    .as_ref()
                    .and_then(|s| s.connection().close_reason())
                    .as_ref()
                    .map(warren_transport::close_label);
                // Feed the carrier-first dial verdict: a UDP epoch that a
                // watchdog killed within a minute of coming up is one
                // post-handshake kill, and enough of them in a row make the
                // next dial try the TLS-over-TCP carrier before racing it.
                warren_transport::udp_hostility::record_session_end(
                    closing.as_ref().is_some_and(|s| s.is_over_carrier()),
                    up_since.elapsed(),
                    post_handshake_kill(cause, close),
                );
                drop(closing);
                left_session.hold(closing_session);
                if drained.is_none() {
                    // The epoch is over before anything about it is published,
                    // so no reader sees a session through the backoff. A drain
                    // says Draining instead, below.
                    let _ = outputs.state_tx.send(ConnectionState::Reconnecting);
                }
                let _ = outputs.epoch_end_tx.send(Some(EpochEnd {
                    cause,
                    close,
                    up_s: up_since.elapsed().as_secs(),
                }));
                let _ = outputs.forwarder_tx.send(None);
                let _ = outputs.metrics_tx.send(None);
                datapath.end_epoch();
                if let Some(advisory) = drained {
                    // Set the draining exit aside in the failover rotation so
                    // the reconnect lands on a different one (no-op for
                    // single-exit).
                    on_drain();
                    // Surface the maintenance migration to the host right away
                    // with a DISTINCT `Draining` state (ADR 36) so the app can
                    // show "switching server for maintenance" instead of a
                    // generic reconnect; the loop then sends `Reconnecting` as
                    // the actual redial proceeds. The structured event exposes
                    // the advisory's fields alongside.
                    migrating = Some(advisory);
                    let _ = outputs
                        .migration_tx
                        .send(Some(crate::portfollow::MigrationEvent {
                            deadline_unix_secs: advisory.deadline_unix_secs,
                            reason_code: advisory.reason_code,
                            outcome: crate::portfollow::MigrationOutcome::Migrating,
                        }));
                    let _ = outputs.state_tx.send(ConnectionState::Draining);
                    // Proactive drain reconnect: the engine drain policy
                    // (deadline-aware jitter) spreads the herd exactly like the
                    // app reactor, never a local backoff schedule.
                    tokio::time::sleep(drain_spread(&advisory, drain_fraction)).await;
                } else {
                    // The engine redial verdict: a healthy run resets the
                    // schedule and reconnects at once; a flap (died almost
                    // immediately) backs off first.
                    let delay = warren_transport::redial_policy::delay_after_session(
                        up_since.elapsed(),
                        &mut backoff,
                    );
                    if sleep_unless_woken(delay, &outputs.wake).await {
                        backoff.reset();
                    }
                }
            }
            Err(e) => {
                // The engine classified this failure; the supervisor consumes the
                // verdict, it never re-decides it. No identity material is logged.
                match e.retryability() {
                    Retryability::Fatal(cause) => {
                        // A business rejection (unauthorized account, device cap,
                        // opaque policy refusal) recurs on every redial and no
                        // other exit resolves it: STOP and surface the cause as a
                        // distinct terminal state instead of looping "Reconnecting"
                        // forever.
                        let _ = outputs.fatal_tx.send(Some(cause));
                        let _ = outputs.state_tx.send(ConnectionState::Failed);
                        return;
                    }
                    Retryability::RetryReselect => {
                        // A drain / pool-exhaustion refusal is not the account's
                        // fault, but redialing THIS exit re-hits it: set it aside
                        // in the failover rotation (no-op for a single pinned
                        // exit) so the next attempt reselects a different exit,
                        // then back off.
                        on_drain();
                        if sleep_unless_woken(backoff.next_delay(), &outputs.wake).await {
                            backoff.reset();
                        }
                    }
                    // RetrySameTarget, and any future verdict: a transient failure,
                    // redial after a backoff. A pinned datapath dials the same
                    // target; a failover has set this candidate aside and dials
                    // the next one.
                    _ => {
                        if sleep_unless_woken(backoff.next_delay(), &outputs.wake).await {
                            backoff.reset();
                        }
                    }
                }
            }
        }
    }
}

/// The QUIC session an ended epoch ran on, until it is closed: by
/// [`Self::close`], or on drop, so a supervisor that stops (aborted with its
/// handle, or given up on a fatal refusal) leaves nothing open behind it.
#[derive(Default)]
struct LeftSession(Option<std::sync::Weak<warren_transport::MultihopSession>>);

impl LeftSession {
    fn hold(&mut self, session: std::sync::Weak<warren_transport::MultihopSession>) {
        self.close();
        self.0 = Some(session);
    }

    fn close(&mut self) {
        if let Some(session) = self.0.take().and_then(|s| s.upgrade()) {
            session.force_close_for_reconnect();
        }
    }
}

impl Drop for LeftSession {
    fn drop(&mut self) {
        self.close();
    }
}

/// Sleeps `delay`, unless `wake` is raised first; returns whether it was.
async fn sleep_unless_woken(delay: std::time::Duration, wake: &tokio::sync::Notify) -> bool {
    tokio::select! {
        () = tokio::time::sleep(delay) => false,
        () = wake.notified() => true,
    }
}

/// Anti-stampede spread before the proactive drain reconnect: the engine
/// drain policy (deadline-aware jitter bounded by the hard-close), so SDK
/// clients spread exactly like the app's drain reactor.
fn drain_spread(
    advisory: &warren_transport::DrainAdvisory,
    fraction: DrainFraction,
) -> std::time::Duration {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    warren_transport::drain_policy::jitter_delay(
        advisory.deadline_unix_secs,
        now_unix,
        (fraction.0)(),
    )
}

/// Resolves with the advisory when the exit publishes a maintenance drain on
/// `rx` (ADR 36). Parks forever if the watch sender is dropped (the session
/// ended), so on a natural tunnel death `serve_epoch` wins the race instead.
async fn wait_for_drain(
    rx: &mut tokio::sync::watch::Receiver<Option<warren_transport::DrainAdvisory>>,
) -> warren_transport::DrainAdvisory {
    loop {
        if let Some(advisory) = *rx.borrow_and_update() {
            return advisory;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// How the carrier socket of one dial leaves the host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DialCarrier {
    /// The mark or binding the socket takes before its first send, if any.
    pub(crate) bypass: Option<warren_transport::SocketBypass>,
    /// Whether the socket travels inside the system Warren tunnel, so the
    /// dial starts at the size that tunnel carries.
    pub(crate) in_system_tunnel: bool,
}

impl DialCarrier {
    /// Puts this carrier on a dial, with the source pin its caller asked for
    /// (`auto_local_ip`). A socket bound into the system tunnel takes no pin:
    /// the routing table's source toward the node that tunnel's daemon keeps
    /// for itself is the physical card's, which no reply reaches from inside
    /// the tunnel, and the interface the socket is bound to gives it its own.
    pub(crate) fn applied_to(
        self,
        mut tunnel: MultihopClientTunnel,
        auto_local_ip: bool,
    ) -> MultihopClientTunnel {
        if let Some(bypass) = self.bypass {
            tunnel = tunnel.with_socket_bypass(bypass);
        }
        tunnel = tunnel.with_carrier_in_tunnel(self.in_system_tunnel);
        let bound_into_the_tunnel = self.in_system_tunnel && self.bypass.is_some();
        if auto_local_ip && !bound_into_the_tunnel {
            tunnel = tunnel.with_auto_local_ip();
        }
        tunnel
    }
}

/// Where a userland datapath carries its QUIC socket while a system Warren
/// tunnel (the desktop app, connected) carries the host.
#[derive(Clone, Copy)]
pub(crate) struct DialNesting {
    /// The system Warren tunnel the host routes through right now, or `None`
    /// when it routes through none.
    system_tunnel: fn() -> Option<crate::host_route::SystemTunnel>,
}

impl DialNesting {
    pub(crate) const fn new(
        system_tunnel: fn() -> Option<crate::host_route::SystemTunnel>,
    ) -> Self {
        Self { system_tunnel }
    }

    /// The host's own routes, read at each dial.
    pub(crate) const fn system() -> Self {
        Self::new(crate::host_route::system_tunnel)
    }

    /// The carrier of a dial to `destination` by a datapath whose own escape
    /// is `escape`.
    ///
    /// A datapath with an escape keeps it: that socket is pinned to a
    /// physical link, out of every tunnel. One without follows the host, and
    /// goes inside the system Warren tunnel while the host routes through
    /// one, so the dial reaches the node that tunnel's own daemon keeps for
    /// itself as it reaches any other: bound to the tunnel where the routing
    /// table would send it elsewhere, and started at the size the tunnel
    /// carries. A node on this host or its own network is never reached
    /// through a remote exit.
    pub(crate) fn carrier_for(
        self,
        escape: Option<warren_transport::SocketBypass>,
        destination: std::net::IpAddr,
    ) -> DialCarrier {
        if escape.is_some() {
            return DialCarrier {
                bypass: escape,
                in_system_tunnel: false,
            };
        }
        if is_local(destination) {
            return DialCarrier::default();
        }
        match (self.system_tunnel)() {
            Some(tunnel) => DialCarrier {
                bypass: tunnel.binding,
                in_system_tunnel: true,
            },
            None => DialCarrier::default(),
        }
    }

    /// The migration policy of the same datapath: a network-change rebind
    /// goes where the dial went. With an escape, on the link the escape pins.
    /// Without, inside the system tunnel while the host routes through one,
    /// read at rebind time. The rebind does not know its destination, so a
    /// datapath on a local relay is nested too; that rebind fails and the
    /// watchdog redials, which the dial's own check gets right.
    pub(crate) fn migration_policy(
        self,
        escape: Option<warren_transport::SocketBypass>,
    ) -> MigrationPolicy {
        MigrationPolicy {
            bypass: escape,
            carrier_host_route: None,
            nest: escape.is_none().then_some(self.system_tunnel),
        }
    }
}

/// Loopback, private, link-local, shared (`100.64.0.0/10`, which carrier NAT
/// and overlay networks use) and unique-local addresses: the ones an exit
/// forwards nowhere, reached by the host's own routes or not at all.
fn is_local(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || (a == 100 && b & 0xc0 == 64)
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || v6.to_ipv4_mapped().is_some_and(|v4| is_local(v4.into()))
        }
    }
}

/// Opens a sealed multihop tunnel to `exit` and packages it with the netstack
/// addressing derived from its fresh `IpAssign`. The (re)connect step shared by
/// the supervised single-exit and failover datapaths. The setup is sealed to
/// the keys the exit certifies at this dial (`DialAuth::sealed`), so a
/// redial follows the exit's seal rotation.
pub(crate) async fn establish_multihop(
    auth: crate::session_tokens::DialAuth,
    exit: &VerifiedExit,
    auto_local_ip: bool,
    wants_ipv6: bool,
    transport_config: Option<std::sync::Arc<warren_transport::TransportConfig>>,
    rtt_cache: std::sync::Arc<std::sync::Mutex<warren_discovery::RttCache>>,
) -> Result<EstablishedTunnel<MultihopPacketSink>, SdkError> {
    let exit = &auth.sealed(exit);
    let tunnel = userland_multihop_dial(
        DialNesting::system(),
        auth.tunnel_to(exit.exit_id).await,
        exit,
        auto_local_ip,
        wants_ipv6,
        transport_config,
    );
    connect_and_place(auth, tunnel, exit, rtt_cache).await
}

/// The dial to `exit` of a userland datapath with no carrier escape of its
/// own. It installs no OS tunnel, so its carrier socket has nothing to escape
/// from; it may have to go INTO the system's one (`nesting`).
pub(crate) fn userland_multihop_dial(
    nesting: DialNesting,
    tunnel: MultihopClientTunnel,
    exit: &VerifiedExit,
    auto_local_ip: bool,
    wants_ipv6: bool,
    transport_config: Option<std::sync::Arc<warren_transport::TransportConfig>>,
) -> MultihopClientTunnel {
    multihop_dial(
        tunnel,
        exit,
        auto_local_ip,
        wants_ipv6,
        transport_config,
        nesting.carrier_for(None, exit.endpoint.ip()),
    )
}

/// Connects a built dial and records where the session was placed.
async fn connect_and_place(
    auth: crate::session_tokens::DialAuth,
    tunnel: MultihopClientTunnel,
    exit: &VerifiedExit,
    rtt_cache: std::sync::Arc<std::sync::Mutex<warren_discovery::RttCache>>,
) -> Result<EstablishedTunnel<MultihopPacketSink>, SdkError> {
    let established = connect_established(tunnel, exit, rtt_cache)
        .await
        .map_err(|e| auth.explain(e))?;
    auth.placement.placed(exit.exit_id, established.local_ip);
    Ok(established)
}

/// [`establish_multihop`] with an explicit carrier-socket bypass, for a
/// datapath whose own clients can capture the host's default route (a local
/// gateway whose peers route everything into it): the QUIC socket is marked or
/// bound to the physical link BEFORE its first send, so the tunnel cannot
/// swallow its own carrier.
///
/// With no bypass the carrier follows the host, into the system Warren tunnel
/// while the host routes through one ([`DialNesting::carrier_for`]).
pub(crate) async fn establish_multihop_with_bypass(
    auth: crate::session_tokens::DialAuth,
    exit: &VerifiedExit,
    auto_local_ip: bool,
    wants_ipv6: bool,
    transport_config: Option<std::sync::Arc<warren_transport::TransportConfig>>,
    rtt_cache: std::sync::Arc<std::sync::Mutex<warren_discovery::RttCache>>,
    socket_bypass: Option<warren_transport::SocketBypass>,
) -> Result<EstablishedTunnel<MultihopPacketSink>, SdkError> {
    let exit = &auth.sealed(exit);
    let tunnel = multihop_dial(
        auth.tunnel_to(exit.exit_id).await,
        exit,
        auto_local_ip,
        wants_ipv6,
        transport_config,
        DialNesting::system().carrier_for(socket_bypass, exit.endpoint.ip()),
    );
    connect_and_place(auth, tunnel, exit, rtt_cache).await
}

/// Builds the multihop dial for `exit` with the supervised path's options.
///
/// Split out of the connect because an option that only takes effect when the
/// socket is bound (the carrier bypass) is otherwise unobservable until a real
/// dial; built separately, it can be read back off the dial.
pub(crate) fn multihop_dial(
    mut tunnel: MultihopClientTunnel,
    exit: &VerifiedExit,
    auto_local_ip: bool,
    wants_ipv6: bool,
    transport_config: Option<std::sync::Arc<warren_transport::TransportConfig>>,
    carrier: DialCarrier,
) -> MultihopClientTunnel {
    tunnel = carrier.applied_to(tunnel, auto_local_ip);
    if wants_ipv6 {
        tunnel = tunnel.with_ipv6(true);
    }
    if let Some(cfg) = transport_config {
        tunnel = tunnel.with_transport_config(cfg);
    }
    // Thread the cover domain from the verified relay descriptor so the
    // tunnel dials in X.509 WebPKI mode when the relay roster advertises one,
    // and keeps the historical RPK path otherwise.
    if exit.cover_domain.is_some() {
        tunnel = tunnel.with_cover_domain(exit.cover_domain.clone());
    }
    // Arm the TLS-over-TCP anti-censorship carrier (roster v10) when the dialed
    // entry advertises it: a UDP-blocked handshake then retries over the entry's
    // :443/tcp. Dormant unless UDP fails, so no cost on an open path.
    if exit.tcp_fallback {
        tunnel = tunnel.with_tcp_fallback(true);
    }
    // The dialed hop's other address family, when the directory published one:
    // on a network with no IPv4 route it is the only address that can work, and
    // on every other network it is ignored.
    tunnel = tunnel.with_alt_endpoint(exit.endpoint_v6);
    // The ML-KEM key the verified directory bound to this exit, if any: the
    // dial seals X-Wing to it, and without it the client's seal floor
    // decides between a refusal and the classical seal.
    tunnel = tunnel.with_exit_mlkem768(exit.exit_mlkem768_pubkey.clone());
    tunnel
}

/// Dials the built tunnel and packages the session with its addressing.
async fn connect_established(
    tunnel: MultihopClientTunnel,
    exit: &VerifiedExit,
    rtt_cache: std::sync::Arc<std::sync::Mutex<warren_discovery::RttCache>>,
) -> Result<EstablishedTunnel<MultihopPacketSink>, SdkError> {
    let session = tunnel
        .connect(
            exit.exit_ed25519_pubkey,
            exit.exit_x25519_multihop_pubkey,
            exit.exit_id,
            exit.endpoint,
        )
        .await?;
    // Feed the client RTT store on BOTH lifecycle points of every
    // supervised (re)connect: the first hop's post-handshake sample now,
    // and its parting sample when the sink drops on teardown/reconnect.
    crate::client::record_rtt_in(&rtt_cache, exit.exit_ed25519_pubkey, session.path_rtt());
    let sink = MultihopPacketSink::new(session).with_close_rtt_observer(
        crate::client::close_rtt_recorder_for(&rtt_cache, exit.exit_ed25519_pubkey),
    );
    let (local_ip, prefix, gateway, ipv6) = addressing_from_session(sink.session());
    Ok(EstablishedTunnel {
        sink,
        local_ip,
        prefix,
        gateway,
        ipv6,
    })
}

// The refusal branch under test only compiles where the platform carries no
// destination-keyed escape; the macOS TUN build takes the install branch
// against the real `route` binary, which a unit test cannot drive.
#[cfg(all(test, not(all(target_os = "macos", feature = "experimental-tun"))))]
mod migration_io_tests {
    use super::*;
    use warren_transport::migration_watchdog::MigrationIo;

    #[derive(Clone, Default)]
    struct LogCapture(Arc<std::sync::Mutex<String>>);

    impl LogCapture {
        fn contents(&self) -> String {
            self.0.lock().expect("capture lock").clone()
        }
    }

    impl tracing::Subscriber for LogCapture {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            struct Line<'a>(&'a mut String);
            impl tracing::field::Visit for Line<'_> {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    use std::fmt::Write;
                    let _ = write!(self.0, "{}={:?} ", field.name(), value);
                }
            }
            let mut line = String::new();
            event.record(&mut Line(&mut line));
            let mut buf = self.0.lock().expect("capture lock");
            buf.push_str(&line);
            buf.push('\n');
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[tokio::test]
    async fn refused_escape_emits_one_address_free_trace() {
        let exit_ip: std::net::IpAddr = "192.0.2.77".parse().expect("test-net IP");
        let gateway = "198.51.100.1".to_string();
        let mut io = EpochMigrationIo {
            watch: None,
            session: std::sync::Weak::new(),
            rebuild: Arc::new(tokio::sync::Notify::new()),
            policy: MigrationPolicy {
                bypass: None,
                carrier_host_route: Some((exit_ip, gateway.clone())),
                nest: None,
            },
        };
        let capture = LogCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let allowed = io.ensure_route_escape().await;
        let logs = capture.contents();
        assert!(
            !allowed,
            "no escape mechanism here: the rebind must be refused"
        );
        assert!(
            !logs.is_empty(),
            "the refusal must be observable: one trace line expected"
        );
        assert!(
            !logs.contains("192.0.2.77") && !logs.contains(&gateway),
            "a migration trace must never carry the exit IP or the gateway: {logs}"
        );
    }
}

#[cfg(test)]
mod nest_policy_tests {
    use super::*;
    use crate::host_route::SystemTunnel;

    fn system_tunnel() -> Option<SystemTunnel> {
        Some(SystemTunnel {
            binding: Some(warren_transport::SocketBypass::BoundIf(14)),
        })
    }

    fn no_system_tunnel() -> Option<SystemTunnel> {
        None
    }

    /// The proxy's own tunnel dies the moment the Warren app connects if its
    /// fresh migration socket follows the route the app pins to the relay for
    /// itself: the app's kill switch lets only the app through there. Bound to
    /// the app's tunnel instead, the session moves inside it and keeps every
    /// connection it carries.
    #[test]
    fn a_rebind_nests_in_the_system_tunnel_while_the_host_routes_through_it() {
        let policy = MigrationPolicy {
            nest: Some(system_tunnel),
            ..MigrationPolicy::default()
        };
        assert!(matches!(
            policy.rebind_policy(),
            warren_transport::RebindPolicy::Bypass(warren_transport::SocketBypass::BoundIf(14))
        ));
    }

    #[test]
    fn a_rebind_is_plain_when_the_host_routes_through_no_system_tunnel() {
        let policy = MigrationPolicy {
            nest: Some(no_system_tunnel),
            ..MigrationPolicy::default()
        };
        assert!(matches!(
            policy.rebind_policy(),
            warren_transport::RebindPolicy::Plain
        ));
    }
}

#[cfg(test)]
mod dial_nesting_tests {
    use super::*;
    use crate::host_route::SystemTunnel;
    use warren_transport::{RebindPolicy, SocketBypass};

    type Host = fn() -> Option<SystemTunnel>;

    /// macOS and Windows: a socket is in the tunnel once bound to it.
    fn bound_system_tunnel() -> Option<SystemTunnel> {
        Some(SystemTunnel {
            binding: Some(SocketBypass::BoundIf(14)),
        })
    }

    /// Linux: the routing table sends the socket into the tunnel.
    fn routed_system_tunnel() -> Option<SystemTunnel> {
        Some(SystemTunnel { binding: None })
    }

    fn no_system_tunnel() -> Option<SystemTunnel> {
        None
    }

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    /// The Warren app keeps its node's address for its own daemon: it routes
    /// that address outside its tunnel and passes it for root alone. A first
    /// dial that follows the routing table to that node is dropped there and
    /// the proxy never comes up; bound into the app's tunnel it reaches the
    /// node like any other. Inside that tunnel the dial starts at the size
    /// the tunnel carries.
    #[test]
    fn a_dial_nests_in_the_system_tunnel_while_the_host_routes_through_it() {
        let nesting = DialNesting::new(bound_system_tunnel);
        for node in ["198.51.100.7", "2001:db8::7"] {
            assert_eq!(
                nesting.carrier_for(None, ip(node)),
                DialCarrier {
                    bypass: Some(SocketBypass::BoundIf(14)),
                    in_system_tunnel: true,
                },
                "a dial to {node} must go inside the system tunnel"
            );
        }
    }

    /// Where the routing table already sends the socket into the system
    /// tunnel, the dial takes no binding and is still inside it: the size it
    /// starts at is the tunnel's on every system.
    #[test]
    fn a_dial_the_routing_table_nests_knows_it_is_inside_the_system_tunnel() {
        assert_eq!(
            DialNesting::new(routed_system_tunnel).carrier_for(None, ip("198.51.100.7")),
            DialCarrier {
                bypass: None,
                in_system_tunnel: true,
            }
        );
    }

    #[test]
    fn a_dial_follows_the_routing_table_when_no_system_tunnel_carries_the_host() {
        assert_eq!(
            DialNesting::new(no_system_tunnel).carrier_for(None, ip("198.51.100.7")),
            DialCarrier::default()
        );
    }

    /// The two neighbours of the shared range are public addresses.
    #[test]
    fn a_dial_to_a_public_address_beside_a_local_range_is_nested() {
        for public in ["100.63.255.255", "100.128.0.1", "11.0.0.1", "172.32.0.1"] {
            assert!(
                DialNesting::new(routed_system_tunnel)
                    .carrier_for(None, ip(public))
                    .in_system_tunnel,
                "{public} is reached through the system tunnel"
            );
        }
    }

    /// The escape of a datapath is never replaced at a rebind, whatever else
    /// its policy holds.
    #[test]
    fn a_rebind_keeps_the_escape_of_the_datapath_above_any_nesting() {
        let escape = SocketBypass::Fwmark(0x7761_7272);
        let policy = MigrationPolicy {
            bypass: Some(escape),
            carrier_host_route: None,
            nest: Some(bound_system_tunnel),
        };
        assert!(matches!(
            policy.rebind_policy(),
            RebindPolicy::Bypass(bypass) if bypass == escape
        ));
    }

    /// A node on this host or its own network is not reached through a remote
    /// exit: a test exit on loopback, a lab relay on the LAN.
    #[test]
    fn a_dial_to_a_local_address_is_never_nested() {
        let hosts: [Host; 2] = [bound_system_tunnel, routed_system_tunnel];
        for host in hosts {
            for local in [
                "127.0.0.1",
                "::1",
                "10.1.2.3",
                "172.16.0.9",
                "192.168.1.20",
                "169.254.1.1",
                "100.64.0.1",
                "100.127.255.254",
                "::ffff:192.168.1.20",
                "fe80::1",
                "fd00::5",
            ] {
                assert_eq!(
                    DialNesting::new(host).carrier_for(None, ip(local)),
                    DialCarrier::default(),
                    "{local} must not be dialed through the system tunnel"
                );
            }
        }
    }

    /// A datapath with an escape of its own pinned its carrier to a physical
    /// link, out of the capture its own clients install. That socket is in no
    /// tunnel, at the dial and at every rebind, whatever carries the host.
    #[test]
    fn a_datapath_with_its_own_escape_keeps_it_at_the_dial_and_at_the_rebind() {
        let escape = SocketBypass::Fwmark(0x7761_7272);
        let hosts: [Host; 3] = [bound_system_tunnel, routed_system_tunnel, no_system_tunnel];
        for host in hosts {
            let nesting = DialNesting::new(host);
            assert_eq!(
                nesting.carrier_for(Some(escape), ip("198.51.100.7")),
                DialCarrier {
                    bypass: Some(escape),
                    in_system_tunnel: false,
                }
            );
            assert!(matches!(
                nesting.migration_policy(Some(escape)).rebind_policy(),
                RebindPolicy::Bypass(bypass) if bypass == escape
            ));
        }
    }

    /// A proxy whose exit becomes the app's own (the app switched to it)
    /// rebinds on that network change: following the routing table, the fresh
    /// socket meets the app's root-only pass and the session stays dead until
    /// the watchdog redials. Every userland datapath with no escape of its own
    /// rebinds where it dials.
    #[test]
    fn a_rebind_nests_where_the_dial_does() {
        assert!(matches!(
            DialNesting::new(bound_system_tunnel)
                .migration_policy(None)
                .rebind_policy(),
            RebindPolicy::Bypass(SocketBypass::BoundIf(14))
        ));
        let unbound: [Host; 2] = [routed_system_tunnel, no_system_tunnel];
        for host in unbound {
            assert!(matches!(
                DialNesting::new(host)
                    .migration_policy(None)
                    .rebind_policy(),
                RebindPolicy::Plain
            ));
        }
    }
}

#[cfg(test)]
mod sample_identity_tests {
    use super::sample_identity;

    #[test]
    fn distinct_ports_distinguish_a_reused_arc_address() {
        // ABA guard: a freed `Arc` address reused by the next session must not
        // alias the old sample identity, because the fresh wildcard bind moved
        // the ephemeral port.
        let addr = 0x7f00_beef_usize;
        assert_ne!(sample_identity(addr, 443), sample_identity(addr, 8443));
    }
}

#[cfg(test)]
mod escape_gateway_tests {
    use super::escape_gateway;

    #[test]
    fn a_re_resolved_gateway_wins() {
        assert_eq!(
            escape_gateway(Some("gw-fresh".into()), Some("gw-connect".into())),
            Some("gw-fresh".into()),
            "a genuine interface hand-off must pin the escape to the current gateway"
        );
    }

    #[test]
    fn a_failed_re_resolution_falls_back_to_the_connect_time_gateway() {
        assert_eq!(
            escape_gateway(None, Some("gw-connect".into())),
            Some("gw-connect".into()),
            "the connect-time value still recovers a flap on the same interface"
        );
    }

    #[test]
    fn no_gateway_at_all_refuses_the_escape() {
        assert_eq!(
            escape_gateway(None, None),
            None,
            "nothing installable must refuse the rebind, never guess"
        );
    }
}

#[cfg(test)]
mod drain_tests {
    use super::*;
    use std::time::Duration;
    use warren_transport::DrainAdvisory;

    fn advisory() -> DrainAdvisory {
        DrainAdvisory {
            deadline_unix_secs: 1_700_000_000,
            reason_code: 0,
        }
    }

    #[test]
    fn drain_spread_rides_the_engine_policy() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        // Deadline inside the engine safety margin: react immediately, never
        // a blind backoff (the pre-policy behavior slept regardless).
        let imminent = DrainAdvisory {
            deadline_unix_secs: now + 3,
            reason_code: 0,
        };
        assert_eq!(
            drain_spread(&imminent, DrainFraction::default()),
            Duration::ZERO
        );
        // Soft drain: the spread must stay under the engine jitter cap.
        let soft = DrainAdvisory {
            deadline_unix_secs: u64::MAX,
            reason_code: 0,
        };
        assert!(
            drain_spread(&soft, DrainFraction::default())
                <= warren_transport::drain_policy::MAX_JITTER
        );
    }

    #[tokio::test]
    async fn pre_migrate_without_a_gate_proceeds() {
        // No gate wired (the default): the migration proceeds unconditionally,
        // the pre-doc-59 behavior.
        assert!(pre_migrate_allows(None, advisory(), Duration::from_millis(50)).await);
    }

    #[tokio::test]
    async fn pre_migrate_honours_the_gate_verdict() {
        let mut allow: PreMigrateGate = Box::new(|_| Box::pin(async { true }));
        assert!(pre_migrate_allows(Some(&mut allow), advisory(), Duration::from_millis(50)).await);
        let mut deny: PreMigrateGate = Box::new(|_| Box::pin(async { false }));
        assert!(
            !pre_migrate_allows(Some(&mut deny), advisory(), Duration::from_millis(50)).await,
            "a refusing gate cancels the migration"
        );
    }

    #[tokio::test]
    async fn pre_migrate_timeout_cancels_the_migration() {
        // Fail-safe: a hung pre-flight must count as a conflict (stay, keep the
        // port), never as an approval.
        let mut hung: PreMigrateGate = Box::new(|_| Box::pin(std::future::pending()));
        assert!(
            !pre_migrate_allows(Some(&mut hung), advisory(), Duration::from_millis(50)).await,
            "a gate overrunning its budget cancels the migration"
        );
    }

    #[tokio::test]
    async fn wait_for_drain_resolves_on_advisory() {
        // A published advisory must win the race so the supervisor reconnects.
        let (tx, mut rx) = tokio::sync::watch::channel(None);
        tx.send(Some(DrainAdvisory {
            deadline_unix_secs: 1_700_000_000,
            reason_code: 0,
        }))
        .expect("receiver live");
        tokio::time::timeout(Duration::from_millis(200), wait_for_drain(&mut rx))
            .await
            .expect("wait_for_drain must resolve once a drain advisory is published");
    }

    #[tokio::test]
    async fn wait_for_drain_parks_when_no_advisory() {
        // No advisory, sender still alive: must NOT resolve (else serve_epoch
        // could never win the race on a healthy tunnel).
        let (_tx, mut rx) = tokio::sync::watch::channel::<Option<DrainAdvisory>>(None);
        assert!(
            tokio::time::timeout(Duration::from_millis(80), wait_for_drain(&mut rx))
                .await
                .is_err(),
            "wait_for_drain must park while the tunnel is healthy (no drain)"
        );
    }

    #[tokio::test]
    async fn wait_for_drain_parks_when_sender_dropped() {
        // Sender dropped (session ended): park forever so `serve_epoch` drives
        // the reconnect on a natural tunnel death, not a phantom drain.
        let (tx, mut rx) = tokio::sync::watch::channel::<Option<DrainAdvisory>>(None);
        drop(tx);
        assert!(
            tokio::time::timeout(Duration::from_millis(80), wait_for_drain(&mut rx))
                .await
                .is_err(),
            "a dropped drain sender must park, never resolve"
        );
    }
}

#[cfg(test)]
mod post_handshake_kill_tests {
    use super::{EpochEndCause, post_handshake_kill};

    #[test]
    fn a_session_that_timed_out_is_a_kill() {
        assert!(post_handshake_kill(
            EpochEndCause::SessionClosed,
            Some("timed_out")
        ));
    }

    #[test]
    fn an_egress_conviction_is_a_kill() {
        assert!(post_handshake_kill(EpochEndCause::EgressDead, None));
    }

    #[test]
    fn a_deliberate_peer_close_is_not_a_kill() {
        assert!(!post_handshake_kill(
            EpochEndCause::SessionClosed,
            Some("app_closed")
        ));
        assert!(!post_handshake_kill(
            EpochEndCause::SessionClosed,
            Some("locally_closed")
        ));
        assert!(!post_handshake_kill(EpochEndCause::SessionClosed, None));
    }

    #[test]
    fn a_drain_a_network_move_and_a_host_request_are_not_kills() {
        assert!(!post_handshake_kill(
            EpochEndCause::Drained,
            Some("timed_out")
        ));
        assert!(!post_handshake_kill(
            EpochEndCause::PathMoved,
            Some("timed_out")
        ));
        assert!(!post_handshake_kill(EpochEndCause::HostRequested, None));
    }
}

#[cfg(test)]
mod host_route_tests {
    use std::time::Duration;

    #[cfg(unix)]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[cfg(unix)]
    use tokio::net::{TcpListener, TcpStream};
    #[cfg(unix)]
    use warren_net::ProxyCredentials;

    use super::*;

    #[cfg(unix)]
    fn creds() -> ProxyCredentials {
        ProxyCredentials::new("warren", "test-secret").expect("valid credentials")
    }

    /// The loopback interface as a host route: a real interface the serve test
    /// can bind to.
    #[cfg(unix)]
    fn loopback_route() -> crate::host_route::HostRoute {
        let name = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        crate::host_route::HostRoute {
            source: std::net::Ipv4Addr::LOCALHOST,
            interface: std::num::NonZeroU32::new(
                nix::net::if_::if_nametoindex(name).expect("loopback"),
            )
            .expect("non-zero"),
            name: name.into(),
        }
    }

    #[cfg(unix)]
    async fn listeners() -> crate::proxy::ProxyListeners {
        crate::proxy::ProxyListeners::bind(&warren_net::ProxyConfig {
            socks5: "127.0.0.1:0".parse().expect("literal"),
            http: Some("127.0.0.1:0".parse().expect("literal")),
            dns_server: None,
            credentials: Some(creds()),
        })
        .await
        .expect("bind listeners")
    }

    #[cfg(unix)]
    async fn echo() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let (mut r, mut w) = sock.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });
        addr
    }

    /// Sends a CONNECT through the HTTP listener; `None` when nothing answers
    /// within `within`.
    #[cfg(unix)]
    async fn http_connect(
        proxy: std::net::SocketAddr,
        target: std::net::SocketAddr,
        within: Duration,
    ) -> Option<(String, TcpStream)> {
        let mut client = TcpStream::connect(proxy).await.expect("reach the listener");
        let request = format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: {}\r\n\r\n",
            &*creds().basic_authorization()
        );
        client.write_all(request.as_bytes()).await.expect("write");
        let mut head = Vec::new();
        let read = tokio::time::timeout(within, async {
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if client.read(&mut byte).await.ok()? == 0 {
                    return None;
                }
                head.push(byte[0]);
            }
            Some(())
        })
        .await;
        match read {
            Ok(Some(())) => Some((String::from_utf8(head).expect("ascii"), client)),
            _ => None,
        }
    }

    /// A verdict for the gate tests, which never bind anything to it.
    fn any_route() -> crate::host_route::HostRoute {
        crate::host_route::HostRoute {
            source: std::net::Ipv4Addr::new(10, 66, 0, 79),
            interface: std::num::NonZeroU32::new(14).expect("non-zero"),
            name: "utun14".into(),
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_proxy_standing_aside_serves_through_the_host_route_until_the_verdict_goes() {
        let target = echo().await;
        let listeners = listeners().await;
        let http = listeners.http_addr().expect("http listener");
        let (verdict_tx, verdict_rx) = tokio::sync::watch::channel(Some(loopback_route()));
        let mut own_accepting = listeners.own_accepting();
        let wake = Arc::new(tokio::sync::Notify::new());
        let served = tokio::spawn(serve_through_host_route(
            listeners,
            verdict_rx,
            "127.0.0.1:53".parse().expect("literal"),
            Arc::clone(&wake),
        ));

        tokio::time::timeout(
            Duration::from_secs(3),
            own_accepting.wait_for(|accepting| !accepting),
        )
        .await
        .expect("the own tunnel stops taking new connections")
        .expect("sender alive");
        let (head, mut stream) = http_connect(http, target, Duration::from_secs(3))
            .await
            .expect("the listener is served through the host route");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        stream.write_all(b"aside").await.expect("write");
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).await.expect("echo");
        assert_eq!(&got, b"aside");

        verdict_tx.send(None).expect("receiver alive");
        tokio::time::timeout(Duration::from_secs(1), wake.notified())
            .await
            .expect("the own tunnel is woken to redial at once");
        assert!(
            *own_accepting.borrow_and_update(),
            "the own tunnel takes new connections again"
        );
        assert!(
            http_connect(http, target, Duration::from_millis(500))
                .await
                .is_none(),
            "once the verdict is withdrawn nothing is served through the host route"
        );

        drop(verdict_tx);
        tokio::time::timeout(Duration::from_secs(2), served)
            .await
            .expect("returns once the verdict's sender is gone")
            .expect("join");
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_whose_path_went_away_unanswered_is_carried_by_the_next_path() {
        // The second a system tunnel goes away (or comes up while the proxy's
        // own tunnel is walled), a request already accepted has sent nothing
        // to its target. It must reach the member through the next path, not
        // as an error page.
        let target = echo().await;
        let listeners = listeners().await;
        let http = listeners.http_addr().expect("http listener");
        let gone = crate::host_route::HostRoute {
            source: std::net::Ipv4Addr::new(192, 0, 2, 1),
            ..loopback_route()
        };
        let (verdict_tx, verdict_rx) = tokio::sync::watch::channel(Some(gone));
        let _served = tokio::spawn(serve_through_host_route(
            listeners,
            verdict_rx,
            "127.0.0.1:53".parse().expect("literal"),
            Arc::new(tokio::sync::Notify::new()),
        ));

        let client = tokio::spawn(http_connect(http, target, Duration::from_secs(5)));
        tokio::time::sleep(Duration::from_millis(300)).await;
        verdict_tx
            .send(Some(loopback_route()))
            .expect("receiver alive");

        let (head, mut stream) = client
            .await
            .expect("join")
            .expect("the request is answered by the next path");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        stream.write_all(b"again").await.expect("write");
        let mut got = [0u8; 5];
        stream.read_exact(&mut got).await.expect("echo");
        assert_eq!(&got, b"again");
    }

    /// A connector over the local stack, for serving an epoch with no tunnel:
    /// TCP only, which is all the drain tests relay.
    #[cfg(unix)]
    #[derive(Clone, Copy)]
    struct LocalUdpless;

    #[cfg(unix)]
    struct NoFlow;

    #[cfg(unix)]
    impl warren_net::UdpFlow for NoFlow {
        async fn send_to(
            &self,
            _data: bytes::Bytes,
            _dst: std::net::SocketAddr,
        ) -> Result<(), warren_net::NetError> {
            Err(warren_net::NetError::EngineStopped)
        }

        async fn recv_from(&mut self) -> Option<(bytes::Bytes, std::net::SocketAddr)> {
            None
        }
    }

    #[cfg(unix)]
    impl warren_net::Connector for LocalUdpless {
        type Stream = TcpStream;

        async fn connect(
            &self,
            target: warren_net::socks5::Target,
        ) -> Result<TcpStream, warren_net::NetError> {
            warren_net::DirectConnector.connect(target).await
        }
    }

    #[cfg(unix)]
    impl warren_net::UdpConnector for LocalUdpless {
        type Flow = NoFlow;

        async fn open_udp(&self) -> Result<NoFlow, warren_net::NetError> {
            Err(warren_net::NetError::EngineStopped)
        }

        async fn resolve_host(
            &self,
            _host: &str,
        ) -> Result<std::net::IpAddr, warren_net::NetError> {
            Err(warren_net::NetError::EngineStopped)
        }

        fn supports_ipv6(&self) -> bool {
            false
        }
    }

    /// Starts an epoch of the proxy's own tunnel over `listeners`, returning
    /// the sender that kills its tunnel.
    #[cfg(unix)]
    fn own_epoch(
        listeners: &crate::proxy::ProxyListeners,
    ) -> (
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let (alive_tx, alive_rx) = tokio::sync::watch::channel(true);
        let listeners = listeners.clone();
        let served = tokio::spawn(async move {
            let socks = listeners.socks_listener();
            let http = listeners.http_listener();
            serve_epoch(
                &socks,
                http.as_deref(),
                listeners.credentials(),
                &listeners.handover(),
                LocalUdpless,
                alive_rx,
                listeners.own_accepting(),
            )
            .await;
        });
        (alive_tx, served)
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_epoch_told_to_stop_accepting_keeps_its_relays_and_ends_once_drained() {
        // The helper stands aside the moment the Warren app's tunnel carries
        // the host. Its own tunnel, carried inside the app's by then, still
        // holds whatever it was relaying: those go on until they end, and
        // only then does the epoch let the tunnel go.
        let target = echo().await;
        let listeners = listeners().await;
        let http = listeners.http_addr().expect("http listener");
        let (_alive_tx, served) = own_epoch(&listeners);
        let (head, mut stream) = http_connect(http, target, Duration::from_secs(3))
            .await
            .expect("served by the own tunnel");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");

        listeners.set_own_accepting(false);
        tokio::time::sleep(Duration::from_millis(100)).await;
        stream.write_all(b"after").await.expect("write");
        let mut got = [0u8; 5];
        stream
            .read_exact(&mut got)
            .await
            .expect("the relay goes on");
        assert_eq!(&got, b"after");
        assert!(
            !served.is_finished(),
            "an epoch with a live relay does not end"
        );
        assert!(
            http_connect(http, target, Duration::from_millis(500))
                .await
                .is_none(),
            "a new request is left to whoever serves the listeners now"
        );

        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), served)
            .await
            .expect("the epoch ends once its last relay is gone")
            .expect("join");
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_draining_epoch_serves_again_when_the_proxy_stops_standing_aside() {
        let target = echo().await;
        let listeners = listeners().await;
        let http = listeners.http_addr().expect("http listener");
        let (_alive_tx, served) = own_epoch(&listeners);
        let (_head, _held) = http_connect(http, target, Duration::from_secs(3))
            .await
            .expect("served");

        listeners.set_own_accepting(false);
        tokio::time::sleep(Duration::from_millis(100)).await;
        listeners.set_own_accepting(true);

        let (head, _stream) = http_connect(http, target, Duration::from_secs(3))
            .await
            .expect("the epoch accepts again");
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(!served.is_finished());
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_drain_that_outlasts_its_limit_lets_the_tunnel_go() {
        // One long-lived connection (a socket, a stream) must not keep the own
        // tunnel, its exit and its forwards alive for as long as the app stays
        // connected, under an exit the popup no longer names.
        let target = echo().await;
        let listeners = listeners().await;
        let http = listeners.http_addr().expect("http listener");
        let (_alive_tx, alive_rx) = tokio::sync::watch::channel(true);
        let served = {
            let listeners = listeners.clone();
            tokio::spawn(async move {
                let socks = listeners.socks_listener();
                let http = listeners.http_listener();
                serve_epoch_draining_within(
                    &socks,
                    http.as_deref(),
                    listeners.credentials(),
                    &listeners.handover(),
                    LocalUdpless,
                    alive_rx,
                    listeners.own_accepting(),
                    Duration::from_millis(300),
                )
                .await;
            })
        };
        let (_head, mut stream) = http_connect(http, target, Duration::from_secs(3))
            .await
            .expect("served");
        listeners.set_own_accepting(false);

        tokio::time::timeout(Duration::from_secs(3), served)
            .await
            .expect("the epoch ends at its drain limit")
            .expect("join");
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut rest))
            .await
            .expect("its last relay closes with it")
            .expect("read");
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_host_route_server_stopped_mid_stand_aside_gives_the_listeners_back() {
        let listeners = listeners().await;
        let (_verdict_tx, verdict_rx) = tokio::sync::watch::channel(Some(loopback_route()));
        let mut own_accepting = listeners.own_accepting();
        let served = tokio::spawn(serve_through_host_route(
            listeners.clone(),
            verdict_rx,
            "127.0.0.1:53".parse().expect("literal"),
            Arc::new(tokio::sync::Notify::new()),
        ));
        tokio::time::timeout(
            Duration::from_secs(3),
            own_accepting.wait_for(|accepting| !accepting),
        )
        .await
        .expect("standing aside")
        .expect("sender alive");

        served.abort();
        let _ = served.await;
        assert!(
            *own_accepting.borrow_and_update(),
            "a later proxy on the same listeners must be able to accept"
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_draining_epoch_whose_tunnel_dies_closes_its_relays_and_ends() {
        let target = echo().await;
        let listeners = listeners().await;
        let http = listeners.http_addr().expect("http listener");
        let (alive_tx, served) = own_epoch(&listeners);
        let (_head, mut stream) = http_connect(http, target, Duration::from_secs(3))
            .await
            .expect("served");
        listeners.set_own_accepting(false);

        let _ = alive_tx.send(false);
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut rest))
            .await
            .expect("the relay closes with its tunnel")
            .expect("read");
        tokio::time::timeout(Duration::from_secs(2), served)
            .await
            .expect("the epoch ends with its tunnel")
            .expect("join");
    }

    #[tokio::test]
    async fn a_reconnect_is_held_while_the_host_route_is_warren_and_released_after() {
        let (verdict_tx, verdict_rx) = tokio::sync::watch::channel(Some(any_route()));
        let (state_tx, state_rx) = tokio::sync::watch::channel(ConnectionState::Reconnecting);
        let gate = tokio::spawn(async move {
            stand_aside_while_host_route_is_warren(verdict_rx, &state_tx).await;
            state_tx
        });

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            !gate.is_finished(),
            "no dial while the host route is Warren"
        );
        assert_eq!(*state_rx.borrow(), ConnectionState::Connected);

        verdict_tx.send(None).expect("receiver alive");
        let _state_tx = tokio::time::timeout(Duration::from_secs(1), gate)
            .await
            .expect("released once withdrawn")
            .expect("join");
        assert_eq!(*state_rx.borrow(), ConnectionState::Reconnecting);
    }

    #[tokio::test]
    async fn a_reconnect_without_a_verdict_goes_ahead_untouched() {
        let (_verdict_tx, verdict_rx) = tokio::sync::watch::channel(None);
        let (state_tx, state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);

        tokio::time::timeout(
            Duration::from_millis(100),
            stand_aside_while_host_route_is_warren(verdict_rx, &state_tx),
        )
        .await
        .expect("returns at once");

        assert_eq!(*state_rx.borrow(), ConnectionState::Connecting);
    }
}

#[cfg(test)]
mod wake_tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_raised_wake_cuts_the_backoff_short() {
        let wake = Arc::new(tokio::sync::Notify::new());
        let raise = Arc::clone(&wake);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            raise.notify_one();
        });
        let started = tokio::time::Instant::now();

        let woken = sleep_unless_woken(Duration::from_secs(15), &wake).await;

        assert!(woken);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_wake_the_backoff_is_slept_in_full() {
        let wake = tokio::sync::Notify::new();
        let started = tokio::time::Instant::now();

        let woken = sleep_unless_woken(Duration::from_secs(15), &wake).await;

        assert!(!woken);
        assert!(started.elapsed() >= Duration::from_secs(15));
    }
}
