use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use warren_api::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use warren_discovery::VerifiedExit;
use warren_identity::WarrenIdentity;
use warren_transport::ConnectionState;

use crate::client::{Circuit, DaitaMode, DefaultClient, WarrenClient, daita_mode};
use crate::error::SdkError;
use crate::proxy::TunnelState;
use crate::supervisor::supervise_proxy;
use crate::supervisor::{EstablishedTunnel, SupervisedProxyHandle};

/// A packet sink whose read side closes on demand, modelling a tunnel that
/// dies when its `close` notifier fires (so the supervisor must reconnect).
struct ClosableSink {
    close: Arc<tokio::sync::Notify>,
}

impl warren_net::PacketSink for ClosableSink {
    async fn send_packet(&self, _packet: &[u8]) -> Result<(), warren_net::NetError> {
        Ok(())
    }

    async fn recv_packet(&self) -> Result<bytes::Bytes, warren_net::NetError> {
        self.close.notified().await;
        Err(warren_net::NetError::EngineStopped)
    }

    fn max_payload(&self) -> usize {
        1280
    }

    /// Reports counters so the supervisor's metrics republication is observable
    /// without a real multihop session. The default `None` would make a live
    /// epoch indistinguishable from a dead one.
    fn metrics_snapshot(&self) -> Option<warren_transport::MultihopMetricsSnapshot> {
        Some(warren_transport::MultihopMetrics::default().snapshot())
    }
}

/// A sink that models a tunnel whose exit signals a maintenance DRAIN (ADR 36):
/// `drain_watch` surfaces a (possibly pre-seeded) advisory so the supervisor's
/// make-before-break race can fire its drain arm; `close` still drives the
/// ordinary dead-path. Used to prove the failover datapath rotates its cursor
/// on a drain (not only on a connect failure).
struct DrainingSink {
    close: Arc<tokio::sync::Notify>,
    drain_rx: tokio::sync::watch::Receiver<Option<warren_transport::DrainAdvisory>>,
}

impl warren_net::PacketSink for DrainingSink {
    async fn send_packet(&self, _packet: &[u8]) -> Result<(), warren_net::NetError> {
        Ok(())
    }

    async fn recv_packet(&self) -> Result<bytes::Bytes, warren_net::NetError> {
        self.close.notified().await;
        Err(warren_net::NetError::EngineStopped)
    }

    fn max_payload(&self) -> usize {
        1280
    }

    fn drain_watch(
        &self,
    ) -> Option<tokio::sync::watch::Receiver<Option<warren_transport::DrainAdvisory>>> {
        Some(self.drain_rx.clone())
    }
}

/// A drain watch receiver: `draining` => pre-seeded with an advisory that fires
/// immediately; otherwise a receiver whose sender is dropped, so the watch holds
/// `None` forever and the drain arm never fires (the session just serves).
/// The seeded deadline is already past so the engine drain policy yields a
/// zero anti-stampede spread (no test-time sleep).
fn make_drain_rx(
    draining: bool,
) -> tokio::sync::watch::Receiver<Option<warren_transport::DrainAdvisory>> {
    let seed = draining.then_some(warren_transport::DrainAdvisory {
        deadline_unix_secs: 1,
        reason_code: 0,
    });
    tokio::sync::watch::channel(seed).1
}

/// Loopback SOCKS5-only listeners with fresh credentials, the way a
/// supervisor receives them.
async fn socks_only_listeners() -> crate::proxy::ProxyListeners {
    crate::proxy::ProxyListeners::bind(&warren_net::ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    })
    .await
    .unwrap()
}

/// A bare TCP connect to `addr` succeeds within ~2s (the supervisor's accept
/// loop is live there). Retried because the serve loop starts asynchronously.
async fn proxy_accepts(addr: SocketAddr) -> bool {
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_reconnects_on_drop_keeping_a_stable_listener() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let socks_listener = socks_only_listeners().await;
    let stable_addr = socks_listener.socks5_addr();

    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    // Each (re)connect publishes its kill notifier so the test can drop that
    // session; the mpsc (unlike a watch) never coalesces, so every cycle shows.
    let (kill_tx, mut kill_rx) = tokio::sync::mpsc::unbounded_channel();
    let cycles = Arc::new(AtomicUsize::new(0));

    let task = {
        let cycles = Arc::clone(&cycles);
        tokio::spawn(async move {
            supervise_proxy(
                socks_listener,
                None,
                None,
                crate::supervisor::SupervisorOutputs {
                    wake: Default::default(),
                    egress_probe: crate::supervisor::EgressProbeArm::Off,
                    reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                    epoch_end_tx: tokio::sync::watch::channel(None).0,
                    state_tx,
                    forwarder_tx: tokio::sync::watch::channel(None).0,
                    metrics_tx: tokio::sync::watch::channel(None).0,
                    migration_tx: tokio::sync::watch::channel(None).0,
                    fatal_tx: tokio::sync::watch::channel(None).0,
                },
                crate::supervisor::EpochGuards {
                    pre_migrate: None,
                    network_watch: None,
                    ..Default::default()
                },
                move || {
                    let kill_tx = kill_tx.clone();
                    let cycles = Arc::clone(&cycles);
                    async move {
                        // Counted before the test can see this cycle's kill
                        // handle, which it reads the count after.
                        cycles.fetch_add(1, Ordering::SeqCst);
                        let close = Arc::new(tokio::sync::Notify::new());
                        let _ = kill_tx.send(Arc::clone(&close));
                        Ok::<_, SdkError>(EstablishedTunnel {
                            sink: ClosableSink { close },
                            local_ip: "10.66.0.2".parse().unwrap(),
                            prefix: 24,
                            gateway: "10.66.0.1".parse().unwrap(),
                            ipv6: None,
                        })
                    }
                },
                || {},
            )
            .await;
        })
    };

    // Cycle 1 establishes and accepts on the stable address.
    let kill1 = tokio::time::timeout(std::time::Duration::from_secs(5), kill_rx.recv())
        .await
        .expect("first connect happened")
        .expect("kill handle");
    assert!(proxy_accepts(stable_addr).await, "listener live in cycle 1");

    // Simulate a tunnel drop: the supervisor must re-establish on its own.
    kill1.notify_one();
    let kill2 = tokio::time::timeout(std::time::Duration::from_secs(5), kill_rx.recv())
        .await
        .expect("supervisor reconnected after the drop")
        .expect("kill handle");

    // The SAME bound address still accepts after the automatic reconnect.
    assert!(
        proxy_accepts(stable_addr).await,
        "listener stays stable across the reconnect"
    );
    assert_eq!(cycles.load(Ordering::SeqCst), 2, "exactly one reconnect");

    kill2.notify_one();
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn network_path_change_redials_immediately_without_rotating() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // A handover (the preferred local source moves to a live new path) must
    // end the serving epoch and redial at once, instead of riding the dead
    // session into idle-timeout/dead-path detection minutes later. It must
    // NOT rotate the failover cursor: the exit is healthy, the network moved.
    let socks_listener = socks_only_listeners().await;
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (kill_tx, mut kill_rx) = tokio::sync::mpsc::unbounded_channel();
    let rotations = Arc::new(AtomicUsize::new(0));
    let source = Arc::new(std::sync::Mutex::new(Some(
        "192.0.2.10".parse::<std::net::IpAddr>().unwrap(),
    )));

    let task = {
        let rotations = Arc::clone(&rotations);
        let probe_source = Arc::clone(&source);
        tokio::spawn(async move {
            supervise_proxy(
                socks_listener,
                None,
                None,
                crate::supervisor::SupervisorOutputs {
                    wake: Default::default(),
                    egress_probe: crate::supervisor::EgressProbeArm::Off,
                    reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                    epoch_end_tx: tokio::sync::watch::channel(None).0,
                    state_tx,
                    forwarder_tx: tokio::sync::watch::channel(None).0,
                    metrics_tx: tokio::sync::watch::channel(None).0,
                    migration_tx: tokio::sync::watch::channel(None).0,
                    fatal_tx: tokio::sync::watch::channel(None).0,
                },
                crate::supervisor::EpochGuards {
                    pre_migrate: None,
                    network_watch: Some(crate::supervisor::NetworkWatch {
                        probe: Box::new(move || *probe_source.lock().unwrap()),
                        interval: std::time::Duration::from_millis(20),
                    }),
                    ..Default::default()
                },
                move || {
                    let kill_tx = kill_tx.clone();
                    async move {
                        let close = Arc::new(tokio::sync::Notify::new());
                        let _ = kill_tx.send(Arc::clone(&close));
                        Ok::<_, SdkError>(EstablishedTunnel {
                            sink: ClosableSink { close },
                            local_ip: "10.66.0.2".parse().unwrap(),
                            prefix: 24,
                            gateway: "10.66.0.1".parse().unwrap(),
                            ipv6: None,
                        })
                    }
                },
                move || {
                    rotations.fetch_add(1, Ordering::SeqCst);
                },
            )
            .await;
        })
    };

    // Epoch 1 is up (the tunnel is healthy and never closed by the sink).
    let kill1 = tokio::time::timeout(std::time::Duration::from_secs(5), kill_rx.recv())
        .await
        .expect("first connect happened")
        .expect("kill handle");
    // Let the epoch's watcher take its baseline (several poll intervals): the
    // watcher baselines on the network the epoch dialed from, so a flip before
    // its first poll would just look like the starting point.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    // Simulated handover: the preferred source moves (Wi-Fi -> Ethernet).
    *source.lock().unwrap() = Some("198.51.100.20".parse().unwrap());

    let kill2 = tokio::time::timeout(std::time::Duration::from_secs(5), kill_rx.recv())
        .await
        .expect("the supervisor redialed on the network move without waiting for session death")
        .expect("kill handle");
    assert_eq!(
        rotations.load(Ordering::SeqCst),
        0,
        "a network move keeps the same exit: the failover cursor must not rotate"
    );

    kill1.notify_one();
    kill2.notify_one();
    task.abort();
}

/// A supervised epoch over a REAL loopback multihop session, driven by a
/// scripted preferred-path probe. Returns the running supervisor task, the
/// scripted source cell the test flips to simulate a handover, how many times
/// the datapath was (re)established, and the state watch.
///
/// Shared by the two network-change datapath tests so they differ only in the
/// exit's migration posture.
struct MigrationHarness {
    task: tokio::task::JoinHandle<()>,
    source: Arc<std::sync::Mutex<Option<std::net::IpAddr>>>,
    connects: Arc<std::sync::atomic::AtomicUsize>,
    state_rx: tokio::sync::watch::Receiver<ConnectionState>,
}

async fn spawn_migration_harness(exit: VerifiedExit) -> MigrationHarness {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let (identity, _mnemonic) = WarrenIdentity::generate();
    let auth = crate::session_tokens::DialAuth::wallet(identity.signing_key());
    let socks_listener = socks_only_listeners().await;
    let (state_tx, state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let connects = Arc::new(AtomicUsize::new(0));
    let source = Arc::new(std::sync::Mutex::new(Some(
        "192.0.2.10".parse::<std::net::IpAddr>().unwrap(),
    )));
    let rtt_cache = Arc::new(std::sync::Mutex::new(warren_discovery::RttCache::new()));

    let task = {
        let connects = Arc::clone(&connects);
        let probe_source = Arc::clone(&source);
        tokio::spawn(async move {
            supervise_proxy(
                socks_listener,
                None,
                None,
                crate::supervisor::SupervisorOutputs {
                    wake: Default::default(),
                    // The fake exit runs no resolver, so the in-tunnel egress
                    // probe would report a dead path it cannot answer for.
                    egress_probe: crate::supervisor::EgressProbeArm::Off,
                    reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                    epoch_end_tx: tokio::sync::watch::channel(None).0,
                    state_tx,
                    forwarder_tx: tokio::sync::watch::channel(None).0,
                    metrics_tx: tokio::sync::watch::channel(None).0,
                    migration_tx: tokio::sync::watch::channel(None).0,
                    fatal_tx: tokio::sync::watch::channel(None).0,
                },
                crate::supervisor::EpochGuards {
                    pre_migrate: None,
                    network_watch: Some(crate::supervisor::NetworkWatch {
                        probe: Box::new(move || *probe_source.lock().unwrap()),
                        interval: std::time::Duration::from_millis(50),
                    }),
                    ..Default::default()
                },
                move || {
                    let auth = auth.clone();
                    let exit = exit.clone();
                    let rtt_cache = Arc::clone(&rtt_cache);
                    let connects = Arc::clone(&connects);
                    async move {
                        let est = crate::supervisor::establish_multihop(
                            auth, &exit, false, false, None, rtt_cache,
                        )
                        .await?;
                        connects.fetch_add(1, Ordering::SeqCst);
                        // One datagram right after the handshake so the exit
                        // records the source address THIS epoch dialed from:
                        // the migration proof is that the same connection later
                        // arrives from a different one.
                        let _ = est.sink.session().send_cover_traffic(16);
                        Ok::<_, SdkError>(est)
                    }
                },
                || {},
            )
            .await;
        })
    };

    MigrationHarness {
        task,
        source,
        connects,
        state_rx,
    }
}

/// Waits (up to `budget`) for the supervised datapath to report `Connected`.
pub(crate) async fn await_connected(
    state_rx: &mut tokio::sync::watch::Receiver<ConnectionState>,
    budget: std::time::Duration,
) {
    tokio::time::timeout(budget, async {
        while *state_rx.borrow_and_update() != ConnectionState::Connected {
            if state_rx.changed().await.is_err() {
                return;
            }
        }
    })
    .await
    .expect("the supervised datapath must connect to the loopback exit");
}

#[tokio::test(flavor = "multi_thread")]
async fn network_change_migrates_before_it_redials() {
    use std::sync::atomic::Ordering;

    // A moved default path must MIGRATE the live QUIC session (rebind onto a
    // fresh socket, let the relay revalidate the path) instead of ending the
    // epoch: the exit keeps ONE connection and sees it arrive from a new source
    // address, with no second handshake. The watchdog only concludes "migrated"
    // once the tunnel is receiving again, so a single establish after the
    // change is also the proof that the path is alive.
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys, observed) =
        warren_test_support::spawn_migratable_multihop_exit(exit_key, true).await;
    let mut harness = spawn_migration_harness(fake_verified_exit(addr, &keys)).await;

    await_connected(&mut harness.state_rx, std::time::Duration::from_secs(10)).await;
    // Let the epoch's watcher baseline on the network it dialed from.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    *harness.source.lock().unwrap() = Some("198.51.100.20".parse().unwrap());
    // Settle window + the whole migration probe window + slack: past this a
    // failed migration would already have fallen back to a redial.
    tokio::time::sleep(
        warren_transport::migration_watchdog::MIGRATION_TIMEOUT + std::time::Duration::from_secs(2),
    )
    .await;

    assert_eq!(
        observed.accepts(),
        1,
        "the network change must migrate the live session, not re-handshake"
    );
    assert_eq!(
        harness.connects.load(Ordering::SeqCst),
        1,
        "a migrated path must not rebuild the datapath"
    );
    let addrs = observed.client_addrs();
    assert!(
        addrs.len() >= 2,
        "the exit must have seen the SAME connection arrive from a new source \
         address (a QUIC path migration), saw {addrs:?}"
    );
    harness.task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn network_change_falls_back_to_redial_when_migration_dies() {
    use std::sync::atomic::Ordering;

    // Same handover against an exit that REFUSES migration (quinn drops the
    // datagrams of a moved client): the rebind dead-ends, so the watchdog must
    // fall back to the redial that works today. Exactly two handshakes, and the
    // second one only AFTER the migration window elapsed, which is what proves
    // the redial is the fallback of an attempted migration rather than the
    // reflex it used to be.
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys, observed) =
        warren_test_support::spawn_migratable_multihop_exit(exit_key, false).await;
    let mut harness = spawn_migration_harness(fake_verified_exit(addr, &keys)).await;

    await_connected(&mut harness.state_rx, std::time::Duration::from_secs(10)).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let moved_at = std::time::Instant::now();
    *harness.source.lock().unwrap() = Some("198.51.100.20".parse().unwrap());
    // The redial is over once the client holds its new datapath: the exit
    // counts a handshake before the client has finished setting it up.
    let mut redialed = false;
    for _ in 0..300 {
        if harness.connects.load(Ordering::SeqCst) >= 2 {
            redialed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let elapsed = moved_at.elapsed();

    assert!(
        redialed,
        "a migration that dead-ends must fall back to the redial that works today"
    );
    assert!(
        elapsed >= warren_transport::migration_watchdog::MIGRATION_TIMEOUT,
        "the redial must be the verdict of an attempted migration, not a reflex: \
         it landed {elapsed:?} after the network change"
    );
    assert_eq!(
        observed.accepts(),
        2,
        "exactly one recovery handshake, no reconnect storm"
    );
    assert_eq!(harness.connects.load(Ordering::SeqCst), 2);
    harness.task.abort();
}

/// A live loopback session plus the scripted preferred-path cell, for the
/// datapaths that have no supervisor of their own (the privileged TUN facade).
async fn unsupervised_datapath(
    migration: bool,
) -> (
    Arc<warren_transport::MultihopSession>,
    Arc<std::sync::Mutex<Option<std::net::IpAddr>>>,
    warren_test_support::ExitObserver,
) {
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys, observed) =
        warren_test_support::spawn_migratable_multihop_exit(exit_key, migration).await;
    let session = warren_transport::MultihopClientTunnel::new(
        ed25519_dalek::SigningKey::from_bytes(&[4u8; 32]),
    )
    .with_min_suite(warren_transport::KemSuite::Dhkem)
    .with_session_admission(warren_transport::SessionAdmission::TokensOrWallet)
    .connect(keys.ed25519_pubkey, keys.x25519_pubkey, keys.exit_id, addr)
    .await
    .expect("loopback multihop connect");
    // One datagram so the exit records the source address this session dialed
    // from, the baseline a migration has to move away from.
    session.send_cover_traffic(16).expect("prime the path");
    let source = Arc::new(std::sync::Mutex::new(Some(
        "192.0.2.10".parse::<std::net::IpAddr>().unwrap(),
    )));
    (Arc::new(session), source, observed)
}

/// The scripted network watch the datapath tests arm the watchdog with.
fn scripted_watch(
    source: &Arc<std::sync::Mutex<Option<std::net::IpAddr>>>,
) -> crate::supervisor::NetworkWatch {
    let probe_source = Arc::clone(source);
    crate::supervisor::NetworkWatch {
        probe: Box::new(move || *probe_source.lock().unwrap()),
        interval: std::time::Duration::from_millis(50),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsupervised_datapath_migrates_its_session_on_a_network_change() {
    // The privileged TUN datapath has no supervisor to redial it, so the
    // watchdog is all it gets. A network change must move the QUIC path under
    // it and leave the session serving: rebuilding a device, its routing and
    // its killswitch is the caller's decision, never this loop's.
    let (session, source, observed) = unsupervised_datapath(true).await;
    let watchdog = tokio::spawn(crate::supervisor::watch_datapath_migration(
        scripted_watch(&source),
        Arc::downgrade(&session),
        crate::supervisor::MigrationPolicy::default(),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    *source.lock().unwrap() = Some("198.51.100.20".parse().unwrap());
    tokio::time::sleep(
        warren_transport::migration_watchdog::MIGRATION_TIMEOUT + std::time::Duration::from_secs(2),
    )
    .await;

    assert!(
        session.connection().close_reason().is_none(),
        "a migrated path must leave the datapath alive"
    );
    assert_eq!(observed.accepts(), 1, "no re-handshake");
    let addrs = observed.client_addrs();
    assert!(
        addrs.len() >= 2,
        "the exit must have seen the session arrive from a new source address, saw {addrs:?}"
    );
    watchdog.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsupervised_datapath_closes_its_session_when_migration_dies() {
    // Against an exit that refuses migration the rebind dead-ends. With no
    // supervisor to redial, the watchdog's fallback is to close the session, so
    // the caller learns its datapath is dead instead of holding a tunnel that
    // silently carries nothing until the idle timeout.
    let (session, source, _observed) = unsupervised_datapath(false).await;
    let watchdog = tokio::spawn(crate::supervisor::watch_datapath_migration(
        scripted_watch(&source),
        Arc::downgrade(&session),
        crate::supervisor::MigrationPolicy::default(),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let moved_at = std::time::Instant::now();
    *source.lock().unwrap() = Some("198.51.100.20".parse().unwrap());
    let mut closed = false;
    for _ in 0..300 {
        if session.connection().close_reason().is_some() {
            closed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let elapsed = moved_at.elapsed();

    assert!(
        closed,
        "a dead-ended migration must close the session so the caller rebuilds"
    );
    assert!(
        elapsed >= warren_transport::migration_watchdog::MIGRATION_TIMEOUT,
        "the close must be the verdict of an attempted migration: it landed {elapsed:?} \
         after the network change"
    );
    watchdog.abort();
}

#[test]
fn the_escape_policy_decides_how_the_migration_socket_is_bound() {
    // A datapath whose carrier escapes by socket must hand the engine that
    // bypass, or the fresh socket rides the plain routing table and the
    // split-default capture swallows the carrier.
    use crate::supervisor::MigrationPolicy;
    assert!(matches!(
        MigrationPolicy::default().rebind_policy(),
        warren_transport::RebindPolicy::Plain
    ));
    let bypass = warren_transport::SocketBypass::Fwmark(0x7761_7272);
    assert!(matches!(
        MigrationPolicy {
            bypass: Some(bypass),
            carrier_host_route: None,
            nest: None,
        }
        .rebind_policy(),
        warren_transport::RebindPolicy::Bypass(_)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_stops_and_surfaces_the_fatal_cause_on_a_policy_rejection() {
    // A policy rejection (unauthorized account) is fatal, not transient: the
    // engine verdict recurs on every redial, so the supervisor must STOP after
    // one attempt and surface the specific cause + a distinct terminal Failed
    // state rather than loop "Reconnecting" forever.
    use std::sync::atomic::{AtomicUsize, Ordering};
    use warren_transport::{FatalCause, MultihopError, SetupError};

    let socks_listener = socks_only_listeners().await;
    let (state_tx, state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (fatal_tx, fatal_rx) = tokio::sync::watch::channel(None);
    let attempts = Arc::new(AtomicUsize::new(0));

    let task = {
        let attempts = Arc::clone(&attempts);
        tokio::spawn(async move {
            supervise_proxy(
                socks_listener,
                None,
                None,
                crate::supervisor::SupervisorOutputs {
                    wake: Default::default(),
                    egress_probe: crate::supervisor::EgressProbeArm::Off,
                    reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                    epoch_end_tx: tokio::sync::watch::channel(None).0,
                    state_tx,
                    forwarder_tx: tokio::sync::watch::channel(None).0,
                    metrics_tx: tokio::sync::watch::channel(None).0,
                    migration_tx: tokio::sync::watch::channel(None).0,
                    fatal_tx,
                },
                crate::supervisor::EpochGuards {
                    pre_migrate: None,
                    network_watch: None,
                    ..Default::default()
                },
                move || {
                    let attempts = Arc::clone(&attempts);
                    async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        Err::<EstablishedTunnel<ClosableSink>, SdkError>(SdkError::Multihop(
                            MultihopError::Setup(SetupError::Rejected),
                        ))
                    }
                },
                || {},
            )
            .await;
        })
    };

    // A fatal verdict must make the supervisor task RETURN, never loop.
    tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .expect("a fatal verdict stops the supervisor instead of looping")
        .expect("the supervisor task joined cleanly");
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "a fatal rejection stops after ONE attempt (no silent Reconnecting loop)"
    );
    assert_eq!(
        *state_rx.borrow(),
        ConnectionState::Failed,
        "the terminal state is Failed, distinct from a transient Reconnecting"
    );
    assert_eq!(
        *fatal_rx.borrow(),
        Some(FatalCause::NotAuthorized),
        "the specific fatal cause is surfaced to the facade"
    );
}

#[test]
fn daita_defaults_to_the_negotiated_model_with_local_pick_as_explicit_override() {
    // Plain `.daita()` advertises support and lets the exit pick
    // (the production-proven model); only a NAMED machine keeps the
    // client-side unilateral pick.
    assert_eq!(daita_mode(false, None), DaitaMode::Off);
    assert_eq!(daita_mode(true, None), DaitaMode::Negotiated);
    assert_eq!(
        daita_mode(true, Some("tamaraw")),
        DaitaMode::LocalPick("tamaraw".into())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_reselects_on_an_exhaustion_refusal_without_going_fatal() {
    // A drain / pool-exhaustion refusal is NOT fatal and must NOT redial the same
    // exit: the supervisor advances the failover cursor (on_drain) so the next
    // attempt reselects a different exit. A same-target retry would never call
    // on_drain, so a non-zero count is the reselect proof.
    use std::sync::atomic::{AtomicUsize, Ordering};
    use warren_transport::{MultihopError, SetupError};

    let socks_listener = socks_only_listeners().await;
    let (state_tx, state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (fatal_tx, fatal_rx) = tokio::sync::watch::channel(None);
    let reselects = Arc::new(AtomicUsize::new(0));

    let task = {
        let reselects = Arc::clone(&reselects);
        tokio::spawn(async move {
            supervise_proxy(
                socks_listener,
                None,
                None,
                crate::supervisor::SupervisorOutputs {
                    wake: Default::default(),
                    egress_probe: crate::supervisor::EgressProbeArm::Off,
                    reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                    epoch_end_tx: tokio::sync::watch::channel(None).0,
                    state_tx,
                    forwarder_tx: tokio::sync::watch::channel(None).0,
                    metrics_tx: tokio::sync::watch::channel(None).0,
                    migration_tx: tokio::sync::watch::channel(None).0,
                    fatal_tx,
                },
                crate::supervisor::EpochGuards {
                    pre_migrate: None,
                    network_watch: None,
                    ..Default::default()
                },
                || async {
                    Err::<EstablishedTunnel<ClosableSink>, SdkError>(SdkError::Multihop(
                        MultihopError::Setup(SetupError::IpExhausted),
                    ))
                },
                move || {
                    reselects.fetch_add(1, Ordering::SeqCst);
                },
            )
            .await;
        })
    };

    // Wait for at least one reselect cycle (the engine redial schedule's
    // first draws stay well under this budget).
    for _ in 0..80 {
        if reselects.load(Ordering::SeqCst) >= 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    assert!(
        reselects.load(Ordering::SeqCst) >= 1,
        "an exhaustion refusal must advance the failover cursor (reselect), which a \
         same-target retry would never do"
    );
    assert_eq!(
        *fatal_rx.borrow(),
        None,
        "a reselect verdict is NOT fatal: no fatal cause is latched"
    );
    assert_ne!(
        *state_rx.borrow(),
        ConnectionState::Failed,
        "a reselect verdict never reaches the terminal Failed state"
    );
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_metrics_probe_reads_the_live_epoch_and_never_outlives_it() {
    use crate::supervisor::supervise_proxy;

    let socks_listener = socks_only_listeners().await;
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (metrics_tx, mut metrics_rx) = tokio::sync::watch::channel(None);
    let (kill_tx, mut kill_rx) = tokio::sync::mpsc::unbounded_channel();
    // The redial after a dead epoch is immediate (the engine's first backoff
    // draw is zero), so without a gate the supervisor can publish the next
    // epoch's probe before this test reads the withdrawal: a watch keeps only
    // the latest value. One permit, so the first dial runs and the redial
    // waits.
    let dial_gate = Arc::new(tokio::sync::Semaphore::new(1));

    let task = tokio::spawn(async move {
        supervise_proxy(
            socks_listener,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let kill_tx = kill_tx.clone();
                let gate = Arc::clone(&dial_gate);
                async move {
                    gate.acquire()
                        .await
                        .expect("the dial gate stays open")
                        .forget();
                    let close = Arc::new(tokio::sync::Notify::new());
                    let _ = kill_tx.send(Arc::clone(&close));
                    Ok::<_, SdkError>(EstablishedTunnel {
                        sink: ClosableSink { close },
                        local_ip: "10.66.0.2".parse().unwrap(),
                        prefix: 24,
                        gateway: "10.66.0.1".parse().unwrap(),
                        ipv6: None,
                    })
                }
            },
            || {},
        )
        .await;
    });

    let kill = tokio::time::timeout(std::time::Duration::from_secs(5), kill_rx.recv())
        .await
        .expect("first connect")
        .expect("kill handle");
    metrics_rx.changed().await.unwrap();
    // Hold the probe past the epoch on purpose: this is the exact shape that
    // would leak the datapath if the probe owned it.
    let probe = metrics_rx
        .borrow_and_update()
        .clone()
        .expect("a probe is published while connected");
    assert!(
        probe().is_some(),
        "the probe reads the live epoch's counters"
    );

    // Kill the epoch and wait for the supervisor to withdraw the probe.
    kill.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(5), metrics_rx.changed())
        .await
        .expect("the supervisor withdraws the probe")
        .unwrap();
    assert!(
        metrics_rx.borrow_and_update().is_none(),
        "no probe is published while the tunnel is down"
    );

    // The probe we kept must now answer None: it holds a weak reference, so the
    // datapath was free to be torn down. A strong one would keep the QUIC
    // connection alive and this would still return Some.
    let released = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while probe().is_some() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        released.is_ok(),
        "a retained probe must not keep the datapath alive"
    );
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_publishes_a_forwarder_while_connected_and_clears_it_on_death() {
    use crate::supervisor::supervise_proxy;

    let socks_listener = socks_only_listeners().await;
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (forwarder_tx, mut forwarder_rx) = tokio::sync::watch::channel(None);
    let (kill_tx, mut kill_rx) = tokio::sync::mpsc::unbounded_channel();
    // The redial after a dead epoch is immediate (the engine's first backoff
    // draw is zero), so without a gate the supervisor can republish a forwarder
    // before this test reads the cleared one: a watch keeps only the latest
    // value. One permit is charged, so the first dial runs and the redial waits.
    let dial_gate = Arc::new(tokio::sync::Semaphore::new(1));
    let connect_gate = Arc::clone(&dial_gate);

    let task = tokio::spawn(async move {
        supervise_proxy(
            socks_listener,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let kill_tx = kill_tx.clone();
                let gate = Arc::clone(&connect_gate);
                async move {
                    gate.acquire()
                        .await
                        .expect("the dial gate stays open")
                        .forget();
                    let close = Arc::new(tokio::sync::Notify::new());
                    let _ = kill_tx.send(Arc::clone(&close));
                    Ok::<_, SdkError>(EstablishedTunnel {
                        sink: ClosableSink { close },
                        local_ip: "10.66.0.2".parse().unwrap(),
                        prefix: 24,
                        gateway: "10.66.0.1".parse().unwrap(),
                        ipv6: None,
                    })
                }
            },
            || {},
        )
        .await;
    });

    // A forwarder is published once the first tunnel is up.
    let kill1 = tokio::time::timeout(std::time::Duration::from_secs(5), kill_rx.recv())
        .await
        .expect("first connect")
        .expect("kill handle");
    forwarder_rx.changed().await.unwrap();
    assert!(
        forwarder_rx.borrow_and_update().is_some(),
        "forwarder present while connected"
    );

    // On tunnel death it is cleared before the reconnect backoff.
    kill1.notify_one();
    forwarder_rx.changed().await.unwrap();
    assert!(
        forwarder_rx.borrow_and_update().is_none(),
        "forwarder cleared when the tunnel dies"
    );

    // The rebuild still happens: the gate was what held it, not a stuck loop.
    dial_gate.add_permits(1);
    tokio::time::timeout(std::time::Duration::from_secs(5), forwarder_rx.changed())
        .await
        .expect("the next epoch is dialed once the gate opens")
        .unwrap();
    assert!(
        forwarder_rx.borrow_and_update().is_some(),
        "the next epoch publishes its own forwarder"
    );

    task.abort();
}

#[tokio::test]
async fn supervise_forward_remaps_across_epochs_and_clears_on_drop() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use crate::supervisor::{ExternalPort, ReleaseGate, supervise_forward};

    #[derive(Clone)]
    struct FakeForwarder(u16);

    struct FakePort {
        external: u16,
        dropped: Arc<AtomicBool>,
    }
    impl ExternalPort for FakePort {
        fn external_port(&self) -> u16 {
            self.external
        }

        async fn shutdown(self) {}
    }
    impl Drop for FakePort {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    let (fwd_tx, fwd_rx) = tokio::sync::watch::channel::<Option<FakeForwarder>>(None);
    let (ext_tx, mut ext_rx) = tokio::sync::watch::channel::<Option<u16>>(None);
    let establishes = Arc::new(AtomicUsize::new(0));
    let first_dropped = Arc::new(AtomicBool::new(false));

    let task = {
        let establishes = Arc::clone(&establishes);
        let first_dropped = Arc::clone(&first_dropped);
        tokio::spawn(async move {
            supervise_forward(
                fwd_rx,
                ext_tx,
                tokio::sync::watch::channel(None).0,
                crate::portfollow::PortFollowConfig::default(),
                ReleaseGate::default(),
                move |f: FakeForwarder, _suggested: u16| {
                    let establishes = Arc::clone(&establishes);
                    let dropped = Arc::clone(&first_dropped);
                    async move {
                        establishes.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, SdkError>(FakePort {
                            external: f.0,
                            dropped,
                        })
                    }
                },
            )
            .await;
        })
    };

    // Epoch 1: the forwarder grants external port 5000.
    fwd_tx.send(Some(FakeForwarder(5000))).unwrap();
    ext_rx.changed().await.unwrap();
    assert_eq!(*ext_rx.borrow(), Some(5000));

    // Tunnel dies: the mapping is torn down and the external port cleared.
    fwd_tx.send(None).unwrap();
    ext_rx.changed().await.unwrap();
    assert_eq!(*ext_rx.borrow(), None);
    assert!(
        first_dropped.load(Ordering::SeqCst),
        "the previous mapping is dropped on disconnect"
    );

    // Epoch 2: a fresh forwarder re-establishes, possibly on a new port.
    fwd_tx.send(Some(FakeForwarder(6001))).unwrap();
    ext_rx.changed().await.unwrap();
    assert_eq!(*ext_rx.borrow(), Some(6001));
    assert_eq!(
        establishes.load(Ordering::SeqCst),
        2,
        "re-established once per connected epoch"
    );

    task.abort();
}

/// Stopping must RELEASE the mapping at the exit rather than let the lease
/// lapse: it is requested for 7200 s, so a daemon that restarts on another
/// internal port strands the old public port for two hours.
#[tokio::test]
async fn supervise_forward_releases_the_mapping_when_asked_to_stop() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::supervisor::{ExternalPort, ReleaseGate, supervise_forward};

    #[derive(Clone)]
    struct FakeForwarder;

    struct FakePort {
        released: Arc<AtomicBool>,
    }
    impl ExternalPort for FakePort {
        fn external_port(&self) -> u16 {
            5000
        }
        async fn shutdown(self) {
            self.released.store(true, Ordering::SeqCst);
        }
    }

    let (fwd_tx, fwd_rx) = tokio::sync::watch::channel::<Option<FakeForwarder>>(None);
    let (ext_tx, mut ext_rx) = tokio::sync::watch::channel::<Option<u16>>(None);
    let released = Arc::new(AtomicBool::new(false));
    let gate = ReleaseGate::default();

    let task = {
        let gate = gate.clone();
        let released = Arc::clone(&released);
        tokio::spawn(async move {
            supervise_forward(
                fwd_rx,
                ext_tx,
                tokio::sync::watch::channel(None).0,
                crate::portfollow::PortFollowConfig::default(),
                gate,
                move |_f: FakeForwarder, _suggested: u16| {
                    let released = Arc::clone(&released);
                    async move { Ok::<_, SdkError>(FakePort { released }) }
                },
            )
            .await;
        })
    };

    fwd_tx.send(Some(FakeForwarder)).unwrap();
    ext_rx.changed().await.unwrap();
    assert_eq!(*ext_rx.borrow(), Some(5000));

    let outcome = gate.release(std::time::Duration::from_secs(5)).await;

    assert!(
        released.load(Ordering::SeqCst),
        "the graceful stop must reach the mapping's own release, not just abort the task"
    );
    assert_eq!(
        outcome,
        crate::PortRelease::Deleted,
        "a release the task carried out must be reported as a delete"
    );
    task.abort();
}

/// Once an epoch has ended the mapping handle is gone, and dropping it never
/// deletes anything at the exit. Answering that stop as a release is what made
/// the daemon announce a freed public port it had in fact stranded for the two
/// hours the lease still runs.
#[tokio::test]
async fn a_stop_with_no_live_mapping_reports_that_nothing_was_released() {
    use crate::supervisor::{ExternalPort, ReleaseGate, supervise_forward};

    #[derive(Clone)]
    struct FakeForwarder;

    struct FakePort;
    impl ExternalPort for FakePort {
        fn external_port(&self) -> u16 {
            5000
        }
        async fn shutdown(self) {
            panic!("there is no mapping to delete on this path");
        }
    }

    // No forwarder ever appears, so the loop never establishes a mapping: the
    // shape of a stop asked for after the epoch that owned the port ended.
    let (_fwd_tx, fwd_rx) = tokio::sync::watch::channel::<Option<FakeForwarder>>(None);
    let gate = ReleaseGate::default();

    let task = {
        let gate = gate.clone();
        tokio::spawn(async move {
            supervise_forward(
                fwd_rx,
                tokio::sync::watch::channel(None).0,
                tokio::sync::watch::channel(None).0,
                crate::portfollow::PortFollowConfig::default(),
                gate,
                move |_f: FakeForwarder, _suggested: u16| async move {
                    Ok::<_, SdkError>(FakePort)
                },
            )
            .await;
        })
    };

    let outcome = gate.release(std::time::Duration::from_secs(5)).await;

    assert_eq!(
        outcome,
        crate::PortRelease::NoMapping,
        "with no live mapping the stop must say so, not claim a release"
    );
    task.abort();
}

/// The release travels through the tunnel, which may already be gone when a
/// stop is asked for. The caller must learn that instead of waiting forever.
#[tokio::test]
async fn a_release_nobody_carries_out_gives_up_on_its_budget() {
    use crate::supervisor::ReleaseGate;

    let gate = ReleaseGate::default();
    let started = std::time::Instant::now();

    let outcome = gate.release(std::time::Duration::from_millis(50)).await;

    assert_eq!(
        outcome,
        crate::PortRelease::TimedOut,
        "with nobody to carry the release out it must report the give-up, not a success"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(1),
        "the budget must cut the wait short, took {:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn supervise_forward_resuggests_the_last_granted_external_port() {
    // The public port must "follow" the client: the first establish suggests 0
    // (auto), and every subsequent establish re-suggests the port the exit last
    // granted, so a reconnect/exit-change keeps the same external port instead of
    // a fresh random one.
    use std::sync::Mutex;

    use crate::supervisor::{ExternalPort, ReleaseGate, supervise_forward};

    #[derive(Clone)]
    struct FakeForwarder(u16);

    struct FakePort(u16);
    impl ExternalPort for FakePort {
        fn external_port(&self) -> u16 {
            self.0
        }

        async fn shutdown(self) {}
    }

    let (fwd_tx, fwd_rx) = tokio::sync::watch::channel::<Option<FakeForwarder>>(None);
    let (ext_tx, mut ext_rx) = tokio::sync::watch::channel::<Option<u16>>(None);
    let suggested_seen = Arc::new(Mutex::new(Vec::<u16>::new()));

    let task = {
        let suggested_seen = Arc::clone(&suggested_seen);
        tokio::spawn(async move {
            supervise_forward(
                fwd_rx,
                ext_tx,
                tokio::sync::watch::channel(None).0,
                crate::portfollow::PortFollowConfig::default(),
                ReleaseGate::default(),
                move |f: FakeForwarder, suggested: u16| {
                    let suggested_seen = Arc::clone(&suggested_seen);
                    async move {
                        suggested_seen.lock().unwrap().push(suggested);
                        Ok::<_, SdkError>(FakePort(f.0))
                    }
                },
            )
            .await;
        })
    };

    // Epoch 1: the exit grants external port 5000.
    fwd_tx.send(Some(FakeForwarder(5000))).unwrap();
    ext_rx.changed().await.unwrap();
    assert_eq!(*ext_rx.borrow(), Some(5000));

    // Tunnel dies, then a fresh forwarder reconnects (a different exit that would
    // auto-pick 9999). The re-suggested port must be the last grant (5000), not
    // whatever the new exit would otherwise choose.
    fwd_tx.send(None).unwrap();
    ext_rx.changed().await.unwrap();
    fwd_tx.send(Some(FakeForwarder(9999))).unwrap();
    ext_rx.changed().await.unwrap();

    task.abort();

    assert_eq!(
        *suggested_seen.lock().unwrap(),
        vec![0, 5000],
        "first establish suggests 0 (auto); the next re-suggests the last-granted port"
    );
}

/// A port-conflict error exactly as the datapath surfaces it: the gateway's
/// strict honour-or-error refusal of an explicit suggestion.
fn conflict_error() -> SdkError {
    SdkError::PortForward(warren_net::PortForwardError::Gateway(
        warren_net::ResultCode::SuggestedPortUnavailable,
    ))
}

#[test]
fn sdk_error_classifies_only_the_strict_suggestion_refusal_as_conflict() {
    assert!(conflict_error().is_port_conflict());
    assert!(
        !SdkError::PortForward(warren_net::PortForwardError::Timeout).is_port_conflict(),
        "a transport timeout is not a port conflict"
    );
    assert!(
        !SdkError::NoMultihopExit.is_port_conflict(),
        "non-portforward errors are never conflicts"
    );
}

#[tokio::test]
async fn supervise_forward_auto_conflict_degrades_to_a_server_pick() {
    // A best-effort (auto) rule whose sticky re-suggestion hits a
    // conflict on the new exit must retry ONCE with `suggested = 0` (server
    // pick) instead of dying, surface the change, and forget the stale sticky.
    use std::sync::Mutex;

    use crate::portfollow::{PortFollowConfig, PortFollowOutcome};
    use crate::supervisor::{ExternalPort, ReleaseGate, supervise_forward};

    #[derive(Clone)]
    struct FakeForwarder {
        taken: u16,
        auto_pick: u16,
    }
    struct FakePort(u16);
    impl ExternalPort for FakePort {
        fn external_port(&self) -> u16 {
            self.0
        }

        async fn shutdown(self) {}
    }

    let (fwd_tx, fwd_rx) = tokio::sync::watch::channel::<Option<FakeForwarder>>(None);
    let (ext_tx, mut ext_rx) = tokio::sync::watch::channel::<Option<u16>>(None);
    let (out_tx, mut out_rx) = tokio::sync::watch::channel::<Option<PortFollowOutcome>>(None);
    let suggested_seen = Arc::new(Mutex::new(Vec::<u16>::new()));

    let task = {
        let suggested_seen = Arc::clone(&suggested_seen);
        tokio::spawn(async move {
            supervise_forward(
                fwd_rx,
                ext_tx,
                out_tx,
                PortFollowConfig::default(),
                ReleaseGate::default(),
                move |f: FakeForwarder, suggested: u16| {
                    let suggested_seen = Arc::clone(&suggested_seen);
                    async move {
                        suggested_seen.lock().unwrap().push(suggested);
                        if suggested == f.taken {
                            return Err(conflict_error());
                        }
                        Ok(FakePort(if suggested == 0 {
                            f.auto_pick
                        } else {
                            suggested
                        }))
                    }
                },
            )
            .await;
        })
    };

    // Epoch 1: first establish (auto), the exit grants 5000.
    fwd_tx
        .send(Some(FakeForwarder {
            taken: 0xFFFF,
            auto_pick: 5000,
        }))
        .unwrap();
    ext_rx.changed().await.unwrap();
    assert_eq!(*ext_rx.borrow(), Some(5000));

    // Epoch 2 (new exit): 5000 is taken there. The rule must degrade to a
    // server pick (7777), not fail.
    fwd_tx.send(None).unwrap();
    ext_rx.changed().await.unwrap();
    fwd_tx
        .send(Some(FakeForwarder {
            taken: 5000,
            auto_pick: 7777,
        }))
        .unwrap();
    ext_rx.changed().await.unwrap();
    assert_eq!(
        *ext_rx.borrow(),
        Some(7777),
        "the auto rule degraded to the server-assigned port instead of dying"
    );
    out_rx.changed().await.ok();
    assert_eq!(
        *out_rx.borrow_and_update(),
        Some(PortFollowOutcome::Changed {
            previous: Some(5000),
            port: 7777
        }),
        "the degrade is surfaced as a Changed outcome carrying the old port"
    );
    assert_eq!(
        *suggested_seen.lock().unwrap(),
        vec![0, 5000, 0],
        "conflict on the sticky re-suggestion retried once with suggested=0"
    );
    task.abort();
}

#[tokio::test]
async fn supervise_forward_pinned_conflict_stays_without_degrading() {
    // A PINNED rule never silently degrades. A conflict leaves the
    // mapping unset for the epoch (ConflictStayed), and the SAME pinned port is
    // requested again on the next epoch; `suggested = 0` is never sent.
    use std::sync::Mutex;

    use crate::portfollow::{PortFollowConfig, PortFollowOutcome, PortFollowPolicy};
    use crate::supervisor::{ExternalPort, ReleaseGate, supervise_forward};

    #[derive(Clone)]
    struct FakeForwarder {
        taken: bool,
    }
    struct FakePort(u16);
    impl ExternalPort for FakePort {
        fn external_port(&self) -> u16 {
            self.0
        }

        async fn shutdown(self) {}
    }

    let (fwd_tx, fwd_rx) = tokio::sync::watch::channel::<Option<FakeForwarder>>(None);
    let (ext_tx, mut ext_rx) = tokio::sync::watch::channel::<Option<u16>>(None);
    let (out_tx, mut out_rx) = tokio::sync::watch::channel::<Option<PortFollowOutcome>>(None);
    let suggested_seen = Arc::new(Mutex::new(Vec::<u16>::new()));

    let config = PortFollowConfig {
        policy: PortFollowPolicy::KeepPortOrStay,
        pinned_external_port: Some(6000),
        ..PortFollowConfig::default()
    };
    let task = {
        let suggested_seen = Arc::clone(&suggested_seen);
        tokio::spawn(async move {
            supervise_forward(
                fwd_rx,
                ext_tx,
                out_tx,
                config,
                ReleaseGate::default(),
                move |f: FakeForwarder, suggested: u16| {
                    let suggested_seen = Arc::clone(&suggested_seen);
                    async move {
                        suggested_seen.lock().unwrap().push(suggested);
                        if f.taken {
                            return Err(conflict_error());
                        }
                        Ok(FakePort(suggested))
                    }
                },
            )
            .await;
        })
    };

    // Epoch 1: the pinned port is granted.
    fwd_tx.send(Some(FakeForwarder { taken: false })).unwrap();
    ext_rx.changed().await.unwrap();
    assert_eq!(*ext_rx.borrow(), Some(6000));

    // Epoch 2 (new exit): 6000 is taken. The rule must NOT degrade; it stays
    // unmapped and reports the conflict.
    fwd_tx.send(None).unwrap();
    ext_rx.changed().await.unwrap();
    fwd_tx.send(Some(FakeForwarder { taken: true })).unwrap();
    out_rx
        .wait_for(|o| matches!(o, Some(PortFollowOutcome::ConflictStayed { pinned: 6000 })))
        .await
        .expect("the pinned conflict is surfaced as ConflictStayed");
    assert_eq!(
        *ext_rx.borrow(),
        None,
        "no mapping exists for the conflicted epoch (never a silent other port)"
    );

    // Epoch 3: back on an exit where the pin is free; the SAME port returns.
    // The conflicted epoch published no external change to sync on, so yield
    // long enough for the task to observe the `None` before the new epoch
    // (production epochs are seconds apart; a coalesced watch cannot happen).
    fwd_tx.send(None).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    fwd_tx.send(Some(FakeForwarder { taken: false })).unwrap();
    ext_rx
        .wait_for(|p| *p == Some(6000))
        .await
        .expect("the pinned port is re-granted once free");
    out_rx
        .wait_for(|o| matches!(o, Some(PortFollowOutcome::Kept { port: 6000 })))
        .await
        .expect("re-granting the pinned port is a Kept outcome");

    task.abort();
    assert!(
        suggested_seen.lock().unwrap().iter().all(|&s| s == 6000),
        "a pinned rule only ever requests its pin, never suggested=0: {:?}",
        suggested_seen.lock().unwrap()
    );
}

#[tokio::test]
async fn supervise_forward_disabled_policy_never_resuggests() {
    // Disabled follow: every epoch asks for a fresh server-assigned port.
    use std::sync::Mutex;

    use crate::portfollow::{PortFollowConfig, PortFollowPolicy};
    use crate::supervisor::{ExternalPort, ReleaseGate, supervise_forward};

    #[derive(Clone)]
    struct FakeForwarder(u16);
    struct FakePort(u16);
    impl ExternalPort for FakePort {
        fn external_port(&self) -> u16 {
            self.0
        }

        async fn shutdown(self) {}
    }

    let (fwd_tx, fwd_rx) = tokio::sync::watch::channel::<Option<FakeForwarder>>(None);
    let (ext_tx, mut ext_rx) = tokio::sync::watch::channel::<Option<u16>>(None);
    let (out_tx, _out_rx) = tokio::sync::watch::channel(None);
    let suggested_seen = Arc::new(Mutex::new(Vec::<u16>::new()));

    let config = PortFollowConfig {
        policy: PortFollowPolicy::Disabled,
        ..PortFollowConfig::default()
    };
    let task = {
        let suggested_seen = Arc::clone(&suggested_seen);
        tokio::spawn(async move {
            supervise_forward(
                fwd_rx,
                ext_tx,
                out_tx,
                config,
                ReleaseGate::default(),
                move |f: FakeForwarder, suggested: u16| {
                    let suggested_seen = Arc::clone(&suggested_seen);
                    async move {
                        suggested_seen.lock().unwrap().push(suggested);
                        Ok(FakePort(f.0))
                    }
                },
            )
            .await;
        })
    };

    fwd_tx.send(Some(FakeForwarder(5000))).unwrap();
    ext_rx.changed().await.unwrap();
    fwd_tx.send(None).unwrap();
    ext_rx.changed().await.unwrap();
    fwd_tx.send(Some(FakeForwarder(9999))).unwrap();
    ext_rx.changed().await.unwrap();
    assert_eq!(*ext_rx.borrow(), Some(9999));

    task.abort();
    assert_eq!(
        *suggested_seen.lock().unwrap(),
        vec![0, 0],
        "Disabled never re-suggests a previous port"
    );
}

#[tokio::test]
async fn supervise_forward_retries_a_transient_failure_within_the_epoch() {
    // A transient (non-conflict) failure right after connect must not leave the
    // forward dead for the whole epoch: it retries with a jittered backoff and
    // recovers without waiting for the next reconnect.
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::portfollow::{PortFollowConfig, PortFollowOutcome};
    use crate::supervisor::{ExternalPort, ReleaseGate, supervise_forward};

    #[derive(Clone)]
    struct FakeForwarder;
    struct FakePort(u16);
    impl ExternalPort for FakePort {
        fn external_port(&self) -> u16 {
            self.0
        }

        async fn shutdown(self) {}
    }

    let (fwd_tx, fwd_rx) = tokio::sync::watch::channel::<Option<FakeForwarder>>(None);
    let (ext_tx, mut ext_rx) = tokio::sync::watch::channel::<Option<u16>>(None);
    let (out_tx, out_rx) = tokio::sync::watch::channel(None);
    let attempts = Arc::new(AtomicUsize::new(0));

    let config = PortFollowConfig {
        retry_base: std::time::Duration::from_millis(1),
        retry_max: std::time::Duration::from_millis(5),
        ..PortFollowConfig::default()
    };
    let task = {
        let attempts = Arc::clone(&attempts);
        tokio::spawn(async move {
            supervise_forward(
                fwd_rx,
                ext_tx,
                out_tx,
                config,
                ReleaseGate::default(),
                move |_f: FakeForwarder, _suggested: u16| {
                    let attempts = Arc::clone(&attempts);
                    async move {
                        if attempts.fetch_add(1, Ordering::SeqCst) < 2 {
                            return Err(SdkError::PortForward(
                                warren_net::PortForwardError::Timeout,
                            ));
                        }
                        Ok(FakePort(5000))
                    }
                },
            )
            .await;
        })
    };

    fwd_tx.send(Some(FakeForwarder)).unwrap();
    let granted = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        ext_rx.wait_for(|p| p.is_some()),
    )
    .await;
    assert!(
        granted.is_ok(),
        "the forward recovered within the epoch (no reconnect happened)"
    );
    assert!(
        attempts.load(Ordering::SeqCst) >= 3,
        "it retried past the transient failures"
    );
    assert_eq!(
        *out_rx.borrow(),
        Some(PortFollowOutcome::Changed {
            previous: None,
            port: 5000
        }),
        "the eventual grant is surfaced"
    );
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_serves_both_socks_and_http_listeners() {
    // Exercises the dual-listener serve epoch (the `select!` two-branch path):
    // both stable addresses accept once the tunnel is up.
    let listeners = crate::proxy::ProxyListeners::bind(&warren_net::ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        http: Some("127.0.0.1:0".parse().unwrap()),
        ..Default::default()
    })
    .await
    .unwrap();
    let socks_addr = listeners.socks5_addr();
    let http_addr = listeners.http_addr().unwrap();

    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let keep_open = Arc::new(tokio::sync::Notify::new());
    let task = tokio::spawn(async move {
        supervise_proxy(
            listeners,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let keep_open = Arc::clone(&keep_open);
                async move {
                    Ok::<_, SdkError>(EstablishedTunnel {
                        sink: ClosableSink { close: keep_open },
                        local_ip: "10.66.0.2".parse().unwrap(),
                        prefix: 24,
                        gateway: "10.66.0.1".parse().unwrap(),
                        ipv6: None,
                    })
                }
            },
            || {},
        )
        .await;
    });

    assert!(proxy_accepts(socks_addr).await, "SOCKS5 listener is live");
    assert!(proxy_accepts(http_addr).await, "HTTP listener is live");
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_failover_rotates_past_a_broken_exit() {
    // Two candidate "exits": index 0 always fails to connect (a broken exit
    // like prod SG), index 1 connects. The closure is the one of
    // start_proxy_supervised_failover, over the same rotation: a candidate
    // that fails is set aside, so the supervisor must pass 0 and succeed on 1.
    let socks_listener = socks_only_listeners().await;
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let rotation = crate::rotation::SharedRotation::new(vec![[0; 16], [1; 16]]);
    let (ok_tx, mut ok_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    let keep_open = Arc::new(tokio::sync::Notify::new());

    let task = tokio::spawn(async move {
        supervise_proxy(
            socks_listener,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let rotation = rotation.clone();
                let ok_tx = ok_tx.clone();
                let keep_open = Arc::clone(&keep_open);
                async move {
                    rotation
                        .dial(|idx| {
                            let ok_tx = ok_tx.clone();
                            let keep_open = Arc::clone(&keep_open);
                            async move {
                                if idx == 0 {
                                    return Err(SdkError::NoMultihopExit);
                                }
                                let _ = ok_tx.send(idx);
                                Ok(EstablishedTunnel {
                                    sink: ClosableSink { close: keep_open },
                                    local_ip: "10.66.0.2".parse().unwrap(),
                                    prefix: 24,
                                    gateway: "10.66.0.1".parse().unwrap(),
                                    ipv6: None,
                                })
                            }
                        })
                        .await
                }
            },
            || {},
        )
        .await;
    });

    let success_idx = tokio::time::timeout(std::time::Duration::from_secs(5), ok_rx.recv())
        .await
        .expect("failover reached a working exit in time")
        .expect("a connect succeeded");
    assert_eq!(
        success_idx, 1,
        "failover rotated past the broken exit 0 to the working exit 1"
    );
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_failover_rotates_on_drain() {
    // Two candidate exits, BOTH connect fine. Exit 0 signals a maintenance
    // DRAIN; exit 1 does not. The failover `on_drain` must set the draining
    // exit aside so the proactive reconnect goes 0 -> 1 directly, instead of
    // waiting for the draining exit's hard-close to produce the `Err` that the
    // broken-exit path relies on.
    let socks_listener = socks_only_listeners().await;
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let rotation = crate::rotation::SharedRotation::new(vec![[0; 16], [1; 16]]);
    let leaving = rotation.clone();
    let (used_tx, mut used_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    let keep_open = Arc::new(tokio::sync::Notify::new());

    let task = tokio::spawn(async move {
        supervise_proxy(
            socks_listener,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let rotation = rotation.clone();
                let used_tx = used_tx.clone();
                let keep_open = Arc::clone(&keep_open);
                async move {
                    rotation
                        .dial(|idx| {
                            let _ = used_tx.send(idx);
                            let close = Arc::clone(&keep_open);
                            async move {
                                Ok(EstablishedTunnel {
                                    // Exit 0 drains immediately; exit 1 never drains.
                                    sink: DrainingSink {
                                        close,
                                        drain_rx: make_drain_rx(idx == 0),
                                    },
                                    local_ip: "10.66.0.2".parse().unwrap(),
                                    prefix: 24,
                                    gateway: "10.66.0.1".parse().unwrap(),
                                    ipv6: None,
                                })
                            }
                        })
                        .await
                }
            },
            // The failover datapath's on_drain: leave the draining exit.
            move || leaving.leave_exit(),
        )
        .await;
    });

    let first = tokio::time::timeout(std::time::Duration::from_secs(5), used_rx.recv())
        .await
        .expect("first connect in time")
        .expect("first idx");
    assert_eq!(first, 0, "first dial is exit 0");
    let second = tokio::time::timeout(std::time::Duration::from_secs(5), used_rx.recv())
        .await
        .expect("the drain must trigger a reconnect in time")
        .expect("second idx");
    assert_eq!(
        second, 1,
        "the drain advisory must move the failover 0 -> 1 (both exits connect; \
         only the drain, via on_drain, sets exit 0 aside)"
    );

    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_failover_sticks_with_a_working_exit_across_a_drop() {
    // The failover closure over its rotation, and exit 0 always works. After
    // a healthy session drops, the supervisor must reconnect on the SAME exit
    // 0 (stable egress), not move away: a candidate is set aside when its
    // connect fails, never on a mere drop.
    let socks_listener = socks_only_listeners().await;
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let rotation = crate::rotation::SharedRotation::new(vec![[0; 16], [1; 16]]);
    let (used_tx, mut used_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    let (close_tx, mut close_rx) =
        tokio::sync::mpsc::unbounded_channel::<Arc<tokio::sync::Notify>>();

    let task = tokio::spawn(async move {
        supervise_proxy(
            socks_listener,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let rotation = rotation.clone();
                let used_tx = used_tx.clone();
                let close_tx = close_tx.clone();
                async move {
                    rotation
                        .dial(|idx| {
                            let used_tx = used_tx.clone();
                            let close_tx = close_tx.clone();
                            async move {
                                if idx != 0 {
                                    return Err(SdkError::NoMultihopExit);
                                }
                                // Exit 0 works: hand the test a fresh close
                                // handle for this session so it can drop it,
                                // and report the idx used.
                                let close = Arc::new(tokio::sync::Notify::new());
                                let _ = close_tx.send(Arc::clone(&close));
                                let _ = used_tx.send(idx);
                                Ok(EstablishedTunnel {
                                    sink: ClosableSink { close },
                                    local_ip: "10.66.0.2".parse().unwrap(),
                                    prefix: 24,
                                    gateway: "10.66.0.1".parse().unwrap(),
                                    ipv6: None,
                                })
                            }
                        })
                        .await
                }
            },
            || {},
        )
        .await;
    });

    // Cycle 1: connected on exit 0.
    let used1 = tokio::time::timeout(std::time::Duration::from_secs(5), used_rx.recv())
        .await
        .expect("first connect happened")
        .expect("idx");
    let close1 = close_rx.recv().await.expect("close handle 1");
    assert_eq!(used1, 0);

    // Drop the healthy session; the supervisor reconnects.
    close1.notify_one();
    let used2 = tokio::time::timeout(std::time::Duration::from_secs(5), used_rx.recv())
        .await
        .expect("reconnected after the drop")
        .expect("idx");
    assert_eq!(
        used2, 0,
        "a healthy drop reconnects on the SAME exit (stable egress), no rotation"
    );
    task.abort();
}

/// An exhaustion refusal reaches the rotation twice: the dial failed, and the
/// supervisor then asks to leave that exit. The two signals must cost one
/// candidate: the next exit of the list is dialed, never the one after it.
#[tokio::test(flavor = "multi_thread")]
async fn supervisor_failover_moves_to_the_next_exit_on_an_exhaustion_refusal() {
    use warren_transport::{MultihopError, SetupError};

    let socks_listener = socks_only_listeners().await;
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let rotation = crate::rotation::SharedRotation::new(vec![[0; 16], [1; 16], [2; 16]]);
    let leaving = rotation.clone();
    let (ok_tx, mut ok_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    let keep_open = Arc::new(tokio::sync::Notify::new());

    let task = tokio::spawn(async move {
        supervise_proxy(
            socks_listener,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let rotation = rotation.clone();
                let ok_tx = ok_tx.clone();
                let keep_open = Arc::clone(&keep_open);
                async move {
                    rotation
                        .dial(|idx| {
                            let ok_tx = ok_tx.clone();
                            let keep_open = Arc::clone(&keep_open);
                            async move {
                                if idx == 0 {
                                    return Err(SdkError::Multihop(MultihopError::Setup(
                                        SetupError::IpExhausted,
                                    )));
                                }
                                let _ = ok_tx.send(idx);
                                Ok(EstablishedTunnel {
                                    sink: ClosableSink { close: keep_open },
                                    local_ip: "10.66.0.2".parse().unwrap(),
                                    prefix: 24,
                                    gateway: "10.66.0.1".parse().unwrap(),
                                    ipv6: None,
                                })
                            }
                        })
                        .await
                }
            },
            move || leaving.leave_exit(),
        )
        .await;
    });

    let reached = tokio::time::timeout(std::time::Duration::from_secs(5), ok_rx.recv())
        .await
        .expect("the failover reached a working exit in time")
        .expect("a connect succeeded");
    assert_eq!(
        reached, 1,
        "the exit after the refusing one, none passed over"
    );
    task.abort();
}

/// A supervised failover whose dials follow a script, for the tests that read
/// the order of its dials.
struct ScriptedFailover {
    task: tokio::task::JoinHandle<()>,
    /// The candidate of each dial and the instant it started, in order.
    dialed: tokio::sync::mpsc::UnboundedReceiver<(usize, tokio::time::Instant)>,
    /// The close handle of each session that came up.
    sessions: tokio::sync::mpsc::UnboundedReceiver<Arc<tokio::sync::Notify>>,
    _state: tokio::sync::watch::Receiver<ConnectionState>,
}

/// The closure of `start_proxy_supervised_failover` over `rotation`, where
/// dial number `n` (from 0) connects when `script[n]` says so, as does every
/// dial past the end of the script.
async fn scripted_failover(
    rotation: crate::rotation::SharedRotation,
    script: &'static [bool],
) -> ScriptedFailover {
    answering_failover(rotation, move |n, _| {
        if script.get(n).copied().unwrap_or(true) {
            Ok(())
        } else {
            Err(SdkError::NoMultihopExit)
        }
    })
    .await
}

/// The closure of `start_proxy_supervised_failover` over `rotation`, where
/// `answer` decides each dial from its rank (from 0) and its candidate.
async fn answering_failover(
    rotation: crate::rotation::SharedRotation,
    answer: impl Fn(usize, usize) -> Result<(), SdkError> + Send + Sync + 'static,
) -> ScriptedFailover {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let socks_listener = socks_only_listeners().await;
    let (state_tx, state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (dialed_tx, dialed) =
        tokio::sync::mpsc::unbounded_channel::<(usize, tokio::time::Instant)>();
    let answer = Arc::new(answer);
    let (sessions_tx, sessions) =
        tokio::sync::mpsc::unbounded_channel::<Arc<tokio::sync::Notify>>();
    let dials = Arc::new(AtomicUsize::new(0));
    let leaving = rotation.clone();

    let task = tokio::spawn(async move {
        supervise_proxy(
            socks_listener,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let rotation = rotation.clone();
                let dialed_tx = dialed_tx.clone();
                let sessions_tx = sessions_tx.clone();
                let dials = Arc::clone(&dials);
                let answer = Arc::clone(&answer);
                async move {
                    rotation
                        .dial(|idx| {
                            let n = dials.fetch_add(1, Ordering::SeqCst);
                            let _ = dialed_tx.send((idx, tokio::time::Instant::now()));
                            let answered = answer(n, idx);
                            let sessions_tx = sessions_tx.clone();
                            async move {
                                answered?;
                                let close = Arc::new(tokio::sync::Notify::new());
                                let _ = sessions_tx.send(Arc::clone(&close));
                                Ok(EstablishedTunnel {
                                    sink: ClosableSink { close },
                                    local_ip: "10.66.0.2".parse().unwrap(),
                                    prefix: 24,
                                    gateway: "10.66.0.1".parse().unwrap(),
                                    ipv6: None,
                                })
                            }
                        })
                        .await
                }
            },
            move || leaving.leave_exit(),
        )
        .await;
    });
    ScriptedFailover {
        task,
        dialed,
        sessions,
        _state: state_rx,
    }
}

/// The candidates of the next `count` dials. Ten seconds bound each one: the
/// redial schedule spaces attempts by seconds, and a dial that waited for a
/// candidate's five minutes aside would never arrive.
async fn next_dials(run: &mut ScriptedFailover, count: usize) -> Vec<usize> {
    let mut order = Vec::new();
    for _ in 0..count {
        let (idx, _) = tokio::time::timeout(std::time::Duration::from_secs(10), run.dialed.recv())
            .await
            .expect("the next dial came at the redial pace")
            .expect("the supervisor is running");
        order.push(idx);
    }
    order
}

/// Waits for the next session of `run`, and returns it with the dials made
/// since the last read, each with the time it started after `since`. Twenty
/// seconds bound the wait: four times the grace an exit that restarts gets.
async fn dials_until_the_next_session(
    run: &mut ScriptedFailover,
    since: tokio::time::Instant,
) -> (Arc<tokio::sync::Notify>, Vec<(usize, Duration)>) {
    let session = tokio::time::timeout(Duration::from_secs(20), run.sessions.recv())
        .await
        .expect("a session came up in time")
        .expect("the supervisor is running");
    let mut dials = Vec::new();
    while let Ok((idx, at)) = run.dialed.try_recv() {
        dials.push((idx, at.saturating_duration_since(since)));
    }
    (session, dials)
}

/// A failover over `exits` where the first candidate refuses every dial until
/// the instant the test writes in the handle returned with it, and the others
/// always answer.
async fn failover_whose_first_exit_can_be_down(
    exits: Vec<[u8; 16]>,
) -> (
    ScriptedFailover,
    Arc<std::sync::Mutex<Option<tokio::time::Instant>>>,
) {
    let down_until = Arc::new(std::sync::Mutex::new(None::<tokio::time::Instant>));
    let rotation = crate::rotation::SharedRotation::new(exits);
    let run = answering_failover(rotation, {
        let down_until = Arc::clone(&down_until);
        move |_, idx| {
            let down = idx == 0
                && down_until
                    .lock()
                    .unwrap()
                    .is_some_and(|until| tokio::time::Instant::now() < until);
            if down {
                Err(SdkError::NoMultihopExit)
            } else {
                Ok(())
            }
        }
    })
    .await;
    (run, down_until)
}

/// The exit that carries the session restarts: it closes the session and
/// refuses every dial for a second and a half. Another exit of the list
/// answers the whole time, and the client stays where it was: every redial
/// goes to the exit that carried the session, and the session comes back on
/// it. The fifth redial starts 1.75 s after the first at the earliest, so
/// whatever the schedule draws, one of them finds the exit back.
#[tokio::test(start_paused = true)]
async fn supervisor_failover_stays_on_its_exit_across_a_restart_shorter_than_the_grace() {
    let restart = Duration::from_millis(1500);
    let (mut run, down_until) = failover_whose_first_exit_can_be_down(vec![[0; 16], [1; 16]]).await;
    let started = tokio::time::Instant::now();
    let (session, first) = dials_until_the_next_session(&mut run, started).await;
    assert_eq!(first, vec![(0, Duration::ZERO)]);

    let ended = tokio::time::Instant::now();
    *down_until.lock().unwrap() = Some(ended + restart);
    session.notify_one();
    let (_session, redials) = dials_until_the_next_session(&mut run, ended).await;

    assert!(
        redials.iter().all(|&(idx, _)| idx == 0),
        "the other exit was dialed while the first restarted: {redials:?}"
    );
    assert!(
        redials.len() >= 2,
        "a refused redial, then the one that connects: {redials:?}"
    );
    let (_, back) = redials[redials.len() - 1];
    assert!(
        back >= restart && back < crate::rotation::RESTART_GRACE,
        "back on the exit once it answers again, {back:?} after the session ended"
    );
    run.task.abort();
}

/// The exit that carried the session is gone for good and refuses every dial.
/// It is redialed for the grace an exit that restarts gets, and the next exit
/// of the list is dialed when that grace is over, without a pause of its own
/// beyond the first step of the redial schedule.
#[tokio::test(start_paused = true)]
async fn supervisor_failover_moves_to_the_next_exit_when_a_refusal_outlasts_the_grace() {
    let grace = crate::rotation::RESTART_GRACE;
    let (mut run, down_until) = failover_whose_first_exit_can_be_down(vec![[0; 16], [1; 16]]).await;
    let started = tokio::time::Instant::now();
    let (session, _) = dials_until_the_next_session(&mut run, started).await;

    let ended = tokio::time::Instant::now();
    *down_until.lock().unwrap() = Some(ended + Duration::from_secs(3600));
    session.notify_one();
    let (_session, redials) = dials_until_the_next_session(&mut run, ended).await;

    let (moved, kept) = redials.split_last().expect("the session came from a dial");
    assert!(
        kept.len() >= 2 && kept.iter().all(|&(idx, _)| idx == 0),
        "the exit that carried the session is redialed through the grace: {redials:?}"
    );
    assert!(
        kept.iter().all(|&(_, at)| at <= grace),
        "no redial of that exit starts past the grace: {redials:?}"
    );
    let &(idx, at) = moved;
    assert_eq!(idx, 1, "then the next exit of the list: {redials:?}");
    assert!(
        at >= grace && at <= grace + warren_transport::redial_policy::REDIAL_BACKOFF.base,
        "dialed when the grace is over, {at:?} after the session ended"
    );
    run.task.abort();
}

/// An exit that never carried a session of this client gets no grace: its
/// first refusal sends the dial to the next exit of the list.
#[tokio::test(start_paused = true)]
async fn supervisor_failover_gives_no_grace_to_an_exit_that_carried_no_session() {
    let (mut run, down_until) = failover_whose_first_exit_can_be_down(vec![[0; 16], [1; 16]]).await;
    let started = tokio::time::Instant::now();
    *down_until.lock().unwrap() = Some(started + Duration::from_secs(3600));
    let (_session, dials) = dials_until_the_next_session(&mut run, started).await;
    assert_eq!(dials, vec![(0, Duration::ZERO), (1, Duration::ZERO)]);
    run.task.abort();
}

/// The exit that carried the session answers its redial with a refusal that
/// asks for another exit (it drains, its address pool is exhausted). That is
/// no restart: the next exit is dialed at once, with no grace.
#[tokio::test(start_paused = true)]
async fn supervisor_failover_gives_no_grace_to_a_refusal_that_asks_for_another_exit() {
    use warren_transport::{MultihopError, SetupError};

    let rotation = crate::rotation::SharedRotation::new(vec![[0; 16], [1; 16]]);
    // Dial 0 carries the first session on exit 0; from then on exit 0 refuses.
    let mut run = answering_failover(rotation, |n, idx| {
        if n > 0 && idx == 0 {
            Err(SdkError::Multihop(MultihopError::Setup(
                SetupError::IpExhausted,
            )))
        } else {
            Ok(())
        }
    })
    .await;
    let started = tokio::time::Instant::now();
    let (session, _) = dials_until_the_next_session(&mut run, started).await;

    let ended = tokio::time::Instant::now();
    session.notify_one();
    let (_session, redials) = dials_until_the_next_session(&mut run, ended).await;

    let order: Vec<usize> = redials.iter().map(|&(idx, _)| idx).collect();
    assert_eq!(order, vec![0, 1], "one refusal, then the next exit");
    let (_, at) = redials[1];
    assert!(
        at <= warren_transport::redial_policy::REDIAL_BACKOFF.base,
        "dialed at the redial pace, {at:?} after the session ended"
    );
    run.task.abort();
}

/// The list holds one candidate (one exit asked for) and its exit is down for
/// eight seconds, longer than the grace. The candidate is then set aside and
/// stays the one dialed, at the supervisor's redial pace: being set aside
/// orders candidates, it never delays a dial.
#[tokio::test(start_paused = true)]
async fn supervisor_failover_redials_its_only_candidate_while_its_exit_is_down() {
    let down = Duration::from_secs(8);
    let grace = crate::rotation::RESTART_GRACE;
    let (mut run, down_until) = failover_whose_first_exit_can_be_down(vec![[0; 16]]).await;
    let started = tokio::time::Instant::now();
    let (session, _) = dials_until_the_next_session(&mut run, started).await;

    let ended = tokio::time::Instant::now();
    *down_until.lock().unwrap() = Some(ended + down);
    session.notify_one();
    let (_session, redials) = dials_until_the_next_session(&mut run, ended).await;

    assert!(
        redials.iter().all(|&(idx, _)| idx == 0),
        "the only candidate: {redials:?}"
    );
    let past_the_grace = redials.iter().filter(|&&(_, at)| at > grace).count();
    assert!(
        past_the_grace >= 2,
        "set aside when the grace ended, and still dialed until it answers: {redials:?}"
    );
    let (_, back) = redials[redials.len() - 1];
    assert!(
        back >= down && back <= down + grace,
        "back at the redial pace once the exit answers, {back:?} after the session ended"
    );
    run.task.abort();
}

/// Every candidate failed inside the time a candidate stays set aside: the
/// walk keeps turning over the list at the redial pace, the candidate that
/// has waited longest first, until one answers.
#[tokio::test(flavor = "multi_thread")]
async fn supervisor_failover_keeps_dialing_when_every_candidate_is_set_aside() {
    let rotation = crate::rotation::SharedRotation::new(vec![[0; 16], [1; 16]]);
    let mut run = scripted_failover(rotation, &[false, false, false, true]).await;

    assert_eq!(
        next_dials(&mut run, 4).await,
        vec![0, 1, 0, 1],
        "both exits refused, and each is dialed again in turn"
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), run.sessions.recv())
        .await
        .expect("a session came up in time")
        .expect("the session");
    run.task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_retries_past_failed_attempts_then_connects() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let socks_listener = socks_only_listeners().await;
    let stable_addr = socks_listener.socks5_addr();

    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let attempts = Arc::new(AtomicUsize::new(0));

    let task = {
        let attempts = Arc::clone(&attempts);
        // Keeps the eventual success session's read side open (never closes).
        let keep_open = Arc::new(tokio::sync::Notify::new());
        tokio::spawn(async move {
            supervise_proxy(
                socks_listener,
                None,
                None,
                crate::supervisor::SupervisorOutputs {
                    wake: Default::default(),
                    egress_probe: crate::supervisor::EgressProbeArm::Off,
                    reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                    epoch_end_tx: tokio::sync::watch::channel(None).0,
                    state_tx,
                    forwarder_tx: tokio::sync::watch::channel(None).0,
                    metrics_tx: tokio::sync::watch::channel(None).0,
                    migration_tx: tokio::sync::watch::channel(None).0,
                    fatal_tx: tokio::sync::watch::channel(None).0,
                },
                crate::supervisor::EpochGuards {
                    pre_migrate: None,
                    network_watch: None,
                    ..Default::default()
                },
                move || {
                    let attempts = Arc::clone(&attempts);
                    let keep_open = Arc::clone(&keep_open);
                    async move {
                        // Fail the first two attempts, then establish: exercises the
                        // backoff/retry branch and the recovery to Connected.
                        if attempts.fetch_add(1, Ordering::SeqCst) < 2 {
                            return Err(SdkError::NoMultihopExit);
                        }
                        Ok(EstablishedTunnel {
                            sink: ClosableSink { close: keep_open },
                            local_ip: "10.66.0.2".parse().unwrap(),
                            prefix: 24,
                            gateway: "10.66.0.1".parse().unwrap(),
                            ipv6: None,
                        })
                    }
                },
                || {},
            )
            .await;
        })
    };

    // The supervisor must retry past the two failures (with backoff) and make
    // the third, successful attempt rather than giving up after the first.
    let reached = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while attempts.load(Ordering::SeqCst) < 3 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        reached.is_ok(),
        "supervisor retried past the failures to a successful connect"
    );
    // A successful (third) attempt means the serve loop is now live on the
    // stable address; a bare TCP connect to it succeeds.
    assert!(proxy_accepts(stable_addr).await, "stable listener is live");
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_emits_structured_migration_events_on_drain() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::portfollow::{MigrationEvent, MigrationOutcome};

    // Exit 0 drains; the migration proceeds (no gate) onto exit 1. The host app
    // must see MORE than the bare `Draining` state: a structured event carrying
    // the advisory's fields, first `Migrating`, then `Completed` once the
    // reconnect lands.
    let socks_listener = socks_only_listeners().await;
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (migration_tx, mut migration_rx) =
        tokio::sync::watch::channel::<Option<MigrationEvent>>(None);
    let cursor = Arc::new(AtomicUsize::new(0));
    let drain_cursor = Arc::clone(&cursor);
    let keep_open = Arc::new(tokio::sync::Notify::new());

    let task = tokio::spawn(async move {
        supervise_proxy(
            socks_listener,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let cursor = Arc::clone(&cursor);
                let keep_open = Arc::clone(&keep_open);
                async move {
                    let idx = cursor.load(Ordering::Relaxed) % 2;
                    Ok::<_, SdkError>(EstablishedTunnel {
                        sink: DrainingSink {
                            close: Arc::clone(&keep_open),
                            drain_rx: make_drain_rx(idx == 0),
                        },
                        local_ip: "10.66.0.2".parse().unwrap(),
                        prefix: 24,
                        gateway: "10.66.0.1".parse().unwrap(),
                        ipv6: None,
                    })
                }
            },
            move || {
                drain_cursor.fetch_add(1, Ordering::Relaxed);
            },
        )
        .await;
    });

    // A watch channel coalesces, so the first value this observer sees is
    // whichever one was last published: asserting that it is `Migrating` would
    // be asserting that the reconnect is slower than this poll.
    let first = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        migration_rx.wait_for(|e| e.is_some()),
    )
    .await
    .expect("a migration event is emitted on drain")
    .expect("watch alive")
    .expect("event");
    assert_eq!(
        (first.deadline_unix_secs, first.reason_code),
        (1, 0),
        "the event exposes the drain advisory's fields"
    );
    assert!(
        matches!(
            first.outcome,
            MigrationOutcome::Migrating | MigrationOutcome::Completed
        ),
        "a drain advisory opens a migration, it never cancels one: {first:?}"
    );

    let completed = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        migration_rx.wait_for(|e| {
            matches!(
                e,
                Some(MigrationEvent {
                    outcome: MigrationOutcome::Completed,
                    ..
                })
            )
        }),
    )
    .await
    .expect("the post-drain reconnect emits a Completed migration event")
    .expect("watch alive")
    .expect("event");
    assert_eq!(
        (completed.deadline_unix_secs, completed.reason_code),
        (1, 0),
        "and it still carries the advisory the migration answered"
    );
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_gate_veto_cancels_the_migration_and_keeps_serving() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::portfollow::{MigrationEvent, MigrationOutcome};

    // The reserve-then-switch gate refuses every candidate (all pinned ports
    // conflicted): the migration must be CANCELLED, the cursor must NOT rotate,
    // no reconnect happens, and the current (draining) session keeps serving.
    let socks_listener = socks_only_listeners().await;
    let stable_addr = socks_listener.socks5_addr();
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (migration_tx, mut migration_rx) =
        tokio::sync::watch::channel::<Option<MigrationEvent>>(None);
    let connects = Arc::new(AtomicUsize::new(0));
    let rotations = Arc::new(AtomicUsize::new(0));
    let rotations_in = Arc::clone(&rotations);
    let keep_open = Arc::new(tokio::sync::Notify::new());

    let task = {
        let connects = Arc::clone(&connects);
        tokio::spawn(async move {
            supervise_proxy(
                socks_listener,
                None,
                None,
                crate::supervisor::SupervisorOutputs {
                    wake: Default::default(),
                    egress_probe: crate::supervisor::EgressProbeArm::Off,
                    reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                    epoch_end_tx: tokio::sync::watch::channel(None).0,
                    state_tx,
                    forwarder_tx: tokio::sync::watch::channel(None).0,
                    metrics_tx: tokio::sync::watch::channel(None).0,
                    migration_tx,
                    fatal_tx: tokio::sync::watch::channel(None).0,
                },
                crate::supervisor::EpochGuards {
                    pre_migrate: Some(Box::new(|_advisory| Box::pin(async { false }))),
                    network_watch: None,
                    ..Default::default()
                },
                move || {
                    let connects = Arc::clone(&connects);
                    let keep_open = Arc::clone(&keep_open);
                    async move {
                        connects.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, SdkError>(EstablishedTunnel {
                            sink: DrainingSink {
                                close: Arc::clone(&keep_open),
                                drain_rx: make_drain_rx(true),
                            },
                            local_ip: "10.66.0.2".parse().unwrap(),
                            prefix: 24,
                            gateway: "10.66.0.1".parse().unwrap(),
                            ipv6: None,
                        })
                    }
                },
                move || {
                    rotations_in.fetch_add(1, Ordering::SeqCst);
                },
            )
            .await;
        })
    };

    let event = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        migration_rx.wait_for(|e| e.is_some()),
    )
    .await
    .expect("the cancelled migration is surfaced in time")
    .expect("watch alive")
    .expect("event");
    assert_eq!(
        event.outcome,
        MigrationOutcome::CancelledPortConflict,
        "an all-candidates-conflicted verdict surfaces as a cancellation"
    );

    // The refusal must not have torn the session down or rotated the cursor.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        connects.load(Ordering::SeqCst),
        1,
        "no reconnect: the client stays on the draining exit"
    );
    assert_eq!(
        rotations.load(Ordering::SeqCst),
        0,
        "the failover cursor does not rotate on a cancelled migration"
    );
    assert!(
        proxy_accepts(stable_addr).await,
        "the current session keeps serving after the cancellation"
    );
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervisor_gate_approval_lets_the_migration_proceed() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    // The gate grants (pre-flight reserved the pinned ports on the candidate):
    // the migration proceeds exactly like the no-gate path, rotating the cursor.
    let socks_listener = socks_only_listeners().await;
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let cursor = Arc::new(AtomicUsize::new(0));
    let drain_cursor = Arc::clone(&cursor);
    let (used_tx, mut used_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
    let keep_open = Arc::new(tokio::sync::Notify::new());

    let task = tokio::spawn(async move {
        supervise_proxy(
            socks_listener,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: Some(Box::new(|_advisory| Box::pin(async { true }))),
                network_watch: None,
                ..Default::default()
            },
            move || {
                let cursor = Arc::clone(&cursor);
                let used_tx = used_tx.clone();
                let keep_open = Arc::clone(&keep_open);
                async move {
                    let idx = cursor.load(Ordering::Relaxed) % 2;
                    let _ = used_tx.send(idx);
                    Ok::<_, SdkError>(EstablishedTunnel {
                        sink: DrainingSink {
                            close: Arc::clone(&keep_open),
                            drain_rx: make_drain_rx(idx == 0),
                        },
                        local_ip: "10.66.0.2".parse().unwrap(),
                        prefix: 24,
                        gateway: "10.66.0.1".parse().unwrap(),
                        ipv6: None,
                    })
                }
            },
            move || {
                drain_cursor.fetch_add(1, Ordering::Relaxed);
            },
        )
        .await;
    });

    let first = tokio::time::timeout(std::time::Duration::from_secs(5), used_rx.recv())
        .await
        .expect("first connect in time")
        .expect("first idx");
    assert_eq!(first, 0);
    let second = tokio::time::timeout(std::time::Duration::from_secs(5), used_rx.recv())
        .await
        .expect("the approved migration reconnects in time")
        .expect("second idx");
    assert_eq!(second, 1, "the approved migration rotated to the candidate");
    task.abort();
}

/// Builds a `VerifiedExit` pointing at an in-process fake multihop exit.
pub(crate) fn fake_verified_exit(
    addr: SocketAddr,
    keys: &warren_test_support::MultihopExitKeys,
) -> VerifiedExit {
    VerifiedExit {
        exit_id: keys.exit_id,
        exit_ed25519_pubkey: keys.ed25519_pubkey,
        exit_x25519_multihop_pubkey: keys.x25519_pubkey,
        endpoint: addr,
        endpoint_v6: None,
        country: "ZZ".to_owned(),
        asn: 0,
        city: "Test".to_owned(),
        weight: 100,
        dns_disabled: false,
        cover_domain: None,
        tcp_fallback: false,
        edge_cert_sha256: None,
        exit_mlkem768_pubkey: None,
    }
}

/// A client that reaches the in-process fake exits, which publish no ML-KEM
/// key (its seal floor is the classical suite) and admit the wallet-signed
/// request only (it opts into the wallet fallback).
pub(crate) fn test_client() -> DefaultClient {
    let (id, _m) = WarrenIdentity::generate();
    WarrenClient::builder()
        .identity(id)
        .api_base("https://api.example.test")
        .allow_any_server_key()
        .min_suite(warren_transport::KemSuite::Dhkem)
        // The in-process fake exits admit the wallet-signed request only.
        .session_admission(warren_transport::SessionAdmission::TokensOrWallet)
        .build()
        .expect("build")
}

#[tokio::test(flavor = "multi_thread")]
async fn sdk_default_refuses_an_exit_without_mlkem_key() {
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let exit = fake_verified_exit(addr, &keys);
    let (id, _m) = WarrenIdentity::generate();
    let client = WarrenClient::builder()
        .identity(id)
        .api_base("https://api.example.test")
        .allow_any_server_key()
        .build()
        .expect("build");

    let err = match client.connect_multihop(&exit).await {
        Ok(_) => panic!("a default client sealed a session with an exit that offers no ML-KEM key"),
        Err(e) => e,
    };

    assert!(
        matches!(
            err,
            SdkError::Multihop(warren_transport::MultihopError::PostQuantumUnavailable)
        ),
        "expected the post-quantum refusal, got {err:?}"
    );
}

/// The update verdict is the engine's: a build with the post-quantum seal
/// reselects on a seal-floor refusal, since another exit may offer a key.
#[cfg(feature = "pq-hpke")]
#[test]
fn a_seal_floor_refusal_on_a_build_with_the_seal_is_no_update() {
    let refused = SdkError::Multihop(warren_transport::MultihopError::PostQuantumUnavailable);

    assert!(refused.is_below_seal_floor());
    assert!(!refused.is_update_required());
    assert!(!SdkError::NoMultihopExit.is_below_seal_floor());
    assert!(!SdkError::NoMultihopExit.is_update_required());
}

/// An exit below the key-exchange floor asks for an update of that exit: never
/// an update of the app, never a seal-floor refusal another exit may lift.
#[test]
fn a_key_exchange_floor_refusal_asks_for_an_exit_update_only() {
    let refused = SdkError::Multihop(warren_transport::MultihopError::TlsKeyExchangeBelowFloor);

    assert!(refused.is_exit_update_required());
    assert!(!refused.is_update_required());
    assert!(!refused.is_below_seal_floor());
    assert!(!SdkError::NoMultihopExit.is_exit_update_required());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_explicit_dhkem_floor_connects_to_a_classical_only_exit() {
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let exit = fake_verified_exit(addr, &keys);
    let (id, _m) = WarrenIdentity::generate();
    let client = WarrenClient::builder()
        // The fake exit admits the wallet-signed request only.
        .session_admission(warren_transport::SessionAdmission::TokensOrWallet)
        .identity(id)
        .api_base("https://api.example.test")
        .allow_any_server_key()
        .min_suite(warren_transport::KemSuite::Dhkem)
        .build()
        .expect("build");

    let sink = client
        .connect_multihop(&exit)
        .await
        .expect("a classical floor seals with the classical suite the exit offers");

    assert_eq!(
        sink.session().assigned_ipv4(),
        std::net::Ipv4Addr::new(10, 66, 0, 2)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_multihop_against_a_fake_exit_assigns_ip() {
    // Validates the facade's multihop connect + IpAssign extraction in process
    // (otherwise only exercised by the live examples) against a fake exit that
    // completes the sealed handshake and assigns 10.66.0.2/24.
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let exit = fake_verified_exit(addr, &keys);

    let sink = test_client()
        .connect_multihop(&exit)
        .await
        .expect("multihop connect succeeds against the fake exit");
    assert_eq!(
        sink.session().assigned_ipv4(),
        std::net::Ipv4Addr::new(10, 66, 0, 2)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dial_dates_its_setup_with_the_clock_the_api_corrected() {
    // An exit refuses a setup time too far from its own, so a device whose
    // clock the API had to correct must send the corrected time there too.
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys, seen) = warren_test_support::spawn_token_multihop_exit(exit_key).await;
    let exit = fake_verified_exit(addr, &keys);
    let client = test_client();
    // 2026-01-01T00:00:00Z, read when this device believed it an hour later.
    let server_then = 1_767_225_600;
    client
        .api
        .server_clock()
        .observe_date("Thu, 01 Jan 2026 00:00:00 GMT", server_then + 3600)
        .expect("a valid Date header");
    let device_before = device_now();

    let sink = client.connect_multihop(&exit).await.expect("admitted");

    let [Some(sent)] = seen.setup_times()[..] else {
        panic!("one dated setup, got {:?}", seen.setup_times());
    };
    let behind = device_before.saturating_sub(sent);
    assert!(
        (3599..=3601).contains(&behind),
        "the setup carries the API's clock, an hour behind this device: {behind}"
    );
    drop(sink);
}

fn device_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
}

#[tokio::test(flavor = "multi_thread")]
async fn arming_the_carrier_on_a_non_cover_exit_is_inert_and_still_connects() {
    // roster v10: an exit that advertises `tcp_fallback` but carries NO cover
    // domain must keep the RPK multihop dial (the carrier needs a cover-domain
    // SNI). Arming must not divert onto the WebPKI/carrier path, which the RPK
    // fake exit would reject: this guards the `cover_domain`-gated arm in
    // `MultihopClientTunnel::connect`.
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let mut exit = fake_verified_exit(addr, &keys);
    exit.tcp_fallback = true;

    let sink = test_client()
        .connect_multihop(&exit)
        .await
        .expect("an armed carrier stays dormant on a non-cover exit and connects over UDP");
    assert_eq!(
        sink.session().assigned_ipv4(),
        std::net::Ipv4Addr::new(10, 66, 0, 2)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_multihop_with_daita_pads_the_uplink() {
    // Facade wiring: `.daita_machine(..)` makes connect_multihop spawn a DAITA
    // driver over the session and hand the sink a handle. The handshake still
    // assigns an IP, and driving real uplink traffic makes the Tamaraw machine
    // schedule cover frames the driver emits on the same tunnel.
    use warren_net::PacketSink;

    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let exit = fake_verified_exit(addr, &keys);

    let (id, _m) = WarrenIdentity::generate();
    let client = WarrenClient::builder()
        // The fake exit admits the wallet-signed request only.
        .session_admission(warren_transport::SessionAdmission::TokensOrWallet)
        .min_suite(warren_transport::KemSuite::Dhkem)
        .identity(id)
        .api_base("https://api.example.test")
        .allow_any_server_key()
        .daita_machine("tamaraw")
        .build()
        .expect("build");

    let sink = client
        .connect_multihop(&exit)
        .await
        .expect("daita multihop connect assigns an IP");
    assert_eq!(
        sink.session().assigned_ipv4(),
        std::net::Ipv4Addr::new(10, 66, 0, 2)
    );
    // The connect's own first frame is cover too; only the driver's count.
    let cover_at_connect = sink.session().metrics_snapshot().cover_packets_sent;

    for _ in 0..40u8 {
        let mut pkt = vec![0x45u8];
        pkt.extend_from_slice(&[0u8; 64]);
        let _ = sink.send_packet(&pkt).await;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert!(
        sink.session().metrics_snapshot().cover_packets_sent > cover_at_connect,
        "the DAITA driver must emit uplink cover traffic"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_multihop_with_an_unknown_daita_machine_is_rejected() {
    // A machine name outside the curated pool surfaces a typed, no-log error
    // (the name is a public protocol label), after the handshake succeeded.
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let exit = fake_verified_exit(addr, &keys);

    let (id, _m) = WarrenIdentity::generate();
    let client = WarrenClient::builder()
        // The fake exit admits the wallet-signed request only.
        .session_admission(warren_transport::SessionAdmission::TokensOrWallet)
        .min_suite(warren_transport::KemSuite::Dhkem)
        .identity(id)
        .api_base("https://api.example.test")
        .allow_any_server_key()
        .daita_machine("does-not-exist")
        .build()
        .expect("build");

    match client.connect_multihop(&exit).await {
        Err(SdkError::UnknownDaitaMachine { name }) => assert_eq!(name, "does-not-exist"),
        Err(other) => panic!("expected UnknownDaitaMachine, got {other:?}"),
        Ok(_) => panic!("unknown DAITA machine must fail"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn start_proxy_reports_a_listener_bind_failure() {
    // A SOCKS5 listen address that cannot bind (already in use) surfaces as the
    // documented SdkError::Proxy, before any tunnel work.
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let exit = fake_verified_exit(addr, &keys);

    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let busy = occupied.local_addr().unwrap();
    let cfg = warren_net::ProxyConfig {
        socks5: busy,
        ..Default::default()
    };

    match test_client()
        .start_proxy_supervised(&Circuit::SingleHop(exit.clone()), &cfg)
        .await
    {
        Err(SdkError::Proxy(_)) => {}
        Err(other) => panic!("expected SdkError::Proxy, got {other:?}"),
        Ok(_) => panic!("binding an occupied port must fail"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn supervised_proxy_reaches_connected_against_a_fake_exit() {
    // Full supervised facade wiring in process: bind listener, background
    // establish over the fake exit, report Connected on the state watch.
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let exit = fake_verified_exit(addr, &keys);

    let cfg = warren_net::ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    };
    let handle = test_client()
        .start_proxy_supervised(&Circuit::SingleHop(exit.clone()), &cfg)
        .await
        .expect("supervised proxy binds");

    let mut rx = handle.watch_state();
    let connected = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if *rx.borrow_and_update() == ConnectionState::Connected {
                return true;
            }
            if rx.changed().await.is_err() {
                return false;
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        connected,
        "the supervised proxy reaches Connected against the fake exit"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn start_proxy_against_a_fake_exit_is_connected() {
    // The non-supervised datapath sets up over the fake exit and reports a
    // live tunnel (the proxy listener is bound and the state is Connected).
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let exit = fake_verified_exit(addr, &keys);
    let cfg = warren_net::ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    };
    let handle = test_client()
        .start_proxy(&Circuit::SingleHop(exit.clone()), &cfg)
        .await
        .expect("proxy datapath starts over the fake exit");
    assert_eq!(handle.state(), TunnelState::Connected);
    // The multihop datapath exposes live session metrics (epoch 0 at setup).
    let m = handle.metrics().expect("multihop proxy exposes metrics");
    assert_eq!(m.epoch, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn start_proxy_bonded_with_one_member_connects() {
    // The bundle-of-one is a transparent wrapper (warren-core's n=1 case): the
    // bonded datapath sets up over the fake exit and reports a live tunnel. The
    // n>=2 striping/merge logic is covered by the BondedPacketSink unit test.
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let exit = fake_verified_exit(addr, &keys);
    let cfg = warren_net::ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    };
    let handle = test_client()
        .start_proxy_bonded(&Circuit::SingleHop(exit.clone()), 1, &cfg)
        .await
        .expect("bonded proxy datapath starts over the fake exit");
    assert_eq!(handle.state(), TunnelState::Connected);
}

#[tokio::test(flavor = "multi_thread")]
async fn connect_multihop_bonded_treats_zero_members_as_one() {
    // Direct test of the bonding builder's `n.max(1)` guard: requesting zero
    // members must still produce a single-member bundle (one real tunnel), not an
    // empty sink. The fake exit serves exactly one connection, so n=1-effective is
    // what this can assert in-process.
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let exit = fake_verified_exit(addr, &keys);
    let bonded = test_client()
        .connect_multihop_bonded(&exit, 0)
        .await
        .expect("bonded connect over the fake exit");
    assert_eq!(bonded.len(), 1, "n=0 is clamped to a single member");
    assert!(!bonded.is_empty());
}

#[tokio::test]
async fn start_proxy_refuses_a_dns_disabled_exit_without_a_resolver() {
    // The guard must fire before any connect attempt, so an unroutable address
    // never matters: a dns_disabled exit with no override resolver is rejected.
    let exit = VerifiedExit {
        exit_id: [0u8; 16],
        exit_ed25519_pubkey: [0u8; 32],
        exit_x25519_multihop_pubkey: [0u8; 32],
        endpoint: "203.0.113.1:443".parse().unwrap(),
        endpoint_v6: None,
        country: "ZZ".to_owned(),
        asn: 0,
        city: "Test".to_owned(),
        weight: 1,
        dns_disabled: true,
        cover_domain: None,
        tcp_fallback: false,
        edge_cert_sha256: None,
        exit_mlkem768_pubkey: None,
    };
    let cfg = warren_net::ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    };
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        test_client().start_proxy(&Circuit::SingleHop(exit.clone()), &cfg),
    )
    .await
    .expect("the guard returns immediately, well before any connect timeout");
    match result {
        Err(SdkError::ExitDnsDisabled) => {}
        Err(other) => panic!("expected ExitDnsDisabled, got {other:?}"),
        Ok(_) => panic!("a dns_disabled exit without a resolver must be refused"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forward_port_is_refused_when_exit_lacks_port_forward_capability() {
    // doc 79: the port-forward offer is gated on the selected exit's advertised
    // NAT-PMP capability. When the exit does not run NAT-PMP, the SDK must
    // refuse the mapping up front with a clear typed error, without emitting a
    // request the exit would reject. This is the datapath-facing half of the
    // gate; ExitQuery::with_require_port_forward covers selection.
    let sink = ClosableSink {
        close: Arc::new(tokio::sync::Notify::new()),
    };
    let gw = std::net::Ipv4Addr::new(10, 66, 0, 1);
    let config =
        warren_net::NetstackConfig::new(std::net::Ipv4Addr::new(10, 66, 0, 2), 16, gw, 1280);
    let (connector, _alive) = warren_net::spawn_over_sink(Arc::new(sink), config);
    let forwarder = crate::proxy::ProxyForwarder {
        connector,
        gateway: gw,
        port_forward_supported: false,
        entitlements: None,
        session: std::sync::Weak::new(),
    };
    let err = forwarder
        .forward_port(
            warren_net::MapProto::Tcp,
            8080,
            "127.0.0.1:9000".parse().unwrap(),
        )
        .await
        .expect_err("a non-capable exit must refuse the forward");
    assert!(
        matches!(err, SdkError::PortForwardUnsupported),
        "gate must fail closed with the typed capability error, got {err:?}"
    );
}

/// A transport that is never actually called by these builder tests.
struct NullTransport;

impl HttpTransport for NullTransport {
    async fn execute(&self, _req: HttpRequest) -> Result<HttpResponse, TransportError> {
        Err(TransportError::Io("unused".into()))
    }
}

#[test]
fn builder_constructs_with_identity() {
    let (id, _m) = WarrenIdentity::generate();
    let addr = id.address();
    let client = WarrenClient::builder()
        .identity(id)
        .api_base("https://api.example.test")
        .allow_any_server_key()
        .build()
        .expect("build");
    assert_eq!(client.api().address(), addr);
}

#[test]
fn trust_anchors_pin_every_server_key_and_root_of_the_set() {
    let anchors = crate::product::TrustAnchors {
        server_pubkeys_hex: vec!["aa".repeat(32), "bb".repeat(32)],
        multihop_root_pubkeys_hex: vec!["cc".repeat(32), "dd".repeat(32)],
        composite_environment: None,
    };
    let (id, _m) = WarrenIdentity::generate();

    let client = WarrenClient::builder()
        .identity(id)
        .api_base("https://api.example.test")
        .trust_anchors(&anchors)
        .build()
        .expect("a pinned client builds");

    assert_eq!(client.server_pubkey_pins, anchors.server_pubkeys_hex);
    assert_eq!(
        client.multihop_root_pubkey_pins,
        anchors.multihop_root_pubkeys_hex
    );
    assert!(client.api.followed_anchors().is_none());
}

#[test]
fn trust_anchors_of_a_shipped_environment_read_the_v3_directory() {
    let anchors = crate::product::TrustAnchors::resolve(crate::product::Channel::Beta, None, None)
        .expect("beta is provisioned");
    let (id, _m) = WarrenIdentity::generate();

    let client = WarrenClient::builder()
        .identity(id)
        .api_base("https://api.example.test")
        .trust_anchors(&anchors)
        .build()
        .expect("a pinned client builds");

    assert!(
        client
            .api
            .followed_anchors()
            .and_then(warren_api::FollowedAnchors::directory_trust)
            .is_some()
    );
}

#[test]
fn request_ipv6_is_off_by_default_and_opt_in() {
    let (id, _m) = WarrenIdentity::generate();
    let default = WarrenClient::builder()
        .identity(id)
        .api_base("https://api.example.test")
        .allow_any_server_key()
        .build()
        .expect("build");
    assert!(!default.wants_ipv6, "IPv6 must be opt-in");

    let (id2, _m2) = WarrenIdentity::generate();
    let enabled = WarrenClient::builder()
        .identity(id2)
        .api_base("https://api.example.test")
        .allow_any_server_key()
        .request_ipv6()
        .build()
        .expect("build");
    assert!(enabled.wants_ipv6);
}

#[test]
fn build_requires_identity() {
    let result = WarrenClient::builder()
        .api_base("https://api.example.test")
        .allow_any_server_key()
        .build_with_transport(NullTransport);
    assert!(matches!(
        result,
        Err(crate::error::BuildError::MissingIdentity)
    ));
}

#[test]
fn build_refuses_unpinned_unless_explicit() {
    let (id, _m) = WarrenIdentity::generate();
    let result = WarrenClient::builder()
        .identity(id)
        .api_base("https://api.example.test")
        .build_with_transport(NullTransport);
    assert!(matches!(
        result,
        Err(crate::error::BuildError::UnpinnedServerKey)
    ));
}

/// Builds a `VerifiedExit` with a chosen `dns_disabled` flag (other fields are
/// placeholders; only `dns_disabled` matters for the candidate filter).
fn exit_with_dns(dns_disabled: bool) -> VerifiedExit {
    VerifiedExit {
        exit_id: [0u8; 16],
        exit_ed25519_pubkey: [0u8; 32],
        exit_x25519_multihop_pubkey: [0u8; 32],
        endpoint: "127.0.0.1:443".parse().unwrap(),
        endpoint_v6: None,
        country: "ZZ".to_owned(),
        asn: 0,
        city: "Test".to_owned(),
        weight: 100,
        dns_disabled,
        cover_domain: None,
        tcp_fallback: false,
        edge_cert_sha256: None,
        exit_mlkem768_pubkey: None,
    }
}

#[test]
fn dns_capable_candidates_excludes_dns_disabled_without_an_override() {
    // A mixed list with no override must drop the dns_disabled exit so failover
    // never rotates onto one and silently breaks name resolution.
    let exits = [exit_with_dns(false), exit_with_dns(true)];
    let kept = crate::client::dns_capable_candidates(&exits, false);
    assert_eq!(kept.len(), 1);
    assert!(!kept[0].dns_disabled);
}

#[test]
fn dns_capable_candidates_keeps_all_when_an_override_is_set() {
    // With a dns_server override every exit can resolve, so none are dropped.
    let exits = [exit_with_dns(false), exit_with_dns(true)];
    let kept = crate::client::dns_capable_candidates(&exits, true);
    assert_eq!(kept.len(), 2);
}

/// The ML-KEM-768 encapsulation key length a signed seal key carries.
const MLKEM768_KEY_LEN: usize = 1184;

#[cfg(feature = "pq-hpke")]
#[test]
fn seal_capable_candidates_keep_only_the_exits_sealed_at_the_floor() {
    let sealed = VerifiedExit {
        exit_mlkem768_pubkey: Some(vec![7; MLKEM768_KEY_LEN]),
        ..exit_with_dns(false)
    };
    let exits = [exit_with_dns(false), sealed];

    let at_floor =
        crate::client::seal_capable_candidates(&exits, warren_transport::KemSuite::DEFAULT_FLOOR);
    let classical =
        crate::client::seal_capable_candidates(&exits, warren_transport::KemSuite::Dhkem);

    assert_eq!(at_floor.len(), 1);
    assert!(at_floor[0].exit_mlkem768_pubkey.is_some());
    assert_eq!(classical.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn failover_refuses_a_list_with_no_exit_at_the_seal_floor() {
    // The client seals at its default floor and no candidate offers it: the
    // failover names the refusal rather than rotating over exits every dial
    // would refuse.
    let (id, _m) = WarrenIdentity::generate();
    let client = WarrenClient::builder()
        .identity(id)
        .api_base("https://api.example.test")
        .allow_any_server_key()
        .build()
        .expect("build");
    let circuits: Vec<Circuit> = [exit_with_dns(false), exit_with_dns(false)]
        .into_iter()
        .map(Circuit::SingleHop)
        .collect();
    let cfg = warren_net::ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    };

    let result = client
        .start_proxy_supervised_failover(&circuits, &cfg)
        .await;

    assert!(matches!(
        result,
        Err(SdkError::Multihop(
            warren_transport::MultihopError::PostQuantumUnavailable
        ))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn failover_refuses_an_all_dns_disabled_list_without_an_override() {
    // After filtering, no DNS-capable candidate remains, so the supervisor fails
    // closed rather than starting a datapath that cannot resolve names.
    let client = test_client();
    let exits = [exit_with_dns(true), exit_with_dns(true)];
    let cfg = warren_net::ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    };
    let circuits: Vec<Circuit> = exits.iter().cloned().map(Circuit::SingleHop).collect();
    let result = client
        .start_proxy_supervised_failover(&circuits, &cfg)
        .await;
    assert!(matches!(result, Err(SdkError::ExitDnsDisabled)));
}

/// The supervisor races four independent epoch enders (the datapath dying, the
/// migration watchdog giving up, the in-tunnel egress probe convicting the exit,
/// a maintenance drain) and, until now, published only that the epoch ended. A
/// fleet death was therefore unattributable: every one of them reached the
/// journal as a bare `connected -> reconnecting`, which is why nobody could tell
/// a genuinely dead tunnel from a healthy one that a probe convicted. The cause
/// must reach the host before the state transition that follows it.
#[tokio::test(flavor = "multi_thread")]
async fn a_dead_datapath_is_reported_as_a_session_close_with_its_transport_reason() {
    use crate::supervisor::{EpochEndCause, supervise_proxy};

    let socks_listener = socks_only_listeners().await;
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (epoch_end_tx, mut epoch_end_rx) = tokio::sync::watch::channel(None);
    let (kill_tx, mut kill_rx) = tokio::sync::mpsc::unbounded_channel();

    let task = tokio::spawn(async move {
        supervise_proxy(
            socks_listener,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
                epoch_end_tx,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let kill_tx = kill_tx.clone();
                async move {
                    let close = Arc::new(tokio::sync::Notify::new());
                    let _ = kill_tx.send(Arc::clone(&close));
                    Ok::<_, SdkError>(EstablishedTunnel {
                        sink: ClosableSink { close },
                        local_ip: "10.66.0.2".parse().unwrap(),
                        prefix: 24,
                        gateway: "10.66.0.1".parse().unwrap(),
                        ipv6: None,
                    })
                }
            },
            || {},
        )
        .await;
    });

    let kill = tokio::time::timeout(std::time::Duration::from_secs(5), kill_rx.recv())
        .await
        .expect("first connect happened")
        .expect("kill handle");
    assert!(
        epoch_end_rx.borrow_and_update().is_none(),
        "a live epoch has not ended, so nothing is published yet"
    );

    kill.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(5), epoch_end_rx.changed())
        .await
        .expect("the epoch end is published")
        .expect("watch alive");
    let report = epoch_end_rx.borrow().expect("an ended epoch reports why");
    assert_eq!(
        report.cause,
        EpochEndCause::SessionClosed,
        "the datapath read side closing is a session death, not a probe verdict"
    );
    task.abort();
}

/// The other half of the attribution: when the in-tunnel egress probe convicts
/// the exit, the epoch must be reported as that verdict and never as a session
/// death. The two demand opposite fixes (one is a real dead exit, the other is a
/// working tunnel torn down), so conflating them is what kept this class of
/// failure undiagnosed.
#[tokio::test(flavor = "multi_thread")]
async fn an_egress_probe_conviction_is_reported_as_such_not_as_a_session_close() {
    use crate::supervisor::{EpochEndCause, supervise_proxy};

    let socks_listener = socks_only_listeners().await;
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (epoch_end_tx, mut epoch_end_rx) = tokio::sync::watch::channel(None);
    // Each epoch publishes its escalation notifier here, so the conviction the
    // real probe would raise is drivable without a resolver behind the fake
    // datapath.
    let (escalate_tx, mut escalate_rx) = tokio::sync::mpsc::unbounded_channel();
    let (kill_tx, mut kill_rx) = tokio::sync::mpsc::unbounded_channel();

    let task = tokio::spawn(async move {
        supervise_proxy(
            socks_listener,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Publish(escalate_tx),
                reconnect_request: std::sync::Arc::new(tokio::sync::Notify::new()),
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
                epoch_end_tx,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let kill_tx = kill_tx.clone();
                async move {
                    let close = Arc::new(tokio::sync::Notify::new());
                    let _ = kill_tx.send(Arc::clone(&close));
                    Ok::<_, SdkError>(EstablishedTunnel {
                        sink: ClosableSink { close },
                        local_ip: "10.66.0.2".parse().unwrap(),
                        prefix: 24,
                        gateway: "10.66.0.1".parse().unwrap(),
                        ipv6: None,
                    })
                }
            },
            || {},
        )
        .await;
    });

    let _kill = tokio::time::timeout(std::time::Duration::from_secs(5), kill_rx.recv())
        .await
        .expect("first connect happened")
        .expect("kill handle");
    let escalate = tokio::time::timeout(std::time::Duration::from_secs(5), escalate_rx.recv())
        .await
        .expect("the epoch armed its egress escalation")
        .expect("notifier");

    escalate.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(5), epoch_end_rx.changed())
        .await
        .expect("the epoch end is published")
        .expect("watch alive");
    let report = epoch_end_rx.borrow().expect("an ended epoch reports why");
    assert_eq!(
        report.cause,
        EpochEndCause::EgressDead,
        "a probe verdict must be attributable to the probe, not to the datapath"
    );
    task.abort();
}

/// A host with its own evidence rebuilds THROUGH the supervisor, so the stable
/// listeners never leave the air. Dropping the handle and building a fresh one
/// costs an application pointed at those ports every connection for the whole
/// dial, which is the outage this exists to remove.
#[tokio::test(flavor = "multi_thread")]
async fn a_host_requested_rebuild_ends_the_epoch_without_dropping_the_listener() {
    use crate::supervisor::{EpochEndCause, supervise_proxy};

    let socks_listener = socks_only_listeners().await;
    let listener_addr = socks_listener.socks5_addr();
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (epoch_end_tx, mut epoch_end_rx) = tokio::sync::watch::channel(None);
    let (kill_tx, mut kill_rx) = tokio::sync::mpsc::unbounded_channel();
    let reconnect_request = std::sync::Arc::new(tokio::sync::Notify::new());
    let host = std::sync::Arc::clone(&reconnect_request);

    let task = tokio::spawn(async move {
        supervise_proxy(
            socks_listener,
            None,
            None,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request,
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
                epoch_end_tx,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let kill_tx = kill_tx.clone();
                async move {
                    let close = Arc::new(tokio::sync::Notify::new());
                    let _ = kill_tx.send(Arc::clone(&close));
                    Ok::<_, SdkError>(EstablishedTunnel {
                        sink: ClosableSink { close },
                        local_ip: "10.66.0.2".parse().unwrap(),
                        prefix: 24,
                        gateway: "10.66.0.1".parse().unwrap(),
                        ipv6: None,
                    })
                }
            },
            || {},
        )
        .await;
    });

    let _kill = tokio::time::timeout(std::time::Duration::from_secs(5), kill_rx.recv())
        .await
        .expect("first connect happened")
        .expect("kill handle");

    host.notify_one();
    tokio::time::timeout(std::time::Duration::from_secs(5), epoch_end_rx.changed())
        .await
        .expect("the epoch end is published")
        .expect("watch alive");
    let report = epoch_end_rx.borrow().expect("an ended epoch reports why");
    assert_eq!(
        report.cause,
        EpochEndCause::HostRequested,
        "the host's own verdict must be attributable to the host"
    );
    assert_eq!(
        report.close, None,
        "the QUIC session was still open: nothing about the transport ended it"
    );

    // The point of the whole mechanism: the port an application is pointed at
    // still accepts while the supervisor rebuilds under it.
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect(listener_addr),
    )
    .await
    .expect("the listener answers during the rebuild")
    .expect("the stable listener is still bound across a host-requested rebuild");
    task.abort();
}

/// A datapath that records the epoch it was started on and serves until it is
/// killed, so the supervisor's lifecycle can be observed with no netstack, no
/// listeners and no device under it.
struct FakeDatapath {
    started: Arc<std::sync::Mutex<Vec<warren_net::EpochAddressing>>>,
    kill: Arc<tokio::sync::Notify>,
    ended: Arc<std::sync::atomic::AtomicUsize>,
}

impl FakeDatapath {
    fn new() -> Self {
        Self {
            started: Arc::new(std::sync::Mutex::new(Vec::new())),
            kill: Arc::new(tokio::sync::Notify::new()),
            ended: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }
}

impl<S: warren_net::PacketSink + 'static> crate::supervisor::EpochDatapath<S> for FakeDatapath {
    /// The generation stands in for a real forwarder: it is what the test reads
    /// off `forwarder_rx` to tell one epoch's publication from the next.
    type Forwarder = u64;

    fn start(
        &mut self,
        sink: Arc<S>,
        addressing: &warren_net::EpochAddressing,
    ) -> crate::supervisor::EpochRun<u64> {
        self.started.lock().expect("epoch log").push(*addressing);
        let kill = Arc::clone(&self.kill);
        crate::supervisor::EpochRun {
            forwarder: addressing.epoch.generation,
            probe: Box::new(|_, _, _, _| crate::supervisor::AbortOnDrop(tokio::spawn(async {}))),
            served: Box::pin(async move {
                kill.notified().await;
                // The epoch's sink dies with the epoch, as a real datapath's
                // does when its pump returns.
                drop(sink);
            }),
        }
    }

    fn end_epoch(&mut self) {
        self.ended.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Awaits the next value published on a watch, up to `budget`.
async fn next_published<T: Clone + Send + Sync + 'static>(
    rx: &mut tokio::sync::watch::Receiver<T>,
    budget: std::time::Duration,
) -> T {
    tokio::time::timeout(budget, rx.changed())
        .await
        .expect("a publication was expected")
        .expect("the supervisor is still running");
    rx.borrow_and_update().clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn supervise_datapath_starts_a_fresh_epoch_per_tunnel_and_stamps_it() {
    // The lifecycle the proxy already had, over a datapath that is not the
    // proxy: one start per tunnel, a forwarder published while it serves and
    // cleared when it dies, and a generation the device can tell epochs apart
    // by (which is what lets it make a stale sink inert).
    use std::sync::atomic::Ordering;

    let datapath = FakeDatapath::new();
    let started = Arc::clone(&datapath.started);
    let kill = Arc::clone(&datapath.kill);
    let ended = Arc::clone(&datapath.ended);
    let (state_tx, _state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (forwarder_tx, mut forwarder_rx) = tokio::sync::watch::channel(None);
    // The redial after a dead epoch is immediate (the engine's first backoff
    // draw is zero), so without a gate the supervisor can publish the next
    // forwarder before this test reads the cleared one: a watch keeps only
    // the latest value. One permit, so the first dial runs and the redial
    // waits for the test to let it.
    let dial_gate = Arc::new(tokio::sync::Semaphore::new(1));
    let connect_gate = Arc::clone(&dial_gate);

    let task = tokio::spawn(async move {
        crate::supervisor::supervise_datapath(
            datapath,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let gate = Arc::clone(&connect_gate);
                async move {
                    gate.acquire()
                        .await
                        .expect("the dial gate stays open")
                        .forget();
                    Ok::<_, SdkError>(EstablishedTunnel {
                        sink: ClosableSink {
                            close: Arc::new(tokio::sync::Notify::new()),
                        },
                        local_ip: "10.66.0.2".parse().unwrap(),
                        prefix: 24,
                        gateway: "10.66.0.1".parse().unwrap(),
                        ipv6: None,
                    })
                }
            },
            || {},
        )
        .await;
    });

    let budget = std::time::Duration::from_secs(5);
    assert_eq!(
        next_published(&mut forwarder_rx, budget).await,
        Some(1),
        "the first epoch publishes its forwarder"
    );

    // End the epoch the way a dead datapath does. A stored permit, because
    // the supervisor publishes the forwarder before it first polls the
    // epoch: a wake-only signal fired here reaches nobody.
    kill.notify_one();
    assert_eq!(
        next_published(&mut forwarder_rx, budget).await,
        None,
        "a dead datapath clears the forwarder"
    );
    dial_gate.add_permits(1);
    assert_eq!(
        next_published(&mut forwarder_rx, budget).await,
        Some(2),
        "the rebuild publishes the next epoch's forwarder"
    );

    let epochs = started.lock().expect("epoch log").clone();
    assert_eq!(epochs.len(), 2, "one start per tunnel");
    assert_eq!(epochs[0].epoch.generation, 1);
    assert_eq!(
        epochs[1].epoch.generation, 2,
        "the generation never repeats"
    );
    assert_eq!(
        epochs[1].gateway,
        "10.66.0.1".parse::<std::net::Ipv4Addr>().unwrap(),
        "each epoch carries the addressing its tunnel was assigned"
    );
    assert!(
        ended.load(Ordering::SeqCst) >= 1,
        "the datapath is told when its epoch is over"
    );

    kill.notify_waiters();
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dead_epoch_reads_as_reconnecting_through_the_redial_backoff() {
    // A short-lived session backs off before the redial (the second draw is
    // 250 to 500 ms here, up to 15 s later on): the state must not keep
    // saying Connected over a session that is gone.
    let datapath = FakeDatapath::new();
    let kill = Arc::clone(&datapath.kill);
    let (state_tx, state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (forwarder_tx, mut forwarder_rx) = tokio::sync::watch::channel(None);
    // One dial at a time, so no publication is overwritten before it is read.
    let dial_gate = Arc::new(tokio::sync::Semaphore::new(1));
    let connect_gate = Arc::clone(&dial_gate);
    let task = tokio::spawn(async move {
        crate::supervisor::supervise_datapath(
            datapath,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || {
                let gate = Arc::clone(&connect_gate);
                async move {
                    gate.acquire()
                        .await
                        .expect("the dial gate stays open")
                        .forget();
                    Ok::<_, SdkError>(EstablishedTunnel {
                        sink: ClosableSink {
                            close: Arc::new(tokio::sync::Notify::new()),
                        },
                        local_ip: "10.66.0.2".parse().unwrap(),
                        prefix: 24,
                        gateway: "10.66.0.1".parse().unwrap(),
                        ipv6: None,
                    })
                }
            },
            || {},
        )
        .await;
    });
    let budget = std::time::Duration::from_secs(5);
    assert_eq!(next_published(&mut forwarder_rx, budget).await, Some(1));
    // The first flap redials at once; the second backs off.
    kill.notify_one();
    assert_eq!(next_published(&mut forwarder_rx, budget).await, None);
    dial_gate.add_permits(1);
    assert_eq!(next_published(&mut forwarder_rx, budget).await, Some(2));

    kill.notify_one();
    assert_eq!(next_published(&mut forwarder_rx, budget).await, None);

    assert_ne!(
        *state_rx.borrow(),
        ConnectionState::Connected,
        "the epoch is over before the backoff starts"
    );
    kill.notify_waiters();
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervise_datapath_ends_the_epoch_on_a_host_request() {
    // The host's own verdict, reported apart from the exit's: a device that
    // knows it is carrying nothing asks for a rebuild, and the cause published
    // says the exit was not the suspect.
    let datapath = FakeDatapath::new();
    let kill = Arc::clone(&datapath.kill);
    let (epoch_end_tx, mut epoch_end_rx) = tokio::sync::watch::channel(None);
    let reconnect = Arc::new(tokio::sync::Notify::new());
    let host = Arc::clone(&reconnect);

    let task = tokio::spawn(async move {
        crate::supervisor::supervise_datapath(
            datapath,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: reconnect,
                epoch_end_tx,
                state_tx: tokio::sync::watch::channel(ConnectionState::Connecting).0,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx: tokio::sync::watch::channel(None).0,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || async move {
                Ok::<_, SdkError>(EstablishedTunnel {
                    sink: ClosableSink {
                        close: Arc::new(tokio::sync::Notify::new()),
                    },
                    local_ip: "10.66.0.2".parse().unwrap(),
                    prefix: 24,
                    gateway: "10.66.0.1".parse().unwrap(),
                    ipv6: None,
                })
            },
            || {},
        )
        .await;
    });

    // Raised repeatedly: the request only lands once an epoch is racing it, and
    // a stored permit is honoured by the next epoch either way.
    let end = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            host.notify_one();
            if let Ok(Ok(())) = tokio::time::timeout(
                std::time::Duration::from_millis(100),
                epoch_end_rx.changed(),
            )
            .await
                && let Some(end) = *epoch_end_rx.borrow_and_update()
            {
                return end;
            }
        }
    })
    .await
    .expect("the host request ends an epoch");

    assert_eq!(
        end.cause,
        crate::supervisor::EpochEndCause::HostRequested,
        "the host's verdict is published as its own cause"
    );
    kill.notify_waiters();
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn supervise_datapath_never_starts_a_datapath_on_a_fatal_verdict() {
    use warren_transport::{FatalCause, MultihopError, SetupError};

    let datapath = FakeDatapath::new();
    let started = Arc::clone(&datapath.started);
    let (state_tx, state_rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
    let (fatal_tx, fatal_rx) = tokio::sync::watch::channel(None);

    let task = tokio::spawn(async move {
        crate::supervisor::supervise_datapath(
            datapath,
            crate::supervisor::SupervisorOutputs {
                wake: Default::default(),
                egress_probe: crate::supervisor::EgressProbeArm::Off,
                reconnect_request: Arc::new(tokio::sync::Notify::new()),
                epoch_end_tx: tokio::sync::watch::channel(None).0,
                state_tx,
                forwarder_tx: tokio::sync::watch::channel(None).0,
                metrics_tx: tokio::sync::watch::channel(None).0,
                migration_tx: tokio::sync::watch::channel(None).0,
                fatal_tx,
            },
            crate::supervisor::EpochGuards {
                pre_migrate: None,
                network_watch: None,
                ..Default::default()
            },
            move || async move {
                Err::<EstablishedTunnel<ClosableSink>, SdkError>(SdkError::Multihop(
                    MultihopError::Setup(SetupError::Rejected),
                ))
            },
            || {},
        )
        .await;
    });

    tokio::time::timeout(std::time::Duration::from_secs(5), task)
        .await
        .expect("a fatal verdict stops the supervisor instead of looping")
        .expect("the supervisor task joined cleanly");
    assert_eq!(
        *state_rx.borrow(),
        ConnectionState::Failed,
        "the terminal state is Failed on any datapath"
    );
    assert_eq!(*fatal_rx.borrow(), Some(FatalCause::NotAuthorized));
    assert!(
        started.lock().expect("epoch log").is_empty(),
        "no epoch is started when no tunnel was established"
    );
}

/// A device that keeps state across epochs and stamps each epoch's sink with
/// its generation, the shape [`warren_net::EpochPacketDevice`] documents: a
/// sink from a replaced epoch must be inert rather than write into the live
/// one.
#[derive(Clone)]
struct FakeDevice(Arc<FakeDeviceInner>);

#[derive(Default)]
struct FakeDeviceInner {
    /// The generation of the epoch currently being served.
    current: std::sync::atomic::AtomicU64,
    epochs: std::sync::Mutex<Vec<warren_net::EpochAddressing>>,
    /// Downlink packets the device accepted from the live epoch.
    delivered: std::sync::Mutex<Vec<Vec<u8>>>,
    /// Packets a stale sink was handed, dropped and counted.
    stale_sends: std::sync::atomic::AtomicUsize,
}

impl FakeDevice {
    fn new() -> Self {
        Self(Arc::new(FakeDeviceInner::default()))
    }

    fn epochs(&self) -> Vec<warren_net::EpochAddressing> {
        self.0.epochs.lock().expect("epoch log").clone()
    }

    fn delivered(&self) -> Vec<Vec<u8>> {
        self.0.delivered.lock().expect("delivered").clone()
    }

    fn stale_sends(&self) -> usize {
        self.0.stale_sends.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// One epoch's device-side sink, stamped with the generation it belongs to.
struct FakeEpochSink {
    device: Arc<FakeDeviceInner>,
    generation: u64,
}

impl FakeEpochSink {
    fn is_current(&self) -> bool {
        self.device
            .current
            .load(std::sync::atomic::Ordering::SeqCst)
            == self.generation
    }
}

impl warren_net::PacketSink for FakeEpochSink {
    async fn send_packet(&self, packet: &[u8]) -> Result<(), warren_net::NetError> {
        if !self.is_current() {
            // A stale epoch's downlink must not reach the device's clients, and
            // must not be reported as a failure either: the epoch it belonged
            // to is simply over.
            self.device
                .stale_sends
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Ok(());
        }
        self.device
            .delivered
            .lock()
            .expect("delivered")
            .push(packet.to_vec());
        Ok(())
    }

    async fn recv_packet(&self) -> Result<bytes::Bytes, warren_net::NetError> {
        if !self.is_current() {
            return Err(warren_net::NetError::EngineStopped);
        }
        // The device has nothing of its own to send in these tests; a real one
        // would hand over its clients' uplink packets here.
        std::future::pending().await
    }

    fn max_payload(&self) -> usize {
        1280
    }
}

/// The device's control plane: flows that answer a DNS query the way the exit
/// resolver would, so the in-tunnel egress probe over a fake exit stays alive.
#[derive(Clone)]
struct FakeDeviceUdp;

struct EchoingResolverFlow {
    query: Option<bytes::Bytes>,
}

impl warren_net::UdpFlow for EchoingResolverFlow {
    async fn send_to(
        &self,
        _data: bytes::Bytes,
        _dst: SocketAddr,
    ) -> Result<(), warren_net::NetError> {
        Ok(())
    }

    async fn recv_from(&mut self) -> Option<(bytes::Bytes, SocketAddr)> {
        match self.query.take() {
            Some(_) => None,
            None => std::future::pending().await,
        }
    }
}

impl warren_net::UdpOpener for FakeDeviceUdp {
    type Flow = EchoingResolverFlow;

    async fn open_udp(&self) -> Result<EchoingResolverFlow, warren_net::NetError> {
        Ok(EchoingResolverFlow { query: None })
    }
}

impl warren_net::EpochPacketDevice for FakeDevice {
    type Sink = FakeEpochSink;
    type Udp = FakeDeviceUdp;

    fn begin_epoch(
        &self,
        addressing: warren_net::EpochAddressing,
    ) -> (FakeEpochSink, FakeDeviceUdp) {
        self.0.current.store(
            addressing.epoch.generation,
            std::sync::atomic::Ordering::SeqCst,
        );
        self.0.epochs.lock().expect("epoch log").push(addressing);
        (
            FakeEpochSink {
                device: Arc::clone(&self.0),
                generation: addressing.epoch.generation,
            },
            FakeDeviceUdp,
        )
    }
}

fn test_addressing(generation: u64) -> warren_net::EpochAddressing {
    warren_net::EpochAddressing {
        epoch: warren_net::EpochId {
            exit: warren_net::ExitId::UNKNOWN,
            generation,
        },
        ipv4: "10.66.0.2".parse().unwrap(),
        prefix: 24,
        gateway: "10.66.0.1".parse().unwrap(),
        ipv6: None,
    }
}

#[tokio::test]
async fn a_stale_epoch_sink_is_inert_while_the_live_one_serves() {
    // The contract `begin_epoch` documents, with a device that implements it:
    // the supervisor may drop a replaced epoch's sink after the next one has
    // started, so that sink must write nothing and end its own pump.
    use warren_net::{EpochPacketDevice, PacketSink};

    let device = FakeDevice::new();
    let (stale, _udp) = device.begin_epoch(test_addressing(1));
    let (live, _udp2) = device.begin_epoch(test_addressing(2));

    stale
        .send_packet(b"from the epoch that ended")
        .await
        .expect("a stale sink reports success and drops");
    live.send_packet(b"from the live epoch")
        .await
        .expect("the live sink carries");

    assert_eq!(
        device.delivered(),
        vec![b"from the live epoch".to_vec()],
        "only the current epoch reaches the device's clients"
    );
    assert_eq!(device.stale_sends(), 1, "the stale packet is counted");
    assert!(
        matches!(
            stale.recv_packet().await,
            Err(warren_net::NetError::EngineStopped)
        ),
        "a stale sink ends the pump that still holds it"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_supervised_packet_datapath_connects_and_renumbers_the_device_on_a_rebuild() {
    // The whole seam in one run: a device is handed an epoch over a real sealed
    // tunnel, learns the addresses the exit assigned, and is told about the
    // fresh ones when the datapath rebuilds.
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    // The looping exit, because the rebuild is a second dial: the single-accept
    // fake would leave the redial hanging.
    let (addr, keys, observer) =
        warren_test_support::spawn_migratable_multihop_exit(exit_key, true).await;
    let exit = fake_verified_exit(addr, &keys);
    let device = FakeDevice::new();

    let handle = test_client()
        .start_packet_datapath_supervised(
            &Circuit::SingleHop(exit),
            device.clone(),
            &crate::client::PacketDatapathConfig::default(),
        )
        .await
        .expect("the supervised packet datapath starts");

    let mut state_rx = handle.watch_state();
    await_connected(&mut state_rx, std::time::Duration::from_secs(10)).await;

    let first = handle
        .addressing()
        .expect("the epoch published its addresses");
    assert_eq!(first.epoch.generation, 1, "the first epoch is generation 1");
    assert_eq!(
        first.epoch.exit.as_bytes(),
        &keys.exit_id,
        "the epoch names the exit it actually reached"
    );
    assert_eq!(
        first.ipv4,
        "10.66.0.2".parse::<std::net::Ipv4Addr>().unwrap()
    );
    assert_eq!(
        first.gateway,
        "10.66.0.1".parse::<std::net::Ipv4Addr>().unwrap()
    );

    handle.request_reconnect();
    let mut addressing_rx = handle.watch_addressing();
    let second = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        loop {
            if let Some(a) = *addressing_rx.borrow_and_update()
                && a.epoch.generation == 2
            {
                return a;
            }
            if addressing_rx.changed().await.is_err() {
                panic!("the supervisor stopped instead of rebuilding");
            }
        }
    })
    .await
    .expect("the rebuild republishes the addressing");

    assert_eq!(
        second.epoch.exit.as_bytes(),
        &keys.exit_id,
        "the same pinned exit is redialed"
    );
    assert_eq!(
        device.epochs().len(),
        2,
        "the device was given one epoch per tunnel"
    );
    assert_eq!(
        observer.accepts(),
        2,
        "the rebuild is a fresh dial, not the same session renamed"
    );
}

/// A host whose system tunnel takes a binding (macOS, Windows).
fn a_system_tunnel() -> Option<crate::host_route::SystemTunnel> {
    Some(crate::host_route::SystemTunnel {
        binding: Some(warren_transport::SocketBypass::BoundIf(14)),
    })
}

/// A host whose routing table sends the socket into the system tunnel
/// (Linux).
fn a_routed_system_tunnel() -> Option<crate::host_route::SystemTunnel> {
    Some(crate::host_route::SystemTunnel { binding: None })
}

fn no_system_tunnel() -> Option<crate::host_route::SystemTunnel> {
    None
}

/// The userland proxy's dial to a public node, as `establish_multihop` builds
/// it, under a given view of the system tunnel.
fn userland_dial_to_a_public_node(
    system_tunnel: fn() -> Option<crate::host_route::SystemTunnel>,
    auto_local_ip: bool,
) -> warren_transport::MultihopClientTunnel {
    let mut exit = exit_with_dns(false);
    exit.endpoint = "198.51.100.7:443".parse().unwrap();
    let (identity, _mnemonic) = WarrenIdentity::generate();
    crate::supervisor::userland_multihop_dial(
        crate::supervisor::DialNesting::new(system_tunnel),
        warren_transport::MultihopClientTunnel::new(identity.signing_key()),
        &exit,
        auto_local_ip,
        false,
        None,
    )
}

#[test]
fn the_userland_proxy_dial_is_bound_into_the_system_tunnel_the_host_routes_through() {
    let dial = userland_dial_to_a_public_node(a_system_tunnel, false);
    assert_eq!(
        dial.socket_bypass(),
        Some(warren_transport::SocketBypass::BoundIf(14)),
        "the app's node is reached inside its tunnel, not on its root-only route"
    );
    assert!(
        dial.carrier_in_tunnel(),
        "and the dial starts at the size that tunnel carries"
    );
    let routed = userland_dial_to_a_public_node(a_routed_system_tunnel, false);
    assert!(
        routed.socket_bypass().is_none() && routed.carrier_in_tunnel(),
        "where routing carries the socket into the tunnel, the dial still knows it is inside"
    );
    let outside = userland_dial_to_a_public_node(no_system_tunnel, false);
    assert!(outside.socket_bypass().is_none() && !outside.carrier_in_tunnel());
}

/// The routing table's source for the app's own node is the physical card's
/// address: pinned on a socket bound into the tunnel, it would enter the
/// tunnel with a LAN source no reply can reach.
#[test]
fn a_nested_dial_takes_the_tunnels_source_not_the_physical_one() {
    assert!(!userland_dial_to_a_public_node(a_system_tunnel, true).auto_local_ip());
    assert!(
        userland_dial_to_a_public_node(a_routed_system_tunnel, true).auto_local_ip(),
        "where routing carries the socket, the routing table's source is the tunnel's"
    );
    assert!(
        userland_dial_to_a_public_node(no_system_tunnel, true).auto_local_ip(),
        "with no system tunnel the source pin is the caller's to ask"
    );
    // A datapath's own escape pins its socket to a physical link, where the
    // source asked for is the right one.
    let (identity, _mnemonic) = WarrenIdentity::generate();
    let escaped = crate::supervisor::DialCarrier {
        bypass: Some(warren_transport::SocketBypass::BoundIf(4)),
        in_system_tunnel: false,
    }
    .applied_to(
        warren_transport::MultihopClientTunnel::new(identity.signing_key()),
        true,
    );
    assert!(escaped.auto_local_ip());
}

#[test]
fn every_userland_proxy_epoch_rebinds_where_its_dial_goes() {
    fn half() -> f64 {
        0.5
    }
    let guards = crate::supervisor::EpochGuards::userland_proxy(
        crate::supervisor::DialNesting::new(a_system_tunnel),
        crate::supervisor::DrainFraction(half),
    );
    assert!(matches!(
        guards.migration.rebind_policy(),
        warren_transport::RebindPolicy::Bypass(warren_transport::SocketBypass::BoundIf(14))
    ));
    assert!(
        guards.network_watch.is_some(),
        "a moved default path rebinds"
    );
    assert!(guards.pre_migrate.is_none());
}

#[test]
fn a_carrier_bypass_reaches_the_dial_the_datapath_will_make() {
    // A device whose own clients route everything into it can capture the
    // carrier socket; the bypass is what keeps that socket on the physical
    // link, and it has to be on the dial before it binds.
    let exit = exit_with_dns(false);
    let (identity, _mnemonic) = WarrenIdentity::generate();

    let plain = crate::supervisor::multihop_dial(
        warren_transport::MultihopClientTunnel::new(identity.signing_key()),
        &exit,
        false,
        false,
        None,
        crate::supervisor::DialCarrier::default(),
    );
    assert!(
        plain.socket_bypass().is_none() && !plain.carrier_in_tunnel(),
        "a dial on a plain route marks nothing and is in no tunnel"
    );

    // Where the routing table sends the socket into the system Warren tunnel
    // there is nothing to bind, and the dial still has to start at the size
    // that tunnel carries.
    let nested = crate::supervisor::multihop_dial(
        warren_transport::MultihopClientTunnel::new(identity.signing_key()),
        &exit,
        false,
        false,
        None,
        crate::supervisor::DialCarrier {
            bypass: None,
            in_system_tunnel: true,
        },
    );
    assert!(
        nested.socket_bypass().is_none() && nested.carrier_in_tunnel(),
        "a dial inside the system tunnel is told so"
    );

    let bypass = warren_transport::SocketBypass::Fwmark(0x7761_7272);
    let marked = crate::supervisor::multihop_dial(
        warren_transport::MultihopClientTunnel::new(identity.signing_key()),
        &exit,
        false,
        false,
        None,
        crate::supervisor::DialCarrier {
            bypass: Some(bypass),
            in_system_tunnel: false,
        },
    );
    assert_eq!(
        marked.socket_bypass(),
        Some(bypass),
        "the configured bypass is carried into the dial"
    );
}

/// A device whose epoch sink hands the pump exactly one uplink packet and then
/// parks, so what the uplink does with a refused packet is observable.
#[derive(Clone, Default)]
struct OneShotUplinkDevice;

struct OneShotUplinkSink {
    handed: std::sync::atomic::AtomicBool,
}

impl warren_net::PacketSink for OneShotUplinkSink {
    async fn send_packet(&self, _packet: &[u8]) -> Result<(), warren_net::NetError> {
        Ok(())
    }

    async fn recv_packet(&self) -> Result<bytes::Bytes, warren_net::NetError> {
        if self.handed.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return std::future::pending().await;
        }
        Ok(bytes::Bytes::from_static(&[0x45, 0x00, 0x00, 0x14]))
    }

    fn max_payload(&self) -> usize {
        1280
    }
}

impl warren_net::EpochPacketDevice for OneShotUplinkDevice {
    type Sink = OneShotUplinkSink;
    type Udp = FakeDeviceUdp;

    fn begin_epoch(
        &self,
        _addressing: warren_net::EpochAddressing,
    ) -> (OneShotUplinkSink, FakeDeviceUdp) {
        (
            OneShotUplinkSink {
                handed: std::sync::atomic::AtomicBool::new(false),
            },
            FakeDeviceUdp,
        )
    }
}

/// A tunnel that refuses every datagram for its size: the DPLPMTUD shrink race,
/// which costs one packet and leaves the session carrying.
struct OverBudgetSink;

impl warren_net::PacketSink for OverBudgetSink {
    async fn send_packet(&self, _packet: &[u8]) -> Result<(), warren_net::NetError> {
        Err(warren_net::NetError::Multihop(
            warren_transport::MultihopError::SendDatagram(quinn::SendDatagramError::TooLarge),
        ))
    }

    async fn recv_packet(&self) -> Result<bytes::Bytes, warren_net::NetError> {
        std::future::pending().await
    }

    fn max_payload(&self) -> usize {
        1280
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_supervised_packet_datapath_counts_the_uplink_it_drops() {
    // A dropped packet is invisible by construction (the sender learns
    // nothing), so the count is the only evidence that separates an uplink
    // shedding packets from an exit losing them. It has to survive the epoch
    // it happened in and be readable from the handle.
    use crate::supervisor::EpochDatapath;

    let stats = Arc::new(warren_net::PumpStats::default());
    let (addressing_tx, addressing_rx) = tokio::sync::watch::channel(None);
    let mut datapath = crate::supervisor::PacketDatapath::new(
        OneShotUplinkDevice,
        addressing_tx,
        Arc::clone(&stats),
        None,
    );
    let run = EpochDatapath::<OverBudgetSink>::start(
        &mut datapath,
        Arc::new(OverBudgetSink),
        &test_addressing(1),
    );

    let mut served = run.served;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            tokio::select! {
                () = &mut served => panic!("a per-packet refusal must not end the epoch"),
                () = tokio::time::sleep(std::time::Duration::from_millis(5)) => {
                    if stats.uplink_send_dropped() >= 1 {
                        return;
                    }
                }
            }
        }
    })
    .await
    .expect("the refused packet is counted rather than swallowed");

    let handle = crate::supervisor::SupervisedPacketHandle {
        state_rx: tokio::sync::watch::channel(ConnectionState::Connecting).1,
        forwarder_rx: tokio::sync::watch::channel(None).1,
        addressing_rx,
        metrics_rx: tokio::sync::watch::channel(None).1,
        migration_rx: tokio::sync::watch::channel(None).1,
        fatal_rx: tokio::sync::watch::channel(None).1,
        epoch_end_rx: tokio::sync::watch::channel(None).1,
        reconnect_request: Arc::new(tokio::sync::Notify::new()),
        pump_stats: Arc::clone(&stats),
        handed_out: crate::supervisor::HandedOut::default(),
        task: tokio::spawn(async {}),
    };
    assert_eq!(
        handle.uplink_send_dropped(),
        1,
        "the host reads the same count the pump kept"
    );
}

#[test]
fn a_packet_datapath_reapplies_its_carrier_bypass_on_a_migration_rebind() {
    // The dial is not the only socket: a network change rebinds a fresh one,
    // and a device whose clients route everything into it captures that socket
    // unless the same escape is reapplied. A plain rebind here hairpins the
    // carrier into the tunnel it carries.
    use crate::client::{PacketDatapathConfig, packet_migration_policy};
    // A device whose clients capture nothing has no escape to reapply: its
    // rebind goes where its dial went, which is read from the host when the
    // rebind happens.
    let follows_the_host = packet_migration_policy(&PacketDatapathConfig::default());
    assert!(follows_the_host.bypass.is_none() && follows_the_host.nest.is_some());
    let bypass = warren_transport::SocketBypass::Fwmark(0x7761_7272);
    let escapes = packet_migration_policy(&PacketDatapathConfig {
        dns_override: false,
        socket_bypass: Some(bypass),
    });
    assert!(
        escapes.nest.is_none(),
        "a device with its own escape never reads the host for another binding"
    );
    assert!(
        matches!(
            packet_migration_policy(&PacketDatapathConfig {
                dns_override: false,
                socket_bypass: Some(bypass),
            })
            .rebind_policy(),
            warren_transport::RebindPolicy::Bypass(b) if b == bypass
        ),
        "the configured bypass survives the rebind"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_packet_datapath_refuses_a_dns_disabled_exit_without_an_override() {
    // Same fail-fast as the proxy datapath: an exit with no in-tunnel forwarder
    // resolves nothing, so it is refused unless the device's clients resolve
    // elsewhere.
    let exit = exit_with_dns(true);
    let cfg = crate::client::PacketDatapathConfig::default();
    match test_client()
        .start_packet_datapath_supervised(
            &Circuit::SingleHop(exit.clone()),
            FakeDevice::new(),
            &cfg,
        )
        .await
    {
        Err(SdkError::ExitDnsDisabled) => {}
        Err(other) => panic!("expected ExitDnsDisabled, got {other:?}"),
        Ok(_) => panic!("a dns-disabled exit must be refused without an override"),
    }

    let with_override = crate::client::PacketDatapathConfig {
        dns_override: true,
        socket_bypass: None,
    };
    let handle = test_client()
        .start_packet_datapath_supervised(
            &Circuit::SingleHop(exit),
            FakeDevice::new(),
            &with_override,
        )
        .await
        .expect("a device that resolves elsewhere keeps the exit in the rotation");
    handle.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bypass_this_os_cannot_honour_keeps_the_packet_datapath_down() {
    // The end of the bypass wiring: the configured value reaches the carrier
    // socket's bind, which fails closed on a variant this OS cannot honour
    // rather than binding an unmarked socket the device's clients could
    // capture. Proven from the outside: the datapath never reports Connected.
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let exit = fake_verified_exit(addr, &keys);

    #[cfg(target_vendor = "apple")]
    let unhonourable = warren_transport::SocketBypass::Fwmark(0x7761_7272);
    #[cfg(not(target_vendor = "apple"))]
    let unhonourable = warren_transport::SocketBypass::BoundIf(1);

    let handle = test_client()
        .start_packet_datapath_supervised(
            &Circuit::SingleHop(exit),
            FakeDevice::new(),
            &crate::client::PacketDatapathConfig {
                dns_override: false,
                socket_bypass: Some(unhonourable),
            },
        )
        .await
        .expect("the datapath starts; the dial is what fails");

    let mut state_rx = handle.watch_state();
    let connected = tokio::time::timeout(std::time::Duration::from_millis(1500), async {
        loop {
            if *state_rx.borrow_and_update() == ConnectionState::Connected {
                return true;
            }
            if state_rx.changed().await.is_err() {
                return false;
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        !connected,
        "an unhonourable bypass must fail the dial closed, never bind unmarked"
    );
    assert!(
        handle.addressing().is_none(),
        "nothing is published while no epoch ever ran"
    );
}

/// Waits up to `budget` for `handle` to report `want`.
async fn reaches_state(
    handle: &SupervisedProxyHandle,
    want: ConnectionState,
    budget: std::time::Duration,
) -> bool {
    let mut rx = handle.watch_state();
    tokio::time::timeout(budget, async {
        loop {
            if *rx.borrow_and_update() == want {
                return true;
            }
            if rx.changed().await.is_err() {
                return false;
            }
        }
    })
    .await
    .unwrap_or(false)
}

async fn dual_listeners() -> crate::proxy::ProxyListeners {
    crate::proxy::ProxyListeners::bind(&warren_net::ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        http: Some("127.0.0.1:0".parse().unwrap()),
        ..Default::default()
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn held_listeners_keep_their_ports_and_credentials_across_a_full_teardown() {
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    // Serves every session it is dialed with: each datapath dials its own.
    let (addr, keys, _) = warren_test_support::spawn_migratable_multihop_exit(exit_key, true).await;
    let circuit = Circuit::SingleHop(fake_verified_exit(addr, &keys));
    let listeners = dual_listeners().await;
    let socks = listeners.socks5_addr();
    let http = listeners.http_addr().unwrap();
    let creds = listeners.credentials().clone();

    let first = test_client()
        .start_proxy_supervised_on(&circuit, &listeners, None)
        .await
        .expect("first datapath");
    assert!(reaches_state(&first, ConnectionState::Connected, Duration::from_secs(10)).await);
    assert_eq!(first.local_addr(), socks);
    assert_eq!(first.http_addr(), Some(http));
    assert_eq!(first.credentials().password(), creds.password());
    drop(first);
    // Dropping the handle aborts its datapath, which lets go of the
    // listeners when the runtime next polls it: until then it still serves.
    // The gap starts when the listeners are released.
    drop(
        tokio::time::timeout(Duration::from_secs(5), listeners.serve_lease())
            .await
            .expect("the dropped datapath releases the listeners"),
    );

    // Between two datapaths no other process can take either port over.
    for held in [socks, http] {
        let squat = tokio::net::TcpListener::bind(held).await;
        assert!(squat.is_err(), "{held:?} was released between datapaths");
    }
    // A client arriving in the gap waits for the next datapath instead of
    // being refused, and that datapath answers with the same credentials.
    let waiting = tokio::spawn({
        let creds = creds.clone();
        async move { warren_net::prove_socks5_listener(socks, &creds).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!waiting.is_finished(), "nothing serves the gap");

    let second = test_client()
        .start_proxy_supervised_on(&circuit, &listeners, None)
        .await
        .expect("second datapath");
    let proof = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("the waiting client is served")
        .expect("join");
    assert!(proof.is_ok(), "{proof:?}");
    warren_net::prove_http_listener(http, &creds)
        .await
        .expect("the HTTP listener still holds the same credentials");
    drop(second);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_datapath_on_the_same_listeners_waits_for_the_first_to_stop() {
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    // Serves every session it is dialed with: each datapath dials its own.
    let (addr, keys, _) = warren_test_support::spawn_migratable_multihop_exit(exit_key, true).await;
    let circuit = Circuit::SingleHop(fake_verified_exit(addr, &keys));
    let listeners = socks_only_listeners().await;

    let first = test_client()
        .start_proxy_supervised_on(&circuit, &listeners, None)
        .await
        .expect("first datapath");
    assert!(reaches_state(&first, ConnectionState::Connected, Duration::from_secs(10)).await);
    let second = test_client()
        .start_proxy_supervised_on(&circuit, &listeners, None)
        .await
        .expect("second datapath");

    assert!(
        !reaches_state(&second, ConnectionState::Connected, Duration::from_secs(1)).await,
        "two datapaths must never race for one set of listeners"
    );
    drop(first);
    assert!(
        reaches_state(&second, ConnectionState::Connected, Duration::from_secs(10)).await,
        "the second datapath takes over once the first stopped"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_supervised_datapath_serves_only_its_own_credentials() {
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let cfg = warren_net::ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        ..Default::default()
    };
    let handle = test_client()
        .start_proxy_supervised(&Circuit::SingleHop(fake_verified_exit(addr, &keys)), &cfg)
        .await
        .expect("supervised proxy binds");
    assert!(reaches_state(&handle, ConnectionState::Connected, Duration::from_secs(10)).await);

    warren_net::prove_socks5_listener(handle.local_addr(), handle.credentials())
        .await
        .expect("the handle's credentials are the listener's");
    let stranger = warren_net::ProxyCredentials::generate();
    let refused = warren_net::socks5_connect(
        handle.local_addr(),
        &stranger,
        &warren_net::socks5::Target::Ip("10.66.0.1:9".parse().unwrap()),
    )
    .await;
    assert!(
        matches!(refused, Err(warren_net::Socks5ClientError::AuthRefused)),
        "{refused:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn configured_credentials_are_the_ones_served() {
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
    let chosen = warren_net::ProxyCredentials::new("operator", "a long operator secret").unwrap();
    let cfg = warren_net::ProxyConfig {
        socks5: "127.0.0.1:0".parse().unwrap(),
        credentials: Some(chosen.clone()),
        ..Default::default()
    };
    let handle = test_client()
        .start_proxy(&Circuit::SingleHop(fake_verified_exit(addr, &keys)), &cfg)
        .await
        .expect("proxy datapath starts");

    assert_eq!(handle.credentials().username(), "operator");
    warren_net::prove_socks5_listener(handle.local_addr(), &chosen)
        .await
        .expect("the configured credentials are served");
}

#[tokio::test(flavor = "multi_thread")]
async fn start_proxy_supervised_on_refuses_a_dns_disabled_exit_without_a_resolver() {
    // Refused before any dial, so the exit need not exist.
    let keys = warren_test_support::MultihopExitKeys {
        ed25519_pubkey: [0u8; 32],
        x25519_pubkey: [0u8; 32],
        exit_id: [0u8; 16],
    };
    let mut exit = fake_verified_exit("203.0.113.1:443".parse().unwrap(), &keys);
    exit.dns_disabled = true;
    let listeners = socks_only_listeners().await;

    let refused = test_client()
        .start_proxy_supervised_on(&Circuit::SingleHop(exit), &listeners, None)
        .await;

    assert!(
        matches!(refused, Err(SdkError::ExitDnsDisabled)),
        "a dns_disabled exit without a resolver must be refused"
    );
}

mod session_token_dials {
    //! The facade's dials present the wallet's anonymous tokens: the wallet's
    //! real `TokenManager` minting against a fake issuer (the HTTP boundary),
    //! the real tunnel, and a fake exit that reads each setup request.

    use warren_test_support::issuer::{EPOCH_SECS, FakeEntitlementIssuer};
    use warren_test_support::{SeenSetup, TokenExit, spawn_token_multihop_exit};
    use warren_transport::{MultihopError, NoSessionTokenCause, SessionAdmission, SessionToken};

    use super::*;

    fn current_epochs() -> [u64; 2] {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after 1970")
            .as_secs();
        [now / EPOCH_SECS, now / EPOCH_SECS + 1]
    }

    /// A client of the wallet `seed` whose issuer mints every current epoch.
    /// Each test uses its own seed: clients of one wallet share its batch.
    fn client(
        seed: u8,
        issuer: FakeEntitlementIssuer,
        admission: SessionAdmission,
    ) -> WarrenClient<FakeEntitlementIssuer> {
        WarrenClient::builder()
            .min_suite(warren_transport::KemSuite::Dhkem)
            .identity(WarrenIdentity::from_seed(&[seed; 32]))
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .session_admission(admission)
            .build_with_transport(issuer)
            .expect("build")
    }

    fn minting() -> FakeEntitlementIssuer {
        FakeEntitlementIssuer::new(&current_epochs(), 3)
    }

    async fn exit() -> (VerifiedExit, TokenExit) {
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let (addr, keys, seen) = spawn_token_multihop_exit(exit_key).await;
        (fake_verified_exit(addr, &keys), seen)
    }

    /// A client of the wallet `seed` on the builder's default admission: no
    /// setter at all, as a consumer that never chose one.
    fn default_client(
        seed: u8,
        issuer: FakeEntitlementIssuer,
    ) -> WarrenClient<FakeEntitlementIssuer> {
        WarrenClient::builder()
            .min_suite(warren_transport::KemSuite::Dhkem)
            .identity(WarrenIdentity::from_seed(&[seed; 32]))
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .build_with_transport(issuer)
            .expect("build")
    }

    /// The single token each request presented, in order.
    fn leads(exit: &TokenExit) -> Vec<SessionToken> {
        exit.seen()
            .into_iter()
            .map(|seen| match seen {
                SeenSetup::Tokens(tokens) | SeenSetup::DetailedTokens(tokens) => {
                    assert_eq!(tokens.len(), 1, "one token per request");
                    tokens[0]
                }
                other => panic!("expected a token request, got {other:?}"),
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_presents_one_of_its_wallet_tokens_and_never_the_wallet() {
        let (exit, seen) = exit().await;
        let client = client(0x71, minting(), SessionAdmission::TokensOrWallet);

        let sink = client.connect_multihop(&exit).await.expect("admitted");

        assert_eq!(leads(&seen).len(), 1);
        assert!(sink.session().admission().is_anonymous());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn clients_of_one_wallet_never_lead_with_a_token_another_one_holds() {
        // The issuer's batch is three tokens: three live sessions hold all of
        // them, and the fourth has none left to lead with.
        let (exit, seen) = exit().await;
        let clients: Vec<_> = (0..4)
            .map(|_| client(0x72, minting(), SessionAdmission::TokensOrWallet))
            .collect();

        let mut sessions = Vec::new();
        for client in &clients {
            sessions.push(client.connect_multihop(&exit).await.expect("admitted"));
        }

        let seen = seen.seen();
        let (tokens, wallet) = seen.split_at(3);
        let mut leads: Vec<_> = tokens
            .iter()
            .map(|s| match s {
                SeenSetup::Tokens(t) | SeenSetup::DetailedTokens(t) => t[0].0,
                other => panic!("expected a token request, got {other:?}"),
            })
            .collect();
        leads.sort_unstable();
        leads.dedup();
        assert_eq!(leads.len(), 3, "three sessions, three serials");
        assert_eq!(wallet, [SeenSetup::Wallet { names_pubkey: true }]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_token_the_exit_refuses_is_walked_past() {
        let (exit, seen) = exit().await;
        let client = client(0x73, minting(), SessionAdmission::TokensOrWallet);
        let first = client.connect_multihop(&exit).await.expect("first");
        let held_elsewhere = leads(&seen)[0];
        drop(first);
        seen.hold_elsewhere(held_elsewhere);

        let sink = client.connect_multihop(&exit).await.expect("admitted");

        let leads = leads(&seen);
        assert_eq!(leads[1], held_elsewhere, "the freed token leads again");
        assert_ne!(leads[2], held_elsewhere, "then the walk moves on");
        assert!(sink.session().admission().is_anonymous());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_leg_of_a_bond_presents_the_same_token() {
        let (exit, seen) = exit().await;
        let client = client(0x74, minting(), SessionAdmission::TokensOrWallet);

        let _bond = client
            .connect_multihop_bonded(&exit, 2)
            .await
            .expect("bonded");

        let leads = leads(&seen);
        assert_eq!(leads.len(), 2);
        assert_eq!(leads[0], leads[1], "one serial, one tunnel address");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_supervised_dial_presents_a_token() {
        let (exit, seen) = exit().await;
        let client = client(0x75, minting(), SessionAdmission::TokensOrWallet);

        let tunnel = crate::supervisor::establish_multihop(
            client.auth.clone(),
            &exit,
            false,
            false,
            None,
            Arc::clone(&client.rtt_cache),
        )
        .await
        .expect("admitted");

        assert_eq!(leads(&seen).len(), 1);
        assert!(tunnel.sink.session().admission().is_anonymous());
    }

    async fn wait_until(what: &str, done: impl Fn() -> bool) {
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            while !done() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_ended_for_an_expired_lease_is_redialled_on_a_token_and_is_not_fatal() {
        let (exit, seen) = exit().await;
        seen.answer_lease_requests([Some(0)]);
        let client = client(0x7d, minting(), SessionAdmission::TokensOrWallet);
        let cfg = warren_net::ProxyConfig {
            socks5: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        };
        let handle = client
            .start_proxy_supervised(&Circuit::SingleHop(exit.clone()), &cfg)
            .await
            .expect("supervised proxy binds");
        wait_until("the lease refresh announcement", || {
            seen.lease_requests() == [None]
        })
        .await;

        seen.send_control(
            warrenguard_multihop::WarrenControlMessage::LeaseRefreshAck { status: 6 },
            Some(warrenguard_multihop::WARREN_MH_LEASE_EXPIRED),
        );

        wait_until("the redial", || seen.seen().len() == 2).await;
        assert_eq!(leads(&seen).len(), 2, "the redial presents a token again");
        wait_until("the redialled session", || {
            handle.state() == ConnectionState::Connected
        })
        .await;
        assert!(
            handle.last_fatal().is_none(),
            "an expired lease is not a rejection"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_opted_into_the_wallet_fallback_dials_on_it_when_its_issuer_mints_nothing() {
        let (exit, seen) = exit().await;
        let issuer = minting();
        issuer.ban();
        let client = client(0x76, issuer, SessionAdmission::TokensOrWallet);

        let sink = client.connect_multihop(&exit).await.expect("admitted");

        assert_eq!(seen.seen(), [SeenSetup::Wallet { names_pubkey: true }]);
        assert!(!sink.session().admission().is_anonymous());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_default_client_of_an_unsubscribed_account_contacts_no_exit_and_says_why() {
        let (exit, seen) = exit().await;
        let issuer = minting();
        issuer.unsubscribe();
        let client = default_client(0x7e, issuer);

        let result = client.connect_multihop(&exit).await;

        assert!(seen.seen().is_empty(), "no setup reached the exit");
        let err = result.map(|_| ()).expect_err("no token, no session");
        assert!(
            matches!(err, SdkError::Api(warren_api::ClientError::NotSubscribed)),
            "got {err:?}"
        );
        assert_eq!(
            err.retryability(),
            warren_transport::Retryability::Fatal(warren_transport::FatalCause::NotAuthorized)
        );
        assert!(client.not_subscribed());
        assert!(
            !err.to_string()
                .contains(&WarrenIdentity::from_seed(&[0x7e; 32]).address())
        );
    }

    /// A dial whose mint failed for a reason that says nothing about the
    /// subscription: no exit is contacted, and the verdict stays a retry.
    async fn a_transient_mint_failure_stays_a_retry(seed: u8, issuer: FakeEntitlementIssuer) {
        let (exit, seen) = exit().await;
        let client = default_client(seed, issuer);

        let err = client
            .connect_multihop(&exit)
            .await
            .map(|_| ())
            .expect_err("no token, no session");

        assert!(seen.seen().is_empty(), "no setup reached the exit");
        assert!(
            matches!(
                err,
                SdkError::Multihop(MultihopError::NoSessionToken(NoSessionTokenCause::Empty))
            ),
            "got {err:?}"
        );
        assert!(!err.retryability().is_fatal());
        assert!(!client.not_subscribed());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_issuer_answering_5xx_is_never_read_as_no_subscription() {
        let issuer = minting();
        issuer.answer_issues_with(503, "");
        a_transient_mint_failure_stays_a_retry(0x5a, issuer).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_unreachable_api_is_never_read_as_no_subscription() {
        let issuer = minting();
        issuer.set_unreachable(true);
        a_transient_mint_failure_stays_a_retry(0x5b, issuer).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_default_client_whose_clock_the_issuer_refuses_contacts_no_exit_and_says_so() {
        let (exit, seen) = exit().await;
        let issuer = minting();
        issuer.answer_issues_with(401, r#"{"error":"clock_skew"}"#);
        let client = default_client(0x5c, issuer);

        let err = client
            .connect_multihop(&exit)
            .await
            .map(|_| ())
            .expect_err("no token, no session");

        assert!(seen.seen().is_empty(), "no setup reached the exit");
        assert!(
            matches!(
                err,
                SdkError::Api(warren_api::ClientError::ClockSkew { .. })
            ),
            "got {err:?}"
        );
        assert!(!client.not_subscribed());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_tokens_only_client_without_a_token_never_names_the_wallet() {
        let (exit, seen) = exit().await;
        let issuer = minting();
        issuer.ban();
        let client = client(0x77, issuer, SessionAdmission::TokensOnly);

        let result = client.connect_multihop(&exit).await;

        // The ban the issuer answered is named, as every refusal of the
        // account's standing is.
        assert!(
            matches!(
                result,
                Err(SdkError::Api(warren_api::ClientError::Banned { .. }))
            ),
            "got {:?}",
            result.map(|_| ())
        );
        assert!(seen.seen().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_built_in_a_runtime_asks_the_issuer_before_any_dial() {
        // Issuance timing must not mirror a connect: the batch is opened when
        // the client is, and the first dial finds it being minted already.
        let client = client(0x79, minting(), SessionAdmission::TokensOrWallet);

        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while client.api().transport().directory_fetches() == 0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the issuer is asked with no dial");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_given_the_session_key_of_a_bare_signing_key_presents_tokens() {
        // A wallet handle that keeps only the derived key (the FFI one) hands
        // the session key over instead of the seed.
        let (exit, seen) = exit().await;
        let client = WarrenClient::builder()
            .min_suite(warren_transport::KemSuite::Dhkem)
            .identity(WarrenIdentity::from_signing_key(
                warren_identity::derive_node_key(&[0x7a; 32]),
            ))
            .session_blinding_key(warren_api::BlindingKey::session(&[0x7a; 32]))
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .build_with_transport(minting())
            .expect("build");

        let sink = client.connect_multihop(&exit).await.expect("admitted");

        assert_eq!(leads(&seen).len(), 1);
        assert!(sink.session().admission().is_anonymous());
    }

    #[test]
    fn a_blinding_key_of_another_class_is_refused_at_build() {
        let result = WarrenClient::builder()
            .identity(WarrenIdentity::from_signing_key(
                warren_identity::derive_node_key(&[0x7b; 32]),
            ))
            .session_blinding_key(warren_api::BlindingKey::browser_proxy(&[0x7b; 32]))
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .build_with_transport(minting());

        assert!(matches!(
            result,
            Err(crate::error::BuildError::NotASessionBlindingKey)
        ));
    }

    #[test]
    fn a_port_entitlement_key_of_another_class_is_refused_at_build() {
        let result = WarrenClient::builder()
            .identity(WarrenIdentity::from_signing_key(
                warren_identity::derive_node_key(&[0x7b; 32]),
            ))
            .port_entitlement_blinding_key(warren_api::BlindingKey::session(&[0x7b; 32]))
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .build_with_transport(minting());

        assert!(matches!(
            result,
            Err(crate::error::BuildError::NotAPortEntitlementBlindingKey)
        ));
    }

    #[test]
    fn a_client_of_a_bare_signing_key_forwards_on_the_entitlement_key_it_is_handed() {
        // The FFI wallet handle keeps the derived keys, never the seed.
        let build = |key: Option<warren_api::BlindingKey>| {
            let mut builder = WarrenClient::builder()
                .identity(WarrenIdentity::from_signing_key(
                    warren_identity::derive_node_key(&[0x7c; 32]),
                ))
                .api_base("https://api.example.test")
                .allow_any_server_key();
            if let Some(key) = key {
                builder = builder.port_entitlement_blinding_key(key);
            }
            builder.build_with_transport(minting()).expect("build")
        };

        let handed = build(Some(warren_api::BlindingKey::port_entitlement(&[0x7c; 32])));
        let bare = build(None);

        assert!(handed.port_entitlements.is_some());
        assert!(
            bare.port_entitlements.is_none(),
            "no seed and no key: nothing to derive the wallet's batch from"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_built_from_a_signing_key_contacts_no_exit() {
        // No seed, no blinding key: nothing to mint the wallet's batch with,
        // and on the default admission nothing else to present.
        let (exit, seen) = exit().await;
        let client = WarrenClient::builder()
            .min_suite(warren_transport::KemSuite::Dhkem)
            .identity(WarrenIdentity::from_signing_key(
                warren_identity::derive_node_key(&[0x78; 32]),
            ))
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .build_with_transport(minting())
            .expect("build");

        let result = client.connect_multihop(&exit).await;

        assert!(
            matches!(
                result,
                Err(SdkError::Multihop(MultihopError::NoSessionToken(
                    NoSessionTokenCause::Empty
                )))
            ),
            "got {:?}",
            result.map(|_| ())
        );
        assert!(seen.seen().is_empty(), "no setup reached the exit");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_built_from_a_signing_key_opted_into_the_fallback_dials_on_the_wallet() {
        let (exit, seen) = exit().await;
        let client = WarrenClient::builder()
            .min_suite(warren_transport::KemSuite::Dhkem)
            .identity(WarrenIdentity::from_signing_key(
                warren_identity::derive_node_key(&[0x7b; 32]),
            ))
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .session_admission(SessionAdmission::TokensOrWallet)
            .build_with_transport(minting())
            .expect("build");

        client.connect_multihop(&exit).await.expect("admitted");

        assert_eq!(seen.seen(), [SeenSetup::Wallet { names_pubkey: true }]);
    }
}

/// Standing aside is opt-in and checks the host route against the client's own
/// API: a proxy not built for it never stands aside.
#[test]
fn only_a_client_built_to_stand_aside_checks_the_host_route() {
    let (id, _m) = WarrenIdentity::generate();
    let aside = WarrenClient::builder()
        .identity(id)
        .api_base("https://api.example.test")
        .allow_any_server_key()
        .stand_aside_behind_system_warren()
        .build()
        .expect("build");

    assert_eq!(
        aside.stand_aside_api_base.as_deref(),
        Some("https://api.example.test")
    );
    assert_eq!(test_client().stand_aside_api_base, None);
}

mod device_registry {
    //! The client registers its kept install identity with the account's
    //! device registry (warren-core doc 115) through the wallet's real token
    //! manager, against the fake registry of the test issuer.

    use std::path::Path;

    use warren_api::{DeviceId, DevicePlatform};
    use warren_test_support::issuer::{EPOCH_SECS, FakeEntitlementIssuer};

    use super::*;
    use crate::store::kept_device_identity;

    fn minting() -> FakeEntitlementIssuer {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after 1970")
            .as_secs();
        FakeEntitlementIssuer::new(&[now / EPOCH_SECS, now / EPOCH_SECS + 1], 3)
    }

    /// A client of the wallet `seed` keeping its device identity at `path`.
    /// Each test uses its own seed: clients of one wallet share its batch.
    fn client(
        seed: u8,
        issuer: FakeEntitlementIssuer,
        path: &Path,
    ) -> WarrenClient<FakeEntitlementIssuer> {
        WarrenClient::builder()
            .identity(WarrenIdentity::from_seed(&[seed; 32]))
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .device(path, DevicePlatform::Linux, "1.2.0")
            .build_with_transport(issuer)
            .expect("build")
    }

    fn issuer(client: &WarrenClient<FakeEntitlementIssuer>) -> &FakeEntitlementIssuer {
        client.api().transport()
    }

    async fn wait_until(what: &str, done: impl Fn() -> bool) {
        wait_within(Duration::from_secs(20), what, done).await;
    }

    async fn wait_within(within: Duration, what: &str, done: impl Fn() -> bool) {
        tokio::time::timeout(within, async {
            while !done() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    }

    #[tokio::test]
    async fn a_client_registers_the_identity_kept_for_its_install() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let kept = kept_device_identity(&path);

        let client = client(0x81, minting(), &path);
        wait_until("the registration", || {
            issuer(&client).device(kept.device_id).is_some()
        })
        .await;

        assert_eq!(client.device_id(), Some(kept.device_id));
        let registered = issuer(&client).device(kept.device_id).unwrap();
        assert_eq!(registered.name, kept.name);
        assert_eq!(registered.platform, DevicePlatform::Linux);
        assert_eq!(registered.app_version, "1.2.0");
    }

    #[tokio::test]
    async fn the_device_list_marks_this_device() {
        let dir = tempfile::tempdir().unwrap();
        let client = client(0x82, minting(), &dir.path().join("device"));
        let id = client.device_id().expect("a device");
        wait_until("the registration", || issuer(&client).device(id).is_some()).await;

        let list = client.list_devices().await.expect("listed");

        assert_eq!(list.devices.len(), 1);
        assert_eq!(list.devices[0].device_id, id);
        assert!(list.devices[0].this_device);
    }

    #[tokio::test]
    async fn a_client_without_a_device_lists_without_naming_one() {
        let client = WarrenClient::builder()
            .identity(WarrenIdentity::from_seed(&[0x83; 32]))
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .build_with_transport(minting())
            .expect("build");

        let list = client.list_devices().await.expect("listed");

        assert_eq!(client.device_id(), None);
        assert!(list.devices.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn renaming_this_device_keeps_the_name_and_registers_under_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let client = client(0x84, minting(), &path);
        let id = client.device_id().expect("a device");
        wait_until("the registration", || issuer(&client).device(id).is_some()).await;

        client
            .rename_device(id, "calm heron")
            .await
            .expect("renamed");
        assert_eq!(
            kept_device_identity(&path).name,
            "calm heron",
            "kept at once, not only once a registration answers it"
        );
        let before = issuer(&client).registered_names().len();
        // Paused time: the refresh period passes as soon as the test waits.
        wait_within(Duration::from_secs(1300), "the next refresh", || {
            issuer(&client).registered_names().len() > before
        })
        .await;

        assert_eq!(kept_device_identity(&path).name, "calm heron");
        assert_eq!(
            issuer(&client)
                .registered_names()
                .last()
                .map(String::as_str),
            Some("calm heron"),
            "a refresh registering the old name would undo the rename"
        );
    }

    #[tokio::test]
    async fn renaming_another_device_leaves_this_one_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let client = client(0x85, minting(), &path);
        let kept = kept_device_identity(&path);
        let other = warren_api::DeviceIdentity {
            device_id: DeviceId::from_bytes([0x0F; 16]),
            name: "bold lynx".to_owned(),
        };
        client
            .api()
            .register_device(&other.registration(DevicePlatform::Android, "1.2.0"))
            .await
            .expect("the other device registers");

        client
            .rename_device(other.device_id, "calm heron")
            .await
            .expect("renamed");

        assert_eq!(
            issuer(&client).device(other.device_id).map(|d| d.name),
            Some("calm heron".to_owned())
        );
        assert_eq!(kept_device_identity(&path), kept);
    }

    #[tokio::test]
    async fn a_device_revoked_from_another_device_reads_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let issuer_side = minting();
        issuer_side.revoke_device(kept_device_identity(&path).device_id);

        let client = client(0x86, issuer_side, &path);

        wait_until("the revocation", || client.device_revoked()).await;
        assert!(
            !client.device_revocation_verified(),
            "a revocation the wallet did not sign must not erase the identity"
        );
    }

    #[tokio::test]
    async fn a_revocation_the_wallet_signed_from_another_device_is_verified() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let id = kept_device_identity(&path).device_id;
        let issuer_side = minting();
        issuer_side.revoke_device_signed(
            id,
            warren_contract::device_revocation::sign(
                &WarrenIdentity::from_seed(&[0x8C; 32]).signing_key(),
                &id,
                1_794_960_000,
            ),
        );

        let client = client(0x8C, issuer_side, &path);

        wait_until("the revocation", || client.device_revoked()).await;
        assert!(client.device_revocation_verified());
    }

    #[tokio::test]
    async fn a_revocation_another_wallet_signed_is_not_verified() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let id = kept_device_identity(&path).device_id;
        let issuer_side = minting();
        issuer_side.revoke_device_signed(
            id,
            warren_contract::device_revocation::sign(
                &WarrenIdentity::from_seed(&[0x8F; 32]).signing_key(),
                &id,
                1_794_960_000,
            ),
        );

        let client = client(0x8E, issuer_side, &path);

        wait_until("the revocation", || client.device_revoked()).await;
        assert!(!client.device_revocation_verified());
    }

    #[tokio::test(start_paused = true)]
    async fn revoking_this_device_is_a_logout_that_may_erase_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let older_server = minting();
        older_server.keep_no_statement();
        let client = client(0x8D, older_server, &path);
        let id = client.device_id().expect("a device");
        wait_until("the registration", || issuer(&client).device(id).is_some()).await;

        client.revoke_device(id).await.expect("logged out");
        assert!(
            !client.device_revocation_verified(),
            "nothing is erased before the refresh reads the revocation"
        );

        // Paused time: the refresh period passes as soon as the test waits.
        wait_within(Duration::from_secs(1300), "the revocation", || {
            client.device_revoked()
        })
        .await;
        assert!(client.device_revocation_verified());
    }

    #[tokio::test]
    async fn a_new_identity_after_a_revocation_is_not_held_back_by_the_revoked_one() {
        // The app forgets a revoked identity and logs back in, in the same
        // process, while the revoked client may still be alive.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let revoking = minting();
        revoking.revoke_device(kept_device_identity(&path).device_id);
        let revoked = client(0x89, revoking, &path);
        wait_until("the revocation", || revoked.device_revoked()).await;
        revoked.forget_device().expect("forgotten");

        let again = client(0x89, minting(), &path);
        let id = again.device_id().expect("a device");
        wait_until("the new registration", || {
            issuer(&again).device(id).is_some()
        })
        .await;

        assert_ne!(Some(id), revoked.device_id());
        assert!(!again.device_revoked());
    }

    #[tokio::test(start_paused = true)]
    async fn a_rename_made_from_another_device_is_kept_for_the_next_start() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let client = client(0x8A, minting(), &path);
        let id = client.device_id().expect("a device");
        wait_until("the registration", || issuer(&client).device(id).is_some()).await;

        client
            .api()
            .rename_device(id, "calm heron")
            .await
            .expect("renamed from another device");

        // Paused time: the refresh period passes as soon as the test waits.
        wait_within(Duration::from_secs(1300), "the next registration", || {
            kept_device_identity(&path).name == "calm heron"
        })
        .await;
    }

    #[tokio::test]
    async fn a_device_past_the_account_cap_reads_so() {
        let dir = tempfile::tempdir().unwrap();
        let full = minting();
        full.reach_device_limit();

        let client = client(0x8B, full, &dir.path().join("device"));

        wait_until("the cap", || client.device_limit_reached()).await;
        assert!(!client.device_revoked());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_default_client_past_the_device_cap_contacts_no_exit_and_says_so() {
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let (addr, keys, seen) = warren_test_support::spawn_token_multihop_exit(exit_key).await;
        let dir = tempfile::tempdir().unwrap();
        let full = minting();
        full.reach_device_limit();
        let client = WarrenClient::builder()
            .min_suite(warren_transport::KemSuite::Dhkem)
            .identity(WarrenIdentity::from_seed(&[0x8C; 32]))
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .device(dir.path().join("device"), DevicePlatform::Linux, "1.2.0")
            .build_with_transport(full)
            .expect("build");

        let err = client
            .connect_multihop(&fake_verified_exit(addr, &keys))
            .await
            .map(|_| ())
            .expect_err("no token, no session");

        assert!(seen.seen().is_empty(), "no setup reached the exit");
        assert!(
            matches!(
                err,
                SdkError::Api(warren_api::ClientError::DeviceLimitReached)
            ),
            "got {err:?}"
        );
        assert!(client.device_limit_reached());
    }

    /// A default client registering a device (the browser helper, the CLI,
    /// the apps), its account answered the way `issuer` was set up; it dials
    /// the recording exits, which carry no ML-KEM key.
    fn device_client(
        seed: u8,
        issuer: FakeEntitlementIssuer,
        path: &Path,
    ) -> WarrenClient<FakeEntitlementIssuer> {
        WarrenClient::builder()
            .min_suite(warren_transport::KemSuite::Dhkem)
            .identity(WarrenIdentity::from_seed(&[seed; 32]))
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .device(path, DevicePlatform::Linux, "1.2.0")
            .build_with_transport(issuer)
            .expect("build")
    }

    /// A wallet that never subscribed has no subscription record: warren-api
    /// refuses its device registration 403 and its mint
    /// `device_unregistered`, never the per-epoch `not_subscribed`.
    async fn a_never_subscribed_device_contacts_no_exit_and_says_why(seed: u8, body: &'static str) {
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let (addr, keys, seen) = warren_test_support::spawn_token_multihop_exit(exit_key).await;
        let dir = tempfile::tempdir().unwrap();
        let never = minting();
        never.never_subscribed(Some(body));
        let client = device_client(seed, never, &dir.path().join("device"));

        let started = std::time::Instant::now();
        let err = client
            .connect_multihop(&fake_verified_exit(addr, &keys))
            .await
            .map(|_| ())
            .expect_err("no token, no session");

        assert!(seen.seen().is_empty(), "no setup reached the exit");
        assert!(
            matches!(err, SdkError::Api(warren_api::ClientError::NotSubscribed)),
            "got {err:?}"
        );
        assert_eq!(
            err.retryability(),
            warren_transport::Retryability::Fatal(warren_transport::FatalCause::NotAuthorized)
        );
        assert!(client.not_subscribed());
        assert!(!client.device_limit_reached());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "answered at once"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_never_subscribed_device_refused_with_a_bare_403_contacts_no_exit_and_says_why() {
        a_never_subscribed_device_contacts_no_exit_and_says_why(0xA1, "").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_never_subscribed_device_refused_not_subscribed_contacts_no_exit_and_says_why() {
        a_never_subscribed_device_contacts_no_exit_and_says_why(
            0xA2,
            r#"{"error":"not_subscribed"}"#,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_device_whose_subscription_ended_contacts_no_exit_and_says_why() {
        // An expired account keeps its record: the registration passes and
        // the mint refuses the current epoch `not_subscribed`.
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[0xA3; 32]);
        let (addr, keys, seen) = warren_test_support::spawn_token_multihop_exit(exit_key).await;
        let dir = tempfile::tempdir().unwrap();
        let ended = minting();
        ended.unsubscribe();
        let client = device_client(0xA3, ended, &dir.path().join("device"));

        let err = client
            .connect_multihop(&fake_verified_exit(addr, &keys))
            .await
            .map(|_| ())
            .expect_err("no token, no session");

        assert!(seen.seen().is_empty(), "no setup reached the exit");
        assert!(
            matches!(err, SdkError::Api(warren_api::ClientError::NotSubscribed)),
            "got {err:?}"
        );
        assert!(client.not_subscribed());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_never_subscribed_device_ends_a_supervised_proxy_at_once_as_not_authorized() {
        // The browser helper's path: the supervised proxy and its first
        // session, which answers the extension's connect.
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[0xA4; 32]);
        let (addr, keys, seen) = warren_test_support::spawn_token_multihop_exit(exit_key).await;
        let dir = tempfile::tempdir().unwrap();
        let never = minting();
        never.never_subscribed(Some(""));
        let client = std::sync::Arc::new(device_client(0xA4, never, &dir.path().join("device")));

        let handle = client
            .start_proxy_supervised(
                &Circuit::SingleHop(fake_verified_exit(addr, &keys)),
                &warren_net::ProxyConfig {
                    socks5: "127.0.0.1:0".parse().unwrap(),
                    ..Default::default()
                },
            )
            .await
            .expect("the listeners bind");

        let started = std::time::Instant::now();
        assert_eq!(
            handle.first_session(Duration::from_secs(30)).await,
            Err(crate::FirstSessionError::Refused(
                warren_transport::FatalCause::NotAuthorized
            ))
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "answered at once"
        );
        assert!(seen.seen().is_empty(), "no setup reached the exit");
    }

    /// How the fake API answers a device's account, as warren-api does.
    #[derive(Clone, Copy, Debug)]
    enum Standing {
        /// No subscription record: the registration is refused 403 (bare).
        NeverSubscribedBare,
        /// The same, the 403 naming `not_subscribed`.
        NeverSubscribedTyped,
        /// A subscription that ended: the mint refuses the epoch.
        Expired,
        /// The account's device cap: the registration is refused 409.
        DeviceCap,
        /// This device was revoked from another device of the account.
        Revoked,
        /// The wallet is banned: the mint is refused with the ban.
        Banned,
        /// The issuer refuses the request stamp: the device clock is off.
        ClockSkew,
        /// The issuer cannot serve (a 5xx): no verdict on the account.
        IssuerDown,
        /// The API cannot be reached: no verdict on the account.
        Unreachable,
    }

    impl Standing {
        /// The engine's verdict a dial left without a token by this standing
        /// carries, or `None` for a transient failure, which stays a retry.
        fn cause(self) -> Option<warren_transport::FatalCause> {
            use warren_transport::FatalCause;
            match self {
                Self::NeverSubscribedBare
                | Self::NeverSubscribedTyped
                | Self::Expired
                | Self::Revoked => Some(FatalCause::NotAuthorized),
                Self::DeviceCap => Some(FatalCause::DeviceLimit),
                Self::Banned => Some(FatalCause::Banned),
                Self::ClockSkew => Some(FatalCause::ClockSkew),
                Self::IssuerDown | Self::Unreachable => None,
            }
        }

        /// The fake API answering as this standing, for the device at `path`.
        fn issuer(self, path: &Path) -> FakeEntitlementIssuer {
            let issuer = minting();
            match self {
                Self::NeverSubscribedBare => issuer.never_subscribed(Some("")),
                Self::NeverSubscribedTyped => {
                    issuer.never_subscribed(Some(r#"{"error":"not_subscribed"}"#));
                }
                Self::Expired => issuer.unsubscribe(),
                Self::DeviceCap => issuer.reach_device_limit(),
                Self::Revoked => issuer.revoke_device(kept_device_identity(path).device_id),
                Self::Banned => issuer.ban(),
                Self::ClockSkew => {
                    issuer.answer_issues_with(401, r#"{"error":"clock_skew","offset_secs":900}"#);
                }
                Self::IssuerDown => issuer.answer_issues_with(503, ""),
                Self::Unreachable => issuer.set_unreachable(true),
            }
            issuer
        }
    }

    /// Where a consumer starts a datapath.
    #[derive(Clone, Copy, Debug)]
    enum Entry {
        /// `connect_multihop`, the direct dial.
        Direct,
        /// The supervised proxy and its `first_session`: the browser
        /// helper's path.
        SupervisedProxy,
        /// The supervised packet datapath: the TUN client's and the gateway's.
        PacketDatapath,
    }

    /// What `entry` gives a device client of `standing`, against a
    /// recording exit: the typed cause within a second and no setup at the
    /// exit, or, for a transient failure, no verdict at all.
    async fn standing_through(seed: u8, standing: Standing, entry: Entry) {
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let (addr, keys, seen) = warren_test_support::spawn_token_multihop_exit(exit_key).await;
        let exit = fake_verified_exit(addr, &keys);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let issuer = standing.issuer(&path);
        let client = std::sync::Arc::new(device_client(seed, issuer, &path));
        let case = format!("{standing:?} through {entry:?}");
        let cause = standing.cause();
        let started = std::time::Instant::now();
        match entry {
            Entry::Direct => {
                let err = client
                    .connect_multihop(&exit)
                    .await
                    .map(|_| ())
                    .expect_err("no token, no session");
                let verdict = match err.retryability() {
                    warren_transport::Retryability::Fatal(cause) => Some(cause),
                    _ => None,
                };
                assert_eq!(verdict, cause, "{case}: {err:?}");
            }
            Entry::SupervisedProxy => {
                let handle = client
                    .start_proxy_supervised(
                        &Circuit::SingleHop(exit),
                        &warren_net::ProxyConfig {
                            socks5: "127.0.0.1:0".parse().unwrap(),
                            ..Default::default()
                        },
                    )
                    .await
                    .expect("the listeners bind");
                let within = Duration::from_secs(if cause.is_some() { 30 } else { 2 });
                let settled = handle.first_session(within).await;
                match cause {
                    Some(cause) => {
                        assert_eq!(
                            settled,
                            Err(crate::FirstSessionError::Refused(cause)),
                            "{case}"
                        );
                        assert_eq!(handle.state(), ConnectionState::Failed, "{case}");
                        assert_eq!(handle.last_fatal(), Some(cause), "{case}");
                    }
                    None => assert!(
                        matches!(settled, Err(crate::FirstSessionError::NotWithin { .. })),
                        "{case}: a transient failure stays a retry, got {settled:?}"
                    ),
                }
            }
            Entry::PacketDatapath => {
                let handle = client
                    .start_packet_datapath_supervised(
                        &Circuit::SingleHop(exit),
                        FakeDevice::new(),
                        &crate::client::PacketDatapathConfig::default(),
                    )
                    .await
                    .expect("the datapath starts");
                let mut states = handle.watch_state();
                let failed = tokio::time::timeout(Duration::from_secs(2), async {
                    while *states.borrow_and_update() != ConnectionState::Failed {
                        if states.changed().await.is_err() {
                            return;
                        }
                    }
                })
                .await
                .is_ok();
                assert_eq!(failed, cause.is_some(), "{case}");
                assert_eq!(handle.last_fatal(), cause, "{case}");
            }
        }
        if cause.is_some() {
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "{case}: answered in {:?}",
                started.elapsed()
            );
        }
        assert!(seen.seen().is_empty(), "{case}: no setup reached the exit");
        if matches!(standing, Standing::Revoked) {
            assert!(
                client.device_revoked(),
                "{case}: told apart from the account"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_answer_on_the_account_comes_out_typed_at_once_through_every_entry() {
        let standings = [
            Standing::NeverSubscribedBare,
            Standing::NeverSubscribedTyped,
            Standing::Expired,
            Standing::DeviceCap,
            Standing::Revoked,
            Standing::Banned,
            Standing::ClockSkew,
            Standing::IssuerDown,
            Standing::Unreachable,
        ];
        let entries = [Entry::Direct, Entry::SupervisedProxy, Entry::PacketDatapath];
        let mut seed = 0xB0_u8;
        for standing in standings {
            for entry in entries {
                standing_through(seed, standing, entry).await;
                seed += 1;
            }
        }
    }

    #[tokio::test]
    async fn revoking_a_device_reaches_the_registry() {
        let dir = tempfile::tempdir().unwrap();
        let client = client(0x87, minting(), &dir.path().join("device"));
        let other = DeviceId::from_bytes([0x0E; 16]);

        client.revoke_device(other).await.expect("revoked");

        assert!(issuer(&client).is_revoked(other));
        assert!(!client.device_revoked(), "another device was revoked");
    }

    #[tokio::test]
    async fn forgetting_the_device_erases_its_kept_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device");
        let client = client(0x88, minting(), &path);
        assert!(path.exists());

        client.forget_device().expect("forgotten");

        assert!(!path.exists());
    }
}

mod pinned_proxy {
    //! The public surface of a pinned supervised proxy: what a host calls and
    //! what it reads back.

    use super::*;

    /// The signed exit list's word on `exit`, as the pin's re-read sees it.
    pub(super) fn listing(exit: &VerifiedExit, active: bool) -> warren_discovery::Relay {
        warren_discovery::Relay::new(
            exit.exit_ed25519_pubkey,
            warren_discovery::ExitId::from_bytes(exit.exit_id),
            vec![exit.endpoint],
            warren_discovery::Location::new("zz", "test"),
            100,
            active,
        )
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pinned_proxy_whose_list_cannot_be_read_waits_without_claiming_maintenance() {
        let (id, _m) = WarrenIdentity::generate();
        let client = std::sync::Arc::new(
            WarrenClient::builder()
                .identity(id)
                .api_base("https://api.example.test")
                .allow_any_server_key()
                .build_with_transport(NullTransport)
                .expect("build"),
        );
        let listeners = socks_only_listeners().await;

        let handle = client
            .start_proxy_supervised_pinned(
                crate::ExitPin::Location {
                    country: "nl".to_owned(),
                    city: None,
                },
                crate::PinPolicy::Strict,
                &listeners,
                None,
            )
            .await
            .expect("the listeners bind");
        let mut pin_state = handle.watch_pin_state();
        pin_state.borrow_and_update();
        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(handle.pin_state(), crate::PinState::Connecting);
        assert!(!pin_state.has_changed().unwrap());
        assert_ne!(handle.state(), ConnectionState::Connected);
    }

    /// A pin on an exit a rollout drained: the exit refuses every dial with
    /// the engine's drain code, and the list the proxy read at start, before
    /// the drain, still lists it. Every later read withdraws it.
    async fn drained_pin_read_before_the_drain(
        others: Vec<VerifiedExit>,
    ) -> (
        crate::ExitPin,
        crate::pin::RosterFetch,
        warren_test_support::ExitObserver,
    ) {
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x21; 32]);
        let (addr, keys, refusals) =
            warren_test_support::spawn_draining_multihop_exit(key, [0x22; 16]).await;
        let pin = fake_verified_exit(addr, &keys);
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fetch: crate::pin::RosterFetch = std::sync::Arc::new(move || {
            let first = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            let mut relays = vec![listing(&pin, first)];
            relays.extend(others.iter().map(|e| listing(e, true)));
            let mut directory = vec![pin.clone()];
            directory.extend(others.iter().cloned());
            let roster = crate::pin::Roster {
                relays,
                directory,
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move { Ok(roster) })
        });
        (
            crate::ExitPin::ExitKey(keys.ed25519_pubkey),
            fetch,
            refusals,
        )
    }

    async fn reaches_pin_state(
        handle: &SupervisedProxyHandle,
        wanted: crate::PinState,
        within: Duration,
    ) -> bool {
        let mut states = handle.watch_pin_state();
        tokio::time::timeout(within, async {
            while *states.borrow_and_update() != wanted {
                if states.changed().await.is_err() {
                    return false;
                }
            }
            true
        })
        .await
        .unwrap_or(false)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_strict_pin_whose_exit_refuses_for_a_drain_waits_on_the_list_instead_of_redialling() {
        // Real exit, 2026-12-01: the drained pin was redialled every 8 to
        // 15 s for 4 min 37 s with the state still on the pin, because the
        // refusal never made the proxy read the list again.
        let (pin, fetch, refusals) = drained_pin_read_before_the_drain(Vec::new()).await;
        let listeners = socks_only_listeners().await;

        let handle = std::sync::Arc::new(test_client())
            .start_pinned_with(pin, crate::PinPolicy::Strict, &listeners, None, fetch)
            .await
            .expect("the listeners bind");

        assert!(
            reaches_pin_state(
                &handle,
                crate::PinState::PinnedLocationUnavailable,
                Duration::from_secs(10)
            )
            .await,
            "the refusal sends the proxy to the list, which withdraws the pin"
        );
        let refused = refusals.accepts();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(
            refusals.accepts(),
            refused,
            "a withdrawn pin is not dialled again"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_preferring_pin_whose_exit_refuses_for_a_drain_runs_through_another_exit() {
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
        let (other_addr, other_keys) =
            warren_test_support::spawn_fake_multihop_exit(other_key).await;
        let other = fake_verified_exit(other_addr, &other_keys);
        let (pin, fetch, _refusals) = drained_pin_read_before_the_drain(vec![other]).await;
        let listeners = socks_only_listeners().await;

        let handle = std::sync::Arc::new(test_client())
            .start_pinned_with(pin, crate::PinPolicy::Prefer, &listeners, None, fetch)
            .await
            .expect("the listeners bind");

        assert!(
            reaches_pin_state(
                &handle,
                crate::PinState::OutsidePin,
                Duration::from_secs(10)
            )
            .await,
            "the refusal sends the proxy to the list, which withdraws the pin"
        );
        assert!(reaches_state(&handle, ConnectionState::Connected, Duration::from_secs(10)).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_drained_exit_refuses_the_dial_in_the_setup_round_trip_with_its_drain_code() {
        // The shape the pinned proxy reads a drain refusal from, whatever
        // the scheduling: the exit closes after reading the setup.
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x23; 32]);
        let (addr, keys, _refusals) =
            warren_test_support::spawn_draining_multihop_exit(key, [0x24; 16]).await;

        let refused = test_client()
            .connect_multihop(&fake_verified_exit(addr, &keys))
            .await
            .err()
            .expect("a drained exit refuses the dial");

        assert!(
            matches!(
                &refused,
                SdkError::Multihop(warren_transport::MultihopError::SetupClosed(_))
            ),
            "got {refused:?}"
        );
        assert!(refused.is_drain_refusal());
    }

    /// A pin on an exit the API stopped listing after it failed: the list the
    /// proxy read at start still lists it, every later read withdraws it.
    fn listed_then_withdrawn(
        pin: VerifiedExit,
        others: Vec<VerifiedExit>,
    ) -> crate::pin::RosterFetch {
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        std::sync::Arc::new(move || {
            let first = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            let mut relays = vec![listing(&pin, first)];
            relays.extend(others.iter().map(|e| listing(e, true)));
            let mut directory = vec![pin.clone()];
            directory.extend(others.iter().cloned());
            let roster = crate::pin::Roster {
                relays,
                directory,
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move { Ok(roster) })
        })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_strict_pin_whose_exit_refuses_connections_waits_on_the_list() {
        // An exit restarting refuses connections for minutes, and the API
        // stops listing it: only a read of the list says so.
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x25; 32]);
        let (addr, keys, refusals) =
            warren_test_support::spawn_refusing_multihop_exit(key, [0x26; 16]).await;
        let fetch = listed_then_withdrawn(fake_verified_exit(addr, &keys), Vec::new());
        let listeners = socks_only_listeners().await;

        let handle = std::sync::Arc::new(test_client())
            .start_pinned_with(
                crate::ExitPin::ExitKey(keys.ed25519_pubkey),
                crate::PinPolicy::Strict,
                &listeners,
                None,
                fetch,
            )
            .await
            .expect("the listeners bind");

        assert!(
            reaches_pin_state(
                &handle,
                crate::PinState::PinnedLocationUnavailable,
                Duration::from_secs(10)
            )
            .await
        );
        let refused = refusals.accepts();
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(
            refusals.accepts(),
            refused,
            "a withdrawn pin is not dialled"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_preferring_pin_whose_exit_never_answers_runs_through_another_exit() {
        // A dial into silence fails only at the idle timeout, shortened here.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x27; 32]);
        let silent_keys = warren_test_support::MultihopExitKeys {
            ed25519_pubkey: key.verifying_key().to_bytes(),
            x25519_pubkey: [0x28; 32],
            exit_id: [0x29; 16],
        };
        let pin = fake_verified_exit(silent.local_addr().expect("addr"), &silent_keys);
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[0x32; 32]);
        let (other_addr, other_keys) =
            warren_test_support::spawn_fake_multihop_exit(other_key).await;
        let fetch = listed_then_withdrawn(pin, vec![fake_verified_exit(other_addr, &other_keys)]);
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            Duration::from_secs(2).try_into().expect("an idle timeout"),
        ));
        let (id, _m) = WarrenIdentity::generate();
        let client = WarrenClient::builder()
            // The fake exit admits the wallet-signed request only.
            .session_admission(warren_transport::SessionAdmission::TokensOrWallet)
            .min_suite(warren_transport::KemSuite::Dhkem)
            .identity(id)
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .transport_config(std::sync::Arc::new(transport))
            .build()
            .expect("build");
        let listeners = socks_only_listeners().await;

        let handle = std::sync::Arc::new(client)
            .start_pinned_with(
                crate::ExitPin::ExitKey(silent_keys.ed25519_pubkey),
                crate::PinPolicy::Prefer,
                &listeners,
                None,
                fetch,
            )
            .await
            .expect("the listeners bind");

        assert!(
            reaches_pin_state(
                &handle,
                crate::PinState::OutsidePin,
                Duration::from_secs(20)
            )
            .await
        );
        assert!(reaches_state(&handle, ConnectionState::Connected, Duration::from_secs(10)).await);
        drop(silent);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_exit_convicted_of_egress_death_is_not_the_one_the_rebuild_dials() {
        // After a healthy session the rebuild starts at once, and the pick
        // reads the list again first: a conviction that waits for the pick to
        // let go of the list reaches it too late.
        let first_key = ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]);
        let (first_addr, first_keys, first_seen) =
            warren_test_support::spawn_observed_multihop_exit(first_key, [0x11; 16], true).await;
        let second_key = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let (second_addr, second_keys, second_seen) =
            warren_test_support::spawn_observed_multihop_exit(second_key, [0x12; 16], true).await;
        let exits = vec![
            fake_verified_exit(first_addr, &first_keys),
            fake_verified_exit(second_addr, &second_keys),
        ];
        let fetch: crate::pin::RosterFetch = std::sync::Arc::new(move || {
            let roster = crate::pin::Roster {
                relays: exits.iter().map(|e| listing(e, true)).collect(),
                directory: exits.clone(),
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Ok(roster)
            })
        });
        let (probe_tx, mut probe_rx) = tokio::sync::mpsc::unbounded_channel();
        let listeners = socks_only_listeners().await;

        let handle = std::sync::Arc::new(test_client())
            .start_pinned_probed(
                crate::ExitPin::Location {
                    country: "zz".to_owned(),
                    city: None,
                },
                crate::PinPolicy::Strict,
                &listeners,
                None,
                fetch,
                crate::supervisor::EgressProbeArm::Publish(probe_tx),
            )
            .await
            .expect("the listeners bind");
        assert!(reaches_state(&handle, ConnectionState::Connected, Duration::from_secs(10)).await);
        assert_eq!((first_seen.accepts(), second_seen.accepts()), (1, 0));

        let convict = tokio::time::timeout(Duration::from_secs(5), probe_rx.recv())
            .await
            .expect("the epoch armed its probe")
            .expect("notifier");
        convict.notify_one();

        tokio::time::timeout(Duration::from_secs(10), async {
            while second_seen.accepts() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the rebuild dials the other exit");
        assert_eq!(
            first_seen.accepts(),
            1,
            "the convicted exit is not redialled"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pinned_proxy_dials_its_servable_pin_and_stops_everything_on_drop() {
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(exit_key).await;
        let exit = fake_verified_exit(addr, &keys);
        let roster = crate::pin::Roster {
            relays: vec![listing(&exit, true)],
            directory: vec![exit.clone()],
            expires_at: u64::MAX,
            signed_at: crate::pin::next_signed_at(),
            generation: 1,
            directory_generation: 1,
            evicted: Vec::new(),
        };
        let fetch: crate::pin::RosterFetch = std::sync::Arc::new(move || {
            let roster = roster.clone();
            Box::pin(async move { Ok(roster) })
        });
        let listeners = socks_only_listeners().await;

        let handle = std::sync::Arc::new(test_client())
            .start_pinned_with(
                crate::ExitPin::ExitKey(keys.ed25519_pubkey),
                crate::PinPolicy::Prefer,
                &listeners,
                None,
                fetch,
            )
            .await
            .expect("the listeners bind");

        assert!(reaches_state(&handle, ConnectionState::Connected, Duration::from_secs(10)).await);
        assert!(reaches_pin_state(&handle, crate::PinState::OnPin, Duration::from_secs(5)).await);
        let mut pin_state = handle.watch_pin_state();
        pin_state.borrow_and_update();
        drop(handle);
        let ended = tokio::time::timeout(Duration::from_secs(5), pin_state.changed()).await;
        assert!(
            matches!(ended, Ok(Err(_))),
            "dropping the handle stops the supervisor and the return task, which held the \
             pin state's only sender"
        );
    }

    /// The signed list's word on `exit` once the API stopped hearing from it:
    /// still active, marked stale.
    fn stale_listing(exit: &VerifiedExit) -> warren_discovery::Relay {
        listing(exit, true).with_stale(true)
    }

    /// A pinned exit whose process is stopped: nothing answers on its port.
    fn dead_exit(tag: u8) -> (std::net::UdpSocket, VerifiedExit) {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let key = ed25519_dalek::SigningKey::from_bytes(&[tag; 32]);
        let keys = warren_test_support::MultihopExitKeys {
            ed25519_pubkey: key.verifying_key().to_bytes(),
            x25519_pubkey: [tag; 32],
            exit_id: [tag; 16],
        };
        let exit = fake_verified_exit(silent.local_addr().expect("addr"), &keys);
        (silent, exit)
    }

    /// A client whose dial into silence fails at a 2 s idle timeout.
    fn short_idle_client() -> std::sync::Arc<DefaultClient> {
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            Duration::from_secs(2).try_into().expect("an idle timeout"),
        ));
        let (id, _m) = WarrenIdentity::generate();
        std::sync::Arc::new(
            WarrenClient::builder()
                // The fake exit admits the wallet-signed request only.
                .session_admission(warren_transport::SessionAdmission::TokensOrWallet)
                .min_suite(warren_transport::KemSuite::Dhkem)
                .identity(id)
                .api_base("https://api.example.test")
                .allow_any_server_key()
                .transport_config(std::sync::Arc::new(transport))
                .build()
                .expect("build"),
        )
    }

    /// A list over `pin` and `others`: `pin` as the first read lists it, then
    /// as `later` lists it on every read after.
    fn pin_listed_then(
        pin: VerifiedExit,
        others: Vec<VerifiedExit>,
        later: fn(&VerifiedExit) -> warren_discovery::Relay,
    ) -> crate::pin::RosterFetch {
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        std::sync::Arc::new(move || {
            let first = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            let mut relays = vec![if first {
                listing(&pin, true)
            } else {
                later(&pin)
            }];
            relays.extend(others.iter().map(|e| listing(e, true)));
            let mut directory = vec![pin.clone()];
            directory.extend(others.iter().cloned());
            let roster = crate::pin::Roster {
                relays,
                directory,
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move { Ok(roster) })
        })
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_preferring_pin_whose_dead_exit_the_list_marks_stale_runs_through_another_exit() {
        // Real exit, 2026-12-02: the pinned exit's process stopped, the API
        // marked it stale and kept it active, and the client dialled it for
        // three minutes, reporting itself on its pin with no egress.
        let (silent, pin) = dead_exit(0x51);
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[0x52; 32]);
        let (other_addr, other_keys, other_seen) =
            warren_test_support::spawn_observed_multihop_exit(other_key, [0x53; 16], true).await;
        let pinned_key = pin.exit_ed25519_pubkey;
        let fetch = pin_listed_then(
            pin,
            vec![fake_verified_exit(other_addr, &other_keys)],
            stale_listing,
        );
        let listeners = socks_only_listeners().await;

        let handle = short_idle_client()
            .start_pinned_with(
                crate::ExitPin::ExitKey(pinned_key),
                crate::PinPolicy::Prefer,
                &listeners,
                None,
                fetch,
            )
            .await
            .expect("the listeners bind");

        assert!(
            reaches_pin_state(
                &handle,
                crate::PinState::OutsidePin,
                Duration::from_secs(20)
            )
            .await
        );
        assert!(reaches_state(&handle, ConnectionState::Connected, Duration::from_secs(5)).await);
        assert_eq!(other_seen.accepts(), 1);
        drop(silent);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pinned_exit_that_does_not_answer_while_the_list_serves_it_keeps_the_client_on_its_pin()
     {
        // Failed dials alone never move a client: whoever drops the pinned
        // country's exits on the path would otherwise pick its country.
        let (silent, pin) = dead_exit(0x54);
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
        let (other_addr, other_keys, other_seen) =
            warren_test_support::spawn_observed_multihop_exit(other_key, [0x56; 16], true).await;
        let pinned_key = pin.exit_ed25519_pubkey;
        let fetch = pin_listed_then(
            pin,
            vec![fake_verified_exit(other_addr, &other_keys)],
            |exit| listing(exit, true),
        );
        let listeners = socks_only_listeners().await;

        let handle = short_idle_client()
            .start_pinned_with(
                crate::ExitPin::ExitKey(pinned_key),
                crate::PinPolicy::Prefer,
                &listeners,
                None,
                fetch,
            )
            .await
            .expect("the listeners bind");
        let mut states = handle.watch_pin_state();
        states.borrow_and_update();
        tokio::time::sleep(Duration::from_secs(12)).await;

        assert_eq!(other_seen.accepts(), 0, "the other exit is never dialled");
        assert_eq!(
            handle.pin_state(),
            crate::PinState::Connecting,
            "no session: the state does not claim the pin"
        );
        assert!(
            !states.has_changed().expect("live"),
            "and never claimed it meanwhile"
        );
        assert_ne!(handle.state(), ConnectionState::Connected);
        drop(silent);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pinned_proxy_whose_session_ended_says_so_until_the_redial_is_up() {
        let first_key = ed25519_dalek::SigningKey::from_bytes(&[0x57; 32]);
        let (first_addr, first_keys, _first_seen) =
            warren_test_support::spawn_observed_multihop_exit(first_key, [0x58; 16], true).await;
        let second_key = ed25519_dalek::SigningKey::from_bytes(&[0x59; 32]);
        let (second_addr, second_keys, second_seen) =
            warren_test_support::spawn_observed_multihop_exit(second_key, [0x5a; 16], true).await;
        let exits = vec![
            fake_verified_exit(first_addr, &first_keys),
            fake_verified_exit(second_addr, &second_keys),
        ];
        // Every read after the first takes 3 s: the window between the end of
        // a session and the next one, which the state must not paper over.
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fetch: crate::pin::RosterFetch = std::sync::Arc::new(move || {
            let slow = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0;
            let roster = crate::pin::Roster {
                relays: exits.iter().map(|e| listing(e, true)).collect(),
                directory: exits.clone(),
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move {
                if slow {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                Ok(roster)
            })
        });
        let (probe_tx, mut probe_rx) = tokio::sync::mpsc::unbounded_channel();
        let listeners = socks_only_listeners().await;
        let handle = std::sync::Arc::new(test_client())
            .start_pinned_probed(
                crate::ExitPin::Location {
                    country: "zz".to_owned(),
                    city: None,
                },
                crate::PinPolicy::Strict,
                &listeners,
                None,
                fetch,
                crate::supervisor::EgressProbeArm::Publish(probe_tx),
            )
            .await
            .expect("the listeners bind");
        assert!(reaches_pin_state(&handle, crate::PinState::OnPin, Duration::from_secs(10)).await);

        let convict = tokio::time::timeout(Duration::from_secs(5), probe_rx.recv())
            .await
            .expect("the epoch armed its probe")
            .expect("notifier");
        convict.notify_one();

        assert!(
            reaches_pin_state(&handle, crate::PinState::Connecting, Duration::from_secs(2)).await,
            "the session is gone while the redial reads the list"
        );
        assert!(reaches_pin_state(&handle, crate::PinState::OnPin, Duration::from_secs(10)).await);
        assert_eq!(second_seen.accepts(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn leaving_the_fallback_for_the_pin_leaves_nothing_open_toward_it() {
        // Real exit, 2026-12-02: about 24 packets a minute kept going to the
        // fallback exit after the return, its session's keep-alives: the
        // epoch that ended still held it.
        let pin_key = ed25519_dalek::SigningKey::from_bytes(&[0x5b; 32]);
        let (pin_addr, pin_keys, pin_seen) =
            warren_test_support::spawn_observed_multihop_exit(pin_key, [0x5c; 16], true).await;
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[0x5d; 32]);
        let (other_addr, other_keys, other_seen) =
            warren_test_support::spawn_observed_multihop_exit(other_key, [0x5e; 16], true).await;
        let pin = fake_verified_exit(pin_addr, &pin_keys);
        let other = fake_verified_exit(other_addr, &other_keys);
        let pin_served = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let served = std::sync::Arc::clone(&pin_served);
        let fetch: crate::pin::RosterFetch = std::sync::Arc::new(move || {
            let pin_active = served.load(std::sync::atomic::Ordering::SeqCst);
            let roster = crate::pin::Roster {
                relays: vec![listing(&pin, pin_active), listing(&other, true)],
                directory: vec![pin.clone(), other.clone()],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move { Ok(roster) })
        });
        let (probe_tx, mut probe_rx) = tokio::sync::mpsc::unbounded_channel();
        let listeners = socks_only_listeners().await;
        let handle = std::sync::Arc::new(test_client())
            .start_pinned_probed(
                crate::ExitPin::ExitKey(pin_keys.ed25519_pubkey),
                crate::PinPolicy::Prefer,
                &listeners,
                None,
                fetch,
                crate::supervisor::EgressProbeArm::Publish(probe_tx),
            )
            .await
            .expect("the listeners bind");
        assert!(
            reaches_pin_state(
                &handle,
                crate::PinState::OutsidePin,
                Duration::from_secs(10)
            )
            .await
        );
        assert_eq!(other_seen.open(), 1);

        // The pin is served again and the fallback's epoch ends; the
        // conviction makes the redial read the list, as a return does.
        pin_served.store(true, std::sync::atomic::Ordering::SeqCst);
        let convict = tokio::time::timeout(Duration::from_secs(5), probe_rx.recv())
            .await
            .expect("the epoch armed its probe")
            .expect("notifier");
        convict.notify_one();
        assert!(reaches_pin_state(&handle, crate::PinState::OnPin, Duration::from_secs(10)).await);
        assert_eq!(pin_seen.open(), 1);

        tokio::time::timeout(Duration::from_secs(5), async {
            while other_seen.open() > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the session to the exit that was left is closed");
    }

    async fn reaches_exit_in_use(
        handle: &SupervisedProxyHandle,
        wanted: Option<&crate::ExitPlace>,
        within: Duration,
    ) -> bool {
        let mut places = handle.watch_exit_in_use();
        tokio::time::timeout(within, async {
            while places.borrow_and_update().as_ref() != wanted {
                if places.changed().await.is_err() {
                    return false;
                }
            }
            true
        })
        .await
        .unwrap_or(false)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_preferring_pin_names_the_exit_its_session_leaves_through_outside_the_pin_and_back() {
        // A host showing the pinned exit while the session ran through the
        // fallback told the user the wrong country.
        let pin_key = ed25519_dalek::SigningKey::from_bytes(&[0x6b; 32]);
        let (pin_addr, pin_keys, _pin_seen) =
            warren_test_support::spawn_observed_multihop_exit(pin_key, [0x6c; 16], true).await;
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[0x6d; 32]);
        let (other_addr, other_keys, _other_seen) =
            warren_test_support::spawn_observed_multihop_exit(other_key, [0x6e; 16], true).await;
        let mut pin = fake_verified_exit(pin_addr, &pin_keys);
        pin.country = "NL".to_owned();
        pin.city = "Amsterdam".to_owned();
        let mut other = fake_verified_exit(other_addr, &other_keys);
        other.country = "DE".to_owned();
        other.city = "Frankfurt".to_owned();
        let pin_served = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let served = std::sync::Arc::clone(&pin_served);
        let fetch: crate::pin::RosterFetch = std::sync::Arc::new(move || {
            let pin_active = served.load(std::sync::atomic::Ordering::SeqCst);
            let roster = crate::pin::Roster {
                relays: vec![listing(&pin, pin_active), listing(&other, true)],
                directory: vec![pin.clone(), other.clone()],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move { Ok(roster) })
        });
        let (probe_tx, mut probe_rx) = tokio::sync::mpsc::unbounded_channel();
        let listeners = socks_only_listeners().await;
        let handle = std::sync::Arc::new(test_client())
            .start_pinned_probed(
                crate::ExitPin::ExitKey(pin_keys.ed25519_pubkey),
                crate::PinPolicy::Prefer,
                &listeners,
                None,
                fetch,
                crate::supervisor::EgressProbeArm::Publish(probe_tx),
            )
            .await
            .expect("the listeners bind");
        let fallback = crate::ExitPlace {
            country: "DE".to_owned(),
            city: "Frankfurt".to_owned(),
        };
        let pinned = crate::ExitPlace {
            country: "NL".to_owned(),
            city: "Amsterdam".to_owned(),
        };

        assert!(
            reaches_pin_state(
                &handle,
                crate::PinState::OutsidePin,
                Duration::from_secs(10)
            )
            .await
        );
        assert!(
            reaches_exit_in_use(&handle, Some(&fallback), Duration::from_secs(5)).await,
            "outside the pin the session leaves through the fallback"
        );

        pin_served.store(true, std::sync::atomic::Ordering::SeqCst);
        let convict = tokio::time::timeout(Duration::from_secs(5), probe_rx.recv())
            .await
            .expect("the epoch armed its probe")
            .expect("notifier");
        convict.notify_one();
        assert!(reaches_pin_state(&handle, crate::PinState::OnPin, Duration::from_secs(10)).await);
        assert!(
            reaches_exit_in_use(&handle, Some(&pinned), Duration::from_secs(5)).await,
            "back on the pin the session leaves through it"
        );

        handle.shutdown();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_session_names_its_exit_and_its_end_names_none() {
        // A session up names the exit it leaves through; once it ends the
        // accessor names nothing until the redial is up, whatever it named.
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]);
        let (addr, keys, _seen) =
            warren_test_support::spawn_observed_multihop_exit(key, [0x72; 16], true).await;
        let mut exit = fake_verified_exit(addr, &keys);
        exit.country = "NL".to_owned();
        exit.city = "Amsterdam".to_owned();
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fetch: crate::pin::RosterFetch = std::sync::Arc::new(move || {
            // Every read after the first takes 6 s: the window with no session,
            // wide enough that the check below cannot miss it on a busy host.
            let slow = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) > 0;
            let roster = crate::pin::Roster {
                relays: vec![listing(&exit, true)],
                directory: vec![exit.clone()],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move {
                if slow {
                    tokio::time::sleep(Duration::from_secs(6)).await;
                }
                Ok(roster)
            })
        });
        let (probe_tx, mut probe_rx) = tokio::sync::mpsc::unbounded_channel();
        let listeners = socks_only_listeners().await;
        let handle = std::sync::Arc::new(test_client())
            .start_pinned_probed(
                crate::ExitPin::ExitKey(keys.ed25519_pubkey),
                crate::PinPolicy::Prefer,
                &listeners,
                None,
                fetch,
                crate::supervisor::EgressProbeArm::Publish(probe_tx),
            )
            .await
            .expect("the listeners bind");
        let amsterdam = crate::ExitPlace {
            country: "NL".to_owned(),
            city: "Amsterdam".to_owned(),
        };
        assert!(reaches_exit_in_use(&handle, Some(&amsterdam), Duration::from_secs(10)).await);

        let convict = tokio::time::timeout(Duration::from_secs(5), probe_rx.recv())
            .await
            .expect("the epoch armed its probe")
            .expect("notifier");
        convict.notify_one();
        assert!(
            reaches_exit_in_use(&handle, None, Duration::from_secs(5)).await,
            "the session is gone while the redial reads the list"
        );
        assert!(reaches_exit_in_use(&handle, Some(&amsterdam), Duration::from_secs(20)).await);
        handle.shutdown();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_rebuild_the_return_asks_for_closes_the_session_it_replaces() {
        // The way back to the pin ends the epoch with the host's own rebuild
        // request; the session it ran on is closed, not left to its
        // keep-alives.
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[0x5f; 32]);
        let (addr, keys, seen) =
            warren_test_support::spawn_observed_multihop_exit(exit_key, [0x60; 16], true).await;
        let exit = fake_verified_exit(addr, &keys);
        let fetch: crate::pin::RosterFetch = std::sync::Arc::new(move || {
            let roster = crate::pin::Roster {
                relays: vec![listing(&exit, true)],
                directory: vec![exit.clone()],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move { Ok(roster) })
        });
        let listeners = socks_only_listeners().await;
        let handle = std::sync::Arc::new(test_client())
            .start_pinned_with(
                crate::ExitPin::ExitKey(keys.ed25519_pubkey),
                crate::PinPolicy::Prefer,
                &listeners,
                None,
                fetch,
            )
            .await
            .expect("the listeners bind");
        assert!(reaches_pin_state(&handle, crate::PinState::OnPin, Duration::from_secs(10)).await);

        handle.request_reconnect();

        tokio::time::timeout(Duration::from_secs(5), async {
            while seen.accepts() < 2 || seen.open() != 1 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("one session open after the rebuild, the replaced one closed");
    }

    /// One echo round trip over `stream`, within a second.
    async fn echoes(stream: &mut tokio::net::TcpStream) -> bool {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::time::timeout(Duration::from_secs(1), async {
            stream.write_all(b"ping").await.ok()?;
            let mut back = [0u8; 4];
            stream.read_exact(&mut back).await.ok()?;
            (&back == b"ping").then_some(())
        })
        .await
        .ok()
        .flatten()
        .is_some()
    }

    /// A pinned proxy on a draining exit `a` that also lists `b`, spreading
    /// drain reconnects over their whole window, with an echo flow through
    /// `a` and the epoch's forwarder held as a host may hold it: the old
    /// netstack, and the sink under it, outlive the epoch whatever its
    /// sockets do, so only an explicit close ends the session.
    async fn drained_proxy_with_a_flow(
        tag: u8,
    ) -> (
        SupervisedProxyHandle,
        warren_test_support::NetstackExitControl,
        tokio::net::TcpStream,
        crate::proxy::ProxyForwarder,
    ) {
        let (a_addr, a_keys, a) = warren_test_support::spawn_draining_netstack_exit(
            ed25519_dalek::SigningKey::from_bytes(&[tag; 32]),
            [tag; 16],
        )
        .await;
        let (b_addr, b_keys, _b) = warren_test_support::spawn_observed_multihop_exit(
            ed25519_dalek::SigningKey::from_bytes(&[tag + 1; 32]),
            [tag + 1; 16],
            true,
        )
        .await;
        let draining = fake_verified_exit(a_addr, &a_keys);
        let other = fake_verified_exit(b_addr, &b_keys);
        // Every read after the first withdraws the draining exit and takes
        // 3 s: the redial's dial, during which the left session must be gone.
        let reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fetch: crate::pin::RosterFetch = std::sync::Arc::new(move || {
            let first = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0;
            let roster = crate::pin::Roster {
                relays: vec![listing(&draining, first), listing(&other, true)],
                directory: vec![draining.clone(), other.clone()],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move {
                if !first {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
                Ok(roster)
            })
        });
        let listeners = socks_only_listeners().await;
        let handle = std::sync::Arc::new(test_client().with_drain_fraction(|| 1.0))
            .start_pinned_with(
                crate::ExitPin::Location {
                    country: "zz".to_owned(),
                    city: None,
                },
                crate::PinPolicy::Strict,
                &listeners,
                None,
                fetch,
            )
            .await
            .expect("the listeners bind");
        assert!(reaches_pin_state(&handle, crate::PinState::OnPin, Duration::from_secs(10)).await);
        let held = handle
            .forwarder_rx
            .borrow()
            .clone()
            .expect("the epoch publishes its forwarder");
        let mut stream = warren_net::socks5_connect(
            handle.local_addr(),
            handle.credentials(),
            &warren_net::socks5::Target::Ip(std::net::SocketAddr::from((
                [10, 66, 0, 1],
                warren_test_support::NETSTACK_EXIT_PORT,
            ))),
        )
        .await
        .expect("an echo flow through the exit");
        assert!(echoes(&mut stream).await);
        (handle, a, stream, held)
    }

    /// Unix seconds now.
    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_drained_session_carries_its_flows_through_the_spread_and_is_closed_when_the_dial_starts()
     {
        // A drained exit serves until its deadline: an established flow keeps
        // answering through the whole drain spread, and once the redial
        // starts nothing is left open toward the exit, however long the dial
        // takes.
        let (handle, a, mut stream, _held) = drained_proxy_with_a_flow(0x71).await;

        // A deadline 7 s ahead and the draw pinned at 1: a 2 s spread.
        a.drain(unix_now() + 7);
        assert!(reaches_state(&handle, ConnectionState::Draining, Duration::from_secs(5)).await);
        let mut answered = 0;
        while handle.state() == ConnectionState::Draining {
            if echoes(&mut stream).await {
                answered += 1;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(answered >= 3, "{answered} echoes during the spread");

        tokio::time::timeout(Duration::from_secs(1), async {
            while a.open() > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("nothing is left open toward the drained exit once the dial starts");
        assert!(reaches_pin_state(&handle, crate::PinState::OnPin, Duration::from_secs(15)).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_proxy_dropped_during_a_drain_spread_leaves_nothing_open() {
        let (handle, a, mut stream, _held) = drained_proxy_with_a_flow(0x73).await;
        a.drain(unix_now() + 7);
        assert!(reaches_state(&handle, ConnectionState::Draining, Duration::from_secs(5)).await);
        assert!(echoes(&mut stream).await, "the spread has begun");

        drop(handle);

        tokio::time::timeout(Duration::from_secs(1), async {
            while a.open() > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the stopped supervisor closed the session it had left");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_return_to_the_pin_leaves_nothing_open_toward_the_fallback() {
        // The way back itself, hold and re-reads included, run fast.
        let pin_key = ed25519_dalek::SigningKey::from_bytes(&[0x65; 32]);
        let (pin_addr, pin_keys, pin_seen) =
            warren_test_support::spawn_observed_multihop_exit(pin_key, [0x66; 16], true).await;
        let other_key = ed25519_dalek::SigningKey::from_bytes(&[0x67; 32]);
        let (other_addr, other_keys, other_seen) =
            warren_test_support::spawn_observed_multihop_exit(other_key, [0x68; 16], true).await;
        let pin = fake_verified_exit(pin_addr, &pin_keys);
        let other = fake_verified_exit(other_addr, &other_keys);
        let pin_served = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let served = std::sync::Arc::clone(&pin_served);
        let fetch: crate::pin::RosterFetch = std::sync::Arc::new(move || {
            let pin_active = served.load(std::sync::atomic::Ordering::SeqCst);
            let roster = crate::pin::Roster {
                relays: vec![listing(&pin, pin_active), listing(&other, true)],
                directory: vec![pin.clone(), other.clone()],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move { Ok(roster) })
        });
        let connector = crate::pin::PinnedConnector::new(
            crate::ExitPin::ExitKey(pin_keys.ed25519_pubkey),
            crate::PinPolicy::Prefer,
            true,
            warren_transport::KemSuite::Dhkem,
            fetch,
        )
        .with_quick_return();
        let listeners = socks_only_listeners().await;
        let handle = std::sync::Arc::new(test_client())
            .start_pinned_on(
                connector,
                &listeners,
                None,
                crate::supervisor::EgressProbeArm::Spawn,
            )
            .await
            .expect("the listeners bind");
        assert!(
            reaches_pin_state(
                &handle,
                crate::PinState::OutsidePin,
                Duration::from_secs(10)
            )
            .await
        );
        assert_eq!(other_seen.open(), 1);

        pin_served.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(reaches_pin_state(&handle, crate::PinState::OnPin, Duration::from_secs(20)).await);
        assert_eq!(pin_seen.open(), 1);

        tokio::time::timeout(Duration::from_secs(5), async {
            while other_seen.open() > 0 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the fallback's session is closed after the return");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_unpinned_proxy_reads_on_its_pin_only_while_a_session_is_up() {
        // An unpinned proxy may exit anywhere, so its pin is wherever it
        // runs: on it while a session is up, connecting otherwise.
        let (silent, dead) = dead_exit(0x69);
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x6a; 32]);
        let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(key).await;
        let live = fake_verified_exit(addr, &keys);
        let client = short_idle_client();

        let down = client
            .start_proxy_supervised_on(
                &Circuit::SingleHop(dead),
                &socks_only_listeners().await,
                None,
            )
            .await
            .expect("the listeners bind");
        let up = client
            .start_proxy_supervised_on(
                &Circuit::SingleHop(live),
                &socks_only_listeners().await,
                None,
            )
            .await
            .expect("the listeners bind");

        assert!(reaches_state(&up, ConnectionState::Connected, Duration::from_secs(10)).await);
        assert!(reaches_pin_state(&up, crate::PinState::OnPin, Duration::from_secs(5)).await);
        assert_eq!(down.pin_state(), crate::PinState::Connecting);
        drop(silent);
    }

    /// A signed list that always says the same about `exits`.
    fn fixed_list(exits: Vec<(VerifiedExit, bool)>) -> crate::pin::RosterFetch {
        std::sync::Arc::new(move || {
            let roster = crate::pin::Roster {
                relays: exits
                    .iter()
                    .map(|(e, active)| listing(e, *active))
                    .collect(),
                directory: exits.iter().map(|(e, _)| e.clone()).collect(),
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move { Ok(roster) })
        })
    }

    /// A listed exit at a UDP socket that never answers.
    fn silent_exit(silent: &std::net::UdpSocket, tag: u8) -> VerifiedExit {
        let key = ed25519_dalek::SigningKey::from_bytes(&[tag; 32]);
        let keys = warren_test_support::MultihopExitKeys {
            ed25519_pubkey: key.verifying_key().to_bytes(),
            x25519_pubkey: [tag; 32],
            exit_id: [tag; 16],
        };
        fake_verified_exit(silent.local_addr().expect("addr"), &keys)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_first_session_settles_once_a_request_sent_next_is_carried_and_placed() {
        // Helper 0.1.9 answered its connect on the bound listeners: the
        // status read next named no exit and said `connecting`, and the
        // standard release validation failed 3 runs of 3 (2026-12-05).
        let (addr, keys) = warren_test_support::spawn_netstack_multihop_exit(
            ed25519_dalek::SigningKey::from_bytes(&[0x51; 32]),
        )
        .await;
        let exit = fake_verified_exit(addr, &keys);
        let listeners = socks_only_listeners().await;
        let handle = std::sync::Arc::new(test_client())
            .start_pinned_with(
                crate::ExitPin::ExitKey(keys.ed25519_pubkey),
                crate::PinPolicy::Prefer,
                &listeners,
                None,
                fixed_list(vec![(exit, true)]),
            )
            .await
            .expect("the listeners bind");

        handle
            .first_session(Duration::from_secs(10))
            .await
            .expect("a live exit gives a first session");

        assert_eq!(handle.pin_state(), crate::PinState::OnPin);
        assert_eq!(
            handle.exit_in_use(),
            Some(crate::ExitPlace {
                country: "ZZ".to_owned(),
                city: "Test".to_owned()
            }),
            "the status read next names where the session leaves"
        );
        let target = warren_net::socks5::Target::Ip(std::net::SocketAddr::from((
            warren_test_support::NETSTACK_EXIT_IP,
            warren_test_support::NETSTACK_EXIT_PORT,
        )));
        tokio::time::timeout(
            Duration::from_secs(2),
            warren_net::socks5_connect(listeners.socks5_addr(), listeners.credentials(), &target),
        )
        .await
        .expect("a request sent next is answered at once")
        .expect("and carried through the exit");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_first_session_on_an_exit_that_never_answers_ends_at_its_bound_still_connecting() {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let pin = silent_exit(&silent, 0x52);
        let listeners = socks_only_listeners().await;
        let handle = std::sync::Arc::new(test_client())
            .start_pinned_with(
                crate::ExitPin::ExitKey(pin.exit_ed25519_pubkey),
                crate::PinPolicy::Strict,
                &listeners,
                None,
                fixed_list(vec![(pin, true)]),
            )
            .await
            .expect("the listeners bind");

        let started = std::time::Instant::now();
        let settled = handle.first_session(Duration::from_secs(2)).await;

        assert_eq!(
            settled,
            Err(crate::FirstSessionError::NotWithin {
                within: Duration::from_secs(2),
                pin: crate::PinState::Connecting,
            })
        );
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "the bound holds"
        );
        drop(silent);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_first_session_on_a_pin_the_list_withdraws_ends_at_its_bound_unavailable() {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        let pin = silent_exit(&silent, 0x53);
        let listeners = socks_only_listeners().await;
        let handle = std::sync::Arc::new(test_client())
            .start_pinned_with(
                crate::ExitPin::ExitKey(pin.exit_ed25519_pubkey),
                crate::PinPolicy::Strict,
                &listeners,
                None,
                fixed_list(vec![(pin, false)]),
            )
            .await
            .expect("the listeners bind");

        assert_eq!(
            handle.first_session(Duration::from_secs(3)).await,
            Err(crate::FirstSessionError::NotWithin {
                within: Duration::from_secs(3),
                pin: crate::PinState::PinnedLocationUnavailable,
            })
        );
        drop(silent);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_first_session_the_exit_refuses_for_good_ends_with_the_cause_before_the_bound() {
        let (addr, keys, exit) = warren_test_support::spawn_token_multihop_exit(
            ed25519_dalek::SigningKey::from_bytes(&[0x54; 32]),
        )
        .await;
        // A refusal code this build does not know is the account's.
        exit.refuse_dated_setups(0xEE);
        let pin = fake_verified_exit(addr, &keys);
        let listeners = socks_only_listeners().await;
        let handle = std::sync::Arc::new(test_client())
            .start_pinned_with(
                crate::ExitPin::ExitKey(keys.ed25519_pubkey),
                crate::PinPolicy::Prefer,
                &listeners,
                None,
                fixed_list(vec![(pin, true)]),
            )
            .await
            .expect("the listeners bind");

        let settled = tokio::time::timeout(
            Duration::from_secs(10),
            handle.first_session(Duration::from_secs(30)),
        )
        .await
        .expect("a refusal answers before the bound");

        assert_eq!(
            settled,
            Err(crate::FirstSessionError::Refused(
                warren_transport::FatalCause::NotAuthorized
            ))
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_first_session_of_a_proxy_on_one_fixed_exit_settles_once_connected() {
        // The circuit an entry selector composes is started unpinned.
        let (addr, keys) = warren_test_support::spawn_fake_multihop_exit(
            ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]),
        )
        .await;
        let exit = fake_verified_exit(addr, &keys);
        let handle = test_client()
            .start_proxy_supervised_on(
                &Circuit::SingleHop(exit),
                &socks_only_listeners().await,
                None,
            )
            .await
            .expect("the listeners bind");

        handle
            .first_session(Duration::from_secs(10))
            .await
            .expect("a live exit gives a first session");

        assert_eq!(handle.state(), ConnectionState::Connected);
    }
}

/// A client process that ends (it returns from `main`, is updated, restarts)
/// must leave no session open at its exit: an open one keeps its inner address
/// and its forwarded ports for the idle timeout and then the orphan reaper's
/// grace, about a minute, during which the same client started again has no
/// inbound port (third Hetzner bench, 2026-12-05). The runtime is dropped
/// right after the close returns, as a process exit would.
#[test]
fn a_closed_handle_has_ended_its_session_at_the_exit_when_its_process_goes() {
    let exit_runtime = tokio::runtime::Runtime::new().expect("exit runtime");
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys, observed) = exit_runtime.block_on(
        warren_test_support::spawn_migratable_multihop_exit(exit_key, true),
    );
    let client_runtime = tokio::runtime::Runtime::new().expect("client runtime");
    client_runtime.block_on(async {
        let cfg = warren_net::ProxyConfig {
            socks5: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        };
        let handle = test_client()
            .start_proxy_supervised(&Circuit::SingleHop(fake_verified_exit(addr, &keys)), &cfg)
            .await
            .expect("supervised proxy binds");
        assert!(reaches_state(&handle, ConnectionState::Connected, Duration::from_secs(10)).await);
        assert_eq!(observed.open(), 1, "one session open at the exit");

        handle.close().await;
    });
    drop(client_runtime);

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while observed.open() > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        observed.open(),
        0,
        "the exit must see the session end with the client, not at its idle timeout"
    );
}

/// The synchronous stop a host calls before it returns from `main` (the
/// browser helper's disconnect) must end the session at the exit too, not
/// leave it open for the idle timeout: an open one keeps its token serial,
/// and five such stops within that timeout leave the wallet's next session
/// refused as the device limit (dev-limit, third Hetzner bench, 2026-12-05).
/// The runtime is dropped right after the stop returns, as a process exit
/// would.
#[test]
fn a_handle_shut_down_has_ended_its_session_at_the_exit_when_its_process_goes() {
    let exit_runtime = tokio::runtime::Runtime::new().expect("exit runtime");
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys, observed) = exit_runtime.block_on(
        warren_test_support::spawn_migratable_multihop_exit(exit_key, true),
    );
    let client_runtime = tokio::runtime::Runtime::new().expect("client runtime");
    client_runtime.block_on(async {
        let cfg = warren_net::ProxyConfig {
            socks5: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        };
        let handle = test_client()
            .start_proxy_supervised(&Circuit::SingleHop(fake_verified_exit(addr, &keys)), &cfg)
            .await
            .expect("supervised proxy binds");
        assert!(reaches_state(&handle, ConnectionState::Connected, Duration::from_secs(10)).await);
        assert_eq!(observed.open(), 1, "one session open at the exit");

        handle.shutdown();
    });
    drop(client_runtime);

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while observed.open() > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        observed.open(),
        0,
        "a shut-down handle must end its session with the client, not at the exit's idle timeout"
    );
}

/// The end a stop makes is its own session's alone: another session of the
/// same wallet at the same exit stays up. A stop that reached further (the
/// shared endpoint, every session of the wallet) would let one device end
/// another's session, which the device cap must never turn into.
#[test]
fn a_shut_down_handle_leaves_the_wallets_other_session_up() {
    let exit_runtime = tokio::runtime::Runtime::new().expect("exit runtime");
    let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let (addr, keys, observed) = exit_runtime.block_on(
        warren_test_support::spawn_migratable_multihop_exit(exit_key, true),
    );
    let client_runtime = tokio::runtime::Runtime::new().expect("client runtime");
    client_runtime.block_on(async {
        let cfg = warren_net::ProxyConfig {
            socks5: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        };
        let client = test_client();
        let circuit = Circuit::SingleHop(fake_verified_exit(addr, &keys));
        let ending = client
            .start_proxy_supervised(&circuit, &cfg)
            .await
            .expect("first supervised proxy binds");
        let staying = client
            .start_proxy_supervised(&circuit, &cfg)
            .await
            .expect("second supervised proxy binds");
        assert!(reaches_state(&ending, ConnectionState::Connected, Duration::from_secs(10)).await);
        assert!(
            reaches_state(
                &staying,
                ConnectionState::Connected,
                Duration::from_secs(10)
            )
            .await
        );
        assert_eq!(observed.open(), 2, "two sessions open at the exit");

        ending.shutdown();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while observed.open() > 1 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            observed.open(),
            1,
            "the stop must end its own session and only that one"
        );
        assert_eq!(staying.state(), ConnectionState::Connected);
        staying.close().await;
    });
}

/// The VPN-mode datapath (the system-VPN daemon's) ends its session at the
/// exit when it stops, as the supervised handles do. A real
/// [`crate::TunDatapathHandle`] needs a kernel device and root, so these drive
/// the datapath it holds over a socket pair standing in for the device.
#[cfg(all(unix, feature = "experimental-tun"))]
mod tun_datapath_end {
    use super::*;
    use crate::client::TunDatapath;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, RawFd};
    use std::os::unix::net::UnixStream;

    /// A TUN device over one end of a `UnixStream` pair: a pollable fd the
    /// datapath's driver registers as it would a kernel device's.
    struct FdDevice(UnixStream);

    impl warren_tun::RawTunDevice for FdDevice {
        fn read_frame(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf)
        }
        fn write_frame(&mut self, frame: &[u8]) -> std::io::Result<()> {
            self.0.write_all(frame)
        }
    }

    impl AsRawFd for FdDevice {
        fn as_raw_fd(&self) -> RawFd {
            self.0.as_raw_fd()
        }
    }

    /// A datapath carrying a fresh session to the fake exit at `addr`, and the
    /// device's other end, which the caller keeps open (an end of file would
    /// read as a device that stopped).
    async fn datapath_to(
        client: &DefaultClient,
        addr: SocketAddr,
        keys: &warren_test_support::MultihopExitKeys,
    ) -> (TunDatapath, UnixStream) {
        let sink = client
            .connect_multihop(&fake_verified_exit(addr, keys))
            .await
            .expect("the session comes up");
        let (device, peer) = UnixStream::pair().expect("socket pair");
        let datapath = TunDatapath::start(FdDevice(device), warren_tun::Framing::Bare, 1280, sink);
        (datapath, peer)
    }

    /// A system VPN that stops and exits (a disconnect, a SIGTERM) must have
    /// ended its session at the exit, not left it there for the idle timeout:
    /// an open one keeps its token serial, and five such stops within that
    /// timeout leave the wallet's next session refused as the device limit,
    /// on another exit as on the same one. The runtime is dropped right after
    /// the stop returns, as a process exit would.
    #[test]
    fn a_tun_datapath_stopped_has_ended_its_session_at_the_exit_when_its_process_goes() {
        let exit_runtime = tokio::runtime::Runtime::new().expect("exit runtime");
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let (addr, keys, observed) = exit_runtime.block_on(
            warren_test_support::spawn_migratable_multihop_exit(exit_key, true),
        );
        let client_runtime = tokio::runtime::Runtime::new().expect("client runtime");
        let _peer = client_runtime.block_on(async {
            let (mut datapath, peer) = datapath_to(&test_client(), addr, &keys).await;
            assert_eq!(observed.open(), 1, "one session open at the exit");

            datapath.end_before_returning();
            peer
        });
        drop(client_runtime);

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while observed.open() > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            observed.open(),
            0,
            "a stopped TUN datapath must end its session with the client, not at the exit's idle timeout"
        );
    }

    /// A stand-in for a datapath task caught in a synchronous section when the
    /// stop arrives (a short file store, a route probe): it does not yield for
    /// three seconds, so its abort takes effect only then. Returned once it
    /// runs: a task aborted before its first poll never runs at all.
    async fn a_task_that_does_not_yield() -> tokio::task::JoinHandle<()> {
        let (running, started) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = running.send(());
            std::thread::sleep(Duration::from_secs(3));
        });
        started.await.expect("the task runs");
        task
    }

    /// The longest an end may take when nothing answers: the join bound, then
    /// the close budget, with room for the scheduler.
    fn the_end_bound() -> Duration {
        crate::supervisor::END_JOIN_BUDGET
            + crate::supervisor::END_CLOSE_BUDGET
            + Duration::from_millis(400)
    }

    /// A task that does not yield when the stop arrives must not hold the end:
    /// the join waits for it a bounded time, then the session is closed all
    /// the same, so the exit is told and the host is given back in time.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_end_is_not_held_by_a_task_that_does_not_yield_and_still_closes_the_session() {
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let (addr, keys, observed) =
            warren_test_support::spawn_migratable_multihop_exit(exit_key, true).await;
        let (mut datapath, _peer) = datapath_to(&test_client(), addr, &keys).await;
        datapath.watch(a_task_that_does_not_yield().await);
        assert_eq!(observed.open(), 1, "one session open at the exit");

        let started = tokio::time::Instant::now();
        datapath.end().await;
        let took = started.elapsed();

        assert!(took < the_end_bound(), "the end waited {took:?} on a task");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while observed.open() > 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(observed.open(), 0, "the exit is told even past the bound");
    }

    /// The same bound holds for the synchronous stop a host calls before it
    /// returns from `main`.
    #[test]
    fn a_stop_is_not_held_by_a_task_that_does_not_yield_and_still_closes_the_session() {
        let exit_runtime = tokio::runtime::Runtime::new().expect("exit runtime");
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let (addr, keys, observed) = exit_runtime.block_on(
            warren_test_support::spawn_migratable_multihop_exit(exit_key, true),
        );
        let client_runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("client runtime");
        let (took, _peer) = client_runtime.block_on(async {
            let (mut datapath, peer) = datapath_to(&test_client(), addr, &keys).await;
            datapath.watch(a_task_that_does_not_yield().await);

            let started = std::time::Instant::now();
            datapath.end_before_returning();
            (started.elapsed(), peer)
        });
        drop(client_runtime);

        assert!(took < the_end_bound(), "the stop waited {took:?} on a task");
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while observed.open() > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(observed.open(), 0, "the exit is told even past the bound");
    }

    /// The awaited end closes the datapath's own session and only that one:
    /// another session of the same wallet at the same exit stays up.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_tun_datapath_ended_closes_its_own_session_only() {
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let (addr, keys, observed) =
            warren_test_support::spawn_migratable_multihop_exit(exit_key, true).await;
        let client = test_client();
        let (mut ending, _ending_peer) = datapath_to(&client, addr, &keys).await;
        let (staying, _staying_peer) = datapath_to(&client, addr, &keys).await;
        assert_eq!(observed.open(), 2, "two sessions open at the exit");

        tokio::time::timeout(Duration::from_secs(3), ending.end())
            .await
            .expect("the end is bounded");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while observed.open() > 1 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(
            observed.open(),
            1,
            "the end must close its own session and only that one"
        );
        let session = staying.session().upgrade().expect("the other session runs");
        assert!(
            session.connection().close_reason().is_none(),
            "the wallet's other session must stay up"
        );
    }
}

mod no_wallet_without_a_token {
    //! A client built with the default admission, whose account has no
    //! token (no subscription), sends no setup that names the wallet in any
    //! shape a consumer runs, and its datapath stops at once on the typed
    //! refusal instead of retrying in silence. The fake exit records every
    //! setup it receives.

    use warren_test_support::issuer::{EPOCH_SECS, FakeEntitlementIssuer};
    use warren_test_support::{TokenExit, spawn_token_multihop_exit};

    use super::*;

    const WITHIN: Duration = Duration::from_secs(15);

    fn unsubscribed_client(seed: u8) -> WarrenClient<FakeEntitlementIssuer> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after 1970")
            .as_secs();
        let issuer = FakeEntitlementIssuer::new(&[now / EPOCH_SECS, now / EPOCH_SECS + 1], 3);
        issuer.unsubscribe();
        WarrenClient::builder()
            .min_suite(warren_transport::KemSuite::Dhkem)
            .identity(WarrenIdentity::from_seed(&[seed; 32]))
            .api_base("https://api.example.test")
            .allow_any_server_key()
            .build_with_transport(issuer)
            .expect("build")
    }

    async fn exit(key: u8) -> (VerifiedExit, TokenExit) {
        let exit_key = ed25519_dalek::SigningKey::from_bytes(&[key; 32]);
        let (addr, keys, seen) = spawn_token_multihop_exit(exit_key).await;
        (fake_verified_exit(addr, &keys), seen)
    }

    async fn refused_at_once(handle: &crate::SupervisedProxyHandle, seen: &TokenExit) {
        let verdict = handle.first_session(WITHIN).await;
        assert_eq!(
            verdict,
            Err(crate::FirstSessionError::Refused(
                warren_transport::FatalCause::NotAuthorized
            ))
        );
        assert!(seen.seen().is_empty(), "no setup reached the exit");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_supervised_one_hop_proxy() {
        let (exit, seen) = exit(0x41).await;
        let listeners = socks_only_listeners().await;
        let handle = unsubscribed_client(0x91)
            .start_proxy_supervised_on(&Circuit::SingleHop(exit), &listeners, None)
            .await
            .expect("the listeners bind");

        refused_at_once(&handle, &seen).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_supervised_two_hop_proxy() {
        let (exit, seen) = exit(0x42).await;
        let listeners = socks_only_listeners().await;
        let handle = unsubscribed_client(0x92)
            .start_proxy_supervised_on(&Circuit::MultiHop(exit), &listeners, None)
            .await
            .expect("the listeners bind");

        refused_at_once(&handle, &seen).await;
    }

    async fn pinned(seed: u8, key: u8, policy: crate::PinPolicy) {
        let (exit, seen) = exit(key).await;
        let pin = crate::ExitPin::ExitKey(exit.exit_ed25519_pubkey);
        let fetch: crate::pin::RosterFetch = std::sync::Arc::new(move || {
            let roster = crate::pin::Roster {
                relays: vec![super::pinned_proxy::listing(&exit, true)],
                directory: vec![exit.clone()],
                expires_at: u64::MAX,
                signed_at: crate::pin::next_signed_at(),
                generation: 1,
                directory_generation: 1,
                evicted: Vec::new(),
            };
            Box::pin(async move { Ok(roster) })
        });
        let listeners = socks_only_listeners().await;
        let handle = std::sync::Arc::new(unsubscribed_client(seed))
            .start_pinned_with(pin, policy, &listeners, None, fetch)
            .await
            .expect("the listeners bind");

        refused_at_once(&handle, &seen).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_strictly_pinned_proxy() {
        pinned(0x93, 0x43, crate::PinPolicy::Strict).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_preferring_pinned_proxy() {
        pinned(0x94, 0x44, crate::PinPolicy::Prefer).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_supervised_packet_datapath() {
        // The TUN client's and the gateway's datapath.
        let (exit, seen) = exit(0x45).await;
        let handle = unsubscribed_client(0x95)
            .start_packet_datapath_supervised(
                &Circuit::SingleHop(exit),
                FakeDevice::new(),
                &crate::client::PacketDatapathConfig::default(),
            )
            .await
            .expect("the datapath starts");

        let mut states = handle.watch_state();
        tokio::time::timeout(WITHIN, async {
            while *states.borrow_and_update() != ConnectionState::Failed {
                states.changed().await.expect("the supervisor lives");
            }
        })
        .await
        .expect("the datapath stops on the refusal");
        assert_eq!(
            handle.last_fatal(),
            Some(warren_transport::FatalCause::NotAuthorized)
        );
        assert!(seen.seen().is_empty(), "no setup reached the exit");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_direct_one_hop_dial() {
        let (exit, seen) = exit(0x46).await;
        let client = unsubscribed_client(0x96);

        let err = client
            .connect_multihop(&exit)
            .await
            .map(|_| ())
            .expect_err("no token, no session");

        assert!(
            matches!(err, SdkError::Api(warren_api::ClientError::NotSubscribed)),
            "got {err:?}"
        );
        assert!(seen.seen().is_empty(), "no setup reached the exit");
    }
}
