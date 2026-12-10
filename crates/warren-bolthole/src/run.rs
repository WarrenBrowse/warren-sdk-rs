//! Daemon orchestration: provision on first run, build the device, run the
//! supervised failover datapath under it, prove egress before a single packet
//! may leave toward a peer, publish health, forward a port, and exit cleanly.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Context as _;
use tokio::sync::watch;
// Two protocol enums meet here: the NAT's own, and the NAT-PMP client's. They
// name the same two transports and belong to different layers.
use warren_bolthole_core::{GatewayConf, MapProto as NatProto, ResponderOptions};
use warren_headless::forward::{FirstConnect, ForwardConfig, ForwardProto, ShellHooks};
use warren_headless::health::HealthView;
use warren_headless::log::Log;
use warren_sdk::identity::WarrenIdentity;
use warren_sdk::packet_egress::verify_first_egress;
use warren_sdk::socks_egress::{FIRST_EGRESS_RECHECK, FIRST_EGRESS_VERIFY};
use warren_sdk::{
    ConnectionState, PacketDatapathConfig, PortRelease, SupervisedForwardedPort,
    SupervisedPacketHandle, WarrenClient,
};

use crate::admin::{self, Admin};
use crate::config::{GatewayEnv, MAX_CLIENT_MTU};
use crate::device::{GatewayDevice, GatewayOptions};
use crate::health::GatewayHealth;
use crate::provision::{self, InitOptions};

/// Every operator-facing line this daemon writes carries its own name.
pub const LOG: Log = Log("warren-bolthole");

/// The daemon's own background tasks, stopped when the guard is dropped.
///
/// [`run`] is public API: a caller that drops it must get its device, its
/// sockets and its readers back, rather than a budget sampler holding them for
/// the life of the process.
#[derive(Debug, Default)]
struct DaemonTasks(Vec<tokio::task::JoinHandle<()>>);

impl DaemonTasks {
    fn push(&mut self, task: tokio::task::JoinHandle<()>) {
        self.0.push(task);
    }
}

impl Drop for DaemonTasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// How long the gate waits for the tunnel's inner budget to reach the MTU the
/// peers were configured with.
///
/// The budget converges within a few round trips of a fresh tunnel. Opening
/// before it does would let a peer measure its path against the initial,
/// smaller budget and cache that result for ten minutes; waiting forever would
/// leave a narrow but working path with a gateway that never opens, so the
/// wait is bounded and the MSS clamp plus the reflected Packet Too Big carry
/// the rest.
const BUDGET_GRACE: Duration = Duration::from_secs(2);

/// How often the tunnel's live inner budget is read.
const BUDGET_POLL: Duration = Duration::from_millis(250);

/// How long to wait before proving the first epoch again.
const FIRST_PROOF_RETRY: Duration = Duration::from_millis(500);

/// How long a failed re-proof waits before asking the same epoch again, and
/// the cap it backs off to. A supervisor that still calls the tunnel
/// `Connected` publishes nothing further, so without this the gate a transient
/// probe failure shut would stay shut for the life of the process.
const REPROOF_RETRY_MIN: Duration = FIRST_PROOF_RETRY;
const REPROOF_RETRY_MAX: Duration = Duration::from_secs(5);

/// How often the daemon reads whether its device was revoked. The credential
/// refresh that learns it runs every ten minutes.
const REVOCATION_CHECK: Duration = Duration::from_secs(60);

/// Runs the gateway until a signal or a terminal failure; returns the process
/// exit code (0 clean shutdown, 1 startup failure, 2 a terminal control-plane
/// refusal, a revoked device included).
///
/// # Errors
///
/// Startup errors (an unreadable configuration, a bind failure, an API that
/// cannot be reached, no matching exit) are returned; once the datapath is up,
/// failures translate into the exit code.
pub async fn run(env: GatewayEnv) -> anyhow::Result<i32> {
    // First line of the container log: a support report that names a build is
    // the only way to tell a fixed gateway from an old one still running.
    LOG.info(&format!("version {}", env!("CARGO_PKG_VERSION")));
    // Off the reactor: first run creates directories and fsyncs every
    // credential it writes, which is tens of milliseconds of a blocked worker
    // on a NAS spindle.
    let (env, conf) = tokio::task::spawn_blocking(move || {
        let conf = ensure_provisioned(&env);
        (env, conf)
    })
    .await
    .context("the provisioning task")?;
    let conf = conf?;
    let identity = WarrenIdentity::from_mnemonic(env.require_mnemonic()?.trim())
        .context("the recovery phrase must be 12 or 24 BIP39 words")?;
    LOG.info(&warren_headless::account_line(&identity.address()));

    let device = build_device(&env, &conf).await?;
    let _tasks = device.spawn();
    for addr in device.listen_addrs() {
        LOG.info(&format!("peer listener on {addr}/udp"));
    }
    LOG.info(&format!(
        "{} peer(s) configured, gateway key {}",
        conf.peers.len(),
        key_fingerprint(&device)
    ));

    // An unprovisioned anchor stops the start: an empty pin set would trust
    // any self-consistent list.
    let anchors = warren_sdk::product::TrustAnchors::resolve(
        warren_sdk::product::CHANNEL,
        env.server_pubkey_hex.as_deref(),
        None,
    )?;
    let client = client_builder(
        identity,
        &anchors,
        &env.state_dir,
        env.ipv6,
        env.api_base.as_deref(),
    )?
    .build()
    .context("client construction failed")?;

    let candidates =
        warren_headless::candidate_circuits(&client, &env.exit_filters, env.circuit, LOG).await?;
    LOG.info(&format!(
        "{} candidate circuit(s), circuit {:?}",
        candidates.len(),
        env.circuit
    ));

    let cfg = PacketDatapathConfig {
        dns_override: env.dns_override,
        socket_bypass: env.socket_bypass,
    };
    let handle = client
        .start_packet_datapath_supervised_failover(&candidates, device.clone(), &cfg)
        .await
        .context("starting the supervised datapath failed")?;

    let egress_verified = Arc::new(AtomicBool::new(false));
    let (port_tx, port_rx) = watch::channel(None::<u16>);
    let mut tasks = DaemonTasks::default();
    // Resolved whatever the listener is: a daemon that serves no admin surface
    // must leave no token behind for the subcommands to present.
    let admin = admin_routes(&env, &device)?;

    if let Some(listen) = env.health_listen {
        let listener = tokio::net::TcpListener::bind(listen)
            .await
            .with_context(|| format!("binding the health endpoint on {listen}"))?;
        LOG.info(&format!("health endpoint on http://{listen}/healthz"));
        let mut routes = GatewayHealth::new(
            device.clone(),
            handle.watch_state(),
            handle.watch_epoch_end(),
            port_rx.clone(),
            env.client_mtu,
            MAX_CLIENT_MTU,
            env.health_peers,
        );
        if let Some(admin) = admin {
            routes = routes.with_admin(admin);
        }
        let view = HealthView::new(
            handle.watch_state(),
            Arc::clone(&egress_verified),
            port_rx.clone(),
        )
        .with_routes(routes.shared());
        tasks.push(tokio::spawn(warren_headless::health::serve(listener, view)));
    }

    // The tunnel's own budget, read for the gate and published on `/status`.
    let metrics = handle.metrics_reader();
    tasks.push(tokio::spawn(sample_inner_budget(
        device.clone(),
        move || {
            metrics
                .read()
                .and_then(|m| m.path)
                .map(|path| path.max_inner_payload as usize)
        },
        BUDGET_POLL,
        handle.watch_state(),
    )));

    // Cloned before the first proof: an epoch that ends and restarts while the
    // probe is running is invisible to a receiver cloned once it is over.
    let tracker_rx = handle.watch_state();
    let probe = egress_probe(&device, handle.watch_addressing(), FIRST_EGRESS_RECHECK);
    let mut first_probe = egress_probe(&device, handle.watch_addressing(), FIRST_EGRESS_VERIFY);

    match warren_headless::forward::first_connect(
        handle.watch_state(),
        || handle.last_fatal(),
        env.connect_timeout,
    )
    .await
    {
        FirstConnect::Connected => {}
        // No subscription, the device cap: say so now, with the exit code of
        // a terminal refusal, rather than time out on it. The gate was never
        // opened, so no peer was carried.
        FirstConnect::Stopped(stop) => {
            let code = warren_headless::forward::conclude(
                LOG,
                &ShellHooks(LOG),
                stop,
                env.forward.as_ref(),
                None,
            )
            .await;
            handle.shutdown();
            return Ok(code);
        }
        FirstConnect::TimedOut => anyhow::bail!(
            "the tunnel never reached Connected: timed out after {:?}",
            env.connect_timeout
        ),
    }
    if !open_first_gate(
        &device,
        env.client_mtu,
        env.connect_timeout,
        &mut first_probe,
    )
    .await
    {
        anyhow::bail!("first egress verification failed: the gateway will not carry peer traffic");
    }
    egress_verified.store(true, Ordering::Relaxed);
    LOG.info("tunnel up, egress verified, peers admitted");

    tasks.push(tokio::spawn(track_gate_across_epochs(
        tracker_rx,
        device.clone(),
        Arc::clone(&egress_verified),
        env.client_mtu,
        probe,
    )));

    let forward = start_forward(&env, &device, &handle, port_tx, &mut tasks)?;
    let mut reload = warren_headless::signals::ReloadSignal::new()
        .context("installing the reload signal handler")?;

    // Built once and held across every reload: rebuilding it would drop the
    // signal listeners it owns, and a SIGTERM raised while none is registered
    // neither stops the process nor waits for the next one. The scope ends the
    // borrow it takes on the handle, which is shut down below.
    let stop = {
        let stopping =
            warren_headless::forward::wait_for_stop(handle.watch_state(), || handle.last_fatal());
        let revoked = warren_headless::forward::wait_for_revocation(
            || client.device_revoked(),
            REVOCATION_CHECK,
        );
        tokio::pin!(stopping, revoked);
        loop {
            tokio::select! {
                stop = &mut stopping => break stop,
                () = &mut revoked => break warren_headless::forward::Stop::DeviceRevoked {
                    verified: client.device_revocation_verified(),
                },
                () = reload.recv() => reload_now(&env, &device).await,
            }
        }
    };
    // Only a revocation the wallet signed erases the identity: an unsigned
    // one proves nothing about who asked.
    let revoked = matches!(
        stop,
        warren_headless::forward::Stop::DeviceRevoked { verified: true }
    );

    let granted = *port_rx.borrow();
    let code = warren_headless::forward::conclude(
        LOG,
        &ShellHooks(LOG),
        stop,
        env.forward.as_ref(),
        granted,
    )
    .await;
    // Release the lease at the exit rather than let it lapse: it runs for two
    // hours, so a restart on another internal port would leave the public port
    // stranded that long.
    if let Some(forward) = forward {
        match forward.release_and_shutdown().await {
            PortRelease::Deleted => LOG.info("forwarded port released at the exit"),
            PortRelease::NoMapping => {
                LOG.info("no live mapping to release, its lease lapses at the exit");
            }
            PortRelease::TimedOut => {
                LOG.info("the forwarded port release timed out, its lease will lapse");
            }
            // `PortRelease` is non-exhaustive: an outcome added upstream is
            // still not a proven delete.
            _ => LOG.info("the forwarded port release proved no delete, its lease may lapse"),
        }
    }
    // Nothing may reach a peer once the daemon is on its way out, and the
    // token opens nothing once there is no listener to present it to.
    device.close_gate();
    admin::forget_token(&env);
    handle.shutdown();
    if revoked && client.forget_device().is_err() {
        LOG.error("the revoked device identity could not be erased");
    }
    Ok(code)
}

/// The short prefix of the gateway's public key, for an operator matching a
/// running daemon against a client configuration.
///
/// A headless daemon's stdout is the container log, so the key itself belongs
/// to `warren-bolthole show LABEL` and to nothing that is shipped anywhere.
fn key_fingerprint(device: &GatewayDevice) -> String {
    let key = device.public_key().to_base64();
    let prefix: String = key.chars().take(8).collect();
    format!("{prefix}...")
}

/// The admin surface, when this daemon may serve one.
///
/// It is served on a loopback health listener only: `reload` and `reset-peer`
/// change what the gateway carries, and a write surface answering the network
/// is not what a local gateway is for. A daemon that serves none leaves no
/// token behind, so the subcommands say plainly that there is nothing to talk
/// to.
fn admin_routes(env: &GatewayEnv, device: &GatewayDevice) -> anyhow::Result<Option<Admin>> {
    let loopback = env
        .health_listen
        .is_some_and(|listen| listen.ip().is_loopback());
    if !loopback {
        admin::forget_token(env);
        LOG.info("admin routes are off: the health endpoint is off or not on loopback");
        return Ok(None);
    }
    let token = admin::write_token(env).context("writing the admin token")?;
    LOG.info("admin routes on /admin/reload and /admin/reset-peer/LABEL");
    Ok(Some(Admin::new(
        device.clone(),
        env.conf_path.clone(),
        env.plan,
        token,
    )))
}

/// Generates the gateway and its peers when the state directory is empty, and
/// reads the configuration in every case.
fn ensure_provisioned(env: &GatewayEnv) -> anyhow::Result<GatewayConf> {
    if !provision::is_provisioned(env) {
        let out = provision::init(env, &InitOptions::default())
            .context("provisioning the gateway on first run")?;
        let first = out
            .written
            .first()
            .map_or_else(|| "peer2".to_owned(), |l| l.as_str().to_owned());
        LOG.info(&format!(
            "first run: {} peer(s) generated, configurations written to {}",
            out.written.len(),
            out.clients_dir.display()
        ));
        LOG.info(&format!("retrieve one with: warren-bolthole show {first}"));
        return Ok(out.conf);
    }
    provision::load_conf(env).context("reading the gateway configuration")
}

async fn build_device(env: &GatewayEnv, conf: &GatewayConf) -> anyhow::Result<GatewayDevice> {
    let sockets = crate::socket::bind_all(&env.listen)
        .await
        .context("binding the peer listeners")?;
    let options = GatewayOptions {
        responder: ResponderOptions {
            peer_isolation: env.peer_isolation,
            handshake_rate: env.handshake_rate,
            ..ResponderOptions::default()
        },
        nat: env.nat.clone(),
        client_mtu: env.client_mtu,
        ipv6: env.ipv6,
    };
    GatewayDevice::new(conf, env.plan, &options, sockets).context("building the gateway device")
}

/// Reads the live inner budget out of the supervised handle and hands it to
/// the device, which is what withdraws IPv6 on a path under its minimum MTU.
///
/// It holds the device, so it ends with the supervisor that publishes the
/// budget rather than keeping the sockets and the readers alive behind it.
async fn sample_inner_budget(
    device: GatewayDevice,
    budget: impl Fn() -> Option<usize>,
    every: Duration,
    mut state_rx: watch::Receiver<ConnectionState>,
) {
    loop {
        if let Some(budget) = budget() {
            device.note_inner_budget(budget);
        }
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            changed = state_rx.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

/// The probe the tracker runs on every arrival at `Connected`: a DNS query to
/// the exit resolver over the epoch's own in-tunnel control plane.
///
/// An epoch that has no addressing or no control plane yet answers `false`,
/// which is what keeps the gate shut instead of trusting a plane nobody proved.
fn egress_probe(
    device: &GatewayDevice,
    addressing_rx: watch::Receiver<Option<warren_sdk::net::EpochAddressing>>,
    options: warren_sdk::socks_egress::FirstEgressVerify,
) -> impl FnMut() -> std::pin::Pin<Box<dyn Future<Output = bool> + Send>> + Send + 'static {
    let device = device.clone();
    move || {
        // Read before the future: a watch guard must never be held across an
        // await, and the pair belongs to the epoch running at this instant.
        let addressing = *addressing_rx.borrow();
        let control = device.control();
        Box::pin(async move {
            let (Some(addressing), Some(control)) = (addressing, control) else {
                return false;
            };
            verify_first_egress(&control, addressing.gateway, options)
                .await
                .is_ok()
        })
    }
}

/// Proves the epoch running now and opens the gate for it.
///
/// Fails closed on every path: an epoch replaced while the probe was running
/// leaves the gate shut, because the generation read before the probe is the
/// one the gate is opened for.
async fn prove_and_open<P, Fut>(device: &GatewayDevice, client_mtu: u16, probe: &mut P) -> bool
where
    P: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let generation = device.generation();
    if !probe().await {
        return false;
    }
    wait_for_budget(device, client_mtu).await;
    device.open_gate_for(generation)
}

/// Proves the first epoch, retrying until it works or the budget runs out.
///
/// An epoch that ends while its proof is running (a drain advisory, a path
/// move, an egress-dead conviction) is an ordinary event that the tracker
/// answers by proving the next one. At startup it must not be the difference
/// between a running daemon and a restart loop, so the same thing happens here.
async fn open_first_gate<P, Fut>(
    device: &GatewayDevice,
    client_mtu: u16,
    budget: Duration,
    probe: &mut P,
) -> bool
where
    P: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = std::time::Instant::now() + budget;
    loop {
        if prove_and_open(device, client_mtu, probe).await {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        LOG.info("the first epoch is not proven yet, trying again");
        tokio::time::sleep(FIRST_PROOF_RETRY).await;
    }
}

/// Waits for the tunnel's inner budget to reach the MTU the peers use, or for
/// the grace to run out.
async fn wait_for_budget(device: &GatewayDevice, client_mtu: u16) {
    let deadline = std::time::Instant::now() + BUDGET_GRACE;
    while std::time::Instant::now() < deadline {
        if device
            .inner_budget()
            .is_some_and(|budget| budget >= usize::from(client_mtu))
        {
            return;
        }
        tokio::time::sleep(BUDGET_POLL).await;
    }
}

/// Keeps the gate honest across reconnects.
///
/// The proof belongs to the epoch it was measured on, so leaving `Connected`
/// closes the gate at once (nothing authenticated may reach a peer over a
/// black hole, or that peer's own liveness detector never fires), and every
/// arrival at `Connected` proves itself again before a packet may leave.
async fn track_gate_across_epochs<P, Fut>(
    mut state_rx: watch::Receiver<ConnectionState>,
    device: GatewayDevice,
    egress_verified: Arc<AtomicBool>,
    client_mtu: u16,
    mut probe: P,
) where
    P: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let mut retry_in = None;
    loop {
        match retry_in {
            None => {
                if state_rx.changed().await.is_err() {
                    // Nothing publishes epochs any more, so nothing can prove one.
                    shut(&device, &egress_verified);
                    return;
                }
            }
            Some(delay) => {
                // A retry that ignored the state would prove an epoch that has
                // already been replaced, so whichever comes first wins.
                tokio::select! {
                    () = tokio::time::sleep(delay) => {}
                    changed = state_rx.changed() => {
                        if changed.is_err() {
                            shut(&device, &egress_verified);
                            return;
                        }
                    }
                }
            }
        }
        if *state_rx.borrow_and_update() != ConnectionState::Connected {
            shut(&device, &egress_verified);
            retry_in = None;
            continue;
        }
        if prove_and_open(&device, client_mtu, &mut probe).await {
            egress_verified.store(true, Ordering::Relaxed);
            LOG.info("egress re-verified for the current epoch, peers admitted");
            retry_in = None;
        } else {
            // Either the probe failed, or the epoch was replaced while it was
            // being proven; the one that replaced it proves itself on its own
            // arrival at Connected, and an epoch that never ends is proven
            // again by the retry below.
            shut(&device, &egress_verified);
            if retry_in.is_none() {
                LOG.error("egress is not proven on this epoch, peers stay refused");
            }
            retry_in = Some(next_reproof_delay(retry_in));
        }
    }
}

/// Backs a re-proof off from [`REPROOF_RETRY_MIN`] to [`REPROOF_RETRY_MAX`], so
/// a transient failure is answered in half a second while a long outage costs
/// one probe every five.
fn next_reproof_delay(current: Option<Duration>) -> Duration {
    match current {
        None => REPROOF_RETRY_MIN,
        Some(delay) => delay.saturating_mul(2).min(REPROOF_RETRY_MAX),
    }
}

/// Fails the gateway closed: no peer hears anything but a cookie reply, and
/// `/healthz` says so.
fn shut(device: &GatewayDevice, egress_verified: &AtomicBool) {
    device.close_gate();
    egress_verified.store(false, Ordering::Relaxed);
}

/// The gateway's client. Its sessions are admitted on the wallet's anonymous
/// tokens only (the SDK default): a start without a token contacts no exit,
/// and one whose account has no subscription stops on that refusal.
///
/// # Errors
///
/// An anchor store the state directory cannot hold.
fn client_builder(
    identity: WarrenIdentity,
    anchors: &warren_sdk::product::TrustAnchors,
    state_dir: &std::path::Path,
    ipv6: bool,
    api_base: Option<&str>,
) -> anyhow::Result<warren_sdk::WarrenClientBuilder> {
    let mut builder = WarrenClient::builder()
        .identity(identity)
        .trust_anchors(anchors)
        // A restarted gateway leads with its predecessor's serial, so the
        // exit hands it back its inner address.
        .token_rotation(warren_sdk::kept_token_rotation(
            &state_dir.join("token_rotation"),
        ))
        // And names that address, so the exit places it there with the
        // gateway's forwarded ports.
        .session_placement(state_dir.join("session_placement"))
        // Listed in the account's devices under one identity across restarts.
        .device(
            state_dir.join("device"),
            warren_sdk::api::DevicePlatform::Linux,
            env!("CARGO_PKG_VERSION"),
        );
    // A restarted gateway verifies the signed documents under the anchor
    // generation it reached, and refuses a 404 on a /v3 route it took a
    // document from. An anchor file it cannot read, or a state directory it
    // cannot write, stops the start: on its own memory a restarted gateway
    // would take a forged 404 for a route the API does not serve, and read
    // the legacy route. A marks file that cannot be read or does not parse
    // heals to every /v3 route marked.
    let store = warren_sdk::FileAnchorStore::new(state_dir.join("anchors"))
        .context("the anchor store in the state directory cannot be read or written")?;
    builder = builder.anchor_store(std::sync::Arc::new(store));
    if ipv6 {
        builder = builder.request_ipv6();
    }
    if let Some(base) = api_base {
        builder = builder.api_base(base.to_owned());
    }
    Ok(builder)
}

/// Installs the pinned forward and starts the watcher that keeps the hooks and
/// the status file in sync with the granted public port.
fn start_forward(
    env: &GatewayEnv,
    device: &GatewayDevice,
    handle: &SupervisedPacketHandle,
    port_tx: watch::Sender<Option<u16>>,
    tasks: &mut DaemonTasks,
) -> anyhow::Result<Option<SupervisedForwardedPort>> {
    let Some(fwd) = env.forward.as_ref() else {
        return Ok(None);
    };
    let (nat_proto, map_proto) = match fwd.proto {
        ForwardProto::Tcp => (NatProto::Tcp, warren_sdk::net::MapProto::Tcp),
        ForwardProto::Udp => (NatProto::Udp, warren_sdk::net::MapProto::Udp),
    };
    // Installed before the exit grants anything: the entry is harmless while
    // no mapping exists (nothing arrives), and reserving the port up front is
    // what keeps a peer's own flow from being handed it.
    device
        .add_static_dnat(nat_proto, fwd.internal_port, fwd.target)
        .context("pinning the forwarded port to its peer")?;
    // KeepPortOrStay when the operator named a public port: whatever they
    // published to their peers stays published, or the mapping stays unset and
    // says so, rather than silently becoming another number.
    let follow = match fwd.public_port {
        Some(port) => warren_sdk::PortFollowConfig {
            policy: warren_sdk::PortFollowPolicy::KeepPortOrStay,
            pinned_external_port: Some(port),
            ..warren_sdk::PortFollowConfig::default()
        },
        None => warren_sdk::PortFollowConfig::default(),
    };
    let forward = handle.forward_port_with_policy(map_proto, fwd.internal_port, follow);
    match fwd.public_port {
        Some(port) => LOG.info(&format!(
            "port forward requested: internal {} to a peer ({:?}), asking the exit for public {port}",
            fwd.internal_port, fwd.proto
        )),
        None => LOG.info(&format!(
            "port forward requested: internal {} to a peer ({:?})",
            fwd.internal_port, fwd.proto
        )),
    }

    tasks.push(tokio::spawn(warren_headless::forward::log_refusals(
        LOG,
        forward.watch_outcome(),
    )));
    let mut external_rx = forward.watch_external_port();
    let fwd: ForwardConfig = fwd.clone();
    tasks.push(tokio::spawn(async move {
        let mut last: Option<u16> = None;
        loop {
            let current = *external_rx.borrow_and_update();
            if current != last {
                warren_headless::forward::apply_port_change(
                    LOG,
                    &ShellHooks(LOG),
                    &fwd,
                    last,
                    current,
                )
                .await;
                // Published after the hooks have run, so a reader that sees a
                // port knows the up command already fired for it.
                let _ = port_tx.send(current);
                last = current;
            }
            if external_rx.changed().await.is_err() {
                return;
            }
        }
    }));
    Ok(Some(forward))
}

/// Applies the configuration file as it now stands, keeping the session of
/// every peer whose key material and allowed IPs did not change.
///
/// The file work runs off the reactor: the readers and the pump are live while
/// a reload runs, unlike at startup.
async fn reload_now(env: &GatewayEnv, device: &GatewayDevice) {
    let conf_path = env.conf_path.clone();
    let plan = env.plan;
    let device = device.clone();
    let reloaded = tokio::task::spawn_blocking(move || admin::reload(&device, &conf_path, &plan))
        .await
        .unwrap_or_else(|err| {
            Err(crate::provision::ProvisionError::Io {
                path: "the reload task".to_owned(),
                source: std::io::Error::other(err.to_string()),
            })
        });
    match reloaded {
        Ok(report) => LOG.info(&format!(
            "reloaded: {} added, {} removed, {} rebuilt, {} untouched",
            report.added.len(),
            report.removed.len(),
            report.rebuilt.len(),
            report.unchanged
        )),
        Err(err) => LOG.error(&format!("reload refused, nothing changed: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gateway_never_names_the_wallet_to_an_exit() {
        // A later explicit setter on the gateway's builder must not bring the
        // wallet-signed fallback back unnoticed.
        let anchors = warren_sdk::product::TrustAnchors::resolve(
            warren_sdk::product::Channel::Beta,
            None,
            None,
        )
        .expect("beta is provisioned");
        let state =
            std::env::temp_dir().join(format!("warren-bolthole-admission-{}", std::process::id()));
        std::fs::create_dir_all(&state).expect("state dir");
        let client = client_builder(
            WarrenIdentity::from_seed(&[0x52; 32]),
            &anchors,
            &state,
            false,
            Some("https://api.example.test"),
        )
        .expect("the state directory holds the anchor store")
        .build()
        .expect("build");
        let _ = std::fs::remove_dir_all(&state);

        assert_eq!(
            client.session_admission(),
            &warren_sdk::SessionAdmission::TokensOnly
        );
    }

    #[test]
    fn a_gateway_whose_state_directory_cannot_hold_the_anchor_store_does_not_start() {
        let anchors = warren_sdk::product::TrustAnchors::resolve(
            warren_sdk::product::Channel::Beta,
            None,
            None,
        )
        .expect("beta is provisioned");
        let missing = std::env::temp_dir()
            .join(format!("warren-bolthole-missing-{}", std::process::id()))
            .join("state");

        let built = client_builder(
            WarrenIdentity::from_seed(&[0x52; 32]),
            &anchors,
            &missing,
            false,
            Some("https://api.example.test"),
        );

        assert!(
            built.is_err(),
            "on its own memory a restarted gateway would read a legacy route on a forged 404"
        );
    }

    use crate::device::GatewayOptions;
    use warren_bolthole_core::{GatewayKey, PeerPlan};
    use warren_sdk::net::EpochPacketDevice as _;

    async fn empty_device() -> GatewayDevice {
        let sockets = crate::socket::bind_all(&["127.0.0.1:0".parse().unwrap()])
            .await
            .unwrap();
        let conf = GatewayConf {
            key: GatewayKey::generate(),
            peers: Vec::new(),
        };
        GatewayDevice::new(
            &conf,
            PeerPlan::default(),
            &GatewayOptions::default(),
            sockets,
        )
        .expect("a device with no peer is still a device")
    }

    /// The gate waits for the peers' own MTU so a peer measures its path
    /// against the converged budget, and gives up waiting so a permanently
    /// narrow path still ends up serving traffic.
    #[tokio::test]
    async fn the_budget_wait_ends_on_the_budget_or_on_the_grace() {
        let device = empty_device().await;
        device.note_inner_budget(1414);
        let started = std::time::Instant::now();
        wait_for_budget(&device, 1280).await;
        assert!(
            started.elapsed() < BUDGET_GRACE,
            "a budget already above the MTU must not be waited for"
        );

        let device = empty_device().await;
        device.note_inner_budget(1114);
        let started = std::time::Instant::now();
        wait_for_budget(&device, 1280).await;
        assert!(
            started.elapsed() >= BUDGET_GRACE,
            "a narrow path waits the grace out"
        );
    }

    /// One epoch of the shape the supervisor hands the device.
    fn addressing(generation: u64) -> warren_sdk::net::EpochAddressing {
        warren_sdk::net::EpochAddressing {
            epoch: warren_sdk::net::EpochId {
                exit: warren_sdk::net::ExitId::from_bytes([3u8; 16]),
                generation,
            },
            ipv4: std::net::Ipv4Addr::new(10, 66, 0, 2),
            prefix: 16,
            gateway: std::net::Ipv4Addr::new(10, 66, 0, 1),
            ipv6: None,
        }
    }

    /// Polls until `done`, so an assertion never races the tracker task.
    /// Bounded, so a regression fails instead of hanging.
    async fn wait_until(mut done: impl FnMut() -> bool, what: &str) {
        for _ in 0..400u32 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{what}");
    }

    /// A scripted probe: it counts its runs and answers what the test says.
    fn scripted(
        answer: &Arc<AtomicBool>,
        runs: &Arc<std::sync::atomic::AtomicUsize>,
    ) -> impl FnMut() -> std::pin::Pin<Box<dyn Future<Output = bool> + Send>> + Send + 'static {
        let answer = Arc::clone(answer);
        let runs = Arc::clone(runs);
        move || {
            let answer = Arc::clone(&answer);
            let runs = Arc::clone(&runs);
            Box::pin(async move {
                runs.fetch_add(1, Ordering::Relaxed);
                answer.load(Ordering::Relaxed)
            })
        }
    }

    /// The proof belongs to the epoch it was measured on: leaving `Connected`
    /// shuts the gate at once, and the epoch that comes back proves itself
    /// before a single packet may reach a peer again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reconnect_closes_the_gate_and_the_new_epoch_proves_itself_before_it_reopens() {
        let device = empty_device().await;
        let (_sink, _control) = device.begin_epoch(addressing(1));
        device.note_inner_budget(1414);
        assert!(device.open_gate_for(1));
        let (state_tx, state_rx) = watch::channel(ConnectionState::Connected);
        let verified = Arc::new(AtomicBool::new(true));
        let answer = Arc::new(AtomicBool::new(true));
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let task = tokio::spawn(track_gate_across_epochs(
            state_rx,
            device.clone(),
            Arc::clone(&verified),
            1280,
            scripted(&answer, &runs),
        ));

        state_tx.send(ConnectionState::Reconnecting).unwrap();
        wait_until(
            || !device.snapshot().gate_open,
            "leaving Connected must close the gate at once",
        )
        .await;
        assert!(!verified.load(Ordering::Relaxed));
        assert_eq!(
            runs.load(Ordering::Relaxed),
            0,
            "there is nothing to prove while the tunnel is down"
        );

        // What the supervisor does on a redial: a fresh epoch, unproven.
        let (_next, _control) = device.begin_epoch(addressing(2));
        device.note_inner_budget(1414);
        state_tx.send(ConnectionState::Connected).unwrap();

        wait_until(
            || device.snapshot().gate_open,
            "a re-proven epoch admits peers again",
        )
        .await;
        let snapshot = device.snapshot();
        assert_eq!(
            snapshot.gate_generation, 2,
            "the gate belongs to the epoch that was proven"
        );
        assert!(verified.load(Ordering::Relaxed));
        assert_eq!(runs.load(Ordering::Relaxed), 1);
        task.abort();
    }

    /// A watch channel coalesces, so a `Reconnecting` raised and cleared
    /// between two polls is invisible here. Every change that lands on
    /// `Connected` is re-proven, and a proof that fails takes the gate with it
    /// rather than leaving peers riding a tunnel that egresses nowhere.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_republished_epoch_whose_probe_fails_loses_the_gate() {
        let device = empty_device().await;
        let (_sink, _control) = device.begin_epoch(addressing(1));
        device.note_inner_budget(1414);
        assert!(device.open_gate_for(1));
        let (state_tx, state_rx) = watch::channel(ConnectionState::Connected);
        let verified = Arc::new(AtomicBool::new(true));
        let answer = Arc::new(AtomicBool::new(false));
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let task = tokio::spawn(track_gate_across_epochs(
            state_rx,
            device.clone(),
            Arc::clone(&verified),
            1280,
            scripted(&answer, &runs),
        ));

        state_tx.send(ConnectionState::Connected).unwrap();

        wait_until(
            || !device.snapshot().gate_open,
            "a state this task cannot interpret is re-proven, not trusted",
        )
        .await;
        assert!(!verified.load(Ordering::Relaxed));
        assert_eq!(runs.load(Ordering::Relaxed), 1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !device.snapshot().gate_open,
            "a failed proof leaves the gate shut"
        );
        task.abort();
    }

    /// A probe that fails once on an epoch the supervisor never leaves must not
    /// cost the gate for good. Nothing publishes a state change on a tunnel
    /// that stays up, so a tracker that only re-proves on a transition refuses
    /// every peer until the daemon is restarted, while `/status` still says
    /// `Connected`.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_probe_that_fails_once_on_a_live_epoch_is_retried_until_it_passes() {
        let device = empty_device().await;
        let (_sink, _control) = device.begin_epoch(addressing(1));
        device.note_inner_budget(1414);
        assert!(device.open_gate_for(1));
        let (state_tx, state_rx) = watch::channel(ConnectionState::Connected);
        let verified = Arc::new(AtomicBool::new(true));
        let answer = Arc::new(AtomicBool::new(false));
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let task = tokio::spawn(track_gate_across_epochs(
            state_rx,
            device.clone(),
            Arc::clone(&verified),
            1280,
            scripted(&answer, &runs),
        ));

        state_tx.send(ConnectionState::Connected).unwrap();
        wait_until(
            || !device.snapshot().gate_open,
            "a failed proof shuts the gate",
        )
        .await;

        // The transient is over and no state change announces it: the epoch
        // never ended.
        answer.store(true, Ordering::Relaxed);
        wait_until(
            || device.snapshot().gate_open,
            "the retry must reopen the gate on the epoch that is still running",
        )
        .await;
        assert!(verified.load(Ordering::Relaxed));
        assert!(
            runs.load(Ordering::Relaxed) >= 2,
            "the probe must have been asked again"
        );
        task.abort();
    }

    /// The supervisor going away leaves the daemon with no epoch to prove, and
    /// a gate left open there would carry peer traffic into nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_supervisor_ending_shuts_the_gate() {
        let device = empty_device().await;
        let (_sink, _control) = device.begin_epoch(addressing(1));
        assert!(device.open_gate_for(1));
        let (state_tx, state_rx) = watch::channel(ConnectionState::Connected);
        let verified = Arc::new(AtomicBool::new(true));
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));

        let task = tokio::spawn(track_gate_across_epochs(
            state_rx,
            device.clone(),
            Arc::clone(&verified),
            1280,
            scripted(&Arc::new(AtomicBool::new(true)), &runs),
        ));

        drop(state_tx);

        task.await.expect("the tracker ends with its publisher");
        assert!(!device.snapshot().gate_open);
        assert!(!verified.load(Ordering::Relaxed));
    }

    /// The sampler holds the device, so a supervisor that has ended must end
    /// it too: `run` is public API, and a caller that drops it gets its
    /// sockets and its readers back only if nothing is still holding them.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_budget_sampler_publishes_and_ends_with_the_supervisor() {
        let device = empty_device().await;
        let (state_tx, state_rx) = watch::channel(ConnectionState::Connected);

        let task = tokio::spawn(sample_inner_budget(
            device.clone(),
            || Some(1414),
            Duration::from_millis(10),
            state_rx,
        ));

        wait_until(
            || device.inner_budget() == Some(1414),
            "the tunnel's budget must reach the device",
        )
        .await;

        drop(state_tx);
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("the sampler ends with its publisher")
            .expect("the sampler task");
    }

    /// A headless daemon's stdout is the container log, shipped to whatever
    /// aggregator the host runs. The gateway's public key names this gateway
    /// to anyone who has a client configuration, so only its prefix goes there.
    #[tokio::test]
    async fn the_startup_line_carries_a_key_prefix_and_never_the_key() {
        let device = empty_device().await;
        let key = device.public_key().to_base64();

        let line = key_fingerprint(&device);

        assert!(!line.contains(&key), "the key reached a log: {line}");
        assert!(line.starts_with(&key[..8]), "{line}");
        assert!(line.ends_with("..."), "{line}");
    }

    /// A redial while the first proof is running is an ordinary supervisor
    /// event, and the daemon answers it by proving the epoch that replaced the
    /// one it was measuring, not by exiting into a restart loop.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_first_proof_is_retried_rather_than_fatal() {
        let device = empty_device().await;
        let (_sink, _control) = device.begin_epoch(addressing(1));
        device.note_inner_budget(1414);
        let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut probe = {
            let runs = Arc::clone(&runs);
            move || {
                let runs = Arc::clone(&runs);
                // The first two attempts land on an epoch that is already gone.
                async move { runs.fetch_add(1, Ordering::Relaxed) >= 2 }
            }
        };

        let opened = open_first_gate(&device, 1280, Duration::from_secs(30), &mut probe).await;

        assert!(opened, "the third attempt proved the epoch");
        assert!(device.snapshot().gate_open);
        assert_eq!(runs.load(Ordering::Relaxed), 3);
    }

    /// A tunnel that never proves anything is a startup failure, not an
    /// endless retry: the operator hears about it and the gate stays shut.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_first_proof_that_never_lands_gives_up_on_its_budget() {
        let device = empty_device().await;
        let (_sink, _control) = device.begin_epoch(addressing(1));
        device.note_inner_budget(1414);
        let mut probe = || async { false };

        let started = std::time::Instant::now();
        let opened = open_first_gate(&device, 1280, Duration::from_millis(600), &mut probe).await;

        assert!(!opened);
        assert!(started.elapsed() >= Duration::from_millis(600));
        assert!(!device.snapshot().gate_open, "and nothing may reach a peer");
    }

    /// Nothing reaches a peer before an epoch has proven it egresses, and the
    /// generation is what keeps a proof from being applied to the tunnel that
    /// replaced the one it was measured on.
    #[tokio::test]
    async fn the_gate_opens_only_for_the_epoch_that_was_proven() {
        let device = empty_device().await;
        assert!(!device.snapshot().gate_open);
        assert!(
            !device.open_gate_for(7),
            "an epoch this device never served must not open the gate"
        );
        assert!(!device.snapshot().gate_open);
    }
}
