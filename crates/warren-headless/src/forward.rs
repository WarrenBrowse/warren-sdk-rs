//! Tunnel-side port forwarding: its environment, its hooks, and the stop paths
//! that retire what it published.

use std::net::SocketAddr;
use std::path::PathBuf;

use warren_sdk::transport::FatalCause;
use warren_sdk::{ConnectionState, PortFollowOutcome};

use crate::env::ConfigError;
use crate::hooks;
use crate::log::Log;

/// Transport to forward for [`ForwardConfig`].
///
/// One transport per daemon. TCP and UDP would be two independent mappings:
/// the exit allocates each proto on its own public port (a NAT-PMP request
/// with no explicit suggestion can never land on a port whose other proto slot
/// is live), so the daemon could announce only one of the two, and the pair
/// would hold two of the exit's per-client forward slots.
///
/// The engine implements the atomic TCP+UDP pair on ONE public port under ONE
/// entitlement credential, which is what a BitTorrent client wants. The SDK's
/// NAT-PMP cycle can map such a pair (`warren_net::map_cycle`), but the
/// supervised forward these daemons run on maps one transport per rule: that
/// is what refuses `both` here, and the protocol imposes no such limit.
///
/// Every forward presents the wallet's port entitlement envelope, drawn on its
/// own slot of the batch the SDK keeps for the wallet (warren-core doc 105),
/// so an exit that requires one grants it. A refusal for want of one, and a
/// revoked account, are logged through [`log_refusals`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardProto {
    /// TCP only.
    Tcp,
    /// UDP only.
    Udp,
}

/// Tunnel-side port forward: the exit maps a public port and inbound
/// connections are relayed to `target`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardConfig {
    /// Transport to map.
    pub proto: ForwardProto,
    /// Tunnel-side internal port requested from the exit.
    pub internal_port: u16,
    /// Where inbound connections end up: a local socket for the proxy, a peer
    /// endpoint for the gateway.
    pub target: SocketAddr,
    /// Command run (via the platform shell) each time a public port is
    /// granted; `{{PORT}}` is substituted.
    pub up_command: Option<String>,
    /// Command run when the granted port is replaced or on shutdown.
    pub down_command: Option<String>,
    /// File the granted public port is written to (one decimal line).
    pub status_file: Option<PathBuf>,
    /// The public port the exit is asked for, so a restart republishes the one
    /// already handed out. `None` leaves the choice to the exit.
    pub public_port: Option<u16>,
}

/// The `WARREN_PORT_FORWARD_*` family as the environment spells it, before a
/// daemon applies its own rule to the target (which differs: the proxy relays
/// to a local socket, the gateway to a peer inside its own subnet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardEnv {
    /// Transport to map.
    pub proto: ForwardProto,
    /// Tunnel-side internal port requested from the exit.
    pub internal_port: u16,
    /// `WARREN_PORT_FORWARD_TARGET`, unset when the daemon's default applies.
    pub target: Option<SocketAddr>,
    /// Command run on every grant.
    pub up_command: Option<String>,
    /// Command run when a grant is replaced or withdrawn.
    pub down_command: Option<String>,
    /// File the granted public port is written to.
    pub status_file: Option<PathBuf>,
    /// `WARREN_PORT_FORWARD_PUBLIC_PORT`: the public port to ask the exit for,
    /// so a restart republishes the same one. `None` leaves the choice to the
    /// exit.
    pub public_port: Option<u16>,
}

/// Parses the `WARREN_PORT_FORWARD_*` family. `Ok(None)` when no internal port
/// is set, which is how forwarding stays off.
///
/// # Errors
///
/// [`ConfigError::Invalid`] for a port that is not 1-65535, an unknown
/// protocol, or a target that is not an `ip:port`.
pub fn parse_forward(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<Option<ForwardEnv>, ConfigError> {
    let Some(port_raw) = get("WARREN_PORT_FORWARD_INTERNAL_PORT").filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let internal_port =
        port_raw
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or(ConfigError::Invalid {
                var: "WARREN_PORT_FORWARD_INTERNAL_PORT",
                expected: "a port number (1-65535)",
            })?;

    let proto = match get("WARREN_PORT_FORWARD_PROTOCOL").as_deref() {
        None | Some("tcp") => ForwardProto::Tcp,
        Some("udp") => ForwardProto::Udp,
        // `both` is refused rather than silently half-honoured: it maps two
        // independent public ports (see [`ForwardProto`]), takes two of the
        // exit's per-client slots, and only one of them could be published.
        Some(_) => {
            return Err(ConfigError::Invalid {
                var: "WARREN_PORT_FORWARD_PROTOCOL",
                expected: "tcp or udp (one transport: the exit maps each proto on its own public port)",
            });
        }
    };

    // A published port outlives the process that got it: peers, a DNS record
    // or a bookmark keep pointing at it. Asking for it back by number is what
    // makes a restart invisible from outside, and the exit grants it when the
    // same account still holds it or held it recently.
    let public_port = match get("WARREN_PORT_FORWARD_PUBLIC_PORT").filter(|v| !v.is_empty()) {
        None => None,
        Some(raw) => Some(raw.parse::<u16>().ok().filter(|p| *p != 0).ok_or(
            ConfigError::Invalid {
                var: "WARREN_PORT_FORWARD_PUBLIC_PORT",
                expected: "a port number (1-65535); unset it to let the exit choose",
            },
        )?),
    };

    let target = match get("WARREN_PORT_FORWARD_TARGET") {
        None => None,
        Some(v) => Some(crate::env::parse_addr(&v, "WARREN_PORT_FORWARD_TARGET")?),
    };

    Ok(Some(ForwardEnv {
        proto,
        internal_port,
        target,
        up_command: get("WARREN_PORT_FORWARD_UP_COMMAND").filter(|v| !v.is_empty()),
        down_command: get("WARREN_PORT_FORWARD_DOWN_COMMAND").filter(|v| !v.is_empty()),
        status_file: get("WARREN_PORT_FORWARD_STATUS_FILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from),
        public_port,
    }))
}

/// Where a hook actually runs. Injected so the orchestration (which hook
/// fires, for which port, in which order) is tested by observing calls rather
/// than by spawning a shell, whose syntax and quoting differ per platform.
pub trait HookSink {
    /// Runs `command` for `port`, labelled `up` or `down`.
    fn run(&self, command: &str, port: u16, label: &str) -> impl std::future::Future<Output = ()>;
}

/// The production sink: the platform's shell, under the hook timeout.
#[derive(Debug, Clone, Copy)]
pub struct ShellHooks(pub Log);

impl HookSink for ShellHooks {
    async fn run(&self, command: &str, port: u16, label: &str) {
        hooks::run_hook(self.0, command, port, label).await;
    }
}

/// Reacts to the exit granting a different public port: retire the old one,
/// publish the new one, then announce it. Split out of the watcher loop so the
/// ordering is testable without a live tunnel.
pub async fn apply_port_change<H: HookSink>(
    log: Log,
    sink: &H,
    fwd: &ForwardConfig,
    previous: Option<u16>,
    current: Option<u16>,
) {
    if let Some(old) = previous
        && let Some(cmd) = &fwd.down_command
    {
        sink.run(cmd, old, "down").await;
    }
    let Some(port) = current else {
        // The mapping is gone: a stale file would keep naming a dead public
        // port to whoever reads it (the documented sibling-container seam),
        // while `/port` already answers 404.
        if let Some(path) = &fwd.status_file
            && let Err(err) = hooks::clear_status_file(path).await
        {
            log.error(&format!("clearing the port status file failed: {err}"));
        }
        return;
    };
    log.info(&format!("public port granted: {port}"));
    if let Some(path) = &fwd.status_file
        && let Err(err) = hooks::write_status_file(path, port).await
    {
        log.error(&format!("writing the port status file failed: {err}"));
    }
    if let Some(cmd) = &fwd.up_command {
        sink.run(cmd, port, "up").await;
    }
}

/// Retires the forward's published state at shutdown: the down command for the
/// port that was granted, then the status file, which must not outlive the
/// mapping it names.
pub async fn retire_forward_state<H: HookSink>(
    log: Log,
    sink: &H,
    forward: Option<&ForwardConfig>,
    port: Option<u16>,
) {
    let Some(fwd) = forward else { return };
    if let Some(cmd) = &fwd.down_command
        && let Some(port) = port
    {
        sink.run(cmd, port, "down").await;
    }
    if let Some(path) = &fwd.status_file
        && let Err(err) = hooks::clear_status_file(path).await
    {
        log.error(&format!("clearing the port status file failed: {err}"));
    }
}

/// Why the daemon stopped running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// A signal asked it to stop.
    Signal,
    /// The supervisor stopped healing on a terminal verdict, with the cause it
    /// published (`None` if the state went terminal without one).
    Fatal(Option<FatalCause>),
    /// The daemon's device was revoked from another device of its account
    /// (warren-core doc 115): it stops, and forgets its device identity only
    /// when the wallet signed the revocation (`verified`).
    DeviceRevoked {
        /// Whether the wallet key signed the revocation of this device.
        verified: bool,
    },
}

/// What a revoked daemon says before it stops.
pub const REVOKED_LINE: &str = "this device was disconnected from another device of its account: \
     its device identity is forgotten, and connecting again takes the recovery phrase";

/// What a daemon refused as revoked says when the wallet did not sign the
/// revocation: nothing proves the account holder asked, so it keeps its
/// identity.
pub const UNVERIFIED_REVOCATION_LINE: &str = "the API refused this device as disconnected, \
     but the account's wallet did not sign that: the device identity is kept";

/// Returns once `revoked` reads `true`, checking it every `every`. The
/// credential refresh that learns a revocation runs on its own timer, so a
/// check a fraction of its period adds little to how long a revoked daemon
/// keeps running.
pub async fn wait_for_revocation(revoked: impl Fn() -> bool, every: std::time::Duration) {
    while !revoked() {
        tokio::time::sleep(every).await;
    }
}

/// Waits for a stop signal or a terminal supervisor failure.
pub async fn wait_for_stop(
    mut state_rx: tokio::sync::watch::Receiver<ConnectionState>,
    last_fatal: impl Fn() -> Option<FatalCause>,
) -> Stop {
    let failed = async {
        loop {
            if *state_rx.borrow_and_update() == ConnectionState::Failed {
                return;
            }
            if state_rx.changed().await.is_err() {
                return;
            }
        }
    };
    tokio::select! {
        () = failed => Stop::Fatal(last_fatal()),
        () = crate::signals::wait_for_signal() => Stop::Signal,
    }
}

/// How a daemon's wait for its first session ended (see [`first_connect`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstConnect {
    /// A session is up.
    Connected,
    /// The supervisor stopped on a terminal verdict before any session came
    /// up (no subscription, the device cap, a clock two exits refused): the
    /// daemon concludes with it at once rather than after its whole timeout.
    Stopped(Stop),
    /// Nothing came up within the bound and nothing refused for good.
    TimedOut,
}

/// Waits, at most `timeout`, for the supervisor behind `state_rx` to reach
/// `Connected`, and stops waiting the moment it fails for good instead, with
/// the cause `last_fatal` reads then.
pub async fn first_connect(
    mut state_rx: tokio::sync::watch::Receiver<ConnectionState>,
    last_fatal: impl Fn() -> Option<FatalCause>,
    timeout: std::time::Duration,
) -> FirstConnect {
    let settled = async {
        loop {
            match *state_rx.borrow_and_update() {
                ConnectionState::Connected => return FirstConnect::Connected,
                ConnectionState::Failed => {
                    return FirstConnect::Stopped(Stop::Fatal(last_fatal()));
                }
                _ => {}
            }
            if state_rx.changed().await.is_err() {
                // The supervisor is gone without a session: whatever it left
                // says why.
                return FirstConnect::Stopped(Stop::Fatal(last_fatal()));
            }
        }
    };
    tokio::time::timeout(timeout, settled)
        .await
        .unwrap_or(FirstConnect::TimedOut)
}

/// Announces why the daemon is stopping, retires the forward's published
/// state, and returns the process exit code.
///
/// Every stop path retires, because every stop path leaves the same thing
/// behind: a down hook that has not run and a status file naming a public port
/// the exit no longer maps. Leaving the terminal path to the forward watcher
/// raced the process exit and truncated a hook slower than the failing redial.
pub async fn conclude<H: HookSink>(
    log: Log,
    sink: &H,
    stop: Stop,
    forward: Option<&ForwardConfig>,
    port: Option<u16>,
) -> i32 {
    let code = match stop {
        Stop::Signal => {
            log.info("signal received, shutting down");
            0
        }
        Stop::Fatal(cause) => {
            log.error(&fatal_line(cause));
            2
        }
        Stop::DeviceRevoked { verified: true } => {
            log.error(REVOKED_LINE);
            2
        }
        Stop::DeviceRevoked { verified: false } => {
            log.error(UNVERIFIED_REVOCATION_LINE);
            2
        }
    };
    retire_forward_state(log, sink, forward, port).await;
    code
}

/// Turns a forward's outcomes into the lines an operator needs: one when the
/// exit starts refusing the forward for want of a port entitlement
/// (warren-core doc 105), none while the same refusal repeats at every retry,
/// and a fresh one after a grant if the refusal comes back.
#[derive(Debug, Default)]
pub struct RefusalWatch {
    last: Option<String>,
}

impl RefusalWatch {
    /// The line to log for `outcome`, or `None` when there is nothing new to
    /// say. Carries no identity material.
    pub fn observe(&mut self, outcome: Option<PortFollowOutcome>) -> Option<String> {
        let line = outcome.and_then(refusal_line);
        if line == self.last {
            return None;
        }
        self.last.clone_from(&line);
        line
    }
}

fn refusal_line(outcome: PortFollowOutcome) -> Option<String> {
    let detail = match outcome {
        PortFollowOutcome::NotAuthorized {
            entitlement_presented: false,
        } => "no port entitlement is left for the current epoch (the account's \
              batch is held by its other forwarded ports or devices, or the API \
              has not answered)"
            .to_owned(),
        PortFollowOutcome::NotAuthorized {
            entitlement_presented: true,
        } => "the exit would not spend the port entitlement presented".to_owned(),
        PortFollowOutcome::Banned {
            lapses_at_unix_secs,
            ..
        } => match lapses_at_unix_secs {
            Some(at) => format!("the account is revoked until unix time {at}"),
            None => "the account is revoked".to_owned(),
        },
        _ => return None,
    };
    Some(format!("port forward refused: {detail}. Retrying"))
}

/// Logs each new refusal of a forward until the forward is gone.
pub async fn log_refusals(
    log: Log,
    mut outcomes: tokio::sync::watch::Receiver<Option<PortFollowOutcome>>,
) {
    let mut watch = RefusalWatch::default();
    loop {
        if let Some(line) = watch.observe(*outcomes.borrow_and_update()) {
            log.error(&line);
        }
        if outcomes.changed().await.is_err() {
            return;
        }
    }
}

/// The operator-facing line for a terminal verdict. Carries the cause and no
/// identity material: the account is named nowhere, on any branch.
#[must_use]
pub fn fatal_line(cause: Option<FatalCause>) -> String {
    if cause == Some(FatalCause::NoReachableEntry) {
        return "no entry relay is reachable on this network's address families (for example an \
                IPv6-only network against IPv4-only entries). Not retrying: change network, or \
                unpin an entry country this network cannot reach"
            .to_owned();
    }
    if cause == Some(FatalCause::ClockSkew) {
        return "two exits refused this device's time for the session setup: the device clock \
                is wrong. Not retrying: set the date and time to automatic, then start again"
            .to_owned();
    }
    if cause == Some(FatalCause::UpdateRequired) {
        return "this build cannot seal a session with a suite the exits accept. Not retrying: \
                update to a build with the post-quantum seal, then start again"
            .to_owned();
    }
    if cause == Some(FatalCause::ExitUpdateRequired) {
        return "the exit does not negotiate the post-quantum key exchange this client requires. \
                Not retrying: its owner updates the exit, or pick another exit"
            .to_owned();
    }
    let detail = match cause {
        Some(FatalCause::NotAuthorized) => {
            "the account is not authorized (no active subscription, or not enrolled at this exit)"
        }
        Some(FatalCause::DeviceLimit) => "the account already holds its maximum device count",
        Some(FatalCause::Banned) => "the account is revoked",
        Some(FatalCause::PolicyRefused) => {
            "the exit applied a policy refusal, with no reason given"
        }
        // `FatalCause` is non-exhaustive: a cause added upstream is still a
        // refusal, and saying so beats printing an opaque debug name.
        Some(_) | None => "no reason was published",
    };
    format!(
        "refused by the control plane: {detail}. Not retrying: no restart and no other exit resolves this"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_first_connect_ends_at_once_on_a_terminal_refusal() {
        let (tx, rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
        let waited = tokio::spawn(first_connect(
            rx,
            || Some(FatalCause::NotAuthorized),
            std::time::Duration::from_secs(600),
        ));
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        tx.send_replace(ConnectionState::Failed);

        let started = tokio::time::Instant::now();
        let outcome = waited.await.expect("the wait ends");

        assert_eq!(
            outcome,
            FirstConnect::Stopped(Stop::Fatal(Some(FatalCause::NotAuthorized)))
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_connect_waits_through_retries_for_a_session() {
        let (tx, rx) = tokio::sync::watch::channel(ConnectionState::Connecting);
        let waited = tokio::spawn(first_connect(
            rx,
            || None,
            std::time::Duration::from_secs(60),
        ));
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        tx.send_replace(ConnectionState::Reconnecting);
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        tx.send_replace(ConnectionState::Connected);

        assert_eq!(
            waited.await.expect("the wait ends"),
            FirstConnect::Connected
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_connect_that_never_settles_times_out() {
        let (_tx, rx) = tokio::sync::watch::channel(ConnectionState::Connecting);

        let outcome = first_connect(rx, || None, std::time::Duration::from_secs(30)).await;

        assert_eq!(outcome, FirstConnect::TimedOut);
    }
    use std::collections::HashMap;

    #[test]
    fn a_refusal_is_logged_once_until_a_grant_clears_it() {
        let mut watch = RefusalWatch::default();
        let refused = Some(PortFollowOutcome::NotAuthorized {
            entitlement_presented: false,
        });

        let first = watch.observe(refused).expect("the first refusal is news");
        assert!(first.contains("no port entitlement"), "{first}");
        assert_eq!(
            watch.observe(refused),
            None,
            "a retry refused again says nothing new"
        );
        assert_eq!(
            watch.observe(Some(PortFollowOutcome::Kept { port: 50000 })),
            None
        );
        assert!(
            watch.observe(refused).is_some(),
            "a refusal after a grant is news again"
        );
    }

    #[test]
    fn a_ban_names_the_revocation_and_its_lapse() {
        let mut watch = RefusalWatch::default();

        let line = watch
            .observe(Some(PortFollowOutcome::Banned {
                reason_code: warren_sdk::api::BanReasonCode::PortForwardingAbuse,
                lapses_at_unix_secs: Some(1_790_000_000),
            }))
            .expect("a ban is news");

        assert!(line.contains("revoked"), "{line}");
        assert!(line.contains("1790000000"), "{line}");
    }

    #[test]
    fn an_entitlement_the_exit_refused_is_told_apart_from_none() {
        let line = RefusalWatch::default()
            .observe(Some(PortFollowOutcome::NotAuthorized {
                entitlement_presented: true,
            }))
            .expect("a refusal is news");

        assert!(line.contains("would not spend"), "{line}");
    }

    #[tokio::test]
    async fn the_refusal_logger_ends_with_its_forward() {
        let (tx, rx) = tokio::sync::watch::channel(None);
        let logger = tokio::spawn(log_refusals(LOG, rx));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            !logger.is_finished(),
            "it watches for as long as the forward lives"
        );

        drop(tx);

        tokio::time::timeout(std::time::Duration::from_secs(5), logger)
            .await
            .expect("the logger returns once the forward is gone")
            .expect("the logger does not panic");
    }

    const LOG: Log = Log("warren-headless-test");

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |k| map.get(k).cloned()
    }

    /// A unique scratch path per test, so the suite stays parallel-safe.
    fn scratch(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("warren-headless-fwd-{}-{name}", std::process::id()))
    }

    /// Records what the orchestration asked for, instead of running it. The
    /// shell itself is covered once, in the hooks module.
    #[derive(Default)]
    struct Recorder {
        calls: std::sync::Mutex<Vec<String>>,
    }

    impl Recorder {
        fn calls(&self) -> Vec<String> {
            self.calls
                .lock()
                .expect("test mutex is never poisoned")
                .clone()
        }
    }

    impl HookSink for Recorder {
        async fn run(&self, command: &str, port: u16, label: &str) {
            self.calls
                .lock()
                .expect("test mutex is never poisoned")
                .push(format!("{label}:{port}:{command}"));
        }
    }

    fn forward(status_file: Option<std::path::PathBuf>) -> ForwardConfig {
        ForwardConfig {
            proto: ForwardProto::Tcp,
            internal_port: 56881,
            target: "127.0.0.1:56881".parse().expect("valid literal address"),
            up_command: Some("up {{PORT}}".to_owned()),
            down_command: Some("down {{PORT}}".to_owned()),
            status_file,
            public_port: None,
        }
    }

    #[test]
    fn forwarding_is_off_until_an_internal_port_is_set() {
        assert!(parse_forward(&env(&[])).unwrap().is_none());
        let parsed = parse_forward(&env(&[
            ("WARREN_PORT_FORWARD_INTERNAL_PORT", "56881"),
            ("WARREN_PORT_FORWARD_UP_COMMAND", "echo {{PORT}}"),
        ]))
        .unwrap()
        .expect("an internal port turns forwarding on");
        assert_eq!(parsed.internal_port, 56881);
        assert_eq!(parsed.proto, ForwardProto::Tcp);
        assert_eq!(parsed.target, None, "the daemon applies its own default");
        assert_eq!(parsed.up_command.as_deref(), Some("echo {{PORT}}"));
        assert_eq!(parsed.down_command, None);
    }

    /// An operator who publishes a public port (a torrent client's peers, a
    /// DNS record, a friend's bookmark) needs the exit to hand back the SAME
    /// port after a restart, not merely across one process's reconnects.
    #[test]
    fn a_pinned_public_port_is_read_and_bounded() {
        let pinned = parse_forward(&env(&[
            ("WARREN_PORT_FORWARD_INTERNAL_PORT", "56881"),
            ("WARREN_PORT_FORWARD_PUBLIC_PORT", "51413"),
        ]))
        .expect("a valid forward")
        .expect("forwarding on");
        assert_eq!(pinned.public_port, Some(51413));

        let default = parse_forward(&env(&[("WARREN_PORT_FORWARD_INTERNAL_PORT", "56881")]))
            .expect("a valid forward")
            .expect("forwarding on");
        assert_eq!(
            default.public_port, None,
            "unset must leave the exit free to choose"
        );

        for raw in ["0", "70000", "not-a-port"] {
            let err = parse_forward(&env(&[
                ("WARREN_PORT_FORWARD_INTERNAL_PORT", "56881"),
                ("WARREN_PORT_FORWARD_PUBLIC_PORT", raw),
            ]))
            .expect_err("refused");
            assert!(
                matches!(
                    err,
                    ConfigError::Invalid {
                        var: "WARREN_PORT_FORWARD_PUBLIC_PORT",
                        ..
                    }
                ),
                "{raw} produced {err:?}"
            );
        }
    }

    #[test]
    fn forward_port_zero_is_refused() {
        assert!(matches!(
            parse_forward(&env(&[("WARREN_PORT_FORWARD_INTERNAL_PORT", "0")])),
            Err(ConfigError::Invalid {
                var: "WARREN_PORT_FORWARD_INTERNAL_PORT",
                ..
            })
        ));
    }

    #[test]
    fn forward_protocol_parses_all_variants() {
        for (raw, want) in [("tcp", ForwardProto::Tcp), ("udp", ForwardProto::Udp)] {
            let parsed = parse_forward(&env(&[
                ("WARREN_PORT_FORWARD_INTERNAL_PORT", "56881"),
                ("WARREN_PORT_FORWARD_PROTOCOL", raw),
            ]))
            .unwrap()
            .unwrap();
            assert_eq!(parsed.proto, want, "protocol {raw}");
        }
    }

    /// Two independent mappings land on two different public ports and the
    /// daemon publishes one, so accepting `both` announced a port whose UDP
    /// half was dead. Refused at parse time rather than half-honoured.
    #[test]
    fn forward_protocol_both_is_refused() {
        assert!(matches!(
            parse_forward(&env(&[
                ("WARREN_PORT_FORWARD_INTERNAL_PORT", "56881"),
                ("WARREN_PORT_FORWARD_PROTOCOL", "both"),
            ])),
            Err(ConfigError::Invalid {
                var: "WARREN_PORT_FORWARD_PROTOCOL",
                ..
            })
        ));
    }

    #[test]
    fn a_target_that_is_not_a_socket_address_is_refused() {
        assert!(matches!(
            parse_forward(&env(&[
                ("WARREN_PORT_FORWARD_INTERNAL_PORT", "56881"),
                ("WARREN_PORT_FORWARD_TARGET", "10.67.0.2"),
            ])),
            Err(ConfigError::Invalid {
                var: "WARREN_PORT_FORWARD_TARGET",
                ..
            })
        ));
    }

    #[tokio::test]
    async fn the_shutdown_down_hook_runs_without_a_status_file() {
        let sink = Recorder::default();
        let fwd = forward(None);

        retire_forward_state(LOG, &sink, Some(&fwd), Some(49587)).await;

        assert_eq!(
            sink.calls(),
            vec!["down:49587:down {{PORT}}".to_owned()],
            "the down command must fire on the granted port even with no status file configured"
        );
    }

    /// The file names a live mapping, and the mapping is released as the daemon
    /// stops, so a file left behind would announce a port to the next reader of
    /// a directory the daemon no longer owns.
    #[tokio::test]
    async fn shutdown_runs_the_down_hook_then_clears_the_status_file() {
        let status = scratch("shutdown-status");
        hooks::write_status_file(&status, 49587)
            .await
            .expect("a granted port was published");
        let sink = Recorder::default();
        let fwd = forward(Some(status.clone()));

        retire_forward_state(LOG, &sink, Some(&fwd), Some(49587)).await;

        assert_eq!(sink.calls(), vec!["down:49587:down {{PORT}}".to_owned()]);
        assert!(
            !status.exists(),
            "the status file must not survive the daemon that published it"
        );
    }

    #[tokio::test]
    async fn the_shutdown_hook_is_skipped_when_no_port_was_granted() {
        let sink = Recorder::default();
        let fwd = forward(None);

        retire_forward_state(LOG, &sink, Some(&fwd), None).await;

        assert!(
            sink.calls().is_empty(),
            "with no port granted there is nothing to retire, so the hook must not run"
        );
    }

    #[tokio::test]
    async fn a_new_grant_writes_the_status_file_and_fires_the_up_hook() {
        let status = scratch("grant-status");
        let _ = std::fs::remove_file(&status);
        let sink = Recorder::default();
        let fwd = forward(Some(status.clone()));

        apply_port_change(LOG, &sink, &fwd, None, Some(58364)).await;

        assert_eq!(
            std::fs::read_to_string(&status).expect("status file written"),
            "58364\n"
        );
        assert_eq!(sink.calls(), vec!["up:58364:up {{PORT}}".to_owned()]);
        let _ = std::fs::remove_file(&status);
    }

    /// The file is the documented integration seam (a sibling container reads
    /// it), so leaving it behind makes that consumer announce a port the exit
    /// no longer maps, while `/port` already answers 404.
    #[tokio::test]
    async fn a_withdrawn_grant_clears_the_status_file_after_the_down_hook() {
        let status = scratch("withdrawn-status");
        let sink = Recorder::default();
        let fwd = forward(Some(status.clone()));

        apply_port_change(LOG, &sink, &fwd, None, Some(58364)).await;
        apply_port_change(LOG, &sink, &fwd, Some(58364), None).await;

        assert!(
            !status.exists(),
            "the status file must not survive the mapping it names"
        );
        assert_eq!(
            sink.calls(),
            vec![
                "up:58364:up {{PORT}}".to_owned(),
                "down:58364:down {{PORT}}".to_owned(),
            ],
            "the down hook still runs, and runs before the file is cleared"
        );
    }

    #[tokio::test]
    async fn a_replaced_port_retires_the_old_one_before_announcing_the_new() {
        let sink = Recorder::default();
        let fwd = forward(None);

        apply_port_change(LOG, &sink, &fwd, Some(49587), Some(58364)).await;

        assert_eq!(
            sink.calls(),
            vec![
                "down:49587:down {{PORT}}".to_owned(),
                "up:58364:up {{PORT}}".to_owned(),
            ],
            "the old port must be retired before the new one is announced"
        );
    }

    /// A terminal verdict leaves exactly what a signal leaves: a down hook
    /// that has not run and a status file naming a public port the exit no
    /// longer maps. The forward watcher would clear it, but on this path it is
    /// racing the process exit, so a hook slower than the failing redial is
    /// truncated mid-run.
    #[tokio::test]
    async fn every_stop_path_retires_the_published_state_and_maps_its_exit_code() {
        for (name, stop, want_code) in [
            ("signal", Stop::Signal, 0),
            ("fatal", Stop::Fatal(Some(FatalCause::NotAuthorized)), 2),
            ("revoked", Stop::DeviceRevoked { verified: true }, 2),
            ("unverified", Stop::DeviceRevoked { verified: false }, 2),
        ] {
            let status = scratch(&format!("conclude-{name}"));
            hooks::write_status_file(&status, 49587)
                .await
                .expect("a granted port was published");
            let sink = Recorder::default();
            let fwd = forward(Some(status.clone()));

            let code = conclude(LOG, &sink, stop, Some(&fwd), Some(49587)).await;

            assert_eq!(code, want_code, "{name} must exit {want_code}");
            assert_eq!(
                sink.calls(),
                vec!["down:49587:down {{PORT}}".to_owned()],
                "the down command must fire on the {name} path"
            );
            assert!(
                !status.exists(),
                "the status file must not survive the {name} path"
            );
        }
    }

    /// Exit 2 can only ever mean a terminal verdict: every transient failure
    /// keeps healing with backoff and never reaches `Failed`. The operator
    /// needs to read which refusal it was, because no restart fixes any of
    /// them.
    #[test]
    fn the_terminal_verdict_names_the_refusal_it_stopped_on() {
        let lines = [
            (FatalCause::NotAuthorized, "not authorized"),
            (FatalCause::DeviceLimit, "device"),
            (FatalCause::Banned, "revoked"),
            (FatalCause::PolicyRefused, "policy"),
        ];
        let mut seen: Vec<String> = Vec::new();
        for (cause, needle) in lines {
            let line = fatal_line(Some(cause));
            assert!(
                line.contains(needle),
                "{cause:?} must be readable in the message, got: {line}"
            );
            assert!(
                !line.contains("every candidate"),
                "a fatal verdict is not an exhausted candidate list: {line}"
            );
            assert!(
                !seen.contains(&line),
                "each cause needs its own line: {line}"
            );
            seen.push(line);
        }
        assert!(
            fatal_line(None).contains("refused"),
            "without a published cause the refusal is still terminal"
        );
    }

    /// A network that routes no entry is not a refusal: the account and the
    /// fleet are fine, and the operator's fix is a network change, so the
    /// line must not send them after their subscription.
    #[test]
    fn an_unroutable_entry_is_named_as_a_network_problem_not_a_refusal() {
        let line = fatal_line(Some(FatalCause::NoReachableEntry));
        assert!(
            line.contains("no entry relay is reachable"),
            "the cause must be readable, got: {line}"
        );
        assert!(
            line.contains("address families"),
            "the line must say why no entry is reachable, got: {line}"
        );
        assert!(
            !line.contains("refused"),
            "no server refused anything, got: {line}"
        );
    }

    /// A device clock two exits refused is the device's to fix: the line
    /// tells the operator to set the clock to automatic, never to look at the
    /// subscription.
    #[test]
    fn a_device_clock_two_exits_refused_tells_the_operator_to_set_it_automatic() {
        let line = fatal_line(Some(FatalCause::ClockSkew));
        assert!(
            line.contains("set the date and time to automatic"),
            "the fix must be readable, got: {line}"
        );
        assert!(
            !line.contains("account") && !line.contains("subscription"),
            "the account is not at fault, got: {line}"
        );
    }

    /// A build that cannot seal the suite the exits require is fixed by an
    /// update alone: the line says so and blames neither the account nor
    /// the network.
    #[test]
    fn an_update_required_verdict_tells_the_operator_to_update() {
        let line = fatal_line(Some(FatalCause::UpdateRequired));
        assert!(
            line.contains("update"),
            "the fix must be readable, got: {line}"
        );
        assert!(
            !line.contains("account") && !line.contains("subscription"),
            "the account is not at fault, got: {line}"
        );
    }

    /// An exit below the key-exchange floor is fixed by updating that exit,
    /// not this build: the line names the exit and blames neither the
    /// account nor the app.
    #[test]
    fn an_exit_update_verdict_names_the_exit_not_the_app() {
        let line = fatal_line(Some(FatalCause::ExitUpdateRequired));
        assert!(
            line.contains("exit") && line.contains("updates the exit"),
            "the fix must name the exit, got: {line}"
        );
        assert!(
            !line.contains("account") && !line.contains("subscription"),
            "the account is not at fault, got: {line}"
        );
        assert!(
            !line.contains("no reason was published"),
            "a known cause is not an opaque refusal, got: {line}"
        );
    }

    /// A revoked gateway must say so: no restart brings it back, and the
    /// operator's fix is the recovery phrase, not the subscription.
    #[test]
    fn a_revocation_is_named_as_one() {
        assert!(REVOKED_LINE.contains("disconnected from another device"));
        assert!(REVOKED_LINE.contains("recovery phrase"));
        assert!(UNVERIFIED_REVOCATION_LINE.contains("identity is kept"));
        assert!(!UNVERIFIED_REVOCATION_LINE.contains("recovery phrase"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_revocation_ends_the_wait_at_the_next_check() {
        let revoked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waiting = tokio::spawn({
            let revoked = revoked.clone();
            async move {
                wait_for_revocation(
                    move || revoked.load(std::sync::atomic::Ordering::SeqCst),
                    std::time::Duration::from_secs(60),
                )
                .await;
            }
        });
        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
        assert!(
            !waiting.is_finished(),
            "a device in good standing keeps running"
        );

        revoked.store(true, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_secs(61)).await;

        assert!(waiting.is_finished());
    }

    /// The supervisor reaching `Failed` is the only thing that ends the daemon
    /// on its own, and the cause it latched has to survive into the exit code.
    #[tokio::test]
    async fn a_terminal_state_stops_the_daemon_with_its_cause() {
        let (state_tx, state_rx) = watch_connected();
        state_tx.send(ConnectionState::Failed).unwrap();
        let stop = wait_for_stop(state_rx, || Some(FatalCause::Banned)).await;
        assert!(matches!(stop, Stop::Fatal(Some(FatalCause::Banned))));
    }

    #[tokio::test]
    async fn a_healthy_supervisor_never_stops_the_daemon() {
        let (state_tx, state_rx) = watch_connected();
        let waiting = tokio::spawn(wait_for_stop(state_rx, || None));
        state_tx.send(ConnectionState::Reconnecting).unwrap();
        state_tx.send(ConnectionState::Connected).unwrap();
        let quiet =
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut { waiting }).await;
        assert!(
            quiet.is_err(),
            "reconnecting is what the supervisor is for, so it must not end the daemon"
        );
    }

    fn watch_connected() -> (
        tokio::sync::watch::Sender<ConnectionState>,
        tokio::sync::watch::Receiver<ConnectionState>,
    ) {
        tokio::sync::watch::channel(ConnectionState::Connected)
    }
}
