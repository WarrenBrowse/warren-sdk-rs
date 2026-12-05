//! The leak test: two Warren endpoints connect, relay through a proxy and
//! carry data while every OS socket of this process is sampled. Any socket that
//! is not loopback, any socket to a DNS port, any lookup the endpoint asked
//! for, and any local resolver daemon the process talked to fails it.
//!
//! The peers' Warren paths ride the simulated exits (in memory), and the relay
//! is reached by a host name nothing on this machine can resolve, through a
//! loopback `CONNECT` proxy that knows it: the relay only comes up if no code
//! path resolved that name itself.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::protocol::Router;
use iroh::{RelayConfig, RelayMap, RelayUrl};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::sim::{FULL_BUDGET, SimNet};
use crate::{PATH_ALPN, WarrenEndpoint};

const RELAY_HOST: &str = "relay.warren-leak-test.invalid";
const ECHO: &[u8] = b"warren-iroh/test/leak";

/// One socket of this process as the OS lists it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct OsSocket {
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    /// A unix socket's path or peer, empty for an inet socket.
    unix: String,
    /// A bind that stays: a UDP socket or a listening TCP one. A TCP socket
    /// caught between bind and connect is neither.
    held: bool,
}

impl OsSocket {
    fn leaks(&self) -> bool {
        let off_host = |a: &Option<SocketAddr>| {
            a.is_some_and(|a| !a.ip().is_loopback() && !a.ip().is_unspecified())
        };
        let dns = |a: &Option<SocketAddr>| a.is_some_and(|a| a.port() == 53);
        // A wildcard bind would accept from, and send to, the network. An
        // unbound socket (wildcard, port 0) is one being set up: where it
        // connects shows on a later sample.
        let wildcard = self.held
            && self
                .local
                .is_some_and(|a| a.ip().is_unspecified() && a.port() != 0);
        let resolver_daemon = ["mDNSResponder", "resolve", "nscd"]
            .iter()
            .any(|daemon| self.unix.contains(daemon));
        off_host(&self.local)
            || off_host(&self.remote)
            || dns(&self.remote)
            || wildcard
            || resolver_daemon
    }
}

#[cfg(target_os = "macos")]
fn os_sockets() -> Vec<OsSocket> {
    let pid = std::process::id().to_string();
    let parse = |field: &str| -> Option<SocketAddr> {
        let field = field.trim_start_matches('[');
        let (host, port) = field.rsplit_once(':')?;
        let host = host.trim_end_matches(']');
        let ip: IpAddr = if host == "*" {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            host.parse().ok()?
        };
        Some(SocketAddr::new(
            ip,
            if port == "*" { 0 } else { port.parse().ok()? },
        ))
    };
    let mut out = Vec::new();
    let inet = std::process::Command::new("lsof")
        .args(["-nP", "-a", "-p", &pid, "-i"])
        .output()
        .expect("lsof runs on macOS");
    for line in String::from_utf8_lossy(&inet.stdout).lines().skip(1) {
        let Some(name) = line.split_whitespace().nth(8) else {
            continue;
        };
        let (local, remote) = match name.split_once("->") {
            Some((l, r)) => (parse(l), parse(r)),
            None => (parse(name), None),
        };
        let held = line.contains(" UDP ") || line.ends_with("(LISTEN)");
        out.push(OsSocket {
            local,
            remote,
            unix: String::new(),
            held,
        });
    }
    let unix = std::process::Command::new("lsof")
        .args(["-nP", "-a", "-p", &pid, "-U"])
        .output()
        .expect("lsof runs on macOS");
    for line in String::from_utf8_lossy(&unix.stdout).lines().skip(1) {
        out.push(OsSocket {
            local: None,
            remote: None,
            held: true,
            unix: line
                .split_whitespace()
                .skip(7)
                .collect::<Vec<_>>()
                .join(" "),
        });
    }
    out
}

#[cfg(target_os = "linux")]
fn os_sockets() -> Vec<OsSocket> {
    use std::collections::HashSet;
    let inodes: HashSet<String> = std::fs::read_dir("/proc/self/fd")
        .expect("procfs")
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter_map(|p| {
            let s = p.to_string_lossy().into_owned();
            s.strip_prefix("socket:[")
                .map(|i| i.trim_end_matches(']').to_owned())
        })
        .collect();
    let v4 = |hex: &str| -> Option<SocketAddr> {
        let (ip, port) = hex.split_once(':')?;
        let ip = u32::from_str_radix(ip, 16).ok()?;
        let port = u16::from_str_radix(port, 16).ok()?;
        Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(ip.swap_bytes())),
            port,
        ))
    };
    let v6 = |hex: &str| -> Option<SocketAddr> {
        let (ip, port) = hex.split_once(':')?;
        let mut bytes = [0u8; 16];
        for (i, word) in (0..4).map(|w| &ip[w * 8..w * 8 + 8]).enumerate() {
            let w = u32::from_str_radix(word, 16).ok()?.swap_bytes();
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        let port = u16::from_str_radix(port, 16).ok()?;
        Some(SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::from(bytes)),
            port,
        ))
    };
    let mut out = Vec::new();
    for (table, parse, udp) in [
        (
            "/proc/self/net/tcp",
            &v4 as &dyn Fn(&str) -> Option<SocketAddr>,
            false,
        ),
        ("/proc/self/net/udp", &v4, true),
        ("/proc/self/net/tcp6", &v6, false),
        ("/proc/self/net/udp6", &v6, true),
    ] {
        let Ok(text) = std::fs::read_to_string(table) else {
            continue;
        };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() > 9 && inodes.contains(cols[9]) {
                let remote = parse(cols[2]).filter(|r| r.port() != 0);
                // State 0A is LISTEN.
                let held = udp || cols[3] == "0A";
                out.push(OsSocket {
                    local: parse(cols[1]),
                    remote,
                    unix: String::new(),
                    held,
                });
            }
        }
    }
    if let Ok(text) = std::fs::read_to_string("/proc/self/net/unix") {
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() > 7 && inodes.contains(cols[6]) {
                out.push(OsSocket {
                    local: None,
                    remote: None,
                    unix: cols[7].to_owned(),
                    held: true,
                });
            }
        }
    }
    out
}

/// A loopback HTTP `CONNECT` proxy that only knows the relay's host name,
/// recording what it was asked for.
async fn spawn_proxy(relay_port: u16) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut client = BufReader::new(client);
                let mut request = String::new();
                if client.read_line(&mut request).await.is_err() {
                    return;
                }
                loop {
                    let mut header = String::new();
                    match client.read_line(&mut header).await {
                        Ok(0) | Err(_) => return,
                        Ok(_) if header == "\r\n" => break,
                        Ok(_) => {}
                    }
                }
                let target = request
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or_default()
                    .to_owned();
                log.lock().unwrap().push(target.clone());
                if target != format!("{RELAY_HOST}:{relay_port}") {
                    let _ = client
                        .get_mut()
                        .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                        .await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect((Ipv4Addr::LOCALHOST, relay_port)).await
                else {
                    return;
                };
                let _ = client.get_mut().write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                let _ = tokio::io::copy_bidirectional(client.get_mut(), &mut upstream).await;
            });
        }
    });
    (addr, asked)
}

/// Set in the child process that runs the leak scenario alone.
const CHILD: &str = "WARREN_IROH_LEAK_CHILD";

/// The sampler sees every socket of the process, so the scenario runs in a
/// process of its own: any other test's socket would otherwise count as a
/// leak.
#[test]
fn the_endpoint_opens_no_socket_off_loopback_and_resolves_nothing_through_failover_gap_and_shutdown()
 {
    if std::env::var_os(CHILD).is_some() {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(leak_scenario());
        return;
    }
    let name = "leak_tests::the_endpoint_opens_no_socket_off_loopback_and_resolves_nothing_through_failover_gap_and_shutdown";
    let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .expect("run the scenario alone");
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "the scenario failed alone:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

async fn leak_scenario() {
    let (_map, relay_url, _server) = iroh::test_utils::run_relay_server().await.expect("relay");
    let relay_port = relay_url.port().expect("relay port");
    let named: RelayUrl = format!("https://{RELAY_HOST}:{relay_port}")
        .parse()
        .unwrap();
    let map = RelayMap::from_iter([RelayConfig::from(named)]);
    let (proxy, asked) = spawn_proxy(relay_port).await;
    let proxy_url = url::Url::parse(&format!("http://warren:secret@{proxy}")).unwrap();

    let seen = Arc::new(Mutex::new(BTreeSet::new()));
    let sampling = Arc::new(AtomicBool::new(true));
    let sampler = {
        let seen = Arc::clone(&seen);
        let sampling = Arc::clone(&sampling);
        std::thread::spawn(move || {
            while sampling.load(Ordering::Relaxed) {
                seen.lock().unwrap().extend(os_sockets());
                std::thread::sleep(Duration::from_millis(10));
            }
        })
    };

    let net = SimNet::new();
    let mut peers = Vec::new();
    let mut handles = Vec::new();
    for exit in [Ipv4Addr::new(51, 15, 20, 1), Ipv4Addr::new(95, 216, 30, 1)] {
        let (socket, handle) = net.socket(exit, true, FULL_BUDGET);
        handles.push(handle);
        let ep = WarrenEndpoint::builder(socket)
            .alpns(vec![ECHO.to_vec()])
            .test_relay_through_proxy(map.clone(), proxy_url.clone())
            .bind()
            .await
            .expect("bind");
        let router = Router::builder(ep.endpoint().clone())
            .accept(ECHO, crate::tests::Echo)
            .accept(PATH_ALPN, ep.path_protocol())
            .spawn();
        peers.push((ep, router));
    }
    let (a, b) = (&peers[0].0, &peers[1].0);
    tokio::time::timeout(Duration::from_secs(20), async {
        a.endpoint().online().await;
        b.endpoint().online().await;
    })
    .await
    .expect("both endpoints reach the relay through the proxy");
    let conn = a.connect(b.addr(), ECHO).await.expect("connect");
    let payload = vec![0x42; 64 * 1024];
    assert_eq!(crate::tests::echo_once(&conn, &payload).await, payload);
    // A failover, a tunnel gap and a shutdown: the moments a reconnecting
    // datapath is most likely to reach for a socket of its own.
    handles[1].move_to(Ipv4Addr::new(65, 108, 40, 1));
    let _ = crate::tests::wait_until(Duration::from_secs(30), || {
        crate::is_warren_direct(&conn) && conn.paths().iter().count() > 1
    })
    .await;
    assert_eq!(
        crate::tests::echo_once(&conn, b"after failover").await,
        b"after failover"
    );
    // The dialer's tunnel goes down for long enough that the listener's side
    // of the connection leaves Warren and the listener calls in: the
    // call-in's throwaway endpoint binds and dials under the sampler too.
    handles[0].down();
    let called_in =
        crate::tests::wait_until(Duration::from_secs(30), || !b.call_ins_started().is_empty())
            .await;
    handles[0].up(Ipv4Addr::new(51, 15, 20, 1), FULL_BUDGET);
    assert!(called_in, "the scenario ran no call-in");
    assert_eq!(
        crate::tests::echo_once(&conn, b"after the gap").await,
        b"after the gap"
    );
    let (a_dns, b_dns) = (a.dns_attempts(), b.dns_attempts());
    conn.close(0u32.into(), b"done");
    drop(peers);
    tokio::time::sleep(Duration::from_secs(1)).await;
    sampling.store(false, Ordering::Relaxed);
    sampler.join().unwrap();

    let leaks: Vec<OsSocket> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|s| s.leaks())
        .cloned()
        .collect();
    assert!(
        leaks.is_empty(),
        "sockets off loopback or to a resolver: {leaks:?}"
    );
    assert!(
        !seen.lock().unwrap().is_empty(),
        "the sampler saw this process's sockets"
    );
    assert_eq!(a_dns + b_dns, 0, "no lookup was asked for");
    let relay_target = format!("{RELAY_HOST}:{relay_port}");
    let through_proxy = asked
        .lock()
        .unwrap()
        .iter()
        .filter(|t| **t == relay_target)
        .count();
    assert!(
        through_proxy >= 2,
        "each endpoint reached the relay through the proxy"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_reached_without_the_proxy_would_need_a_lookup_which_is_refused() {
    let named: RelayUrl = format!("https://{RELAY_HOST}:443").parse().unwrap();
    let map = RelayMap::from_iter([RelayConfig::from(named)]);
    let (socket, _handle) = SimNet::new().socket(Ipv4Addr::new(198, 51, 100, 1), true, FULL_BUDGET);
    let ep = WarrenEndpoint::builder(socket)
        .test_relay(map)
        .bind()
        .await
        .expect("bind");

    let online = tokio::time::timeout(Duration::from_secs(3), ep.endpoint().online()).await;

    assert!(online.is_err(), "an unresolvable relay stays offline");
    assert!(
        ep.dns_attempts() > 0,
        "the lookup reached the refusing resolver"
    );
}

#[test]
fn the_leak_rule_flags_what_it_must() {
    let inet = |local: &str, remote: Option<&str>| OsSocket {
        local: Some(local.parse().unwrap()),
        remote: remote.map(|r| r.parse().unwrap()),
        unix: String::new(),
        held: true,
    };
    assert!(!inet("127.0.0.1:5000", Some("127.0.0.1:6000")).leaks());
    assert!(!inet("[::1]:5000", None).leaks());
    assert!(inet("192.168.1.10:5000", Some("203.0.113.1:443")).leaks());
    assert!(inet("0.0.0.0:5000", None).leaks(), "a wildcard bind");
    assert!(!inet("0.0.0.0:0", None).leaks(), "a socket not bound yet");
    let connecting = OsSocket {
        held: false,
        ..inet("0.0.0.0:5000", None)
    };
    assert!(!connecting.leaks(), "a TCP socket between bind and connect");
    assert!(
        inet("127.0.0.1:5000", Some("127.0.0.53:53")).leaks(),
        "a stub resolver"
    );
    let daemon = OsSocket {
        local: None,
        remote: None,
        unix: "->/var/run/mDNSResponder".into(),
        held: true,
    };
    assert!(daemon.leaks());
}
