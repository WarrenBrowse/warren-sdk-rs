//! Two peers, each behind its own Warren exit, move N bytes over iroh.
//!
//! Run one `listen` peer, read the `PEER` line it prints, and hand it to a
//! `dial` peer. Both bring up the supervised proxy datapath (userspace, no
//! TUN, no root), a forwarded UDP socket on the exit, and a leak-free iroh
//! endpoint on it; relays, when enabled, are number 0's public ones reached
//! through the SDK's own HTTP proxy, so they ride the tunnel too.
//!
//! ```text
//! WARREN_MNEMONIC_FILE=... WARREN_API_URL=https://api.beta.warrenbrowse.com \
//!   WARREN_EXITS=de WARREN_IROH_ROLE=listen \
//!   cargo run --release -p warren-iroh --example live_iroh_transfer
//! WARREN_MNEMONIC_FILE=... WARREN_API_URL=https://api.beta.warrenbrowse.com \
//!   WARREN_EXITS=fi WARREN_IROH_ROLE=dial WARREN_IROH_PEER='<PEER line>' \
//!   cargo run --release -p warren-iroh --example live_iroh_transfer
//! ```
//!
//! Environment:
//! - `WARREN_MNEMONIC` / `WARREN_MNEMONIC_FILE`: the account (required).
//! - `WARREN_API_URL`: the control plane (default: this build's channel).
//! - `WARREN_EXITS`: exit priority list, `cc` or `cc/city` items.
//! - `WARREN_IROH_ROLE`: `listen` or `dial`.
//! - `WARREN_IROH_PEER`: for `dial`, the listener's `PEER` line.
//! - `WARREN_IROH_PORT`: tunnel-side UDP port (default 41641).
//! - `WARREN_IROH_BYTES`: bytes the listener sends per request (default 20 MB).
//! - `WARREN_IROH_RELAY`: `n0` (default) or `none`.
//! - `WARREN_IROH_HOLD_SECS`: how long the listener serves (default 600).
//!
//! The dialer prints one `RESULT` line: the path at the first byte and at the
//! end (`warren` or `relay`), time to first byte, time to the Warren path,
//! throughput, RTT on the selected path, and how many DNS lookups the endpoint
//! asked for (expected 0). The `PEER` line carries the listener's public
//! address on its exit: it is the rendezvous, so it is printed, and nothing
//! else is.

use std::net::SocketAddrV4;
use std::str::FromStr;
use std::time::{Duration, Instant};

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{EndpointAddr, EndpointId, RelayUrl, TransportAddr};
use warren_iroh::{PATH_ALPN, WarrenEndpoint, is_warren_direct, warren_transport_addr};
use warren_sdk::net::ProxyConfig;
use warren_sdk::{ConnectionState, SupervisedProxyHandle, WarrenClient};

const ALPN: &[u8] = b"warren-iroh/transfer/0";

#[derive(Debug, Clone)]
struct Serve {
    bytes: u64,
}

impl ProtocolHandler for Serve {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let bytes = self.bytes;
            tokio::spawn(async move {
                let mut ask = [0u8; 8];
                if recv.read_exact(&mut ask).await.is_err() {
                    return;
                }
                let wanted = u64::from_be_bytes(ask).min(bytes);
                let chunk = vec![0x5Au8; 64 * 1024];
                let mut left = wanted;
                while left > 0 {
                    let n = usize::try_from(left.min(chunk.len() as u64)).unwrap_or(chunk.len());
                    if send.write_all(&chunk[..n]).await.is_err() {
                        return;
                    }
                    left -= n as u64;
                }
                let _ = send.finish();
                let _ = send.stopped().await;
            });
        }
        Ok(())
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn env_or<T: FromStr>(name: &str, default: T) -> T {
    env(name)
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

async fn wait_connected(handle: &SupervisedProxyHandle) -> Result<(), String> {
    let mut state = handle.watch_state();
    tokio::time::timeout(Duration::from_secs(120), async {
        while *state.borrow_and_update() != ConnectionState::Connected {
            if state.changed().await.is_err() {
                return Err("the supervisor stopped".to_owned());
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| "no tunnel after 120 s".to_owned())?
}

/// `PEER <endpoint id> <warren ip:port | -> <relay url | ->`.
fn peer_line(ep: &WarrenEndpoint) -> String {
    let addr = ep.addr();
    let relay = addr.addrs.iter().find_map(|a| match a {
        TransportAddr::Relay(url) => Some(url.to_string()),
        _ => None,
    });
    format!(
        "PEER {} {} {}",
        addr.id,
        ep.warren_addr().map_or("-".to_owned(), |w| w.to_string()),
        relay.unwrap_or_else(|| "-".to_owned())
    )
}

fn parse_peer(line: &str) -> Result<EndpointAddr, String> {
    let mut parts = line.split_whitespace();
    if parts.next() != Some("PEER") {
        return Err("WARREN_IROH_PEER must be the listener's PEER line".into());
    }
    let id = EndpointId::from_str(parts.next().ok_or("no endpoint id")?)
        .map_err(|_| "bad endpoint id")?;
    let mut addrs = Vec::new();
    if let Some(w) = parts.next().filter(|w| *w != "-") {
        let w: SocketAddrV4 = w.parse().map_err(|_| "bad warren address")?;
        addrs.push(warren_transport_addr(w));
    }
    if let Some(r) = parts.next().filter(|r| *r != "-") {
        addrs.push(TransportAddr::Relay(
            RelayUrl::from_str(r).map_err(|_| "bad relay url")?,
        ));
    }
    Ok(EndpointAddr::from_parts(id, addrs))
}

fn path_of(conn: &Connection) -> &'static str {
    if is_warren_direct(conn) {
        "warren"
    } else if conn.paths().iter().any(|p| p.is_selected() && p.is_relay()) {
        "relay"
    } else {
        "none"
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let role = env("WARREN_IROH_ROLE").ok_or("set WARREN_IROH_ROLE to listen or dial")?;
    let mnemonic = warren_headless::read_secret(
        &|v| std::env::var(v).ok(),
        &|p| std::fs::read_to_string(p),
        "WARREN_MNEMONIC",
    )?
    .ok_or("set WARREN_MNEMONIC_FILE (or WARREN_MNEMONIC)")?;
    let identity = warren_sdk::identity::WarrenIdentity::from_mnemonic(mnemonic.trim())?;
    drop(mnemonic);
    let filters = warren_headless::parse_exit_filters(&env("WARREN_EXITS").unwrap_or_default())?;
    let port: u16 = env_or("WARREN_IROH_PORT", 41_641);

    let mut builder = WarrenClient::builder()
        .identity(identity)
        .server_pubkey_pin(warren_sdk::product::SERVER_PUBKEY_HEX);
    if let Some(api) = env("WARREN_API_URL") {
        builder = builder.api_base(api);
    }
    let client = builder.build()?;
    let candidates = warren_headless::candidate_circuits(
        &client,
        &filters,
        warren_headless::CircuitKind::Single,
        warren_headless::Log("live_iroh_transfer"),
    )
    .await?;
    let started = Instant::now();
    let cfg = ProxyConfig {
        socks5: "127.0.0.1:0".parse()?,
        http: Some("127.0.0.1:0".parse()?),
        ..ProxyConfig::default()
    };
    let handle = client
        .start_proxy_supervised_failover(&candidates, &cfg)
        .await?;
    wait_connected(&handle).await?;
    eprintln!("tunnel up after {} ms", started.elapsed().as_millis());

    let socket = handle.forwarded_udp_socket(port);
    let mut public = socket.watch_public_addr();
    let _ = tokio::time::timeout(Duration::from_secs(60), public.wait_for(Option::is_some)).await;
    eprintln!(
        "forwarded udp socket: {} (budget {:?} bytes per datagram)",
        if socket.public_addr().is_some() {
            "mapped"
        } else {
            "NOT mapped"
        },
        socket.max_datagram()
    );

    let mut ep_builder = WarrenEndpoint::builder(socket).alpns(vec![ALPN.to_vec()]);
    if env("WARREN_IROH_RELAY").as_deref() != Some("none") {
        let http = handle.http_addr().ok_or("no http listener")?;
        let proxy = url::Url::parse(&handle.credentials().proxy_url("http", http))?;
        ep_builder = ep_builder.relay_through_proxy(proxy);
    }
    let ep = ep_builder.bind().await?;
    eprintln!("endpoint up, path status {:?}", ep.path_status());

    let bytes: u64 = env_or("WARREN_IROH_BYTES", 20_000_000);
    let router = Router::builder(ep.endpoint().clone())
        .accept(ALPN, Serve { bytes })
        .accept(PATH_ALPN, ep.path_protocol())
        .spawn();

    match role.as_str() {
        "listen" => {
            if env("WARREN_IROH_RELAY").as_deref() != Some("none") {
                let _ = tokio::time::timeout(Duration::from_secs(30), ep.endpoint().online()).await;
            }
            println!("{}", peer_line(&ep));
            let hold: u64 = env_or("WARREN_IROH_HOLD_SECS", 600);
            tokio::time::sleep(Duration::from_secs(hold)).await;
            eprintln!(
                "dns lookups asked for: {}, datagrams dropped by the ingress: {}",
                ep.dns_attempts(),
                ep.ingress_dropped()
            );
        }
        "dial" => {
            let peer = parse_peer(&env("WARREN_IROH_PEER").ok_or("set WARREN_IROH_PEER")?)?;
            // Under the default known-peers ingress, a dialer with a relay and
            // a Warren address of its own first says hello over the relay.
            let introduced = env("WARREN_IROH_RELAY").as_deref() != Some("none")
                && ep.warren_addr().is_some()
                && peer.addrs.iter().any(warren_iroh::is_warren_addr);
            let t0 = Instant::now();
            let conn = ep.connect(peer, ALPN).await?;
            let connected = t0.elapsed();
            let direct_at = {
                let conn = conn.clone();
                tokio::spawn(async move {
                    let start = Instant::now();
                    while !is_warren_direct(&conn) {
                        if start.elapsed() > Duration::from_secs(120) {
                            return None;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Some(start.elapsed())
                })
            };
            let (mut send, mut recv) = conn.open_bi().await?;
            send.write_all(&bytes.to_be_bytes()).await?;
            send.finish()?;
            let mut buf = vec![0u8; 256 * 1024];
            let mut got = 0u64;
            let mut first: Option<(Duration, &'static str)> = None;
            let mut first_at = Instant::now();
            while let Some(n) = recv.read(&mut buf).await? {
                if first.is_none() {
                    first = Some((t0.elapsed(), path_of(&conn)));
                    first_at = Instant::now();
                }
                got += n as u64;
            }
            let span = first_at.elapsed();
            let direct = direct_at.await?.map(|d| d + connected);
            let rtt = conn
                .paths()
                .iter()
                .find(|p| p.is_selected())
                .map(|p| p.rtt());
            let (ttfb, path_first) = first.unwrap_or((Duration::ZERO, "none"));
            println!(
                "RESULT bytes={got} path_first={path_first} path_end={} connect_ms={} ttfb_ms={} \
                 direct_ms={} throughput_mbps={:.1} rtt_ms={} dns_lookups={} introduced={introduced}",
                path_of(&conn),
                connected.as_millis(),
                ttfb.as_millis(),
                direct.map_or("never".to_owned(), |d| d.as_millis().to_string()),
                got as f64 * 8.0 / span.as_secs_f64().max(1e-9) / 1e6,
                rtt.map_or("-".to_owned(), |r| r.as_millis().to_string()),
                ep.dns_attempts(),
            );
            conn.close(0u32.into(), b"done");
        }
        other => return Err(format!("unknown WARREN_IROH_ROLE {other}").into()),
    }
    router.shutdown().await?;
    handle.shutdown();
    Ok(())
}
