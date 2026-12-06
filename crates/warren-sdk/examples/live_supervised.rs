//! Live validation of the self-healing supervised proxy against a production exit.
//!
//! Run: `WARREN_MNEMONIC="word1 ... word12" cargo run -p warren-sdk --example
//! live_supervised`
//!
//! Starts `start_proxy_supervised`, awaits the `Connected` state on the
//! state watch, proves egress through the stable SOCKS5 address, and shuts down.
//! This validates the supervised happy path (bind-once listener, background
//! establish, `ConnectionState` reporting, egress) against real infrastructure.
//! The drop-triggered automatic reconnect needs a forced mid-session tunnel drop
//! (not reproducible here); the rebuild-from-fresh-IpAssign path it reuses is
//! validated by `live_reconnect`.
//!
//! Optional environment, to watch a reconnect across an exit restart:
//!
//! - `WARREN_MNEMONIC_FILE`: read the recovery phrase from this file instead of
//!   `WARREN_MNEMONIC` (a leading `~` is the home directory).
//! - `WARREN_API_URL`: the API to use instead of the build's product API (the
//!   staging API shares the pinned server key).
//! - `SUPERVISED_EXIT`: country (or `country/city`) prefix of the exit to dial.
//! - `SUPERVISED_HOLD_SECS`: after the egress proof, keep the proxy up this
//!   long and print every connection state change with a unix timestamp in
//!   milliseconds, so a reconnect can be timed against an exit's log.

use std::net::SocketAddr;

use warren_sdk::identity::WarrenIdentity;
use warren_sdk::net::ProxyConfig;
use warren_sdk::transport::ConnectionState;
use warren_sdk::{Circuit, WarrenClient};

const API_BASE: &str = warren_sdk::product::API_URL;
const SERVER_PUBKEY_PIN: &str = "4c2c9253c426ae4db4cc88703f9ac802a020420c7fea6479c87af530ada72c3e";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let phrase = match std::env::var("WARREN_MNEMONIC_FILE") {
        Ok(file) => std::fs::read_to_string(file.replacen('~', &std::env::var("HOME")?, 1))?,
        Err(_) => std::env::var("WARREN_MNEMONIC").map_err(
            |_| "set WARREN_MNEMONIC or WARREN_MNEMONIC_FILE to a subscribed account's recovery phrase",
        )?,
    };
    let identity = WarrenIdentity::from_mnemonic(phrase.trim())?;
    drop(phrase);
    let api_base = std::env::var("WARREN_API_URL").unwrap_or_else(|_| API_BASE.to_owned());
    let wanted_exit = std::env::var("SUPERVISED_EXIT")
        .unwrap_or_default()
        .to_lowercase();

    let client = WarrenClient::builder()
        .identity(identity)
        .api_base(&api_base)
        .server_pubkey_pin(SERVER_PUBKEY_PIN)
        .build()?;

    let selector = client.fetch_exits().await?;
    let exits = client.fetch_multihop_directory().await?;
    let exit = exits
        .into_iter()
        .find(|e| {
            selector
                .relays()
                .iter()
                .any(|r| r.endpoint_id() == e.exit_ed25519_pubkey)
                && format!("{}/{}", e.country, e.city)
                    .to_lowercase()
                    .starts_with(&wanted_exit)
        })
        .ok_or("no cross-checked multihop exit")?;
    println!("exit: {} / {}  {}", exit.country, exit.city, exit.endpoint);

    let cfg = ProxyConfig {
        socks5: "127.0.0.1:0".parse()?,
        http: None,
        ..ProxyConfig::default()
    };
    let handle = client
        .start_proxy_supervised(&Circuit::SingleHop(exit.clone()), &cfg)
        .await?;
    let proxy_addr = handle.local_addr();
    println!(
        "supervised proxy bound on {proxy_addr} (initial state: {:?})",
        handle.state()
    );

    // Await Connected on the state watch (the supervisor establishes in the
    // background, so the handle returns before the first tunnel is up).
    let mut state_rx = handle.watch_state();
    let connected = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if state_rx.borrow_and_update().eq(&ConnectionState::Connected) {
                return;
            }
            if state_rx.changed().await.is_err() {
                return;
            }
        }
    })
    .await;
    if connected.is_err() || handle.state() != ConnectionState::Connected {
        return Err(format!(
            "supervisor did not reach Connected (state: {:?})",
            handle.state()
        )
        .into());
    }
    println!("state: {:?}", handle.state());

    // Egress proof through the stable supervised address.
    let probe: SocketAddr = "1.1.1.1:443".parse()?;
    let budget = std::time::Duration::from_millis(2500);
    let mut ok = false;
    for attempt in 1..=15 {
        if let Ok(Ok(())) = tokio::time::timeout(
            budget,
            socks5_connect(proxy_addr, handle.credentials(), probe),
        )
        .await
        {
            println!("egress proof: CONNECT 1.1.1.1:443 ok (attempt {attempt})");
            ok = true;
            break;
        }
    }
    if !ok {
        return Err("egress never succeeded through the supervised proxy".into());
    }

    println!("SUPERVISED PROXY VALIDATED: stable address, reached Connected, egress confirmed.");
    if let Some(hold) = std::env::var("SUPERVISED_HOLD_SECS")
        .ok()
        .and_then(|secs| secs.parse::<u64>().ok())
    {
        let watch = async {
            loop {
                if state_rx.changed().await.is_err() {
                    return;
                }
                let state = *state_rx.borrow_and_update();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis());
                println!("{now} state: {state:?}");
            }
        };
        let _ = tokio::time::timeout(std::time::Duration::from_secs(hold), watch).await;
    }
    handle.shutdown();
    Ok(())
}

/// Authenticated SOCKS5 CONNECT to `target` through the session's own
/// listener; Ok(()) iff the proxy replied success.
async fn socks5_connect(
    proxy: std::net::SocketAddr,
    credentials: &warren_sdk::net::ProxyCredentials,
    target: std::net::SocketAddr,
) -> Result<(), Box<dyn std::error::Error>> {
    warren_sdk::net::socks5_connect(
        proxy,
        credentials,
        &warren_sdk::net::socks5::Target::Ip(target),
    )
    .await?;
    Ok(())
}
