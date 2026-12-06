//! Live validation of a pinned supervised proxy across a drain of its pin.
//!
//! Run: `WARREN_MNEMONIC_FILE=<file> PIN_COUNTRY=de PIN_POLICY=strict cargo run
//! -p warren-sdk --example live_pinned`
//!
//! Starts `start_proxy_supervised_pinned` and, for `PIN_HOLD_SECS` (default
//! 900), prints with a unix timestamp in milliseconds every connection state
//! change, every pin state change, and the outcome of a SOCKS5 CONNECT to
//! 1.1.1.1:443 through the proxy every 2 s. Drain and undrain the pinned exit
//! meanwhile and read the timings off the output.
//!
//! Environment:
//!
//! - `WARREN_MNEMONIC_FILE` (or `WARREN_MNEMONIC`): a subscribed account.
//! - `WARREN_API_URL`: the API to use instead of the build's product API.
//! - `WARREN_SERVER_PUBKEY`: hex of the server key that signs the exit list
//!   (default: the key of this build's channel).
//! - `WARREN_MULTIHOP_ROOT_PUBKEY`: hex of the multi-hop directory root key,
//!   comma-separated for several (default: the roots of this build's channel,
//!   none where the channel has none provisioned).
//! - `PIN_COUNTRY` (two letters) or `PIN_EXIT_ID` (32 hex characters).
//! - `PIN_POLICY`: `strict` (default) or `prefer`.
//! - `PIN_HOLD_SECS`: how long to watch.
//! - `PIN_END`: how the run ends its session once the hold passes:
//!   `shutdown` (default, the synchronous stop most hosts call before they
//!   return from `main`), `close` (the graceful `SupervisedProxyHandle::close`,
//!   awaited), or `exit` (the process exits at once, as a killed client).
//! - `RUST_LOG`: the level of the SDK's log lines on stderr (default `info`):
//!   when the proxy reads the signed exit list again, and why. The SDK's lines
//!   carry no address, key or account material, so the output can be shared.

use warren_sdk::identity::WarrenIdentity;
use warren_sdk::net::ProxyConfig;
use warren_sdk::{ExitPin, PinPolicy, ProxyListeners, WarrenClient};

const API_BASE: &str = warren_sdk::product::API_URL;

/// The deployment this build's channel targets, for its key defaults.
fn channel_environment() -> warren_sdk::product::Environment {
    match warren_sdk::product::CHANNEL {
        warren_sdk::product::Channel::Prod => warren_sdk::product::Environment::Prod,
        warren_sdk::product::Channel::Beta => warren_sdk::product::Environment::Beta,
    }
}

/// `name` from the environment, unless unset or blank.
fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn now_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let phrase = match std::env::var("WARREN_MNEMONIC_FILE") {
        Ok(file) => std::fs::read_to_string(file.replacen('~', &std::env::var("HOME")?, 1))?,
        Err(_) => std::env::var("WARREN_MNEMONIC").map_err(
            |_| "set WARREN_MNEMONIC or WARREN_MNEMONIC_FILE to a subscribed account's recovery phrase",
        )?,
    };
    let identity = WarrenIdentity::from_mnemonic(phrase.trim())?;
    drop(phrase);
    let api_base = std::env::var("WARREN_API_URL").unwrap_or_else(|_| API_BASE.to_owned());
    let pin = match (std::env::var("PIN_EXIT_ID"), std::env::var("PIN_COUNTRY")) {
        (Ok(hex), _) => {
            let bytes: [u8; 16] = hex::decode(hex.trim())?
                .try_into()
                .map_err(|_| "PIN_EXIT_ID is 16 bytes of hex")?;
            ExitPin::ExitId(bytes)
        }
        (_, Ok(country)) => ExitPin::Location {
            country: country.trim().to_lowercase(),
            city: None,
        },
        _ => return Err("set PIN_COUNTRY or PIN_EXIT_ID".into()),
    };
    let policy = match std::env::var("PIN_POLICY").as_deref() {
        Ok("prefer") => PinPolicy::Prefer,
        Ok("strict") | Err(_) => PinPolicy::Strict,
        Ok(other) => return Err(format!("PIN_POLICY is strict or prefer, not {other}").into()),
    };
    let end = std::env::var("PIN_END").unwrap_or_else(|_| "shutdown".to_owned());
    if !matches!(end.as_str(), "shutdown" | "close" | "exit") {
        return Err(format!("PIN_END is shutdown, close or exit, not {end}").into());
    }
    let hold = std::env::var("PIN_HOLD_SECS")
        .ok()
        .and_then(|secs| secs.parse::<u64>().ok())
        .unwrap_or(900);

    let environment = channel_environment();
    let server_key = env("WARREN_SERVER_PUBKEY").unwrap_or_else(|| {
        environment
            .server_pubkeys_hex()
            .ok()
            .and_then(|keys| keys.first().copied())
            .unwrap_or(warren_sdk::product::SERVER_PUBKEY_HEX)
            .to_owned()
    });
    let roots: Vec<String> = match env(warren_sdk::product::MULTIHOP_ROOT_PUBKEY_ENV) {
        Some(list) => list
            .split(',')
            .map(str::trim)
            .filter(|root| !root.is_empty())
            .map(str::to_owned)
            .collect(),
        None => environment
            .multihop_root_pubkeys_hex()
            .unwrap_or(&[])
            .iter()
            .map(|root| (*root).to_owned())
            .collect(),
    };
    let mut builder = WarrenClient::builder()
        .identity(identity)
        .api_base(&api_base)
        .server_pubkey_pin(server_key.trim());
    for root in roots {
        builder = builder.multihop_root_pubkey_pin(root);
    }
    let client = std::sync::Arc::new(builder.build()?);
    let listeners = ProxyListeners::bind(&ProxyConfig {
        socks5: "127.0.0.1:0".parse()?,
        http: None,
        ..ProxyConfig::default()
    })
    .await?;
    let handle = std::sync::Arc::clone(&client)
        .start_proxy_supervised_pinned(pin, policy, &listeners, None)
        .await?;
    println!("{} start policy={policy:?}", now_ms());

    let mut state_rx = handle.watch_state();
    let mut pin_rx = handle.watch_pin_state();
    let proxy = handle.local_addr();
    let credentials = handle.credentials().clone();
    let probe = async {
        let target = warren_sdk::net::socks5::Target::Ip("1.1.1.1:443".parse().expect("literal"));
        let mut last = None;
        loop {
            let ok = matches!(
                tokio::time::timeout(
                    std::time::Duration::from_millis(2500),
                    warren_sdk::net::socks5_connect(proxy, &credentials, &target),
                )
                .await,
                Ok(Ok(_))
            );
            if last != Some(ok) {
                println!("{} egress: {}", now_ms(), if ok { "ok" } else { "down" });
                last = Some(ok);
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    };
    let states = async {
        println!("{} state: {:?}", now_ms(), *state_rx.borrow_and_update());
        while state_rx.changed().await.is_ok() {
            let state = *state_rx.borrow_and_update();
            println!("{} state: {state:?}", now_ms());
            if state == warren_sdk::ConnectionState::Failed {
                // The refusal the datapath stopped on, and whether the issuer
                // found the account without a subscription.
                println!(
                    "{} fatal: {:?} not_subscribed={}",
                    now_ms(),
                    handle.last_fatal(),
                    client.not_subscribed()
                );
            }
        }
    };
    let pins = async {
        println!("{} pin: {:?}", now_ms(), *pin_rx.borrow_and_update());
        while pin_rx.changed().await.is_ok() {
            println!("{} pin: {:?}", now_ms(), *pin_rx.borrow_and_update());
        }
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(hold), async {
        tokio::join!(probe, states, pins)
    })
    .await;
    println!("{} end: {end}", now_ms());
    match end.as_str() {
        "close" => handle.close().await,
        "exit" => std::process::exit(0),
        _ => handle.shutdown(),
    }
    Ok(())
}
