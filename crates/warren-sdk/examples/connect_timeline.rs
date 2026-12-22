//! Where the time of a cold connect goes: every API request a fresh client
//! sends, dated from the moment the client is built, then the first session.
//!
//! Run: `WARREN_PRODUCT_ENV=beta WARREN_MNEMONIC_FILE=<file> PIN_COUNTRY=de
//! cargo run --release -p warren-sdk --example connect_timeline`
//!
//! Each run builds a client the way the browser helper does (a registered
//! device, the channel's `/v3` anchors), reads the signed exit list and the
//! directory, starts a pinned proxy and waits for its first session, then
//! ends the session at the exit. Prints the route, status, start and duration
//! of each request, and never a body, an address or a key.
//!
//! Environment:
//!
//! - `WARREN_MNEMONIC_FILE`: a subscribed account of the build's channel.
//! - `PIN_COUNTRY`: two letters.
//! - `RUNS`: how many cold connects (default 5), `GAP_MS` apart (default 1000).
//! - `VERBOSE`: set to `1` to print the requests, not only the totals.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use warren_sdk::api::{
    DevicePlatform, HttpRequest, HttpResponse, HttpTransport, ReqwestTransport, TransportError,
};
use warren_sdk::identity::WarrenIdentity;
use warren_sdk::net::ProxyConfig;
use warren_sdk::{ExitPin, PinPolicy, ProxyListeners, WarrenClient, product};

/// One request: route, status (0 when it did not come back), start, end.
type Request = (String, u16, Duration, Duration);

/// The bundled transport, dating every request it carries.
struct Dated {
    inner: ReqwestTransport,
    base: &'static str,
    started: Instant,
    seen: Arc<Mutex<Vec<Request>>>,
}

impl HttpTransport for Dated {
    async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let route = request
            .url
            .strip_prefix(self.base)
            .unwrap_or("(other host)")
            .to_owned();
        let from = self.started.elapsed();
        let answer = self.inner.execute(request).await;
        let status = answer.as_ref().map_or(0, |a| a.status);
        if let Ok(mut seen) = self.seen.lock() {
            seen.push((route, status, from, self.started.elapsed()));
        }
        answer
    }
}

fn ms(d: Duration) -> u128 {
    d.as_millis()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let phrase = std::fs::read_to_string(std::env::var("WARREN_MNEMONIC_FILE")?)?;
    let country = std::env::var("PIN_COUNTRY")?;
    let number = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let (runs, gap) = (number("RUNS", 5), number("GAP_MS", 1000));
    let verbose = std::env::var("VERBOSE").is_ok_and(|v| v == "1");
    let environment = match product::CHANNEL {
        product::Channel::Prod => product::Environment::Prod,
        product::Channel::Beta => product::Environment::Beta,
    };
    let servers: Vec<String> = environment
        .server_pubkeys_hex()?
        .iter()
        .map(|k| (*k).to_owned())
        .collect();
    let roots: Vec<String> = environment
        .multihop_root_pubkeys_hex()?
        .iter()
        .map(|k| (*k).to_owned())
        .collect();
    // One device for every run, as one browser install is.
    let device = std::env::temp_dir().join(format!("connect-timeline-{}.json", std::process::id()));

    let mut totals = Vec::new();
    let mut last = None;
    for run in 1..=runs {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let started = Instant::now();
        let client = Arc::new(
            WarrenClient::builder()
                .identity(WarrenIdentity::from_mnemonic(phrase.trim())?)
                .api_base(product::API_URL)
                .trust_anchors(&product::TrustAnchors::from_pins(&servers, &roots))
                .device(&device, DevicePlatform::Browser, "0.0.0")
                .build_with_transport(Dated {
                    inner: ReqwestTransport::try_new()?,
                    base: product::API_URL,
                    started,
                    seen: Arc::clone(&seen),
                })?,
        );
        client.fetch_fleet().await?;
        let read = started.elapsed();
        let listeners = ProxyListeners::bind(&ProxyConfig {
            socks5: "127.0.0.1:0".parse()?,
            ..ProxyConfig::default()
        })
        .await?;
        let pin = ExitPin::Location {
            country: country.clone(),
            city: None,
        };
        let handle = Arc::clone(&client)
            .start_proxy_supervised_pinned(pin, PinPolicy::Prefer, &listeners, None)
            .await?;
        let first = handle.first_session(Duration::from_secs(30)).await;
        let total = started.elapsed();
        println!(
            "run {run}: {} ms (documents read at {} ms) {}",
            ms(total),
            ms(read),
            if first.is_ok() { "ok" } else { "FAILED" }
        );
        if verbose && let Ok(seen) = seen.lock() {
            for (route, status, from, to) in seen.iter() {
                println!(
                    "  {:>5} +{:>4}  {status} {route}",
                    ms(*from),
                    ms(*to - *from)
                );
            }
        }
        if first.is_ok() {
            totals.push(total);
        }
        handle.close().await;
        last = Some(client);
        tokio::time::sleep(Duration::from_millis(gap)).await;
    }
    totals.sort_unstable();
    if let (Some(best), Some(worst)) = (totals.first(), totals.last()) {
        println!(
            "{} of {runs} up: best {} ms, median {} ms, worst {} ms",
            totals.len(),
            ms(*best),
            ms(totals[totals.len() / 2]),
            ms(*worst)
        );
    }
    // The account holds few devices: this one gives its place back.
    if let Some(client) = last
        && let Some(id) = client.device_id()
    {
        client.revoke_device(id).await?;
    }
    let _ = std::fs::remove_file(&device);
    Ok(())
}
