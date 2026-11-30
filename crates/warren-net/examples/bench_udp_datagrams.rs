//! In-process cost of one datagram through the SDK's userspace UDP path.
//!
//! Two netstack engines are wired back to back: what engine A emits toward the
//! tunnel is engine B's inbound, and the reverse. A socket bound on A sends
//! `BENCH_DATAGRAMS` datagrams of `BENCH_PAYLOAD` bytes to a socket bound on B,
//! which counts them. Both sides run the shipped code (bound socket, engine,
//! smoltcp, frame channels); only the QUIC tunnel underneath is absent, so the
//! numbers are the SDK's own per-datagram overhead, the part a profile can fix.
//!
//! Run: `cargo run --release -p warren-net --example bench_udp_datagrams`.
//! Prints one `RESULT` line: datagrams offered, delivered, the loss, the
//! offered rate and the wall time per delivered datagram.
//!
//! `BENCH_WINDOW` (default 0, unpaced) caps the datagrams in flight, the way a
//! congestion window caps a QUIC sender: with a window the receiver keeps up,
//! so any loss left is the SDK's own; unpaced, the receiving task is the
//! bottleneck and drops what it cannot take, as an OS socket buffer would.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;
use warren_net::{NetstackConfig, spawn_engine};

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let count = env_usize("BENCH_DATAGRAMS", 200_000);
    let payload = env_usize("BENCH_PAYLOAD", 1200);
    let window = env_usize("BENCH_WINDOW", 0);
    let gateway = Ipv4Addr::new(10, 66, 0, 1);
    let a_ip = Ipv4Addr::new(10, 66, 0, 2);
    let b_ip = Ipv4Addr::new(10, 66, 0, 3);

    let (a_to_b, b_inbound) = mpsc::channel(256);
    let (b_to_a, a_inbound) = mpsc::channel(256);
    let a = spawn_engine(
        NetstackConfig::new(a_ip, 16, gateway, 1500),
        a_inbound,
        a_to_b,
    );
    let b = spawn_engine(
        NetstackConfig::new(b_ip, 16, gateway, 1500),
        b_inbound,
        b_to_a,
    );

    let sender = a.bind_udp(4000).await?;
    let mut receiver = b.bind_udp(5000).await?;
    let dst = SocketAddr::from((b_ip, 5000));

    let delivered_count = Arc::new(AtomicUsize::new(0));
    let progress = Arc::clone(&delivered_count);
    let reopened = Arc::new(tokio::sync::Notify::new());
    let reopen = Arc::clone(&reopened);
    let counter = tokio::spawn(async move {
        let mut received = 0usize;
        let mut last = Instant::now();
        loop {
            match tokio::time::timeout(Duration::from_millis(500), receiver.recv_from()).await {
                Ok(Some(_)) => {
                    received += 1;
                    progress.store(received, Ordering::Relaxed);
                    reopen.notify_one();
                    if received.is_multiple_of(1024) {
                        last = Instant::now();
                    }
                }
                Ok(None) | Err(_) => {
                    if !received.is_multiple_of(1024) {
                        last = Instant::now() - Duration::from_millis(500);
                    }
                    return (received, last);
                }
            }
        }
    });

    let data = Bytes::from(vec![0xAB; payload]);
    let start = Instant::now();
    for sent in 0..count {
        while window > 0 && sent - delivered_count.load(Ordering::Relaxed) >= window {
            // A window that never reopens has lost datagrams: count them as
            // such and move on rather than wait forever.
            if tokio::time::timeout(Duration::from_millis(200), reopened.notified())
                .await
                .is_err()
            {
                break;
            }
        }
        sender.send_to(data.clone(), dst).await?;
    }
    let offered = start.elapsed();
    let (received, last) = counter.await?;
    let delivered = last.duration_since(start);

    let loss = 100.0 * (count - received) as f64 / count as f64;
    let rate = count as f64 / offered.as_secs_f64();
    let per = if received > 0 {
        delivered.as_nanos() as f64 / received as f64
    } else {
        f64::NAN
    };
    let mbps = (received * payload * 8) as f64 / delivered.as_secs_f64() / 1e6;
    println!(
        "RESULT datagrams={count} payload={payload} delivered={received} loss_pct={loss:.2} \
         offered_per_s={rate:.0} ns_per_delivered={per:.0} delivered_mbps={mbps:.0}"
    );
    Ok(())
}
