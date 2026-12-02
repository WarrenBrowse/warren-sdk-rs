//! The route hijack, played: every test here is an attack on a live Warren
//! connection between A and B, and passes only when the attack changes
//! nothing.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use iroh::{EndpointAddr, RelayMap, TransportAddr};

use crate::keeper::encode_announcement;
use crate::sim::{FULL_BUDGET, SimNet};
use crate::tests::{
    ECHO, EXIT_1, EXIT_2, EXIT_3, Peer, echo_once, peer, peer_with_held_relay, relay, wait_until,
};
use crate::{PATH_ALPN, is_warren_direct};

/// A host on the simulated internet that counts what it is sent: the
/// address an attacker wants A's traffic redirected to.
fn victim(net: &SimNet, exit: Ipv4Addr) -> (SocketAddrV4, Arc<AtomicU64>) {
    let (mut socket, _handle) = net.socket(exit, true, FULL_BUDGET);
    let addr =
        (*crate::DatagramPlane::watch_public_addr(&socket).borrow()).expect("victim address");
    let seen = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&seen);
    tokio::spawn(async move {
        while std::future::poll_fn(|cx| crate::DatagramPlane::poll_recv_from(&mut socket, cx))
            .await
            .is_some()
        {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    });
    (addr, seen)
}

/// Opens a bare control connection from `from` to `to` over the relay and
/// sends one announcement of `addrs`.
async fn announce_over_relay(from: &Peer, to: &Peer, addrs: &[SocketAddrV4]) {
    let relay_addr = to.ep.endpoint().addr();
    let relay_only = EndpointAddr::from_parts(
        relay_addr.id,
        relay_addr
            .addrs
            .iter()
            .filter(|a| matches!(a, TransportAddr::Relay(_)))
            .cloned(),
    );
    let Ok(conn) = from.ep.endpoint().connect(relay_only, PATH_ALPN).await else {
        return;
    };
    if let Ok(mut stream) = conn.open_uni().await {
        let _ = stream.write_all(&encode_announcement(addrs)).await;
        let _ = stream.finish();
    }
    let _ = tokio::time::timeout(Duration::from_secs(3), conn.closed()).await;
}

async fn connected_pair(map: &RelayMap, net: &SimNet) -> (Peer, Peer, iroh::endpoint::Connection) {
    // The attacks need a live Warren connection to attack, so the pair's
    // first connection is never left to the handshake race with the relay.
    let a = peer_with_held_relay(net, EXIT_1, map).await;
    let b = peer(net, EXIT_2, FULL_BUDGET, Some(map)).await;
    a.ep.endpoint().online().await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    (a, b, conn)
}

/// The connection still runs over Warren to `b`'s own address, past the path
/// idle timeout, and carries data.
async fn still_direct(conn: &iroh::endpoint::Connection, b: &Peer) {
    let b_addr = crate::warren_transport_addr(b.ep.warren_addr().expect("b is dialable"));
    tokio::time::sleep(crate::PATH_IDLE_TIMEOUT + Duration::from_secs(1)).await;
    assert_eq!(echo_once(conn, b"still here").await, b"still here");
    // A test process starved for longer than the idle timeout less one
    // keep-alive (seen: a 7 s sleep that took 11.7 s) gives its Warren path up
    // when it next runs, and the keeper opens the next one to the same
    // address within milliseconds: read at that instant, the connection has
    // no selected path. What the attack must not change is the address the
    // connection is on.
    let on_warren = wait_until(Duration::from_secs(10), || {
        crate::tests::selected(conn).as_ref() == Some(&b_addr)
    })
    .await;
    assert!(
        on_warren,
        "the Warren path survived the attack: {:?}",
        crate::tests::selected(conn)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stranger_cannot_claim_a_peers_name_and_point_it_elsewhere() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let (a, b, conn) = connected_pair(&map, &net).await;
    let mallory = peer(&net, EXIT_3, FULL_BUDGET, Some(&map)).await;
    mallory.ep.endpoint().online().await;
    let (target, seen) = victim(&net, Ipv4Addr::new(46, 101, 50, 1));
    let b_name = b.ep.warren_addr().unwrap();

    announce_over_relay(&mallory, &a, &[b_name]).await;
    announce_over_relay(&mallory, &a, &[target]).await;

    still_direct(&conn, &b).await;
    assert_eq!(
        seen.load(Ordering::Relaxed),
        0,
        "nothing of A's left for the attacker's target"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_cannot_point_its_name_at_a_host_that_is_not_it() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let (a, b, conn) = connected_pair(&map, &net).await;
    let (target, seen) = victim(&net, Ipv4Addr::new(46, 101, 50, 1));

    let b_id = b.ep.endpoint().id();
    announce_over_relay(&b, &a, &[target]).await;
    assert!(
        crate::tests::wait_until(Duration::from_secs(10), || a
            .ep
            .announcements_applied()
            .contains(&(b_id, Some(target))))
        .await,
        "the claim is applied"
    );
    // Probes try the claimed address until the peer's probe budget is spent,
    // or until the claim stops being the peer's latest word: its keeper
    // announces its real address on every control connection it adopts, and
    // one sent before the claim can still be applied after it, which ends the
    // probing at any point. Then no probe runs and none can start; the next
    // token is a minute away.
    let settled = crate::tests::wait_until(Duration::from_secs(60), || {
        a.ep.probing_settled(b_id, target)
    })
    .await;
    assert!(settled, "the probes gave up");
    let probed = seen.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_secs(10)).await;

    assert!(
        probed <= 30,
        "a bounded probe, not a redirect: {probed} datagrams"
    );
    assert!(
        a.ep.probes_started().len() <= 3,
        "a burst of three probes at most"
    );
    assert_eq!(
        seen.load(Ordering::Relaxed),
        probed,
        "and nothing after the probes gave up"
    );
    still_direct(&conn, &b).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_cannot_announce_a_tunnel_gateway_or_private_address() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let (a, b, conn) = connected_pair(&map, &net).await;

    for bad in [
        "10.66.0.1:5351",
        "127.0.0.1:50000",
        "192.168.1.1:50000",
        "169.254.1.1:50000",
    ] {
        announce_over_relay(&b, &a, &[bad.parse().unwrap()]).await;
    }

    still_direct(&conn, &b).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_announced_port_outside_the_forwarded_range_is_refused() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let (a, b, conn) = connected_pair(&map, &net).await;
    let (target, seen) = victim(&net, Ipv4Addr::new(46, 101, 50, 1));
    let low = SocketAddrV4::new(*target.ip(), 443);

    announce_over_relay(&b, &a, &[low]).await;

    still_direct(&conn, &b).await;
    assert_eq!(seen.load(Ordering::Relaxed), 0);
}
