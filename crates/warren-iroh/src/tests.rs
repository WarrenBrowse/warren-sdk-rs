//! Two Warren endpoints over the simulated exits: the direct path, the
//! relay fallback, failover, the narrow tunnel, and interop with plain iroh.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{EndpointAddr, RelayMap, TransportAddr};

use crate::sim::{FULL_BUDGET, SimHandle, SimNet};
use crate::{PATH_ALPN, WarrenEndpoint, WarrenPathStatus, is_warren_direct, warren_transport_addr};

const ECHO: &[u8] = b"warren-iroh/test/echo";
const EXIT_1: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const EXIT_2: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const EXIT_3: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

#[derive(Debug, Clone)]
pub(crate) struct Echo;

impl ProtocolHandler for Echo {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        loop {
            let Ok((mut send, mut recv)) = connection.accept_bi().await else {
                return Ok(());
            };
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut recv, &mut send).await;
                let _ = send.finish();
            });
        }
    }
}

struct Peer {
    ep: WarrenEndpoint,
    handle: SimHandle,
    _router: Router,
}

async fn peer(net: &SimNet, exit: Ipv4Addr, budget: usize, relay: Option<&RelayMap>) -> Peer {
    let (socket, handle) = net.socket(exit, true, budget);
    let mut builder = WarrenEndpoint::builder(socket).alpns(vec![ECHO.to_vec()]);
    if let Some(map) = relay {
        builder = builder.test_relay(map.clone());
    }
    let ep = builder.bind().await.expect("bind");
    let router = Router::builder(ep.endpoint().clone())
        .accept(ECHO, Echo)
        .accept(PATH_ALPN, ep.path_protocol())
        .spawn();
    Peer {
        ep,
        handle,
        _router: router,
    }
}

pub(crate) async fn echo_once(conn: &Connection, payload: &[u8]) -> Vec<u8> {
    let (mut send, mut recv) = conn.open_bi().await.expect("open stream");
    send.write_all(payload).await.expect("write");
    send.finish().expect("finish");
    recv.read_to_end(payload.len() + 16)
        .await
        .expect("read back")
}

/// The remote address of the connection's selected path.
fn selected(conn: &Connection) -> Option<TransportAddr> {
    conn.paths()
        .iter()
        .find(|p| p.is_selected())
        .map(|p| p.remote_addr().clone())
}

async fn wait_until(budget: Duration, mut check: impl FnMut() -> bool) -> bool {
    tokio::time::timeout(budget, async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .is_ok()
}

/// An in-process relay, kept alive by the second value.
async fn relay() -> (RelayMap, impl std::any::Any) {
    let (map, _url, server) = iroh::test_utils::run_relay_server().await.expect("relay");
    (map, server)
}

#[tokio::test(flavor = "multi_thread")]
async fn two_peers_on_two_exits_talk_over_the_warren_path_alone() {
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, None).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, None).await;
    let b_warren = b.ep.warren_addr().expect("b is dialable");

    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    let payload = vec![0x5A; 256 * 1024];

    assert_eq!(echo_once(&conn, &payload).await, payload);
    assert!(is_warren_direct(&conn));
    assert_eq!(selected(&conn), Some(warren_transport_addr(b_warren)));
    assert_eq!(
        a.ep.path_status(),
        WarrenPathStatus::Ready {
            max_datagram: FULL_BUDGET
        }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_warren_path_is_preferred_over_the_relay() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let addr = b.ep.addr();
    assert!(
        addr.addrs
            .iter()
            .any(|a| matches!(a, TransportAddr::Relay(_)))
    );

    let conn = a.ep.endpoint().connect(addr, ECHO).await.expect("connect");

    assert!(
        wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await,
        "selected path: {:?}",
        selected(&conn)
    );
    assert_eq!(echo_once(&conn, b"over warren").await, b"over warren");
}

/// Streams small echoes over `conn` until stopped, counting the bytes that
/// came back and recording the first stream error.
fn keep_talking(conn: Connection) -> (Arc<AtomicU64>, tokio::task::JoinHandle<Option<String>>) {
    let echoed = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&echoed);
    let task = tokio::spawn(async move {
        let (mut send, mut recv) = match conn.open_bi().await {
            Ok(s) => s,
            Err(e) => return Some(format!("open: {e}")),
        };
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                match recv.read(&mut buf).await {
                    Ok(Some(n)) => {
                        counter.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Ok(None) => return None,
                    Err(e) => return Some(format!("read: {e}")),
                }
            }
        });
        let chunk = vec![0xA5; 1024];
        loop {
            if let Err(e) = send.write_all(&chunk).await {
                return Some(format!("write: {e}"));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            if reader.is_finished() {
                return reader.await.ok().flatten();
            }
        }
    });
    (echoed, task)
}

/// Waits until `conn` carries data and holds its relay path beside the
/// Warren one, as a connection that has run for a while does.
async fn settled(conn: &Connection, echoed: &AtomicU64) -> bool {
    wait_until(Duration::from_secs(10), || {
        echoed.load(Ordering::Relaxed) > 0 && conn.paths().iter().any(|p| p.is_relay())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failover_of_the_dialed_peer_survives_on_the_relay_and_regains_the_new_warren_path() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(
        settled(&conn, &echoed).await,
        "the connection settles first"
    );

    b.handle.move_to(EXIT_3);
    let mut watch = b.ep.watch_warren_addr();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        watch.wait_for(|w| w.is_some_and(|a| *a.ip() == EXIT_3)),
    )
    .await;
    let moved = b.ep.warren_addr().expect("b has a new address");
    assert_eq!(*moved.ip(), EXIT_3);
    let before = echoed.load(Ordering::Relaxed);

    // iroh keeps naming the path by the address it was opened to; the
    // transport routes that name to the new one. The old address no longer
    // exists in the simulated internet, so a Warren path that stays selected
    // past the path idle timeout is carrying traffic to the new one.
    let lost = wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await;
    assert!(lost, "the path to the old address is given up");
    let regained = wait_until(Duration::from_secs(30), || is_warren_direct(&conn)).await;
    assert!(regained, "selected path stayed {:?}", selected(&conn));
    tokio::time::sleep(crate::PATH_IDLE_TIMEOUT + Duration::from_secs(1)).await;
    let after = echoed.load(Ordering::Relaxed);

    assert!(
        is_warren_direct(&conn),
        "the regained path lives: {:?}",
        selected(&conn)
    );
    assert!(after > before, "data kept flowing through the failover");
    assert!(
        !talker.is_finished(),
        "the stream never broke: {:?}",
        talker.await
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failover_of_the_dialer_keeps_the_warren_path() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let b_warren = b.ep.warren_addr().unwrap();
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, talker) = keep_talking(conn.clone());
    assert!(
        settled(&conn, &echoed).await,
        "the connection settles first"
    );

    a.handle.move_to(EXIT_3);
    let before = echoed.load(Ordering::Relaxed);

    // The old path stalls until it is given up (at most the path idle
    // timeout), the relay carries the stream meanwhile, and the keeper reopens
    // the Warren path from the new exit to the peer's unchanged address.
    let resumed = wait_until(crate::PATH_IDLE_TIMEOUT * 2, || {
        echoed.load(Ordering::Relaxed) > before
    })
    .await;
    assert!(resumed, "data resumed through the failover");
    assert!(
        wait_until(Duration::from_secs(30), || {
            selected(&conn) == Some(warren_transport_addr(b_warren))
        })
        .await,
        "selected path: {:?}",
        selected(&conn)
    );
    tokio::time::sleep(crate::PATH_IDLE_TIMEOUT + Duration::from_secs(1)).await;
    assert!(is_warren_direct(&conn), "the reopened path lives");
    assert!(
        !talker.is_finished(),
        "the stream never broke: {:?}",
        talker.await
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tunnel_too_narrow_for_quic_offers_no_warren_path_and_the_relay_carries_it() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, 1072, Some(&map)).await;
    b.ep.endpoint().online().await;

    assert_eq!(
        b.ep.path_status(),
        WarrenPathStatus::TooNarrow { max_datagram: 1072 }
    );
    assert_eq!(b.ep.warren_addr(), None);
    let addr = b.ep.addr();
    assert!(!addr.addrs.iter().any(crate::is_warren_addr), "{addr:?}");
    let conn = a.ep.endpoint().connect(addr, ECHO).await.expect("connect");

    assert_eq!(echo_once(&conn, b"via relay").await, b"via relay");
    assert!(!is_warren_direct(&conn));
}

#[tokio::test(flavor = "multi_thread")]
async fn two_peers_on_one_exit_use_the_relay_and_go_direct_once_the_exit_hairpins() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;

    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert_eq!(echo_once(&conn, b"same exit").await, b"same exit");
    assert!(
        !is_warren_direct(&conn),
        "no hairpin: the relay carries it, not {:?} (b is {:?})",
        selected(&conn),
        b.ep.warren_addr()
    );

    net.enable_hairpin();
    // A connection that started on the relay cannot move off it in iroh 1.5;
    // once it is gone, the next one starts on the Warren path.
    conn.close(0u32.into(), b"");
    let _ = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let again =
        a.ep.connect(b.ep.addr(), ECHO)
            .await
            .expect("connect again");

    assert_eq!(echo_once(&again, b"hairpin").await, b"hairpin");
    assert!(
        is_warren_direct(&again),
        "with a hairpin: {:?}",
        selected(&again)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_learned_out_of_band_is_dialed_by_id_alone() {
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, None).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, None).await;

    a.ep.add_peer_addr(b.ep.addr());
    let conn =
        a.ep.endpoint()
            .connect(
                EndpointAddr::from_parts(b.ep.id(), std::iter::empty()),
                ECHO,
            )
            .await
            .expect("connect by id");

    assert_eq!(echo_once(&conn, b"by id").await, b"by id");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_inside_the_endpoint_asks_for_dns() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    echo_once(&conn, b"x").await;

    assert_eq!(a.ep.dns_attempts() + b.ep.dns_attempts(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_endpoint_follows_its_socket_address() {
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, None).await;
    let mut watch = a.ep.watch_warren_addr();

    a.handle.down();
    assert!(wait_until(Duration::from_secs(5), || a.ep.warren_addr().is_none()).await);
    assert_eq!(a.ep.path_status(), WarrenPathStatus::Down);
    a.handle.up(EXIT_3, FULL_BUDGET);
    let _ = tokio::time::timeout(Duration::from_secs(5), watch.wait_for(|w| w.is_some())).await;

    let now: Option<SocketAddrV4> = a.ep.warren_addr();
    assert_eq!(now.map(|a| *a.ip()), Some(EXIT_3));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_endpoint_takes_the_identity_it_is_given() {
    let key = iroh::SecretKey::generate();
    let (socket, _handle) = SimNet::new().socket(EXIT_1, true, FULL_BUDGET);

    let ep = WarrenEndpoint::builder(socket)
        .secret_key(key.clone())
        .bind()
        .await
        .expect("bind");

    assert_eq!(ep.id(), key.public());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_proxy_off_loopback_is_refused_before_anything_binds() {
    let (socket, _handle) = SimNet::new().socket(EXIT_1, true, FULL_BUDGET);

    let result = WarrenEndpoint::builder(socket)
        .relay_through_proxy(url::Url::parse("http://u:p@192.0.2.10:8080").unwrap())
        .bind()
        .await;

    assert!(matches!(
        result,
        Err(crate::WarrenIrohError::ProxyNotLoopback)
    ));
}
