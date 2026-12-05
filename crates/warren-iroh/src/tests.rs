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

pub(crate) const ECHO: &[u8] = b"warren-iroh/test/echo";
pub(crate) const EXIT_1: Ipv4Addr = Ipv4Addr::new(51, 15, 20, 1);
pub(crate) const EXIT_2: Ipv4Addr = Ipv4Addr::new(95, 216, 30, 1);
pub(crate) const EXIT_3: Ipv4Addr = Ipv4Addr::new(65, 108, 40, 1);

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

pub(crate) struct Peer {
    pub(crate) ep: WarrenEndpoint,
    pub(crate) handle: SimHandle,
    _router: Router,
}

pub(crate) async fn peer(
    net: &SimNet,
    exit: Ipv4Addr,
    budget: usize,
    relay: Option<&RelayMap>,
) -> Peer {
    peer_with(net, exit, budget, relay, |builder| builder).await
}

/// A peer whose builder `customize` adjusts before it binds.
pub(crate) async fn peer_with(
    net: &SimNet,
    exit: Ipv4Addr,
    budget: usize,
    relay: Option<&RelayMap>,
    customize: impl FnOnce(crate::WarrenEndpointBuilder) -> crate::WarrenEndpointBuilder,
) -> Peer {
    let (socket, handle) = net.socket(exit, true, budget);
    let mut builder = WarrenEndpoint::builder(socket).alpns(vec![ECHO.to_vec()]);
    match relay {
        Some(map) => builder = with_test_relay(builder, map).await,
        // No relay to introduce a first contact over: peers find each other
        // only by the addresses they are given.
        None => builder = builder.ingress(crate::IngressPolicy::Open),
    }
    let ep = customize(builder).bind().await.expect("bind");
    serve(ep, handle)
}

/// A peer whose first connection to another peer cannot land on the relay
/// while the Warren path answers (see [`with_held_test_relay`]).
pub(crate) async fn peer_with_held_relay(net: &SimNet, exit: Ipv4Addr, map: &RelayMap) -> Peer {
    let (socket, handle) = net.socket(exit, true, FULL_BUDGET);
    let builder = WarrenEndpoint::builder(socket).alpns(vec![ECHO.to_vec()]);
    let ep = with_held_test_relay(builder, map)
        .await
        .bind()
        .await
        .expect("bind");
    serve(ep, handle)
}

/// `builder` with the in-process relay, held while the endpoint's own
/// [`WarrenEndpoint::connect`] sets up a first connection to a peer: from the
/// introduction until that connection is up. iroh races every path for a peer
/// without a selected one, and a connection that starts on the relay never
/// moves to Warren; on real exits the relay leg is the longer one, on a loaded
/// test host it can win. For a dialer whose peers are reachable over Warren
/// and whose first connection must start there.
pub(crate) async fn with_held_test_relay(
    builder: crate::WarrenEndpointBuilder,
    map: &RelayMap,
) -> crate::WarrenEndpointBuilder {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let leg = RELAY_LEG_DELAY;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let leg = Duration::ZERO;
    let (hold, held) = tokio::sync::watch::channel(false);
    builder
        .test_relay_through_proxy(map.clone(), relay_proxy(leg, held).await)
        .test_hold_relay_while_connecting(hold)
}

/// A peer whose relay leg the returned controls stall (see [`RelayLeg`]).
/// The relay connection rides the tunnel, so a gap that takes the Warren path
/// takes the relay leg with it.
/// Its builder `customize` adjusts before it binds.
pub(crate) async fn peer_with_stalling_relay(
    net: &SimNet,
    exit: Ipv4Addr,
    map: &RelayMap,
    customize: impl FnOnce(crate::WarrenEndpointBuilder) -> crate::WarrenEndpointBuilder,
) -> (Peer, RelayLeg) {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let leg = RELAY_LEG_DELAY;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let leg = Duration::ZERO;
    let (stall, stalled) = tokio::sync::watch::channel(Stall::default());
    let opened = Arc::new(AtomicU64::new(0));
    let (socket, handle) = net.socket(exit, true, FULL_BUDGET);
    let builder = WarrenEndpoint::builder(socket)
        .alpns(vec![ECHO.to_vec()])
        .test_relay_through_proxy(
            map.clone(),
            stalling_proxy(leg, stalled, Arc::clone(&opened)).await,
        );
    let ep = customize(builder).bind().await.expect("bind");
    (serve(ep, handle), RelayLeg { stall, opened })
}

/// What a relay leg forwards: nothing while `all` is raised, and nothing
/// ever again on a connection opened before the `below`-th one.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Stall {
    all: bool,
    below: u64,
}

/// The controls of a peer's relay leg.
pub(crate) struct RelayLeg {
    stall: tokio::sync::watch::Sender<Stall>,
    opened: Arc<AtomicU64>,
}

impl RelayLeg {
    /// Nothing goes through either way, on any connection; what is sent
    /// meanwhile waits, nothing is dropped.
    pub(crate) fn stall(&self) {
        self.stall.send_modify(|s| s.all = true);
    }

    /// New connections go through, the ones the stall caught stay stuck
    /// for good: a TCP connection that backed off through a gap of its
    /// tunnel, while a fresh one works at once.
    pub(crate) fn wedge(&self) {
        let below = self.opened.load(Ordering::Relaxed);
        self.stall.send_replace(Stall { all: false, below });
    }
}

fn serve(ep: WarrenEndpoint, handle: SimHandle) -> Peer {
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

/// The relay leg is a few milliseconds longer than the Warren path, as it is
/// through the tunnel (one more hop): a first dial then lands on Warren the
/// way it does on real exits, whatever the load on the test host.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(crate) const RELAY_LEG_DELAY: Duration = Duration::from_millis(5);

/// `builder` with the in-process relay, reached through a proxy that adds
/// [`RELAY_LEG_DELAY`] each way where the platform has the proxy hook.
pub(crate) async fn with_test_relay(
    builder: crate::WarrenEndpointBuilder,
    map: &RelayMap,
) -> crate::WarrenEndpointBuilder {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        builder.test_relay_through_proxy(map.clone(), delaying_proxy(RELAY_LEG_DELAY).await)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        builder.test_relay(map.clone())
    }
}

/// Waits until `holder` has taken in the Warren address `peer` announced and
/// proven it by a handshake with `peer`'s key, as it has on any connection
/// that ran for a moment before a gap: the address a call-in goes to, at the
/// call-in pace. A gap that starts before the proof leaves the address
/// unproven, and its call-ins run at the probe pace.
pub(crate) async fn knows_address(holder: &Peer, peer: &Peer) -> bool {
    let id = peer.ep.id();
    let Some(addr) = peer.ep.warren_addr() else {
        return false;
    };
    wait_until(Duration::from_secs(10), || {
        holder
            .ep
            .announcements_applied()
            .contains(&(id, Some(addr)))
            && holder.ep.proven_of(id) == Some(addr)
    })
    .await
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
pub(crate) fn selected(conn: &Connection) -> Option<TransportAddr> {
    conn.paths()
        .iter()
        .find(|p| p.is_selected())
        .map(|p| p.remote_addr().clone())
}

pub(crate) async fn wait_until(budget: Duration, mut check: impl FnMut() -> bool) -> bool {
    tokio::time::timeout(budget, async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .is_ok()
}

/// An in-process relay, kept alive by the second value.
pub(crate) async fn relay() -> (RelayMap, impl std::any::Any) {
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

    let conn = a.ep.connect(addr, ECHO).await.expect("connect");

    assert!(
        wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await,
        "selected path: {:?}",
        selected(&conn)
    );
    assert_eq!(echo_once(&conn, b"over warren").await, b"over warren");
}

/// Streams small echoes over `conn` until stopped, counting the bytes that
/// came back and recording the first stream error.
pub(crate) fn keep_talking(
    conn: Connection,
) -> (Arc<AtomicU64>, tokio::task::JoinHandle<Option<String>>) {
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
pub(crate) async fn settled(conn: &Connection, echoed: &AtomicU64) -> bool {
    wait_until(Duration::from_secs(10), || {
        echoed.load(Ordering::Relaxed) > 0 && conn.paths().iter().any(|p| p.is_relay())
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failover_of_the_dialed_peer_survives_on_the_relay_and_regains_the_new_warren_path() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer_with_held_relay(&net, EXIT_1, &map).await;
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
async fn a_warren_path_slower_than_the_relay_still_carries_the_connection() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    // Shorter than the warm-up budget: the first attempts land on the relay.
    a.handle.silence(Duration::from_millis(1000));

    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");

    assert!(
        wait_until(Duration::from_secs(30), || is_warren_direct(&conn)).await,
        "selected path stayed {:?}",
        selected(&conn)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_peer_is_heard_on_a_control_connection_the_keeper_dialed_itself() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let open = |builder: crate::WarrenEndpointBuilder| builder.ingress(crate::IngressPolicy::Open);
    let a = peer_with(&net, EXIT_1, FULL_BUDGET, Some(&map), open).await;
    let b = peer_with(&net, EXIT_2, FULL_BUDGET, Some(&map), open).await;
    b.ep.endpoint().online().await;
    // The raw iroh connect skips the warm-up, so the keeper dials the
    // control connection itself.
    let conn =
        a.ep.endpoint()
            .connect(b.ep.addr(), ECHO)
            .await
            .expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(
        settled(&conn, &echoed).await,
        "the connection settles first"
    );

    assert!(
        wait_until(Duration::from_secs(10), || a.ep.announcements_received()
            >= 1)
        .await,
        "the keeper's own control connection is up and b was heard on it once"
    );

    b.handle.move_to(EXIT_3);
    let mut watch = b.ep.watch_warren_addr();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        watch.wait_for(|w| w.is_some_and(|addr| *addr.ip() == EXIT_3)),
    )
    .await;
    let moved = b.ep.warren_addr().expect("b has a new address");

    let heard = wait_until(Duration::from_secs(20), || {
        a.ep.probes_started().contains(&(b.ep.id(), moved))
    })
    .await;
    assert!(
        heard,
        "b's announcement of its new address reached a's keeper"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failover_of_the_dialer_keeps_the_warren_path() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer_with_held_relay(&net, EXIT_1, &map).await;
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
    // timeout), the relay carries the stream meanwhile, and a Warren path
    // from the new exit comes back: the keeper reopens it to the peer's
    // unchanged address, or the peer's call-in to the new one lands first and
    // the path goes through the mapping the peer reached us from.
    let resumed = wait_until(crate::PATH_IDLE_TIMEOUT * 2, || {
        echoed.load(Ordering::Relaxed) > before
    })
    .await;
    assert!(resumed, "data resumed through the failover");
    assert!(
        wait_until(Duration::from_secs(30), || is_warren_direct(&conn)).await,
        "selected path: {:?}",
        selected(&conn)
    );
    let to_peers_exit = match selected(&conn) {
        Some(TransportAddr::Custom(custom)) => {
            crate::parse_warren_addr(&custom).is_some_and(|a| a.ip() == b_warren.ip())
        }
        _ => false,
    };
    assert!(
        to_peers_exit,
        "a Warren path to the peer's exit: {:?}",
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
    let conn = a.ep.connect(addr, ECHO).await.expect("connect");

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

/// A plane whose send queue holds one datagram and is never drained.
struct Clogged {
    sender: tokio::sync::mpsc::Sender<(bytes::Bytes, SocketAddrV4)>,
    _queue: tokio::sync::mpsc::Receiver<(bytes::Bytes, SocketAddrV4)>,
}

impl crate::DatagramPlane for Clogged {
    fn sender(&self) -> tokio::sync::mpsc::Sender<(bytes::Bytes, SocketAddrV4)> {
        self.sender.clone()
    }
    fn poll_recv_from(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<(bytes::Bytes, SocketAddrV4)>> {
        std::task::Poll::Pending
    }
    fn watch_public_addr(&self) -> tokio::sync::watch::Receiver<Option<SocketAddrV4>> {
        tokio::sync::watch::channel(Some(SocketAddrV4::new(EXIT_1, 50_000))).1
    }
    fn watch_max_datagram(&self) -> tokio::sync::watch::Receiver<Option<usize>> {
        tokio::sync::watch::channel(Some(FULL_BUDGET)).1
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn datagrams_a_full_send_queue_refused_are_counted() {
    let (sender, queue) = tokio::sync::mpsc::channel(1);
    let ep = WarrenEndpoint::builder(Clogged {
        sender,
        _queue: queue,
    })
    .ingress(crate::IngressPolicy::Open)
    .bind()
    .await
    .expect("bind");
    let target = EndpointAddr::from_parts(
        iroh::SecretKey::from_bytes(&[7; 32]).public(),
        [warren_transport_addr(SocketAddrV4::new(EXIT_2, 50_000))],
    );

    let _ = tokio::time::timeout(Duration::from_secs(3), ep.endpoint().connect(target, ECHO)).await;

    assert!(
        ep.tail_dropped() > 0,
        "the Initials beyond the first were dropped and counted"
    );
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

/// A Warren plane over a real loopback UDP socket: its public address is its
/// own, as if a forwarded port on an exit were this socket.
struct LoopbackPlane {
    sender: tokio::sync::mpsc::Sender<(bytes::Bytes, SocketAddrV4)>,
    inbound: tokio::sync::mpsc::Receiver<(bytes::Bytes, SocketAddrV4)>,
    public: tokio::sync::watch::Receiver<Option<SocketAddrV4>>,
    budget: tokio::sync::watch::Receiver<Option<usize>>,
    _keep: (
        tokio::sync::watch::Sender<Option<SocketAddrV4>>,
        tokio::sync::watch::Sender<Option<usize>>,
    ),
}

impl LoopbackPlane {
    async fn bind() -> (Self, SocketAddrV4) {
        let socket = Arc::new(
            tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .unwrap(),
        );
        let std::net::SocketAddr::V4(local) = socket.local_addr().unwrap() else {
            unreachable!("bound on v4")
        };
        let (sender, mut outbound) =
            tokio::sync::mpsc::channel::<(bytes::Bytes, SocketAddrV4)>(1024);
        let (inbound_tx, inbound) = tokio::sync::mpsc::channel(1024);
        let tx = Arc::clone(&socket);
        tokio::spawn(async move {
            while let Some((data, dst)) = outbound.recv().await {
                let _ = tx.send_to(&data, dst).await;
            }
        });
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, std::net::SocketAddr::V4(src))) = socket.recv_from(&mut buf).await {
                let _ = inbound_tx.try_send((bytes::Bytes::copy_from_slice(&buf[..n]), src));
            }
        });
        let (public_tx, public) = tokio::sync::watch::channel(Some(local));
        let (budget_tx, budget) = tokio::sync::watch::channel(Some(FULL_BUDGET));
        let plane = Self {
            sender,
            inbound,
            public,
            budget,
            _keep: (public_tx, budget_tx),
        };
        (plane, local)
    }
}

impl crate::DatagramPlane for LoopbackPlane {
    fn sender(&self) -> tokio::sync::mpsc::Sender<(bytes::Bytes, SocketAddrV4)> {
        self.sender.clone()
    }

    fn poll_recv_from(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<(bytes::Bytes, SocketAddrV4)>> {
        self.inbound.poll_recv(cx)
    }

    fn watch_public_addr(&self) -> tokio::sync::watch::Receiver<Option<SocketAddrV4>> {
        self.public.clone()
    }

    fn watch_max_datagram(&self) -> tokio::sync::watch::Receiver<Option<usize>> {
        self.budget.clone()
    }
}

/// A plain iroh endpoint: IP transport on loopback, no relay, no Warren.
async fn plain_endpoint() -> (iroh::Endpoint, SocketAddrV4) {
    let ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .expect("loopback bind address")
        .relay_mode(iroh::RelayMode::Disabled)
        .alpns(vec![ECHO.to_vec()])
        .bind()
        .await
        .expect("plain bind");
    let addr = ep
        .bound_sockets()
        .into_iter()
        .find_map(|a| match a {
            std::net::SocketAddr::V4(v4) => Some(v4),
            std::net::SocketAddr::V6(_) => None,
        })
        .expect("a v4 socket");
    (ep, addr)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_plain_iroh_endpoint_dials_a_warren_one_at_its_public_address_as_ip() {
    let (plane, warren_public) = LoopbackPlane::bind().await;
    let warren = WarrenEndpoint::builder(plane)
        .ingress(crate::IngressPolicy::Open)
        .alpns(vec![ECHO.to_vec()])
        .bind()
        .await
        .expect("bind");
    let _router = Router::builder(warren.endpoint().clone())
        .accept(ECHO, Echo)
        .spawn();
    let (plain, _) = plain_endpoint().await;

    // The Warren peer's public address handed over as a plain IP address.
    let addr = EndpointAddr::from_parts(
        warren.id(),
        [TransportAddr::Ip(std::net::SocketAddr::V4(warren_public))],
    );
    let conn = plain.connect(addr, ECHO).await.expect("plain to warren");

    assert_eq!(echo_once(&conn, b"interop in").await, b"interop in");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_warren_endpoint_dials_a_plain_one_by_its_ip_address_as_a_warren_address() {
    let (plane, _) = LoopbackPlane::bind().await;
    let warren = WarrenEndpoint::builder(plane)
        .ingress(crate::IngressPolicy::Open)
        .alpns(vec![ECHO.to_vec()])
        .bind()
        .await
        .expect("bind");
    let (plain, plain_ip) = plain_endpoint().await;
    let _router = Router::builder(plain.clone()).accept(ECHO, Echo).spawn();

    let addr = EndpointAddr::from_parts(plain.id(), [warren_transport_addr(plain_ip)]);
    let conn = warren.connect(addr, ECHO).await.expect("warren to plain");

    assert_eq!(echo_once(&conn, b"interop out").await, b"interop out");
    assert!(is_warren_direct(&conn));
}

/// A loopback `CONNECT` proxy that holds every byte for `delay` each way,
/// so the relay leg rides the client-to-exit delay as it does through the
/// tunnel.
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn delaying_proxy(delay: Duration) -> url::Url {
    relay_proxy(delay, tokio::sync::watch::channel(false).1).await
}

/// A loopback `CONNECT` proxy that holds every byte for `delay` each way,
/// and forwards nothing either way while `held` is raised (what it reads
/// meanwhile waits, nothing is dropped).
async fn relay_proxy(delay: Duration, held: tokio::sync::watch::Receiver<bool>) -> url::Url {
    let (stall, stalled) = tokio::sync::watch::channel(Stall::default());
    tokio::spawn(async move {
        let mut held = held;
        loop {
            let all = *held.borrow_and_update();
            stall.send_replace(Stall { all, below: 0 });
            if held.changed().await.is_err() {
                return;
            }
        }
    });
    stalling_proxy(delay, stalled, Arc::new(AtomicU64::new(0))).await
}

/// [`relay_proxy`] under a [`Stall`]: `opened` numbers the connections it
/// accepts, in order.
async fn stalling_proxy(
    delay: Duration,
    stall: tokio::sync::watch::Receiver<Stall>,
    opened: Arc<AtomicU64>,
) -> url::Url {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    async fn pump(
        mut from: tokio::net::tcp::OwnedReadHalf,
        mut to: tokio::net::tcp::OwnedWriteHalf,
        delay: Duration,
        mut stall: tokio::sync::watch::Receiver<Stall>,
        seq: u64,
    ) {
        let (tx, mut rx) =
            tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
        let writer = tokio::spawn(async move {
            while let Some((at, bytes)) = rx.recv().await {
                tokio::time::sleep_until(at).await;
                if to.write_all(&bytes).await.is_err() {
                    return;
                }
            }
        });
        let mut buf = vec![0u8; 64 * 1024];
        while let Ok(n) = from.read(&mut buf).await {
            // A dropped stall is a lowered one: the watch keeps its last value.
            let _ = stall.wait_for(|s| !s.all && seq >= s.below).await;
            if n == 0
                || tx
                    .send((tokio::time::Instant::now() + delay, buf[..n].to_vec()))
                    .is_err()
            {
                break;
            }
        }
        drop(tx);
        let _ = writer.await;
    }
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("proxy bind");
    let addr = listener.local_addr().expect("proxy addr");
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let stall = stall.clone();
            let seq = opened.fetch_add(1, Ordering::Relaxed);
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
                let Ok(upstream) = tokio::net::TcpStream::connect(target).await else {
                    return;
                };
                let mut client = client.into_inner();
                if client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.is_err() {
                    return;
                }
                let (cr, cw) = client.into_split();
                let (ur, uw) = upstream.into_split();
                tokio::join!(
                    pump(cr, uw, delay, stall.clone(), seq),
                    pump(ur, cw, delay, stall, seq)
                );
            });
        }
    });
    url::Url::parse(&format!("http://{addr}")).expect("proxy url")
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_held_relay_leaves_a_first_connection_to_a_slower_warren_path() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer_with_held_relay(&net, EXIT_1, &map).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    a.ep.endpoint().online().await;
    b.ep.endpoint().online().await;
    // The Warren path is 80 ms longer each way than the relay leg, so the
    // relay wins every handshake race it is allowed to run.
    a.handle.set_delay(Duration::from_millis(40));
    b.handle.set_delay(Duration::from_millis(40));

    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");

    assert!(is_warren_direct(&conn), "selected: {:?}", selected(&conn));
    // The hold ends with that connect: the relay carries again.
    let c = peer(&net, EXIT_3, FULL_BUDGET, Some(&map)).await;
    c.ep.endpoint().online().await;
    let relay_only = EndpointAddr::from_parts(
        c.ep.endpoint().id(),
        c.ep.endpoint()
            .addr()
            .addrs
            .iter()
            .filter(|addr| matches!(addr, TransportAddr::Relay(_)))
            .cloned(),
    );
    let over_relay = tokio::time::timeout(
        Duration::from_secs(10),
        a.ep.endpoint().connect(relay_only, ECHO),
    )
    .await;
    assert!(matches!(over_relay, Ok(Ok(_))), "the relay leg is released");
}

/// A peer behind an exit `delay` away, whose relay leg rides the same delay.
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn delayed_peer(net: &SimNet, exit: Ipv4Addr, map: &RelayMap, delay: Duration) -> Peer {
    let (socket, handle) = net.socket(exit, true, FULL_BUDGET);
    handle.set_delay(delay);
    let ep = WarrenEndpoint::builder(socket)
        .alpns(vec![ECHO.to_vec()])
        .test_relay_through_proxy(map.clone(), delaying_proxy(delay).await)
        .bind()
        .await
        .expect("bind");
    let router = Router::builder(ep.endpoint().clone())
        .accept(ECHO, Echo)
        .accept(PATH_ALPN, ep.path_protocol())
        .spawn();
    ep.endpoint().online().await;
    Peer {
        ep,
        handle,
        _router: router,
    }
}

/// A peer whose relay leg is `relay_delay` away each way, the Warren path
/// undelayed.
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn peer_with_slow_relay(
    net: &SimNet,
    exit: Ipv4Addr,
    map: &RelayMap,
    relay_delay: Duration,
) -> Peer {
    let (socket, handle) = net.socket(exit, true, FULL_BUDGET);
    let ep = WarrenEndpoint::builder(socket)
        .alpns(vec![ECHO.to_vec()])
        .test_relay_through_proxy(map.clone(), delaying_proxy(relay_delay).await)
        .bind()
        .await
        .expect("bind");
    let router = Router::builder(ep.endpoint().clone())
        .accept(ECHO, Echo)
        .accept(PATH_ALPN, ep.path_protocol())
        .spawn();
    ep.endpoint().online().await;
    Peer {
        ep,
        handle,
        _router: router,
    }
}

/// The release survives a relay slower than the keeper's tick: the peer's
/// dial-back, which makes iroh select the relay, finishes its handshake
/// several ticks after the poke that asked for it was acknowledged, and the
/// lost Warren selection must not be held again meanwhile.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_release_holds_over_a_relay_slower_than_a_tick() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    // 2 x (300 + 300) ms per relay round trip, more than two ticks.
    let a = peer_with_slow_relay(&net, EXIT_1, &map, Duration::from_millis(300)).await;
    let b = peer_with_slow_relay(&net, EXIT_2, &map, Duration::from_millis(300)).await;
    assert!(crate::keeper::TICK < Duration::from_millis(1200));
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);

    // B's tunnel narrows below QUIC and A lets go of the Warren path (here at
    // the lost-path limit), then pokes B over a control connection.
    b.handle.set_budget(1072);

    let released = wait_until(Duration::from_secs(45), || {
        conn.paths().iter().any(|p| p.is_selected() && p.is_relay())
    })
    .await;
    assert!(
        released,
        "the relay is selected again: {:?}",
        selected(&conn)
    );
}

/// Four round trips between the peers: the relay handshake of the hello,
/// the hello acknowledged, the Warren warm-up, the application handshake.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test(flavor = "multi_thread")]
async fn a_connect_over_real_exit_delays_takes_its_four_round_trips() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = delayed_peer(&net, EXIT_1, &map, Duration::from_millis(24)).await;
    let b = delayed_peer(&net, EXIT_2, &map, Duration::from_millis(33)).await;
    // One round trip between the peers, either way: 2 x (24 + 33) ms.
    let rtt = Duration::from_millis(114);

    let start = std::time::Instant::now();
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    let took = start.elapsed();

    assert!(is_warren_direct(&conn), "the application starts on Warren");
    assert!(
        took < rtt * 8,
        "connect took {took:?}, 8 round trips are {:?}",
        rtt * 8
    );
}

/// Connect time over exits that add the real one-way delays (24 ms and 33 ms
/// between each client and its exit, on the Warren path and on the relay
/// leg alike): `WARREN_BENCH_CONNECTS` connects, each between fresh peers,
/// under the default known-peers ingress with a relay introduction.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a bench, run by hand"]
async fn bench_connect_time() {
    let runs: usize = std::env::var("WARREN_BENCH_CONNECTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);
    let (map, _relay) = relay().await;
    let mut times = Vec::new();
    let mut direct = 0;
    for _ in 0..runs {
        let net = SimNet::new();
        let a = delayed_peer(&net, EXIT_1, &map, Duration::from_millis(24)).await;
        let b = delayed_peer(&net, EXIT_2, &map, Duration::from_millis(33)).await;
        let start = std::time::Instant::now();
        let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
        times.push(start.elapsed().as_millis());
        if is_warren_direct(&conn) {
            direct += 1;
        }
    }
    times.sort_unstable();
    println!(
        "CONNECT runs={runs} median_ms={} min_ms={} max_ms={} direct_at_connect={direct}",
        times[times.len() / 2],
        times[0],
        times[times.len() - 1]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_that_vanishes_from_warren_without_dialing_back_is_let_go_onto_the_relay() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer_with_held_relay(&net, EXIT_1, &map).await;
    // B keeps no control protocol: it can never be poked, never dials back.
    let (socket, b_handle) = net.socket(EXIT_2, true, FULL_BUDGET);
    let b = with_test_relay(
        WarrenEndpoint::builder(socket)
            .alpns(vec![ECHO.to_vec()])
            .ingress(crate::IngressPolicy::Open),
        &map,
    )
    .await
    .bind()
    .await
    .expect("bind");
    let _router = Router::builder(b.endpoint().clone())
        .accept(ECHO, Echo)
        .spawn();
    b.endpoint().online().await;
    let conn = a.ep.connect(b.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(
        settled(&conn, &echoed).await,
        "the connection settles first"
    );

    b_handle.down();

    // The Warren path dies at its idle timeout and the relay, a backup path,
    // carries the stream: no stall.
    tokio::time::sleep(crate::PATH_IDLE_TIMEOUT + Duration::from_secs(2)).await;
    let before = echoed.load(Ordering::Relaxed);
    assert!(
        wait_until(Duration::from_secs(5), || echoed.load(Ordering::Relaxed)
            > before)
        .await,
        "the relay carries the stream"
    );
    // iroh selects the relay for the peer: the connection reports it, and a
    // new connection to the peer goes through.
    let released = wait_until(Duration::from_secs(40), || {
        conn.paths().iter().any(|p| p.is_selected() && p.is_relay())
    })
    .await;
    assert!(released, "selected: {:?}", selected(&conn));
    let second = tokio::time::timeout(Duration::from_secs(10), a.ep.connect(b.addr(), ECHO)).await;
    assert!(
        matches!(second, Ok(Ok(_))),
        "a new connection to the peer: {second:?}"
    );
}

/// The queue bench: a download over a path shaped like the real one (the
/// listener's tunnel carries `WARREN_BENCH_RATE_MBPS`, default 60, below what
/// the in-process stack moves on one core, behind a queue of
/// `WARREN_BENCH_QUEUE` datagrams, default 256, the forwarded socket's;
/// `WARREN_BENCH_SOJOURN_MS` set, the queue drops at its head a datagram
/// that waited longer; 24 ms and 33 ms between each client and its exit),
/// with the congestion controller named by `WARREN_BENCH_CC` (`cubic`, the
/// default, `newreno` or `bbr3`). `WARREN_BENCH_RUNS` runs of
/// `WARREN_BENCH_MB` (default 60) each, each printing its throughput, the
/// listener's queue drops, and the smoothed RTT during the transfer against
/// the path's own.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a bench, run by hand"]
async fn bench_shaped_queue() {
    let env = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let rate = env("WARREN_BENCH_RATE_MBPS", 60) * 1_000_000;
    let queue = usize::try_from(env("WARREN_BENCH_QUEUE", 256)).unwrap();
    let sojourn = std::env::var("WARREN_BENCH_SOJOURN_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_millis);
    let runs = env("WARREN_BENCH_RUNS", 6);
    let bytes = env("WARREN_BENCH_MB", 60) * 1_000_000;
    let cc = std::env::var("WARREN_BENCH_CC").unwrap_or_else(|_| "cubic".to_owned());
    let controller = || -> std::sync::Arc<dyn iroh::endpoint::ControllerFactory + Send + Sync> {
        match cc.as_str() {
            "newreno" => std::sync::Arc::new(noq_proto::congestion::NewRenoConfig::default()),
            "bbr3" => std::sync::Arc::new(noq_proto::congestion::Bbr3Config::default()),
            _ => std::sync::Arc::new(noq_proto::congestion::CubicConfig::default()),
        }
    };
    let (map, _relay) = relay().await;
    for _ in 0..runs {
        let net = SimNet::new();
        let dropped = Arc::new(AtomicU64::new(0));
        let shaped = |exit, delay: Duration, shape: Option<crate::sim::Shape>| {
            let (socket, handle) = net.socket_shaped(exit, true, FULL_BUDGET, 256, shape);
            handle.set_delay(delay);
            (socket, handle)
        };
        let (a_socket, a_handle) = shaped(EXIT_1, Duration::from_millis(24), None);
        let (b_socket, b_handle) = shaped(
            EXIT_2,
            Duration::from_millis(33),
            Some(crate::sim::Shape {
                rate,
                depth: queue,
                sojourn,
                dropped: Arc::clone(&dropped),
            }),
        );
        let mut peers = Vec::new();
        for (socket, handle, delay) in [
            (a_socket, a_handle, Duration::from_millis(24)),
            (b_socket, b_handle, Duration::from_millis(33)),
        ] {
            let ep = WarrenEndpoint::builder(socket)
                .alpns(vec![ECHO.to_vec(), SINK.to_vec()])
                .test_relay_through_proxy(map.clone(), delaying_proxy(delay).await)
                .test_controller(controller())
                .bind()
                .await
                .expect("bind");
            let router = Router::builder(ep.endpoint().clone())
                .accept(ECHO, Echo)
                .accept(SINK, Source)
                .accept(PATH_ALPN, ep.path_protocol())
                .spawn();
            ep.endpoint().online().await;
            peers.push(Peer {
                ep,
                handle,
                _router: router,
            });
        }
        let (a, b) = (&peers[0], &peers[1]);
        let conn = a.ep.connect(b.ep.addr(), SINK).await.expect("connect");
        let base_rtt = selected_rtt(&conn);
        let (mut send, mut recv) = conn.open_bi().await.expect("stream");
        send.write_all(&bytes.to_be_bytes()).await.expect("ask");
        send.finish().expect("finish");
        let start = std::time::Instant::now();
        let mut buf = vec![0u8; 256 * 1024];
        let mut got = 0u64;
        let mut rtts = Vec::new();
        let mut last_sample = std::time::Instant::now();
        let mut stalled = false;
        loop {
            match tokio::time::timeout(Duration::from_secs(10), recv.read(&mut buf)).await {
                Ok(Ok(Some(n))) => got += n as u64,
                Ok(_) => break,
                Err(_) => {
                    stalled = true;
                    let paths: Vec<String> = conn
                        .paths()
                        .iter()
                        .map(|p| {
                            format!(
                                "{:?}{}",
                                p.remote_addr(),
                                if p.is_selected() { "*" } else { "" }
                            )
                        })
                        .collect();
                    println!("STALL after {got} bytes, paths {paths:?}");
                    break;
                }
            }
            if last_sample.elapsed() >= Duration::from_millis(100) {
                last_sample = std::time::Instant::now();
                rtts.push(selected_rtt(&conn).as_millis());
            }
        }
        if stalled {
            continue;
        }
        let secs = start.elapsed().as_secs_f64();
        rtts.sort_unstable();
        println!(
            "QUEUE cc={cc} queue={queue} sojourn_ms={} rate_mbps={} mbps={:.1} drops={} base_rtt_ms={} rtt_p50_ms={} rtt_p90_ms={}",
            sojourn.map_or(0, |s| s.as_millis()),
            rate / 1_000_000,
            got as f64 * 8.0 / secs / 1e6,
            dropped.load(Ordering::Relaxed) + b.ep.tail_dropped(),
            base_rtt.as_millis(),
            rtts.get(rtts.len() / 2).copied().unwrap_or(0),
            rtts.get(rtts.len() * 9 / 10).copied().unwrap_or(0),
        );
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
const SINK: &[u8] = b"warren-iroh/test/source";

/// Sends as many bytes as the 8-byte request asks for.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[derive(Debug, Clone)]
struct Source;

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl ProtocolHandler for Source {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            tokio::spawn(async move {
                let mut ask = [0u8; 8];
                if recv.read_exact(&mut ask).await.is_err() {
                    return;
                }
                let mut left = u64::from_be_bytes(ask);
                let chunk = vec![0x5Au8; 64 * 1024];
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

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn selected_rtt(conn: &Connection) -> Duration {
    conn.paths()
        .iter()
        .find(|p| p.is_selected())
        .map_or(Duration::ZERO, |p| p.rtt())
}
