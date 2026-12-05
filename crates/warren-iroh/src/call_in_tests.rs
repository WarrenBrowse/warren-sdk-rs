//! What a call-in, and the proof of an accepted peer's address, owe everyone
//! but the peer they reach: neither runs while our tunnel cannot carry it or
//! for an id the application refused; a call-in never aims at an address
//! another peer is seen from or vouches for, never goes faster than a probe
//! toward an address no handshake proved, stops once the peer has said for a
//! while that it has no address, and never runs when the application turned
//! it off; strangers calling in leave the probe budget to the peers the
//! application dialed; and a peer's traffic alone never proves its address.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::protocol::Router;
use iroh::{EndpointAddr, RelayMap, TransportAddr};

use crate::abuse_tests::{control_over_relay, fresh, send};
use crate::keeper::{CALL_IN_NO_ADDRESS_LIMIT, Message};
use crate::sim::{FULL_BUDGET, SimHandle, SimNet};
use crate::tests::{
    ECHO, EXIT_1, EXIT_2, EXIT_3, Echo, Peer, echo_once, keep_talking, knows_address, peer,
    peer_with, peer_with_held_relay, relay, selected, settled, wait_until,
};
use crate::{IngressPolicy, PATH_ALPN, WarrenTransport, is_warren_direct, warren_transport_addr};

/// How soon a connection we only accepted is back on Warren once both
/// tunnels carry QUIC: the call-in worst case and one second for iroh's path
/// validation on the simulated network.
const CALL_IN_BOUND: Duration =
    crate::keeper::CALL_IN_WORST_CASE.saturating_add(Duration::from_secs(1));

/// `to`'s relay address alone.
fn relay_only(to: &Peer) -> EndpointAddr {
    EndpointAddr::from_parts(
        to.ep.id(),
        to.ep
            .endpoint()
            .addr()
            .addrs
            .into_iter()
            .filter(|a| matches!(a, TransportAddr::Relay(_))),
    )
}

/// An id the default introduction policy admits, holding an application
/// connection and a control connection with `to`, both over the relay.
struct Stranger {
    _ep: iroh::Endpoint,
    _app: Connection,
    control: Connection,
}

async fn stranger(map: &RelayMap, to: &Peer) -> Stranger {
    let ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .clear_ip_transports()
        .relay_mode(iroh::RelayMode::Custom(map.clone()))
        .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
        .bind()
        .await
        .expect("stranger bind");
    let app = ep
        .connect(relay_only(to), ECHO)
        .await
        .expect("an application connection over the relay");
    assert_eq!(echo_once(&app, b"x").await, b"x");
    let control = ep
        .connect(relay_only(to), PATH_ALPN)
        .await
        .expect("a control connection over the relay");
    Stranger {
        _ep: ep,
        _app: app,
        control,
    }
}

/// A plain iroh endpoint over a Warren socket, with no keeper: it never
/// announces anything unless the test does. It completes a handshake on the
/// control protocol, so a probe of its own address proves it.
struct Bare {
    ep: iroh::Endpoint,
    /// Its forwarded address.
    addr: SocketAddrV4,
    handle: SimHandle,
    _router: Router,
}

async fn bare(net: &SimNet, exit: Ipv4Addr, map: &RelayMap) -> Bare {
    let (socket, handle) = net.socket(exit, true, FULL_BUDGET);
    let addr = (*crate::DatagramPlane::watch_public_addr(&socket).borrow()).expect("forwarded");
    let ep = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .clear_ip_transports()
        .relay_mode(iroh::RelayMode::Custom(map.clone()))
        .ca_tls_config(iroh::tls::CaTlsConfig::insecure_skip_verify())
        .add_custom_transport(WarrenTransport::with_ingress(socket, IngressPolicy::Open))
        .alpns(vec![ECHO.to_vec(), PATH_ALPN.to_vec()])
        .bind()
        .await
        .expect("bare bind");
    let router = Router::builder(ep.clone())
        .accept(ECHO, Echo)
        .accept(PATH_ALPN, Echo)
        .spawn();
    Bare {
        ep,
        addr,
        handle,
        _router: router,
    }
}

/// `bare` dials `to` over Warren alone and keeps talking: returns the address
/// `to` sees its traffic come from.
async fn talking_over_warren(bare: &Bare, to: &Peer) -> (Connection, SocketAddrV4) {
    let target = EndpointAddr::from_parts(
        to.ep.id(),
        [warren_transport_addr(
            to.ep.warren_addr().expect("dialable"),
        )],
    );
    let conn = bare.ep.connect(target, ECHO).await.expect("over warren");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(
        wait_until(Duration::from_secs(10), || echoed
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0)
        .await
    );
    let id = bare.ep.id();
    assert!(
        wait_until(Duration::from_secs(10), || !to
            .ep
            .warren_paths_of(id)
            .is_empty())
        .await
    );
    let seen = to.ep.warren_paths_of(id)[0];
    (conn, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn no_call_in_starts_while_our_own_tunnel_cannot_carry_quic() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let b = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);
    assert!(
        knows_address(&b, &a).await,
        "the listener holds the address"
    );

    // The listener's own tunnel narrows below QUIC past the dialer's hold:
    // its side of the connection is off Warren, with an address to call.
    b.handle.set_budget(1048);
    assert!(wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await);
    tokio::time::sleep(crate::keeper::HOLD_LIMIT + Duration::from_secs(5)).await;

    assert!(
        b.ep.call_ins_started().is_empty(),
        "{} call-ins while the tunnel could not carry one",
        b.ep.call_ins_started().len()
    );
    b.handle.set_budget(FULL_BUDGET);
    assert!(
        wait_until(CALL_IN_BOUND, || !b.ep.call_ins_started().is_empty()).await,
        "the listener calls in once its tunnel carries QUIC"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_id_the_introduction_policy_refuses_gets_no_call_in() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let refused = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    let a = peer_with(&net, EXIT_1, FULL_BUDGET, Some(&map), |builder| {
        builder.introductions(|_| false)
    })
    .await;
    a.ep.endpoint().online().await;
    refused.ep.endpoint().online().await;
    let conn = refused
        .ep
        .connect(a.ep.addr(), ECHO)
        .await
        .expect("over the relay");
    assert_eq!(echo_once(&conn, b"x").await, b"x");
    let control = control_over_relay(&refused, &a).await;

    for _ in 0..10 {
        send(&control, &Message::Announce(refused.ep.warren_addr())).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    assert!(
        a.ep.call_ins_started().is_empty(),
        "a called in to an id its policy refuses"
    );
}

/// An announcement a peer's keeper sends on its control connection before our
/// side registered the peer's application connection (it sends it as soon as
/// its warm-up control connection is up, and the application connection
/// follows) is applied once that connection registers: the peer counts it
/// delivered once it is acknowledged, and sends it again only when something
/// changes.
#[tokio::test(flavor = "multi_thread")]
async fn an_announcement_that_arrives_before_the_application_connection_is_applied_once_it_registers()
 {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer_with(&net, EXIT_1, FULL_BUDGET, Some(&map), |builder| {
        builder.ingress(IngressPolicy::Open)
    })
    .await;
    a.ep.endpoint().online().await;
    let c = bare(&net, EXIT_2, &map).await;
    c.ep.online().await;
    // Over Warren, as a keeper's warm-up dials it, so the application
    // connection that follows starts on Warren too.
    let warren_only = EndpointAddr::from_parts(
        a.ep.id(),
        [warren_transport_addr(a.ep.warren_addr().expect("dialable"))],
    );
    let control =
        c.ep.connect(warren_only, PATH_ALPN)
            .await
            .expect("c's control connection");
    crate::abuse_tests::send(&control, &Message::Announce(Some(c.addr))).await;
    assert!(
        a.ep.announcements_applied().is_empty(),
        "nothing applied before the application connection"
    );

    let (_conn, _seen) = talking_over_warren(&c, &a).await;
    let cid = c.ep.id();
    assert!(
        wait_until(Duration::from_secs(5), || a
            .ep
            .announcements_applied()
            .contains(&(cid, Some(c.addr))))
        .await,
        "the announcement that came first was applied: {:?}",
        a.ep.announcements_applied()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_endpoint_whose_application_turned_the_call_in_off_never_calls_in() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    // The dialer's first connection must start on Warren: one that starts on
    // the relay never gets a Warren path from iroh 1.5, and on a loaded host
    // the relay leg can win the race (see `with_held_test_relay`).
    let a = peer_with_held_relay(&net, EXIT_1, &map).await;
    let b = peer_with(&net, EXIT_2, FULL_BUDGET, Some(&map), |builder| {
        builder.call_in(false)
    })
    .await;
    b.ep.endpoint().online().await;
    let conn = a.ep.connect(b.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);
    assert!(
        knows_address(&b, &a).await,
        "the listener holds the address"
    );

    // Past the dialer's hold: only a call-in would bring the live
    // connection back on Warren.
    b.handle.set_budget(1048);
    assert!(wait_until(Duration::from_secs(15), || !is_warren_direct(&conn)).await);
    tokio::time::sleep(crate::keeper::HOLD_LIMIT + Duration::from_secs(5)).await;
    b.handle.set_budget(FULL_BUDGET);
    tokio::time::sleep(CALL_IN_BOUND).await;

    assert!(
        b.ep.call_ins_started().is_empty(),
        "{} call-ins from an endpoint built without them",
        b.ep.call_ins_started().len()
    );
    assert!(
        !is_warren_direct(&conn),
        "nothing else brought the connection back: {:?}",
        selected(&conn)
    );
}

/// A peer whose own address a handshake proved names another port of the
/// same exit IP: a call-in there goes to a host the peer chose, so it spends
/// the probe budget (a burst of 3, then one a minute), not the faster
/// call-in budget of the proven address.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_cannot_aim_our_call_ins_at_another_port_of_its_exit() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer_with(&net, EXIT_1, FULL_BUDGET, Some(&map), |builder| {
        builder.ingress(IngressPolicy::Open)
    })
    .await;
    a.ep.endpoint().online().await;
    let c = bare(&net, EXIT_2, &map).await;
    c.ep.online().await;
    let (_conn, _seen) = talking_over_warren(&c, &a).await;
    let control =
        c.ep.connect(relay_only(&a), PATH_ALPN)
            .await
            .expect("c's control connection");
    send(&control, &Message::Announce(Some(c.addr))).await;
    let cid = c.ep.id();
    assert!(
        wait_until(Duration::from_secs(10), || a.ep.proven_of(cid)
            == Some(c.addr))
        .await,
        "a proves c's address"
    );
    let neighbour = SocketAddrV4::new(*c.addr.ip(), 65_000);

    // c's tunnel goes: a's side of the connection leaves Warren, and c
    // names another port of its exit, again and again.
    c.handle.down();
    let down = std::time::Instant::now();
    while down.elapsed() < Duration::from_secs(40) {
        send(&control, &Message::Announce(Some(neighbour))).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    let aimed =
        a.ep.call_ins_started()
            .iter()
            .filter(|(_, t)| *t == neighbour)
            .count();
    assert!(
        aimed <= 3,
        "{aimed} call-ins in 40 s to another port of the peer's exit"
    );
}

/// A peer that holds no control connection is seen at its address, which
/// nobody claims. Another peer names that address: a call-in there would take
/// the first peer's datagrams away from iroh for as long as it runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_in_never_takes_the_datagrams_of_a_peer_seen_at_its_target() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer_with(&net, EXIT_1, FULL_BUDGET, Some(&map), |builder| {
        builder.ingress(IngressPolicy::Open)
    })
    .await;
    a.ep.endpoint().online().await;
    let b = bare(&net, EXIT_2, &map).await;
    let (_b_conn, seen) = talking_over_warren(&b, &a).await;
    let h = stranger(&map, &a).await;

    for _ in 0..10 {
        send(&h.control, &Message::Announce(Some(seen))).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    assert!(
        !a.ep.call_ins_started().iter().any(|(_, t)| *t == seen),
        "a called in to the address another peer is seen at"
    );
    assert_eq!(
        a.ep.diverted_from(seen),
        0,
        "datagrams of the peer seen there went to a call-in instead of iroh"
    );
}

/// A peer announces an address on the IP its traffic is seen from: another
/// peer naming that address gets no call-in toward it.
#[tokio::test(flavor = "multi_thread")]
async fn a_call_in_never_targets_an_address_another_peer_vouches_for() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer_with(&net, EXIT_1, FULL_BUDGET, Some(&map), |builder| {
        builder.ingress(IngressPolicy::Open)
    })
    .await;
    a.ep.endpoint().online().await;
    let b = bare(&net, EXIT_2, &map).await;
    b.ep.online().await;
    let (_b_conn, _seen) = talking_over_warren(&b, &a).await;
    let vouched = SocketAddrV4::new(EXIT_2, 65_000);
    let b_control =
        b.ep.connect(relay_only(&a), PATH_ALPN)
            .await
            .expect("b's control connection");
    send(&b_control, &Message::Announce(Some(vouched))).await;
    let bid = b.ep.id();
    assert!(
        wait_until(Duration::from_secs(5), || a
            .ep
            .announcements_applied()
            .contains(&(bid, Some(vouched))))
        .await
    );
    let h = stranger(&map, &a).await;

    for _ in 0..10 {
        send(&h.control, &Message::Announce(Some(vouched))).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    assert!(
        !a.ep.call_ins_started().iter().any(|(_, t)| *t == vouched),
        "a called in to the address another peer vouches for"
    );
}

/// Strangers the default introduction policy admits, each holding an
/// application connection over the relay and naming an address of its own:
/// their call-ins leave the probe budget a dialed peer's failover needs.
#[tokio::test(flavor = "multi_thread")]
async fn strangers_calling_in_leave_the_probe_budget_to_a_dialed_peers_failover() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer_with_held_relay(&net, EXIT_1, &map).await;
    let c = peer(&net, EXIT_3, FULL_BUDGET, Some(&map)).await;
    c.ep.endpoint().online().await;
    let c_conn = a.ep.connect(c.ep.addr(), ECHO).await.expect("a to c");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&c_conn)).await);
    let (echoed, _talker) = keep_talking(c_conn.clone());
    assert!(settled(&c_conn, &echoed).await);
    let mut strangers = Vec::new();
    for i in 0..12 {
        let s = stranger(&map, &a).await;
        send(&s.control, &Message::Announce(Some(fresh(i)))).await;
        strangers.push(s);
    }
    assert!(
        wait_until(Duration::from_secs(20), || a.ep.call_ins_started().len()
            >= 5)
        .await,
        "the strangers are called in to"
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        a.ep.probe_budget_full(),
        "the strangers' call-ins spent the dialed peers' probe budget"
    );

    let new_exit = Ipv4Addr::new(78, 46, 10, 1);
    c.handle.move_to(new_exit);
    let mut watch = c.ep.watch_warren_addr();
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        watch.wait_for(|w| w.is_some_and(|addr| *addr.ip() == new_exit)),
    )
    .await;
    let moved = c.ep.warren_addr().expect("c has a new address");

    let probed = wait_until(Duration::from_secs(15), || {
        a.ep.probes_started().contains(&(c.ep.id(), moved))
    })
    .await;
    assert!(probed, "the dialed peer's new address was not probed");
}

/// The peer says it has no Warren address and keeps saying it: a minute
/// later this endpoint stops calling in to the address it had, which an exit
/// may give to another subscriber once its cooldown ran; the peer's next
/// address brings the call-ins back.
#[tokio::test(flavor = "multi_thread")]
async fn call_ins_stop_a_minute_after_the_peer_said_it_has_no_address_and_resume_when_it_has_one() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer(&net, EXIT_1, FULL_BUDGET, Some(&map)).await;
    let c = peer(&net, EXIT_2, FULL_BUDGET, Some(&map)).await;
    a.ep.endpoint().online().await;
    let conn = c.ep.connect(a.ep.addr(), ECHO).await.expect("connect");
    assert!(wait_until(Duration::from_secs(10), || is_warren_direct(&conn)).await);
    let (echoed, _talker) = keep_talking(conn.clone());
    assert!(settled(&conn, &echoed).await);
    assert!(knows_address(&a, &c).await, "a holds c's address");
    let cid = c.ep.id();

    // A gap is announced at its end only; the word "no address" travels on
    // a control connection opened while the peer has none, as this one.
    c.handle.set_budget(1048);
    assert!(wait_until(Duration::from_secs(15), || c.ep.warren_addr().is_none()).await);
    let control = control_over_relay(&c, &a).await;
    send(&control, &Message::Announce(None)).await;
    assert!(
        wait_until(Duration::from_secs(15), || a
            .ep
            .announcements_applied()
            .contains(&(cid, None)))
        .await,
        "c says it has no Warren address"
    );
    let said = std::time::Instant::now();
    let to_c = || {
        a.ep.call_ins_started()
            .iter()
            .filter(|(id, _)| *id == cid)
            .count()
    };
    // The last call-in started inside the limit has ended by then.
    tokio::time::sleep(
        CALL_IN_NO_ADDRESS_LIMIT
            .saturating_add(crate::probe::PROBE_BUDGET)
            .saturating_add(Duration::from_secs(2))
            .saturating_sub(said.elapsed()),
    )
    .await;
    let before = to_c();
    assert!(before > 0, "a called in while the word was fresh");
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert_eq!(
        to_c(),
        before,
        "call-ins went on past the limit to an address the peer gave up"
    );

    c.handle.set_budget(FULL_BUDGET);
    assert!(
        wait_until(CALL_IN_BOUND, || to_c() > before).await,
        "the peer's address brings the call-ins back"
    );
}

/// A peer we only accepted is seen at an IP and names a port there that no
/// handshake answers: its traffic proves nothing, so the keeper holds no
/// proven address for it, claims nothing and grants nothing faster.
#[tokio::test(flavor = "multi_thread")]
async fn an_accepted_peers_traffic_alone_never_proves_its_address() {
    let (map, _relay) = relay().await;
    let net = SimNet::new();
    let a = peer_with(&net, EXIT_1, FULL_BUDGET, Some(&map), |builder| {
        builder.ingress(IngressPolicy::Open)
    })
    .await;
    a.ep.endpoint().online().await;
    let b = bare(&net, EXIT_2, &map).await;
    b.ep.online().await;
    let (_b_conn, _seen) = talking_over_warren(&b, &a).await;
    let unanswered = SocketAddrV4::new(EXIT_2, 65_000);
    let b_control =
        b.ep.connect(relay_only(&a), PATH_ALPN)
            .await
            .expect("b's control connection");
    send(&b_control, &Message::Announce(Some(unanswered))).await;
    let bid = b.ep.id();
    assert!(
        wait_until(Duration::from_secs(5), || a
            .ep
            .announcements_applied()
            .contains(&(bid, Some(unanswered))))
        .await
    );

    tokio::time::sleep(Duration::from_secs(8)).await;

    assert_eq!(
        a.ep.proven_of(bid),
        None,
        "an address proven without a handshake with the peer's key"
    );
}
