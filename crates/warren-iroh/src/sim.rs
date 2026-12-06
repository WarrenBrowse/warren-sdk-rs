//! A simulated internet of Warren exits, for the transport's tests.
//!
//! Each exit has a public IPv4 and behaves as a measured beta exit does: a
//! socket's forwarded port is reachable from anywhere (DNAT) and the replies
//! to what came in on it leave from that port (conntrack), while anything the
//! socket starts toward a new destination leaves from a fresh public port per
//! destination (endpoint-dependent SNAT) that only that destination can answer
//! on. Two sockets on the same exit cannot reach each other unless the exit
//! hairpins, which today's exits do not.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::sync::{mpsc, watch};

use crate::plane::DatagramPlane;

/// The UDP payload a healthy tunnel carries (inner MTU 1280 less 28).
pub(crate) const FULL_BUDGET: usize = 1252;

#[derive(Default)]
struct Exit {
    /// Public port to the socket it forwards to.
    forwards: HashMap<u16, u64>,
    /// Remotes that reached a socket through its forward: the socket answers
    /// them from the forwarded port.
    inbound: HashMap<(u64, SocketAddrV4), ()>,
    /// Endpoint-dependent mappings: (socket, remote) to public port, and back.
    snat: HashMap<(u64, SocketAddrV4), u16>,
    snat_back: HashMap<u16, (u64, SocketAddrV4)>,
}

struct Sock {
    exit: Option<Ipv4Addr>,
    forward: Option<u16>,
    inbound: mpsc::Sender<(Bytes, SocketAddrV4)>,
    public_tx: watch::Sender<Option<SocketAddrV4>>,
    max_tx: watch::Sender<Option<usize>>,
    /// Until when everything this socket sends is lost.
    silent_until: Option<std::time::Instant>,
    /// The one-way delay between this socket and its exit, both ways.
    delay: std::time::Duration,
}

#[derive(Default)]
struct Net {
    exits: HashMap<Ipv4Addr, Exit>,
    socks: HashMap<u64, Sock>,
    next_id: u64,
    next_port: u16,
    hairpin: bool,
}

impl Net {
    fn port(&mut self) -> u16 {
        self.next_port = if self.next_port < 49_152 {
            49_152
        } else {
            self.next_port.wrapping_add(1).max(49_152)
        };
        self.next_port
    }

    fn attach(&mut self, id: u64, exit_ip: Ipv4Addr, forwarded: bool) {
        let port = forwarded.then(|| self.port());
        self.attach_on(id, exit_ip, port);
    }

    /// Attaches the socket to `exit_ip` with the forwarded `port`, if any.
    fn attach_on(&mut self, id: u64, exit_ip: Ipv4Addr, port: Option<u16>) {
        let exit = self.exits.entry(exit_ip).or_default();
        if let Some(port) = port {
            exit.forwards.insert(port, id);
        }
        let sock = self.socks.get_mut(&id).expect("known socket");
        sock.exit = Some(exit_ip);
        sock.forward = port;
        sock.public_tx
            .send_replace(port.map(|p| SocketAddrV4::new(exit_ip, p)));
    }

    fn detach(&mut self, id: u64) {
        let Some(sock) = self.socks.get_mut(&id) else {
            return;
        };
        let (Some(exit_ip), forward) = (sock.exit.take(), sock.forward.take()) else {
            return;
        };
        sock.public_tx.send_replace(None);
        if let Some(exit) = self.exits.get_mut(&exit_ip) {
            if let Some(port) = forward {
                exit.forwards.remove(&port);
            }
            exit.inbound.retain(|(s, _), ()| *s != id);
            exit.snat.retain(|(s, _), _| *s != id);
            exit.snat_back.retain(|_, (s, _)| *s != id);
        }
    }

    fn route(&mut self, from: u64, payload: Bytes, dst: SocketAddrV4) {
        let Some(sock) = self.socks.get(&from) else {
            return;
        };
        let (Some(exit_ip), forward) = (sock.exit, sock.forward) else {
            return;
        };
        let sender_delay = sock.delay;
        if sock
            .silent_until
            .is_some_and(|until| std::time::Instant::now() < until)
        {
            return;
        }
        let replies_on_forward = self
            .exits
            .get(&exit_ip)
            .is_some_and(|e| e.inbound.contains_key(&(from, dst)));
        let src_port = match forward {
            Some(port) if replies_on_forward => port,
            _ => {
                let existing = self
                    .exits
                    .get(&exit_ip)
                    .and_then(|e| e.snat.get(&(from, dst)).copied());
                match existing {
                    Some(port) => port,
                    None => {
                        let port = self.port();
                        let exit = self.exits.entry(exit_ip).or_default();
                        exit.snat.insert((from, dst), port);
                        exit.snat_back.insert(port, (from, dst));
                        port
                    }
                }
            }
        };
        let src = SocketAddrV4::new(exit_ip, src_port);
        if *dst.ip() == exit_ip && !self.hairpin {
            return;
        }
        let Some(target_exit) = self.exits.get_mut(dst.ip()) else {
            return;
        };
        let to = if let Some(&target) = target_exit.forwards.get(&dst.port()) {
            target_exit.inbound.insert((target, src), ());
            target
        } else if let Some(&(owner, remote)) = target_exit.snat_back.get(&dst.port())
            && remote == src
        {
            owner
        } else {
            return;
        };
        if let Some(target) = self.socks.get(&to) {
            let delay = sender_delay + target.delay;
            if delay.is_zero() {
                let _ = target.inbound.try_send((payload, src));
            } else {
                let inbound = target.inbound.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = inbound.try_send((payload, src));
                });
            }
        }
    }
}

/// The simulated internet.
#[derive(Clone, Default)]
pub(crate) struct SimNet {
    net: Arc<Mutex<Net>>,
}

/// A socket's controls: move it to another exit, take it down.
#[derive(Clone)]
pub(crate) struct SimHandle {
    id: u64,
    net: Arc<Mutex<Net>>,
}

/// The [`DatagramPlane`] side of a simulated socket.
pub(crate) struct SimSocket {
    sender: mpsc::Sender<(Bytes, SocketAddrV4)>,
    inbound: mpsc::Receiver<(Bytes, SocketAddrV4)>,
    public_rx: watch::Receiver<Option<SocketAddrV4>>,
    max_rx: watch::Receiver<Option<usize>>,
}

impl SimNet {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Lets two sockets of one exit reach each other's forwarded ports.
    pub(crate) fn enable_hairpin(&self) {
        self.net.lock().unwrap().hairpin = true;
    }

    /// A socket on `exit`, with a forwarded port when `forwarded`, over a
    /// tunnel carrying `budget` bytes per datagram.
    pub(crate) fn socket(
        &self,
        exit: Ipv4Addr,
        forwarded: bool,
        budget: usize,
    ) -> (SimSocket, SimHandle) {
        self.socket_shaped(exit, forwarded, budget, 1024, None)
    }

    /// A socket whose datagrams leave as `shape` says, from a send queue of
    /// `queue` datagrams: what does not fit is refused to the sender, as the
    /// forwarded socket's queue in front of the tunnel does.
    pub(crate) fn socket_shaped(
        &self,
        exit: Ipv4Addr,
        forwarded: bool,
        budget: usize,
        queue: usize,
        shape: Option<Shape>,
    ) -> (SimSocket, SimHandle) {
        let (sender, outbound) = mpsc::channel::<(Bytes, SocketAddrV4)>(queue);
        let (inbound_tx, inbound) = mpsc::channel(1024);
        let (public_tx, public_rx) = watch::channel(None);
        let (max_tx, max_rx) = watch::channel(Some(budget));
        let id = {
            let mut net = self.net.lock().unwrap();
            net.next_id += 1;
            let id = net.next_id;
            net.socks.insert(
                id,
                Sock {
                    exit: None,
                    forward: None,
                    inbound: inbound_tx,
                    public_tx,
                    max_tx,
                    silent_until: None,
                    delay: std::time::Duration::ZERO,
                },
            );
            net.attach(id, exit, forwarded);
            id
        };
        let net = Arc::clone(&self.net);
        match shape {
            None => tokio::spawn(forward(net, id, outbound)),
            Some(shape) => tokio::spawn(forward_shaped(net, id, outbound, shape)),
        };
        (
            SimSocket {
                sender,
                inbound,
                public_rx,
                max_rx,
            },
            SimHandle {
                id,
                net: Arc::clone(&self.net),
            },
        )
    }
}

/// The link a shaped socket sends into.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux")),
    allow(dead_code, reason = "only the queue bench shapes a link")
)]
#[derive(Clone)]
pub(crate) struct Shape {
    /// Bits per second the link carries, IPv4 and UDP headers included.
    pub(crate) rate: u64,
    /// Datagrams the link may hold waiting; what arrives beyond is dropped.
    pub(crate) depth: usize,
    /// A datagram that waited longer is dropped when it reaches the head
    /// instead of being sent.
    pub(crate) sojourn: Option<std::time::Duration>,
    /// Datagrams the link dropped, full or stale.
    pub(crate) dropped: Arc<std::sync::atomic::AtomicU64>,
}

async fn forward(
    net: Arc<Mutex<Net>>,
    id: u64,
    mut outbound: mpsc::Receiver<(Bytes, SocketAddrV4)>,
) {
    while let Some((payload, dst)) = outbound.recv().await {
        net.lock().unwrap().route(id, payload, dst);
    }
}

/// Moves datagrams from the socket's queue into the link at once, so their
/// wait is measured from arrival, and out of the link at its rate.
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux")),
    allow(dead_code, reason = "only the queue bench shapes a link")
)]
async fn forward_shaped(
    net: Arc<Mutex<Net>>,
    id: u64,
    mut outbound: mpsc::Receiver<(Bytes, SocketAddrV4)>,
    shape: Shape,
) {
    use std::sync::atomic::Ordering;
    use tokio::time::Instant;
    let mut link: std::collections::VecDeque<(Instant, Bytes, SocketAddrV4)> =
        std::collections::VecDeque::new();
    let mut next = Instant::now();
    loop {
        tokio::select! {
            biased;
            arrived = outbound.recv() => match arrived {
                Some((payload, dst)) => {
                    let now = Instant::now();
                    // An idle link saves no sending time for later.
                    if link.is_empty() {
                        next = next.max(now);
                    }
                    if link.len() < shape.depth {
                        link.push_back((now, payload, dst));
                    } else {
                        shape.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
                None => return,
            },
            () = tokio::time::sleep_until(next), if !link.is_empty() => {}
        }
        // The timer ticks in milliseconds and wakes late: release what is
        // owed up to a millisecond ahead, and count each datagram's time from
        // the last one's, not from the late wake, or the link runs slow.
        loop {
            let now = Instant::now();
            if next > now + std::time::Duration::from_millis(1) {
                break;
            }
            let Some((since, payload, dst)) = link.pop_front() else {
                break;
            };
            if shape.sojourn.is_some_and(|s| now - since > s) {
                shape.dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let bits = (payload.len() as u64 + 28) * 8;
            next += std::time::Duration::from_nanos(bits * 1_000_000_000 / shape.rate);
            net.lock().unwrap().route(id, payload, dst);
        }
    }
}

impl SimHandle {
    /// An exit failover: the socket comes back on `exit`, with a new public
    /// address, and every mapping it held on the old exit is gone.
    pub(crate) fn move_to(&self, exit: Ipv4Addr) {
        let mut net = self.net.lock().unwrap();
        net.detach(self.id);
        net.attach(self.id, exit, true);
    }

    /// Everything the socket sends for `length` is lost, as on a first path
    /// that answers late.
    pub(crate) fn silence(&self, length: std::time::Duration) {
        let mut net = self.net.lock().unwrap();
        if let Some(sock) = net.socks.get_mut(&self.id) {
            sock.silent_until = Some(std::time::Instant::now() + length);
        }
    }

    /// The one-way delay between the socket and its exit, applied both ways.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(crate) fn set_delay(&self, delay: std::time::Duration) {
        let mut net = self.net.lock().unwrap();
        if let Some(sock) = net.socks.get_mut(&self.id) {
            sock.delay = delay;
        }
    }

    /// The tunnel goes down: no address, no budget, nothing in or out.
    pub(crate) fn down(&self) {
        let mut net = self.net.lock().unwrap();
        net.detach(self.id);
        if let Some(sock) = net.socks.get(&self.id) {
            sock.max_tx.send_replace(None);
        }
    }

    /// A short tunnel gap on the same exit that gets the same mapping back:
    /// the address reads `None`, then the same address again.
    pub(crate) async fn gap(&self, length: std::time::Duration) {
        let addr = {
            let net = self.net.lock().unwrap();
            let sock = net.socks.get(&self.id).expect("known socket");
            let addr = *sock.public_tx.borrow();
            sock.public_tx.send_replace(None);
            addr
        };
        tokio::time::sleep(length).await;
        let net = self.net.lock().unwrap();
        if let Some(sock) = net.socks.get(&self.id) {
            sock.public_tx.send_replace(addr);
        }
    }

    /// The tunnel's budget moves to `budget` on the same exit.
    pub(crate) fn set_budget(&self, budget: usize) {
        let net = self.net.lock().unwrap();
        if let Some(sock) = net.socks.get(&self.id) {
            sock.max_tx.send_replace(Some(budget));
        }
    }

    /// The socket's forwarded public port now, if it has one.
    pub(crate) fn forwarded_port(&self) -> Option<u16> {
        let net = self.net.lock().unwrap();
        net.socks.get(&self.id).and_then(|sock| sock.forward)
    }

    /// The tunnel comes back on `exit` carrying `budget` bytes per datagram,
    /// its forward on `port` again: a new session given the same port back.
    pub(crate) fn up_on_port(&self, exit: Ipv4Addr, port: u16, budget: usize) {
        let mut net = self.net.lock().unwrap();
        net.attach_on(self.id, exit, Some(port));
        if let Some(sock) = net.socks.get(&self.id) {
            sock.max_tx.send_replace(Some(budget));
        }
    }

    /// The tunnel comes back on `exit` carrying `budget` bytes per datagram.
    pub(crate) fn up(&self, exit: Ipv4Addr, budget: usize) {
        let mut net = self.net.lock().unwrap();
        net.attach(self.id, exit, true);
        if let Some(sock) = net.socks.get(&self.id) {
            sock.max_tx.send_replace(Some(budget));
        }
    }
}

impl DatagramPlane for SimSocket {
    fn sender(&self) -> mpsc::Sender<(Bytes, SocketAddrV4)> {
        self.sender.clone()
    }

    fn poll_recv_from(&mut self, cx: &mut Context<'_>) -> Poll<Option<(Bytes, SocketAddrV4)>> {
        self.inbound.poll_recv(cx)
    }

    fn watch_public_addr(&self) -> watch::Receiver<Option<SocketAddrV4>> {
        self.public_rx.clone()
    }

    fn watch_max_datagram(&self) -> watch::Receiver<Option<usize>> {
        self.max_rx.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXIT_A: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
    const EXIT_B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    async fn recv(socket: &mut SimSocket) -> Option<(Bytes, SocketAddrV4)> {
        tokio::time::timeout(
            std::time::Duration::from_millis(200),
            std::future::poll_fn(|cx| socket.poll_recv_from(cx)),
        )
        .await
        .ok()
        .flatten()
    }

    #[tokio::test]
    async fn a_forwarded_port_is_reachable_and_answers_from_itself() {
        let net = SimNet::new();
        let (mut a, _) = net.socket(EXIT_A, false, FULL_BUDGET);
        let (mut b, _) = net.socket(EXIT_B, true, FULL_BUDGET);
        let b_public = (*b.watch_public_addr().borrow()).unwrap();

        a.sender()
            .send((Bytes::from_static(b"hi"), b_public))
            .await
            .unwrap();
        let (_, a_seen) = recv(&mut b).await.expect("delivered through the forward");
        b.sender()
            .send((Bytes::from_static(b"back"), a_seen))
            .await
            .unwrap();
        let (data, from) = recv(&mut a).await.expect("the reply returns");

        assert_eq!(&data[..], b"back");
        assert_eq!(from, b_public, "the reply leaves from the forwarded port");
    }

    #[tokio::test]
    async fn an_unsolicited_datagram_to_a_mapping_port_is_dropped() {
        let net = SimNet::new();
        let (a, _) = net.socket(EXIT_A, true, FULL_BUDGET);
        let (mut b, _) = net.socket(EXIT_B, true, FULL_BUDGET);
        let (c, _) = net.socket(Ipv4Addr::new(203, 0, 113, 1), true, FULL_BUDGET);
        let b_public = (*b.watch_public_addr().borrow()).unwrap();
        a.sender()
            .send((Bytes::from_static(b"x"), b_public))
            .await
            .unwrap();
        let (_, a_mapping) = recv(&mut b).await.unwrap();

        c.sender()
            .send((Bytes::from_static(b"spoof"), a_mapping))
            .await
            .unwrap();

        let mut a = a;
        assert!(recv(&mut a).await.is_none());
    }

    #[tokio::test]
    async fn two_sockets_of_one_exit_need_a_hairpin() {
        let net = SimNet::new();
        let (a, _) = net.socket(EXIT_A, true, FULL_BUDGET);
        let (mut b, _) = net.socket(EXIT_A, true, FULL_BUDGET);
        let b_public = (*b.watch_public_addr().borrow()).unwrap();

        a.sender()
            .send((Bytes::from_static(b"1"), b_public))
            .await
            .unwrap();
        assert!(recv(&mut b).await.is_none(), "no hairpin today");
        net.enable_hairpin();
        a.sender()
            .send((Bytes::from_static(b"2"), b_public))
            .await
            .unwrap();
        assert!(recv(&mut b).await.is_some());
    }

    #[tokio::test]
    async fn a_failover_moves_the_public_address() {
        let net = SimNet::new();
        let (b, handle) = net.socket(EXIT_A, true, FULL_BUDGET);
        let before = (*b.watch_public_addr().borrow()).unwrap();

        handle.move_to(EXIT_B);

        let after = (*b.watch_public_addr().borrow()).unwrap();
        assert_eq!(*after.ip(), EXIT_B);
        assert_ne!(after, before);
        handle.down();
        assert_eq!(*b.watch_public_addr().borrow(), None);
        assert_eq!(*b.watch_max_datagram().borrow(), None);
        handle.up(EXIT_A, 1072);
        assert_eq!(*b.watch_max_datagram().borrow(), Some(1072));
    }
}
