//! The iroh custom transport over a Warren forwarded UDP socket.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use iroh::endpoint::transports::{
    CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit,
};
use iroh_base::CustomAddr;
use tokio::sync::{mpsc, watch};

use crate::addr::{parse_warren_addr, warren_addr};
use crate::config::QUIC_MIN_DATAGRAM;
use crate::ingress::{Ingress, IngressPolicy};
use crate::plane::{Closer, DatagramPlane};
use crate::routes::Routes;

/// Datagrams from an address under probe, handed to the prober instead of
/// iroh (see [`crate::probe`]).
pub(crate) type Probes = Arc<Mutex<HashMap<SocketAddrV4, mpsc::Sender<(Bytes, SocketAddrV4)>>>>;

/// The Warren custom transport. Hand it to
/// [`iroh::endpoint::Builder::add_custom_transport`] (the endpoint builder of
/// this crate does): the endpoint it binds sends and receives through the
/// forwarded socket, and announces the socket's public address while the
/// tunnel carries QUIC.
///
/// Sending never waits. iroh 1.5 turns a custom sender's `Pending` into a
/// dropped transmit (`socket/transports.rs`), so the socket's bounded queue
/// tail-drops instead: a full queue costs the datagram, which QUIC reads as
/// congestion, exactly as it would a drop further down the path.
pub struct WarrenTransport {
    plane: Mutex<Option<Box<dyn DatagramPlane>>>,
    sender: mpsc::Sender<(Bytes, SocketAddrV4)>,
    public_rx: watch::Receiver<Option<SocketAddrV4>>,
    max_datagram_rx: watch::Receiver<Option<usize>>,
    closer: Option<Closer>,
    routes: Routes,
    ingress: Ingress,
    probes: Probes,
    tail_dropped: Arc<AtomicU64>,
}

impl std::fmt::Debug for WarrenTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarrenTransport")
            .field("addressable", &self.public_rx.borrow().is_some())
            .finish()
    }
}

impl WarrenTransport {
    /// A transport over `plane`, admitting only known peers. One endpoint
    /// binds it; a second bind fails.
    #[must_use]
    pub fn new(plane: impl DatagramPlane) -> Arc<Self> {
        Self::with_ingress(plane, IngressPolicy::KnownPeers)
    }

    /// A transport over `plane` under the given ingress policy.
    #[must_use]
    pub fn with_ingress(plane: impl DatagramPlane, policy: IngressPolicy) -> Arc<Self> {
        Arc::new(Self {
            sender: plane.sender(),
            public_rx: plane.watch_public_addr(),
            max_datagram_rx: plane.watch_max_datagram(),
            closer: plane.closer(),
            plane: Mutex::new(Some(Box::new(plane))),
            routes: Routes::default(),
            ingress: Ingress::new(policy),
            probes: Probes::default(),
            tail_dropped: Arc::new(AtomicU64::new(0)),
        })
    }

    pub(crate) fn routes(&self) -> Routes {
        self.routes.clone()
    }

    pub(crate) fn ingress(&self) -> Ingress {
        self.ingress.clone()
    }

    pub(crate) fn probes(&self) -> Probes {
        Arc::clone(&self.probes)
    }

    pub(crate) fn sender(&self) -> mpsc::Sender<(Bytes, SocketAddrV4)> {
        self.sender.clone()
    }

    /// Releases the socket's mapping and stops it (see
    /// [`DatagramPlane::closer`]).
    pub(crate) fn close_socket(&self) {
        if let Some(close) = &self.closer {
            close();
        }
    }

    /// Datagrams the full socket queue cost so far.
    #[must_use]
    pub fn tail_dropped(&self) -> u64 {
        self.tail_dropped.load(Ordering::Relaxed)
    }

    /// Datagrams the ingress policy dropped so far.
    #[must_use]
    pub fn ingress_dropped(&self) -> u64 {
        self.ingress.dropped()
    }

    /// The address remote endpoints reach this one on over Warren: the
    /// socket's public address while the tunnel carries QUIC, `None` otherwise.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddrV4> {
        announced(*self.public_rx.borrow(), *self.max_datagram_rx.borrow())
    }

    /// A watch receiver for the socket's public address.
    #[must_use]
    pub fn watch_public_addr(&self) -> watch::Receiver<Option<SocketAddrV4>> {
        self.public_rx.clone()
    }

    /// A watch receiver for the tunnel's datagram budget.
    #[must_use]
    pub fn watch_max_datagram(&self) -> watch::Receiver<Option<usize>> {
        self.max_datagram_rx.clone()
    }
}

/// What the transport announces: the public address, only while a datagram
/// fits QUIC. Announcing an address over a tunnel too narrow for QUIC would
/// invite peers onto a path that loses every full-size packet.
pub(crate) fn announced(
    public: Option<SocketAddrV4>,
    max_datagram: Option<usize>,
) -> Option<SocketAddrV4> {
    public.filter(|_| max_datagram.is_some_and(|m| m >= QUIC_MIN_DATAGRAM))
}

impl CustomTransport for WarrenTransport {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let plane = self
            .plane
            .lock()
            .map_err(|_| io::Error::other("warren transport lock poisoned"))?
            .take()
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::AddrInUse, "warren transport already bound")
            })?;
        let local = n0_watcher::Watchable::new(local_addrs(&self.public_rx, &self.max_datagram_rx));
        let updater = {
            let local = local.clone();
            let mut public_rx = self.public_rx.clone();
            let mut max_rx = self.max_datagram_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        changed = public_rx.changed() => if changed.is_err() { return },
                        changed = max_rx.changed() => if changed.is_err() { return },
                    }
                    let _ = local.set(local_addrs(&public_rx, &max_rx));
                }
            })
        };
        Ok(Box::new(WarrenEndpoint {
            plane: Mutex::new(plane),
            local,
            sender: self.sender.clone(),
            public_rx: self.public_rx.clone(),
            max_datagram_rx: self.max_datagram_rx.clone(),
            routes: self.routes.clone(),
            ingress: self.ingress.clone(),
            probes: Arc::clone(&self.probes),
            tail_dropped: Arc::clone(&self.tail_dropped),
            updater,
        }))
    }
}

fn local_addrs(
    public_rx: &watch::Receiver<Option<SocketAddrV4>>,
    max_rx: &watch::Receiver<Option<usize>>,
) -> Vec<CustomAddr> {
    announced(*public_rx.borrow(), *max_rx.borrow())
        .map(warren_addr)
        .into_iter()
        .collect()
}

/// The bound side: owns the socket's receive half.
struct WarrenEndpoint {
    /// Only ever reached through `&mut self` (no lock taken); the mutex makes
    /// the endpoint `Sync`, which iroh requires and a socket need not be.
    plane: Mutex<Box<dyn DatagramPlane>>,
    local: n0_watcher::Watchable<Vec<CustomAddr>>,
    sender: mpsc::Sender<(Bytes, SocketAddrV4)>,
    public_rx: watch::Receiver<Option<SocketAddrV4>>,
    max_datagram_rx: watch::Receiver<Option<usize>>,
    routes: Routes,
    ingress: Ingress,
    probes: Probes,
    tail_dropped: Arc<AtomicU64>,
    updater: tokio::task::JoinHandle<()>,
}

impl std::fmt::Debug for WarrenEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarrenEndpoint").finish_non_exhaustive()
    }
}

impl Drop for WarrenEndpoint {
    fn drop(&mut self) {
        self.updater.abort();
    }
}

impl CustomEndpoint for WarrenEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.local.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(WarrenSender {
            queue: self.sender.clone(),
            max_datagram_rx: self.max_datagram_rx.clone(),
            routes: self.routes.clone(),
            tail_dropped: Arc::clone(&self.tail_dropped),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        let local = (*self.public_rx.borrow()).map(warren_addr);
        let plane = self
            .plane
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut filled = 0;
        while filled < bufs.len() {
            match plane.poll_recv_from(cx) {
                Poll::Ready(Some((data, src))) => {
                    if let Some(prober) = self
                        .probes
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(&src)
                    {
                        let _ = prober.try_send((data, src));
                        continue;
                    }
                    if !self.ingress.admits(*src.ip()) {
                        continue;
                    }
                    let buf = &mut bufs[filled];
                    // A datagram larger than iroh's buffer cannot be QUIC
                    // iroh would accept; drop it as a truncating socket would.
                    if data.len() > buf.len() {
                        continue;
                    }
                    buf[..data.len()].copy_from_slice(&data);
                    let meta = &mut metas[filled];
                    *meta = noq_udp::RecvMeta::default();
                    meta.len = data.len();
                    meta.stride = data.len();
                    let name = self.routes.name_of(src);
                    recv_infos[filled] = RecvInfo::new(warren_addr(name), local.clone());
                    filled += 1;
                }
                Poll::Ready(None) => {
                    if filled == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "warren socket closed",
                        )));
                    }
                    break;
                }
                Poll::Pending => break,
            }
        }
        if filled == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(filled))
        }
    }
}

/// Queues QUIC datagrams onto the forwarded socket.
pub(crate) struct WarrenSender {
    pub(crate) queue: mpsc::Sender<(Bytes, SocketAddrV4)>,
    pub(crate) max_datagram_rx: watch::Receiver<Option<usize>>,
    pub(crate) routes: Routes,
    pub(crate) tail_dropped: Arc<AtomicU64>,
}

impl std::fmt::Debug for WarrenSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarrenSender").finish_non_exhaustive()
    }
}

impl CustomSender for WarrenSender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        parse_warren_addr(addr).is_some()
    }

    fn poll_send(
        &self,
        _cx: &mut Context<'_>,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(self.enqueue(dst, transmit.contents, transmit.segment_size))
    }
}

impl WarrenSender {
    /// Queues one transmit (`segment_size` splits a batch) without waiting.
    fn enqueue(
        &self,
        dst: &CustomAddr,
        contents: &[u8],
        segment_size: Option<usize>,
    ) -> io::Result<()> {
        let Some(name) = parse_warren_addr(dst) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a warren address",
            ));
        };
        let dst = self.routes.resolve(name);
        // A tunnel that is down, or too narrow for QUIC, has no Warren path:
        // the send fails so the connection leans on its other paths.
        let budget = *self.max_datagram_rx.borrow();
        let Some(budget) = budget.filter(|b| *b >= QUIC_MIN_DATAGRAM) else {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "the tunnel carries no quic path",
            ));
        };
        let segment = segment_size.unwrap_or(contents.len()).max(1);
        // Larger than the tunnel carries now: a path MTU probe above the live
        // budget, or a packet sized before the budget shrank. Dropped, which
        // QUIC's black-hole detection answers by sizing down.
        if segment > budget {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram larger than the tunnel carries",
            ));
        }
        for chunk in contents.chunks(segment) {
            match self.queue.try_send((Bytes::copy_from_slice(chunk), dst)) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.tail_dropped.fetch_add(1, Ordering::Relaxed);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "warren socket closed",
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_socket_queue_drops_the_datagram_and_never_waits() {
        let (queue, mut rx) = mpsc::channel(2);
        let (_budget_tx, max_datagram_rx) = watch::channel(Some(1252));
        let sender = WarrenSender {
            queue,
            max_datagram_rx,
            routes: Routes::default(),
            tail_dropped: Arc::new(AtomicU64::new(0)),
        };
        let dst = warren_addr("95.216.30.1:50000".parse().unwrap());
        for _ in 0..5 {
            assert!(
                sender.enqueue(&dst, &[0u8; 1200], None).is_ok(),
                "never waits"
            );
        }

        assert_eq!(sender.tail_dropped.load(Ordering::Relaxed), 3);
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_datagram_above_the_live_budget_is_refused() {
        let (queue, mut rx) = mpsc::channel(4);
        let (budget_tx, max_datagram_rx) = watch::channel(Some(1300));
        let sender = WarrenSender {
            queue,
            max_datagram_rx,
            routes: Routes::default(),
            tail_dropped: Arc::new(AtomicU64::new(0)),
        };
        let dst = warren_addr("95.216.30.1:50000".parse().unwrap());
        assert!(sender.enqueue(&dst, &[0u8; 1290], None).is_ok());
        budget_tx.send_replace(Some(1220));
        assert!(sender.enqueue(&dst, &[0u8; 1290], None).is_err());
        budget_tx.send_replace(Some(1072));
        assert!(
            sender.enqueue(&dst, &[0u8; 1000], None).is_err(),
            "a tunnel too narrow for QUIC carries nothing"
        );
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
    }
}
