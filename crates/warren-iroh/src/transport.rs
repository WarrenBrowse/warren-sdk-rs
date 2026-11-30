//! The iroh custom transport over a Warren forwarded UDP socket.

use std::io;
use std::net::SocketAddrV4;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use iroh::endpoint::transports::{
    CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit,
};
use iroh_base::CustomAddr;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::PollSender;

use crate::addr::{parse_warren_addr, warren_addr};
use crate::config::QUIC_MIN_DATAGRAM;
use crate::plane::DatagramPlane;
use crate::routes::Routes;

/// The Warren custom transport. Hand it to
/// [`iroh::endpoint::Builder::add_custom_transport`] (the endpoint builder of
/// this crate does): the endpoint it binds sends and receives through the
/// forwarded socket, and announces the socket's public address while the
/// tunnel carries QUIC.
pub struct WarrenTransport {
    plane: Mutex<Option<Box<dyn DatagramPlane>>>,
    sender: mpsc::Sender<(Bytes, SocketAddrV4)>,
    public_rx: watch::Receiver<Option<SocketAddrV4>>,
    max_datagram_rx: watch::Receiver<Option<usize>>,
    routes: Routes,
}

impl std::fmt::Debug for WarrenTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WarrenTransport")
            .field("addressable", &self.public_rx.borrow().is_some())
            .finish()
    }
}

impl WarrenTransport {
    /// A transport over `plane`. One endpoint binds it; a second bind fails.
    #[must_use]
    pub fn new(plane: impl DatagramPlane) -> Arc<Self> {
        Arc::new(Self {
            sender: plane.sender(),
            public_rx: plane.watch_public_addr(),
            max_datagram_rx: plane.watch_max_datagram(),
            plane: Mutex::new(Some(Box::new(plane))),
            routes: Routes::default(),
        })
    }

    pub(crate) fn routes(&self) -> Routes {
        self.routes.clone()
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
fn announced(public: Option<SocketAddrV4>, max_datagram: Option<usize>) -> Option<SocketAddrV4> {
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
            queue: Mutex::new(PollSender::new(self.sender.clone())),
            max_datagram_rx: self.max_datagram_rx.clone(),
            routes: self.routes.clone(),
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
struct WarrenSender {
    queue: Mutex<PollSender<(Bytes, SocketAddrV4)>>,
    max_datagram_rx: watch::Receiver<Option<usize>>,
    routes: Routes,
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
        cx: &mut Context<'_>,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(name) = parse_warren_addr(dst) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a warren address",
            )));
        };
        let dst = self.routes.resolve(name);
        // A tunnel that is down, or too narrow for QUIC, has no Warren path:
        // the send fails so the connection leans on its other paths.
        let budget = *self.max_datagram_rx.borrow();
        let Some(budget) = budget.filter(|b| *b >= QUIC_MIN_DATAGRAM) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "the tunnel carries no quic path",
            )));
        };
        let segment = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        if segment > budget {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "datagram larger than the tunnel carries",
            )));
        }
        let mut queue = self
            .queue
            .lock()
            .map_err(|_| io::Error::other("warren sender lock poisoned"))?;
        for chunk in transmit.contents.chunks(segment) {
            ready!(queue.poll_reserve(cx))
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "warren socket closed"))?;
            queue
                .send_item((Bytes::copy_from_slice(chunk), dst))
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "warren socket closed"))?;
        }
        Poll::Ready(Ok(()))
    }
}
