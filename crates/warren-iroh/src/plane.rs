//! The datagram socket the transport rides.

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::sync::{mpsc, watch};

/// Releases a socket's mapping and stops it.
pub type Closer = Arc<dyn Fn() + Send + Sync>;

/// A UDP socket reachable on a public address that can move: what the custom
/// transport needs from the SDK.
///
/// [`warren_sdk::SupervisedUdpSocket`] is the production implementation; the
/// seam exists so the transport is tested against a simulated network of
/// exits as well.
pub trait DatagramPlane: Send + 'static {
    /// A sender of `(payload, destination)` datagrams over a bounded queue.
    /// The transport only ever calls `try_send` on it: a full queue drops the
    /// datagram (QUIC reads the loss as congestion), it never waits.
    fn sender(&self) -> mpsc::Sender<(Bytes, SocketAddrV4)>;

    /// The next received datagram and its source, `None` once closed.
    fn poll_recv_from(&mut self, cx: &mut Context<'_>) -> Poll<Option<(Bytes, SocketAddrV4)>>;

    /// The public address remote hosts reach the socket on, while it has one.
    fn watch_public_addr(&self) -> watch::Receiver<Option<SocketAddrV4>>;

    /// The largest payload one datagram carries, `None` while down.
    fn watch_max_datagram(&self) -> watch::Receiver<Option<usize>>;

    /// A handle that releases the socket's mapping and stops it, so the
    /// endpoint can end the socket when it is dropped even though iroh owns
    /// the socket itself. `None` for a socket with nothing to release.
    fn closer(&self) -> Option<Closer> {
        None
    }
}

impl DatagramPlane for warren_sdk::SupervisedUdpSocket {
    fn sender(&self) -> mpsc::Sender<(Bytes, SocketAddrV4)> {
        warren_sdk::SupervisedUdpSocket::sender(self)
    }

    fn poll_recv_from(&mut self, cx: &mut Context<'_>) -> Poll<Option<(Bytes, SocketAddrV4)>> {
        warren_sdk::SupervisedUdpSocket::poll_recv_from(self, cx)
    }

    fn watch_public_addr(&self) -> watch::Receiver<Option<SocketAddrV4>> {
        warren_sdk::SupervisedUdpSocket::watch_public_addr(self)
    }

    fn watch_max_datagram(&self) -> watch::Receiver<Option<usize>> {
        warren_sdk::SupervisedUdpSocket::watch_max_datagram(self)
    }

    fn closer(&self) -> Option<Closer> {
        let closer = warren_sdk::SupervisedUdpSocket::closer(self);
        Some(Arc::new(move || closer.close()))
    }
}
