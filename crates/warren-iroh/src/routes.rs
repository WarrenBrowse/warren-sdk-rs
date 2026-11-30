//! Where a Warren address iroh knows actually points now.
//!
//! iroh 1.5 cannot open a path to a custom address on a connection that
//! already has a selected path (its new-connection datagrams go to the
//! selected path only, and its NAT traversal is IP-only). So when a peer's
//! exit fails over and its public address moves, the connection cannot learn
//! the new address the way it would an IP candidate. Instead the transport
//! keeps the address iroh knows as a stable name for the peer and routes it to
//! wherever the peer last announced it is: sends to the old name leave for the
//! new address, and what the new address sends back is reported under the old
//! name, so iroh's path to the peer simply resumes.

use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::sync::{Arc, RwLock};

#[derive(Default)]
struct Table {
    /// Name iroh knows to the address it currently reaches.
    forward: HashMap<SocketAddrV4, SocketAddrV4>,
    /// Current address back to the name iroh knows.
    back: HashMap<SocketAddrV4, SocketAddrV4>,
}

/// The routing table, shared by the transport's two halves and the keeper.
#[derive(Clone, Default)]
pub(crate) struct Routes(Arc<RwLock<Table>>);

impl Routes {
    /// Where a datagram iroh addresses to `name` goes.
    pub(crate) fn resolve(&self, name: SocketAddrV4) -> SocketAddrV4 {
        let table = self
            .0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        table.forward.get(&name).copied().unwrap_or(name)
    }

    /// The name iroh knows a datagram from `addr` under.
    pub(crate) fn name_of(&self, addr: SocketAddrV4) -> SocketAddrV4 {
        let table = self
            .0
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        table.back.get(&addr).copied().unwrap_or(addr)
    }

    /// Routes `name` to `current` from now on (or back to itself when they are
    /// equal), replacing whatever it pointed at.
    pub(crate) fn point(&self, name: SocketAddrV4, current: SocketAddrV4) {
        let mut table = self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(previous) = table.forward.remove(&name) {
            table.back.remove(&previous);
        }
        if name != current {
            table.forward.insert(name, current);
            table.back.insert(current, name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    #[test]
    fn an_unknown_address_routes_to_itself() {
        let routes = Routes::default();

        assert_eq!(routes.resolve(a("192.0.2.1:1")), a("192.0.2.1:1"));
        assert_eq!(routes.name_of(a("192.0.2.1:1")), a("192.0.2.1:1"));
    }

    #[test]
    fn a_moved_peer_is_reached_at_its_new_address_under_its_old_name() {
        let routes = Routes::default();

        routes.point(a("192.0.2.1:50000"), a("203.0.113.9:51000"));

        assert_eq!(routes.resolve(a("192.0.2.1:50000")), a("203.0.113.9:51000"));
        assert_eq!(routes.name_of(a("203.0.113.9:51000")), a("192.0.2.1:50000"));
    }

    #[test]
    fn a_second_move_replaces_the_first() {
        let routes = Routes::default();
        routes.point(a("192.0.2.1:50000"), a("203.0.113.9:51000"));

        routes.point(a("192.0.2.1:50000"), a("198.51.100.4:52000"));

        assert_eq!(
            routes.resolve(a("192.0.2.1:50000")),
            a("198.51.100.4:52000")
        );
        assert_eq!(
            routes.name_of(a("203.0.113.9:51000")),
            a("203.0.113.9:51000"),
            "the abandoned address no longer answers under the name"
        );
        routes.point(a("192.0.2.1:50000"), a("192.0.2.1:50000"));
        assert_eq!(routes.resolve(a("192.0.2.1:50000")), a("192.0.2.1:50000"));
    }
}
