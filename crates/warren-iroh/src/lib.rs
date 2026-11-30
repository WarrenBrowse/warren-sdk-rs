//! iroh over Warren.
//!
//! Two peers that each embed the Warren SDK (userspace datapath, no TUN, no
//! root) and iroh exchange data over a direct QUIC path that travels through
//! their Warren exits, so neither learns the other's real IP. This crate is the
//! glue, and it is optional: `warren-sdk` itself never depends on iroh.
//!
//! - [`WarrenTransport`] is an iroh custom transport over a
//!   [`warren_sdk::SupervisedUdpSocket`]: a tunnel-side UDP port mapped at the
//!   exit by NAT-PMP, whose public address ([`warren_addr`], transport id
//!   [`WARREN_TRANSPORT_ID`]) follows reconnects and exit failover.
//! - [`WarrenEndpoint`] binds an iroh endpoint that cannot leak: no IP
//!   transport, no port mapping, no address lookup service but an in-memory
//!   one, a DNS resolver that refuses every query, relays only through the
//!   SDK's loopback HTTP proxy, and QUIC sized from the tunnel's live budget.
//! - The keeper ([`PATH_ALPN`], [`WarrenEndpoint::path_protocol`]) regains the
//!   Warren path after an exit failover moves either peer's address, which
//!   iroh 1.5 cannot do for a custom transport on its own.
//!
//! iroh 1.5 lists neither custom addresses in [`iroh::Endpoint::addr`] nor in
//! its published records, so peers exchange [`WarrenEndpoint::addr`] out of
//! band (or over a relay-only first connection).

mod addr;
mod config;
mod endpoint;
mod keeper;
mod plane;
mod resolver;
mod routes;
mod selector;
mod transport;

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod leak_tests;
#[cfg(test)]
mod sim;
#[cfg(test)]
mod tests;

pub use addr::{
    WARREN_TRANSPORT_ID, parse_warren_addr, warren_addr, warren_addrs, warren_transport_addr,
};
pub use config::{
    MtuPlan, PATH_IDLE_TIMEOUT, PATH_KEEP_ALIVE, QUIC_MIN_DATAGRAM, quic_transport_config,
};
pub use endpoint::{WarrenEndpoint, WarrenEndpointBuilder, WarrenIrohError, WarrenPathStatus};
pub use keeper::{PATH_ALPN, PathProtocol, is_warren_addr, is_warren_direct};
pub use plane::DatagramPlane;
pub use resolver::RefusingResolver;
pub use selector::WarrenPathSelector;
pub use transport::WarrenTransport;
