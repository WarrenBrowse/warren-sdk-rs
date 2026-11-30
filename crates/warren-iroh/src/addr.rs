//! The Warren custom address: a public IPv4 and port on a Warren exit.

use std::net::{Ipv4Addr, SocketAddrV4};

use iroh::TransportAddr;
use iroh_base::CustomAddr;

/// The iroh custom transport id this crate answers to: ASCII `WRN`.
///
/// Outside the reserved `0x00..=0x1F` range and distinct from every id in
/// iroh's `TRANSPORTS.md` registry (Test `0x20`, Tor `0x544F52`, BLE
/// `0x424C45`). Not registered upstream: two endpoints interoperate as long
/// as both run this crate.
pub const WARREN_TRANSPORT_ID: u64 = 0x57_52_4E;

/// Bytes of a Warren address payload: the IPv4 address then the port, both in
/// network byte order.
const ADDR_LEN: usize = 6;

/// The iroh custom address of a public endpoint on a Warren exit.
#[must_use]
pub fn warren_addr(addr: SocketAddrV4) -> CustomAddr {
    let mut data = [0u8; ADDR_LEN];
    data[..4].copy_from_slice(&addr.ip().octets());
    data[4..].copy_from_slice(&addr.port().to_be_bytes());
    CustomAddr::from_parts(WARREN_TRANSPORT_ID, &data)
}

/// The same address as a [`TransportAddr`], ready for an [`iroh::EndpointAddr`].
#[must_use]
pub fn warren_transport_addr(addr: SocketAddrV4) -> TransportAddr {
    TransportAddr::Custom(warren_addr(addr))
}

/// The public endpoint a Warren custom address names, or `None` for an address
/// of another transport or a payload of the wrong size (a peer's address is
/// untrusted input).
#[must_use]
pub fn parse_warren_addr(addr: &CustomAddr) -> Option<SocketAddrV4> {
    if addr.id() != WARREN_TRANSPORT_ID {
        return None;
    }
    let data: &[u8; ADDR_LEN] = addr.data().try_into().ok()?;
    let ip = Ipv4Addr::new(data[0], data[1], data[2], data[3]);
    Some(SocketAddrV4::new(
        ip,
        u16::from_be_bytes([data[4], data[5]]),
    ))
}

/// The Warren endpoints among `addrs`.
pub fn warren_addrs<'a>(
    addrs: impl IntoIterator<Item = &'a TransportAddr>,
) -> impl Iterator<Item = SocketAddrV4> {
    addrs.into_iter().filter_map(|addr| match addr {
        TransportAddr::Custom(custom) => parse_warren_addr(custom),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wire_form_is_the_id_then_ip_and_port_in_network_order() {
        let addr = warren_addr("198.51.100.7:50123".parse().unwrap());

        assert_eq!(addr.id(), 0x57_52_4E);
        assert_eq!(addr.data(), &[198, 51, 100, 7, 0xC3, 0xCB]);
        assert_eq!(
            addr.to_vec(),
            vec![0x4E, 0x52, 0x57, 0, 0, 0, 0, 0, 198, 51, 100, 7, 0xC3, 0xCB],
            "iroh's binary encoding: the id little-endian, then the payload"
        );
    }

    #[test]
    fn an_address_round_trips() {
        let endpoint: SocketAddrV4 = "203.0.113.200:61000".parse().unwrap();

        assert_eq!(parse_warren_addr(&warren_addr(endpoint)), Some(endpoint));
    }

    #[test]
    fn another_transport_or_a_malformed_payload_is_refused() {
        let other = CustomAddr::from_parts(0x544F52, &[198, 51, 100, 7, 0xC3, 0xCB]);
        let short = CustomAddr::from_parts(WARREN_TRANSPORT_ID, &[198, 51, 100, 7, 0xC3]);
        let long = CustomAddr::from_parts(WARREN_TRANSPORT_ID, &[0; 7]);

        assert_eq!(parse_warren_addr(&other), None);
        assert_eq!(parse_warren_addr(&short), None);
        assert_eq!(parse_warren_addr(&long), None);
    }

    #[test]
    fn only_warren_endpoints_are_picked_out_of_a_mixed_list() {
        let endpoint: SocketAddrV4 = "192.0.2.1:50000".parse().unwrap();
        let addrs = [
            TransportAddr::Ip("192.0.2.9:1234".parse().unwrap()),
            warren_transport_addr(endpoint),
            TransportAddr::Custom(CustomAddr::from_parts(0x20, &[1; 32])),
        ];

        assert_eq!(warren_addrs(&addrs).collect::<Vec<_>>(), vec![endpoint]);
    }
}
