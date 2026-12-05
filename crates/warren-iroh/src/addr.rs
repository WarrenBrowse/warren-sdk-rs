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

/// First port of the range Warren exits forward (RFC 6335 dynamic ports).
///
/// The range is the engine's (`warrenguard_config::NATPMP_EXTERNAL_PORT_MIN`
/// to `NATPMP_EXTERNAL_PORT_MAX`), which the exit's NAT-PMP allocator grants
/// from. An exit host answers nothing of its own there: its firewall accepts
/// a port of that range only for a flow the port-forward DNAT rewrote toward
/// a subscriber, and drops anything else that is not a reply to a flow the
/// host opened itself (warren-core `infra/aadeploy/alpine-custom-script.sh`,
/// input chain). A probe or a call-in to such a port therefore reaches a
/// subscriber's mapping or nobody.
pub const FORWARDED_PORT_MIN: u16 = warrenguard_config::NATPMP_EXTERNAL_PORT_MIN;

/// Whether `addr` can be a peer's forwarded address on a Warren exit: a
/// global unicast IPv4 and a port in the forwarded range. A peer's announced
/// address is untrusted input; anything else (a tunnel gateway, a private,
/// loopback, link-local, shared, documentation, benchmarking, multicast or
/// reserved address, or a port outside the range) would let a peer aim this
/// endpoint's traffic at a host that is not a Warren exit mapping.
#[must_use]
pub fn is_forwarded_addr(addr: SocketAddrV4) -> bool {
    let ip = *addr.ip();
    let [a, b, c, _] = ip.octets();
    let not_global = ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || a == 0
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240;
    !not_global
        && (FORWARDED_PORT_MIN..=warrenguard_config::NATPMP_EXTERNAL_PORT_MAX)
            .contains(&addr.port())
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
    fn only_a_global_address_on_a_forwarded_port_is_a_forwarded_address() {
        let ok = |s: &str| is_forwarded_addr(s.parse().unwrap());
        assert!(ok("95.216.30.1:49152"));
        assert!(ok("95.216.30.1:65535"));
        for bad in [
            "95.216.30.1:49151",
            "95.216.30.1:443",
            "10.66.0.1:50000",
            "127.0.0.1:50000",
            "192.168.1.1:50000",
            "172.16.0.1:50000",
            "169.254.1.1:50000",
            "100.64.0.1:50000",
            "192.0.0.9:50000",
            "198.18.0.1:50000",
            "203.0.113.9:50000",
            "224.0.0.1:50000",
            "255.255.255.255:50000",
            "240.0.0.1:50000",
            "0.0.0.0:50000",
            "0.1.2.3:50000",
        ] {
            assert!(!ok(bad), "{bad} must be refused");
        }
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
