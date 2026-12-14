//! Resolved relay types: a verified, parsed exit ready for selection.

use std::net::SocketAddr;

use crate::exit_id::ExitId;

/// Declared geolocation of a relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    country_code: String,
    city: String,
}

impl Location {
    /// Builds a location from a country code and a city name.
    #[must_use]
    pub fn new(country_code: impl Into<String>, city: impl Into<String>) -> Self {
        Self {
            country_code: country_code.into(),
            city: city.into(),
        }
    }

    /// ISO 3166-1 alpha-2 country code.
    #[must_use]
    pub fn country_code(&self) -> &str {
        &self.country_code
    }

    /// City name (free form).
    #[must_use]
    pub fn city(&self) -> &str {
        &self.city
    }
}

/// A resolved Warren exit: identity, dialable addresses, and selection metadata.
///
/// `weight == 0` disables the relay for weighted selection even when active.
#[derive(Debug, Clone)]
pub struct Relay {
    endpoint_id: [u8; 32],
    exit_id: ExitId,
    addrs: Vec<SocketAddr>,
    location: Location,
    weight: u64,
    active: bool,
    ipv6_egress: bool,
    cover_domain: Option<String>,
    port_forward: Option<bool>,
    tcp_fallback: Option<bool>,
    stale: bool,
}

impl Relay {
    /// Builds a relay. `ipv6_egress` defaults to `false` via [`Self::new`];
    /// use [`Self::with_ipv6_egress`] to set it.
    #[must_use]
    pub fn new(
        endpoint_id: [u8; 32],
        exit_id: ExitId,
        addrs: Vec<SocketAddr>,
        location: Location,
        weight: u64,
        active: bool,
    ) -> Self {
        Self {
            endpoint_id,
            exit_id,
            addrs,
            location,
            weight,
            active,
            ipv6_egress: false,
            cover_domain: None,
            port_forward: None,
            tcp_fallback: None,
            stale: false,
        }
    }

    /// Sets the attested IPv6 egress capability.
    #[must_use]
    pub fn with_ipv6_egress(mut self, ipv6_egress: bool) -> Self {
        self.ipv6_egress = ipv6_egress;
        self
    }

    /// Sets the v6 X.509 cover-domain SNI advertised for this exit (wg-0005).
    #[must_use]
    pub fn with_cover_domain(mut self, cover_domain: Option<String>) -> Self {
        self.cover_domain = cover_domain;
        self
    }

    /// Sets the exit's NAT-PMP port-forwarding capability (doc 79): `Some(true)`
    /// if it runs an enabled gateway, `Some(false)` if explicitly disabled,
    /// `None` if the roster carried no flag (unknown). The SDK only offers or
    /// prefers port forwarding when this is `Some(true)`.
    #[must_use]
    pub fn with_port_forward(mut self, port_forward: Option<bool>) -> Self {
        self.port_forward = port_forward;
        self
    }

    /// Sets the exit's TLS-over-TCP fallback carrier capability (roster v10):
    /// `Some(true)` if it terminates the anti-censorship carrier on `:443/tcp`,
    /// `Some(false)` if explicitly disabled, `None` if the roster carried no
    /// flag. The SDK only arms the UDP->TCP carrier race when this is
    /// `Some(true)` and the exit advertises a cover domain.
    #[must_use]
    pub fn with_tcp_fallback(mut self, tcp_fallback: Option<bool>) -> Self {
        self.tcp_fallback = tcp_fallback;
        self
    }

    /// Sets the signed list's verdict that the exit missed its heartbeats
    /// (v11 `stale`). An absent mark is `false`.
    #[must_use]
    pub fn with_stale(mut self, stale: bool) -> Self {
        self.stale = stale;
        self
    }

    /// `true` when the signed list says the exit stopped reporting to the API
    /// past its heartbeat window. The API's rule is that such an exit is a
    /// diagnostic and never a candidate: it is still listed so a client can
    /// tell "stopped answering" from "decommissioned", not to be dialled.
    #[must_use]
    pub fn is_stale(&self) -> bool {
        self.stale
    }

    /// What the signed list says of this exit for selection, for the
    /// contract's [`ListJudge`](warren_discovery_core::ListJudge).
    #[must_use]
    pub fn marks(&self) -> warren_discovery_core::NodeMarks {
        warren_discovery_core::NodeMarks {
            active: self.active,
            weight: self.weight,
            stale: self.stale,
        }
    }

    /// Ed25519 identity of the exit (32-byte pubkey).
    #[must_use]
    pub fn endpoint_id(&self) -> [u8; 32] {
        self.endpoint_id
    }

    /// Stable operator-assigned identifier (survives key rotation).
    #[must_use]
    pub fn exit_id(&self) -> ExitId {
        self.exit_id
    }

    /// Dialable exit UDP socket addresses.
    #[must_use]
    pub fn addrs(&self) -> &[SocketAddr] {
        &self.addrs
    }

    /// Declared relay geolocation.
    #[must_use]
    pub fn location(&self) -> &Location {
        &self.location
    }

    /// Relative weight for random selection.
    #[must_use]
    pub fn weight(&self) -> u64 {
        self.weight
    }

    /// `true` if the relay is marked active.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// `true` if at least one address is IPv4.
    #[must_use]
    pub fn has_ipv4(&self) -> bool {
        self.addrs.iter().any(SocketAddr::is_ipv4)
    }

    /// `true` if at least one address is IPv6.
    #[must_use]
    pub fn has_ipv6(&self) -> bool {
        self.addrs.iter().any(SocketAddr::is_ipv6)
    }

    /// `true` if the exit advertises working IPv6 egress (it can route in-tunnel
    /// client traffic to the IPv6 internet). Orthogonal to [`Self::has_ipv6`].
    #[must_use]
    pub fn ipv6_egress(&self) -> bool {
        self.ipv6_egress
    }

    /// The v6 X.509 cover-domain SNI for this exit, if the roster advertises
    /// one (wg-0005). `None` means dial in RPK mode.
    #[must_use]
    pub fn cover_domain(&self) -> Option<&str> {
        self.cover_domain.as_deref()
    }

    /// The exit's NAT-PMP port-forwarding capability (doc 79): `Some(true)` if
    /// it runs an enabled gateway, `Some(false)` if explicitly disabled, `None`
    /// if the roster carried no flag (unknown).
    #[must_use]
    pub fn port_forward(&self) -> Option<bool> {
        self.port_forward
    }

    /// `true` only when the exit explicitly advertises an enabled NAT-PMP
    /// gateway. The SDK gates the port-forwarding feature on this: an unknown
    /// (`None`, legacy roster) or explicitly-disabled (`Some(false)`) exit is
    /// treated as not supporting it.
    #[must_use]
    pub fn supports_port_forward(&self) -> bool {
        self.port_forward == Some(true)
    }

    /// The exit's TLS-over-TCP fallback carrier capability (roster v10):
    /// `Some(true)` if it terminates the carrier, `Some(false)` if explicitly
    /// disabled, `None` if the roster carried no flag (unknown).
    #[must_use]
    pub fn tcp_fallback(&self) -> Option<bool> {
        self.tcp_fallback
    }

    /// `true` only when the exit explicitly advertises the TLS-over-TCP carrier.
    /// The SDK gates the anti-censorship UDP->TCP fallback race on this: an
    /// unknown (`None`) or explicitly-disabled (`Some(false)`) exit is dialed
    /// over UDP only.
    #[must_use]
    pub fn supports_tcp_fallback(&self) -> bool {
        self.tcp_fallback == Some(true)
    }
}

/// A list of resolved relays.
#[derive(Debug, Clone, Default)]
pub struct RelayList {
    relays: Vec<Relay>,
    evicted: Vec<warrenguard_wire::WarrenPubkey>,
    seal_rotations: Vec<Vec<u8>>,
}

impl RelayList {
    /// This list judged by the contract's rule over `directory_keys` (the
    /// Ed25519 keys the signed directory names; `None` judges the list over
    /// itself), read `list_age_secs` ago (`u64::MAX` when unknown).
    #[must_use]
    pub(crate) fn judge(
        &self,
        directory_keys: Option<Vec<[u8; 32]>>,
        list_age_secs: u64,
    ) -> warren_discovery_core::ListJudge {
        let directory =
            directory_keys.unwrap_or_else(|| self.relays.iter().map(Relay::endpoint_id).collect());
        warren_discovery_core::ListJudge::new(
            directory,
            self.relays.iter().map(|r| (r.endpoint_id(), r.marks())),
            list_age_secs,
            false,
        )
        .with_evicted(&self.evicted)
    }

    /// This list carrying the exits its signed source names as evicted: the
    /// judge withdraws them in every shape of the list, and they leave the
    /// fleet over which the fresh share is counted.
    #[must_use]
    pub fn with_evicted(mut self, evicted: Vec<warrenguard_wire::WarrenPubkey>) -> Self {
        self.evicted = evicted;
        self
    }

    /// The exits the signed list names as evicted.
    #[must_use]
    pub fn evicted(&self) -> &[warrenguard_wire::WarrenPubkey] {
        &self.evicted
    }

    /// This list carrying the seal rotation statements its signed source
    /// serves, still unverified: each is checked against the identity the
    /// signed multihop directory names for its exit
    /// (`warren_discovery_core::apply_seal_rotations`).
    #[must_use]
    pub fn with_seal_rotations(mut self, seal_rotations: Vec<Vec<u8>>) -> Self {
        self.seal_rotations = seal_rotations;
        self
    }

    /// The seal rotation statements the signed list serves.
    #[must_use]
    pub fn seal_rotations(&self) -> &[Vec<u8>] {
        &self.seal_rotations
    }

    /// Builds a list from a vector of relays.
    #[must_use]
    pub fn new(relays: Vec<Relay>) -> Self {
        Self {
            relays,
            evicted: Vec::new(),
            seal_rotations: Vec::new(),
        }
    }

    /// Immutable slice of relays.
    #[must_use]
    pub fn relays(&self) -> &[Relay] {
        &self.relays
    }

    /// Total number of relays (including inactive).
    #[must_use]
    pub fn len(&self) -> usize {
        self.relays.len()
    }

    /// `true` if the list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.relays.is_empty()
    }
}
