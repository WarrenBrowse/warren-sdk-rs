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
//!   SDK's loopback HTTP proxy, an ingress filter that answers only known
//!   peers ([`IngressPolicy`]), and QUIC parameters that hold for any tunnel
//!   budget ([`quic_transport_config`]).
//! - The keeper ([`PATH_ALPN`], [`WarrenEndpoint::path_protocol`]) regains the
//!   Warren path after an exit failover moves either peer's address, which
//!   iroh 1.5 cannot do for a custom transport on its own, and accepts a
//!   peer's address only from that peer, only once proven by a handshake.
//!
//! # Security goal
//!
//! A party that does not know your endpoint id learns nothing by scanning; a
//! party the application's policy admits learns your one Warren address; no
//! peer can make this endpoint hold unbounded state, run unbounded tasks, or
//! send more than a small, rate-limited number of datagrams to an address it
//! chose. Under the default introduction policy, which admits any id, the
//! peers an application dialed keep their own probe budget, and a peer
//! admitted for a minute or more keeps half of every budget shared with
//! newcomers; what strangers can still delay is listed under the residuals
//! below.
//!
//! - The ingress filter ([`IngressPolicy::KnownPeers`]) drops every Warren
//!   datagram from an IP that is neither a peer's proven address nor
//!   introduced, so a scan of the forwarded port gets no answer.
//! - A stranger that knows the endpoint id can introduce itself over the
//!   relay if [`WarrenEndpointBuilder::introductions`] accepts its id (by
//!   default any authenticated id does), and then reach the endpoint over
//!   Warren and see its address.
//! - Per peer the keeper holds one address of each kind, at most one probe
//!   and one dial-back at a time, at most one control connection it dialed
//!   and one the peer dialed, and spends probes and hellos from token buckets
//!   that only time refills and that outlive the peer's entry; the peer
//!   table, the introductions and every queue are bounded.
//!
//! What an introduction admits is not proven. A peer the application holds a
//! connection with can keep one IPv4 address of its choice admitted at the
//! ingress through its announcements, one at a time, each for 120 s, at most
//! three then one every ten seconds; a stranger the introduction policy
//! accepts can do the same with hellos through a shared table of 64, where a
//! full table drops the introduction renewed longest ago. Datagrams from that
//! address then reach iroh, which answers a handshake with this endpoint's
//! id. Nothing can prove the address at that time: a peer introduces the
//! address it just moved to, while its Warren path is gone and the message
//! travels over the relay. What the keeper admits as a peer's proven address,
//! by contrast, is always the application's own choice for a peer it dialed,
//! or an address a QUIC handshake with the peer's id completed over, alone.
//! A path iroh lists is not enough: iroh records its address when it
//! registers the path, and a peer able to spoof its source can move a path
//! there before it is validated.
//!
//! The exit roster is not consulted: a forwarded address may sit on an exit
//! IP the signed roster does not list (exits answer NAT-PMP with a separate
//! forwarding IP), and the roster is held by the application's Warren
//! client, not by the socket this crate is given.
//!
//! iroh 1.5 lists neither custom addresses in [`iroh::Endpoint::addr`] nor in
//! its published records, so peers exchange [`WarrenEndpoint::addr`] out of
//! band.
//!
//! # What still leaves the tunnel
//!
//! The guarantee covers what this crate configures. [`WarrenEndpoint::endpoint`]
//! hands out the raw [`iroh::Endpoint`], and these iroh APIs reach the network
//! from the host, outside the tunnel, if an application uses them on it:
//!
//! - an address lookup service added with `.build()`: `PkarrPublisher`,
//!   `PkarrResolver`, `DnsAddressLookup` (they publish and resolve over the
//!   host's HTTP client and DNS);
//! - resolving anything with [`iroh::Endpoint::dns_resolver`] after replacing
//!   this crate's resolver;
//! - [`iroh::Endpoint::add_external_addr`] and IP transports added back on a
//!   builder of the application's own;
//! - a relay inserted with [`iroh::Endpoint::insert_relay`] on an endpoint
//!   built without the proxy.
//!
//! # Logs
//!
//! iroh logs endpoint ids at `debug`, transport addresses (Warren addresses
//! included) at `trace`, and in its `dropped transmit` lines. An application
//! that ships logs must filter the `iroh`, `iroh_relay`, `iroh_dns` and `noq`
//! targets; this crate logs nothing itself.
//!
//! # Status
//!
//! Beta, after a seventh audit passed (2026-12-05, the call-in, the 8 s hold
//! and the 300 s idle timeout). What the audits found is closed: a peer
//! holds at most two control connections and they go with its entry, an
//! accepted peer's address is proven by a handshake with its key over that
//! address, an id the introduction policy refuses gets no state, no
//! announcement and no call-in, strangers and connected peers introduce
//! themselves from separate budgets and tables, control connections drop
//! QUIC datagrams, the endpoint refuses QUIC datagrams unless the
//! application asks for them
//! ([`WarrenEndpointBuilder::datagram_receive_buffer`]), a peer let go onto
//! the relay stays let go until an address proves it again (a Warren path
//! iroh validated with the peer's keys counts), and the call-in spends the
//! faster budget only toward the exact address a handshake proved, never
//! aims at an address another peer is seen from, bound to or vouches for,
//! stops a minute after the peer said it has no address, spends a global
//! budget of its own off the proven address, and can be turned off
//! ([`WarrenEndpointBuilder::call_in`]).
//!
//! Every abuse and failover test runs in process, over simulated exits and an
//! in-process relay; none has run against real exits.
//!
//! The residuals, by design:
//!
//! - an introduction admits an IP nobody proved (above);
//! - under the default introduction policy, which accepts any id, anyone who
//!   knows the endpoint id reaches these shared bounds, and a policy that
//!   accepts only the application's peers closes every one of them (nothing
//!   leaks through any):
//!   - the 16 slots where an accepted control connection waits up to 5 s for
//!     its peer's application connection: 16 ids redialing keep every other
//!     first contact on the relay, and hold up to 16 connection windows
//!     (16 x 18.75 MB) for 5 s at a time, renewable;
//!   - the introduction table of 64 IPs, a full table dropping the
//!     introduction renewed longest ago;
//!   - the hello budget shared by all strangers, 16 at once then 1 per
//!     second;
//!   - the two budgets call-ins share across peers: 16 at once then 1 per
//!     second toward a proven address (proofs of an accepted peer's address
//!     included), 10 at once then 1 every ten seconds toward any other. Each
//!     peer draws on them only within its own bucket, they serve the peer
//!     served longest ago first, and a peer admitted less than a minute ago
//!     leaves half of each burst to those admitted before it. Strangers that
//!     held a connection for a minute share them with honest peers in turn:
//!     with K of them calling in at once, an accepted peer's call-in can wait
//!     about K seconds on the first budget and 10 K seconds on the second,
//!     instead of coming at once. The probe budget the peers the application
//!     dialed rely on is never spent by anyone else;
//!   - the peer table of 256 entries: an application connection it accepts
//!     takes one, and a full table refuses every inbound newcomer (a peer the
//!     application dials still gets in, evicting the least useful inbound
//!     one);
//! - peers the application dials are never checked against the introduction
//!   policy: dialing a peer is the application's own decision;
//! - a connection buffers up to the flow-control windows
//!   ([`RECEIVE_WINDOW`], [`SEND_WINDOW`]), control connections included: the
//!   handshake grants 100 of each stream type the peer opens before the
//!   keeper knows the ALPN and lowers what follows;
//! - with QUIC datagrams turned on, a control connection reads none while it
//!   reads a message (up to 2 s): they wait in the receive buffer the
//!   application chose;
//! - the introduction policy is asked when a connection is accepted and when
//!   a hello arrives, not again later
//!   ([`WarrenEndpointBuilder::introductions`] says how to revoke an id);
//! - the end of a tunnel gap is announced to every connected peer, which
//!   tells each of them when this endpoint's tunnel recovered, to within one
//!   500 ms tick;
//! - a peer let go onto the relay (its Warren path lost for longer than the
//!   keeper's 8 s hold, whoever's tunnel lost it) comes back on Warren on the
//!   live connection only when it calls in, once both tunnels carry QUIC:
//!   iroh 1.5 does not reselect a direct path on a live connection by
//!   itself, and a Warren path the call-in opens on a connection this side
//!   dialed, left unselected because it validated after iroh's selection,
//!   gets a control connection by id that makes iroh select it. A peer of an earlier version, or one whose application turned
//!   the call-in off, never calls in, and stays on the relay for the life of
//!   its connections:
//!   [`WarrenEndpoint::warren_regainable`] says when the path is obtainable
//!   again, and [`WarrenEndpoint::restart_peer`], once the application closed
//!   its connections, lets the next one start on Warren;
//! - a connection outlives a tunnel gap of up to five minutes during which
//!   nothing reaches it on any path ([`CONNECTION_IDLE_TIMEOUT`]; the relay
//!   rides the same tunnel, so a gap of the tunnel silences both paths), so a
//!   peer that vanished without closing its connection is reported lost
//!   after up to five minutes. QUIC keeps the smaller of the two peers'
//!   timeouts, so with a peer of an earlier version a gap of 30 s ends the
//!   connection;
//! - after such a gap the connection is back on Warren within the regain
//!   bound (see "Back on the Warren path after a gap" below) and a stream
//!   opened then carries at once, but a stream that had
//!   bytes in flight on the Warren path when the gap began waits for them:
//!   the path idles out (6 s, [`PATH_IDLE_TIMEOUT`]) and noq 1.5 resends what
//!   was in flight on it only once the peer's abandonment of the path has
//!   arrived and three of that path's probe timeouts have run, after an
//!   acknowledgement that crossed the gap made its RTT estimate about the
//!   gap's length. That wait is about 3 x (srtt + 4 rttvar) of the idled path,
//!   some 3.4 times the gap: 136.8 s after a 40 s gap in process (a bench
//!   squeeze, where small packets still pass, did not show it: data moved
//!   again over the relay 30 to 33 s before the tunnel's budget returned).
//!   The fix belongs to noq (declaring a locally abandoned path's packets
//!   lost at once). What the application does about it is below;
//! - a call-in runs at the call-in pace only toward an address a handshake
//!   proved: a peer we only accepted whose tunnel fails within the seconds
//!   between its announcement and the proof of its address is called in to
//!   at the probe pace, so its connection comes back on Warren once the
//!   peer's probe budget allows a handshake, within a minute of the end of
//!   the gap, the relay carrying meanwhile;
//! - the call-in goes to the last address a peer we only accepted announced,
//!   for up to a minute after the peer said it has none. A peer says so only
//!   on a control connection opened while it has no address: the start of a
//!   gap, or the loss of its mapping, is not announced. A peer that lost its
//!   mapping for good and still talks over the relay is therefore called in
//!   to at its old address, every 30 s once 40 call-ins found no way back,
//!   for the life of the connection, and an exit grants a released port to
//!   another subscriber five minutes after the release: that subscriber then
//!   receives QUIC Initials from this endpoint's Warren address, showing the
//!   control protocol's ALPN and no endpoint id;
//! - the paths iroh lists still say which peer an address is seen from, and
//!   a call-in or a probe refuses an address another peer is seen from: a
//!   peer able to spoof its source and our forwarded port can make an address
//!   look seen from it, which only withholds probes and call-ins from that
//!   address.
//!
//! # Back on the Warren path after a gap
//!
//! Once both tunnels carry QUIC again (a datagram budget of at least
//! [`QUIC_MIN_DATAGRAM`] and the forward mapped), a live connection is back on
//! the Warren path within 14.5 s: the keeper's worst case for a connection
//! this side dialed (a tick, three dials and one backoff, 13.5 s) and one
//! second for iroh's path validation, and within 13.5 s for one the peer
//! dialed (its call-in, 12.5 s, and the validation). That holds in process
//! after a silence of any length up to [`CONNECTION_IDLE_TIMEOUT`], whether
//! the forward came back on the same port or on another, which the peer then
//! proves by a handshake before it calls in there. On real exits (third
//! bench, both peers behind one exit or two, the dialer's tunnel silenced
//! during an upload) the connection was on Warren 0.4 to 4.9 s after the
//! forward was mapped again, but see the last case below. What the tunnels
//! take to carry QUIC again depends on the gap, and is the SDK's tunnel
//! supervisor's part:
//!
//! - a squeeze (only datagrams above a size are lost, the session lives):
//!   the budget comes back with the engine's path MTU search, about 50 s
//!   after the squeeze ends, and the connection is on Warren 0.1 to 6.1 s
//!   later;
//! - a silence shorter than the exit's 25 s idle timeout: the session
//!   usually lives, and the connection is on Warren 0.6 to 2.1 s after the
//!   silence ends;
//! - a longer silence: the exit ends the session and the SDK dials a new
//!   one, about 5 s after a 40 s silence ends and about 19 s after a 75 s one
//!   (the carrier's next connect attempt lands, then the dial moves to UDP),
//!   its forward back on the same port after 40 s in 17 of 20 runs and on
//!   another after 75 s in every run, and the connection is on Warren 5.8 to
//!   6.6 s after a 40 s silence ends (one run 21.4 s, its forward mapped
//!   17.1 s after the silence) and 21.4 to 24.3 s after a 75 s one. Until
//!   2026-12-06 that dial landed on the TLS-over-TCP carrier whenever the
//!   silence ended while it waited, whose datagrams stay under QUIC's
//!   1200 bytes, and the connection stayed on the relay for the life of that
//!   session (0 of 20 runs back on Warren);
//! - a silence of about 20 s can end the session some 5 s after it is over
//!   (3 of 30 runs at 20 s): the new session gets the same address and port
//!   back, and the peer's call-ins to that port did not reach for 23 s,
//!   which the exit delivered to the session that had ended (assumption,
//!   from the call-ins that failed and the one that reached), while this
//!   side, which let the peer go when its own tunnel still looked alive,
//!   sent nothing over Warren: the connection was on Warren 22.7 to 23.4 s
//!   after the forward was mapped. Open.
//!
//! # A stream stalled after a silent gap
//!
//! When a gap silenced every path for longer than the path idle timeout
//! (6 s), the keeper reports the connection's return, on Warren or on the
//! relay (on real exits a connection sometimes comes back on the relay
//! alone, and its stream waits all the same):
//! [`WarrenEndpoint::warren_returned`] resolves with
//! [`WarrenReturn::Stalled`] and how long a stream whose bytes this side
//! sent were in flight on the idled path may wait, about 3.4 times the
//! silence (on real exits 3.5 to 5.1 times the gap: 71 to 76 s after a
//! 20 s gap, 175 to 205 s after 40 s, 337 to 386 s after 75 s). Each side learns of the bytes it sent: the peer's keeper reports
//! the peer's. A gap shorter than the path idle timeout, or a Warren path
//! lost while the relay kept carrying, reports nothing. An application
//! developer:
//!
//! - waits on [`WarrenEndpoint::warren_returned`] for each connection that
//!   carries long transfers, and on [`WarrenReturn::Stalled`] either shows
//!   the user that a transfer may pause for that long, or resets the streams
//!   in flight and opens new ones on the same connection (a stream opened
//!   after the return carries at once), when its protocol can resume from
//!   the last offset the peer confirmed;
//! - or, when its protocol resumes a transfer by itself, turns on
//!   [`WarrenEndpointBuilder::restart_after_gap`] on both peers: the keeper
//!   then closes such a connection with [`RESTART_AFTER_GAP`] as soon as it
//!   carries again, once per gap, [`WarrenEndpoint::warren_returned`]
//!   resolves with [`WarrenReturn::Restarted`] on both sides, and the side
//!   that dialed connects again: the new connection starts on the Warren path
//!   when it answers, and data flows on it about half a second after the
//!   return in process, at most 8.5 s when the relay connection the gap
//!   wedged holds up the first contact's introduction for its 4 s dial
//!   budget. The policy is off by default, a connection that
//!   carried nothing at the gap's start is restarted too, and the
//!   application must not use [`RESTART_AFTER_GAP`] as a close code of its
//!   own. It connects again on the same endpoint, and keeps that endpoint
//!   and its router open until the new connection is up: the restart ends
//!   every stream of the old connection, and an application that shuts its
//!   router down when those end closes the endpoint under its own connect,
//!   which iroh then refuses at once ("Unable to connect to remote", noq's
//!   `EndpointStopping`). That is the one failed first connect seen on real
//!   exits, in the bench harness; a connect on an open endpoint succeeded
//!   at the first attempt right after the restart in every other run where
//!   the harness kept its endpoint open (21 of 21, 0.2 to 5.6 s after it);
//! - treats [`WarrenReturn::Restarted`] on a connection it accepted as the
//!   peer's notice that a new connection follows.

mod addr;
mod bucket;
mod config;
mod endpoint;
mod ingress;
mod keeper;
mod plane;
mod probe;
mod resolver;
mod routes;
mod selector;
mod transport;

#[cfg(test)]
mod abuse_tests;
#[cfg(test)]
mod attack_tests;
#[cfg(test)]
mod call_in_tests;
#[cfg(test)]
mod exits;
#[cfg(test)]
mod gap_tests;
#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod leak_tests;
#[cfg(test)]
mod real_stack_tests;
#[cfg(test)]
mod robustness_tests;
#[cfg(test)]
mod sim;
#[cfg(test)]
mod tests;

pub use addr::{
    FORWARDED_PORT_MIN, WARREN_TRANSPORT_ID, is_forwarded_addr, parse_warren_addr, warren_addr,
    warren_addrs, warren_transport_addr,
};
pub use config::{
    CONNECTION_IDLE_TIMEOUT, MAX_DATAGRAM_CEILING, MTU_PROBE_INTERVAL, PATH_IDLE_TIMEOUT,
    PATH_KEEP_ALIVE, QUIC_MIN_DATAGRAM, RECEIVE_WINDOW, SEND_WINDOW, STREAM_RECEIVE_WINDOW,
    quic_transport_config,
};
pub use endpoint::{
    PeerRestart, RESTART_AFTER_GAP, WarrenEndpoint, WarrenEndpointBuilder, WarrenIrohError,
    WarrenPathStatus, WarrenRegain, WarrenReturn,
};
pub use ingress::IngressPolicy;
pub use keeper::{PATH_ALPN, PathProtocol, is_warren_addr, is_warren_direct};
pub use plane::{Closer, DatagramPlane};
pub use resolver::RefusingResolver;
pub use selector::WarrenPathSelector;
pub use transport::WarrenTransport;
