//! Keeping the Warren path across exit failover, without letting anyone else
//! steer it, fill it, or aim it.
//!
//! iroh 1.5 opens a path to a custom address only while a connection is being
//! set up, sends a new connection's first datagrams along the selected path
//! alone when there is one (`remote_state.rs`, `handle_msg_send_datagram`),
//! and exchanges IP candidates only in its NAT traversal. So when a Warren
//! peer's public address moves, nothing in iroh learns the new address or
//! opens a path to it. The keeper closes that gap over a small control
//! protocol ([`PATH_ALPN`]):
//!
//! - **Control connections**, opened by the side that dialed the application
//!   and held in the peer's entry, so they go with it: at most one each way
//!   per peer, a newer one replacing the older at once, each read for as
//!   long as it is held. Like the application connection a control
//!   connection holds a relay path beside the Warren one, so it survives a
//!   failover. An accepted control connection from an id the application
//!   holds no connection with waits in a small table, and only for an id the
//!   introduction policy accepts.
//! - **Announce.** Each side sends its current Warren address (none when it
//!   has none) on the control connection when it opens, every time the
//!   address moves, and once when a tunnel gap ends (the same address back),
//!   until delivered, for as long as the connection lives. The gap-end
//!   announcement restarts the peer's regain backoff, so a peer whose own
//!   regain attempts failed through the gap tries again at once.
//! - **Accept, narrowly.** A peer has one forwarded socket, so one address: an
//!   announcement carries zero or one. It counts only from a peer the
//!   application holds a connection with on an application ALPN, only about
//!   that peer's own address (state is keyed by the authenticated endpoint
//!   id), and only for a global unicast IPv4 on a forwarded port. An address
//!   that is another peer's name, proven address, claim or observed source is
//!   refused, or waits while another peer's probe of it runs.
//! - **Prove before use.** An announced address is admitted at the ingress
//!   only once proven, by a QUIC handshake with the same endpoint id over that
//!   address alone ([`crate::probe`]), from token buckets that only time
//!   refills: the peer's own, then a global one. For a peer the application
//!   dialed, whose name iroh routes, the global one is the probe budget, which
//!   nothing else spends. For a peer the application only accepted, the
//!   proof runs once its own traffic is seen on the announced IP (the
//!   announcement introduces that IP first, below), from the call-in budget,
//!   and a call-in that reaches the peer at that address is one too.
//!   The paths iroh lists prove nothing by themselves: iroh records a path's
//!   address when its actor registers the path, and a server-side path moves
//!   by passive migration to any source that sends it a valid packet, before
//!   its validation (iroh 1.5.0 `remote_state.rs` 996-1013, `path_watcher.rs`
//!   170-196 and 459-462; noq-proto 1.5.0 `connection/mod.rs` 2429-2436 and
//!   5621-5627).
//! - **Regain.** Once re-pointed, a control connection dialed by id goes out
//!   along the kept Warren selection to the new address, and iroh reopens the
//!   path on every client-side connection to that peer. Once both tunnels
//!   carry QUIC again, the regain reaches the peer within 13.5 s in the worst
//!   case (a tick, a failed dial, a backoff, a second dial, and the peer's own
//!   dial in flight), plus iroh's path validation, if the hold has not run
//!   out ([`HOLD_LIMIT`], 8 s); past it, the peer's call-in does, within
//!   12.5 s.
//! - **Release.** If the peer announces it has no Warren address, or stays
//!   unreachable over Warren past the hold, its name is withdrawn and the peer
//!   is asked to dial back (at most one dial-back in flight per peer, and a
//!   minimum interval between two), which makes iroh select the relay. The
//!   live connection comes back on Warren when the peer calls in (below); a
//!   connection the peer is found direct on again ends the release, unless
//!   the peer's latest announcement says it has no Warren address. A Warren
//!   path the call-in opened that iroh left unselected (it validated after
//!   the selection ran) gets a control connection by id, the new connection
//!   that makes iroh select again (see `wants_regain`).
//! - **Call in.** Only the side that dialed a connection opens paths on it,
//!   so a connection the peer dialed comes back on Warren only when the
//!   peer's iroh selects Warren again, and nothing this side holds or selects
//!   does that. While such a connection is off Warren and our tunnel carries
//!   QUIC, this side dials the peer over Warren alone, from a throwaway
//!   endpoint under its own identity ([`crate::probe::call_in`]): to the peer
//!   it is a new connection from us over Warren, its iroh selects that path
//!   and opens it on the connections it dialed. The target is the address a
//!   handshake proved for a peer we dialed, else the latest forwarded address
//!   the peer announced, kept through a gap of its tunnel, for at most
//!   [`CALL_IN_NO_ADDRESS_LIMIT`] once its latest word is that it has none.
//!   Toward the proven address, port included, a burst of 4 then one every
//!   4 s per peer, then the call-in budget shared by all peers (16, then one a
//!   second); toward any other (a peer that moved, one not proven yet,
//!   another port of its exit) the peer's probe budget, then a global budget
//!   of their own (10, then one every ten seconds), so a peer aims no more
//!   call-ins than probes at a host of its choice and strangers calling in
//!   never spend the probes of the peers the application dialed. A shared
//!   budget serves the peer served longest ago first, and keeps half its
//!   burst for peers admitted at least [`SETTLED_AFTER`] ago. A call-in never
//!   goes to an address another peer is bound to, seen from or vouches for.
//!   The backoff (1 to 4 s, 30 s once 40 call-ins in a row found no way
//!   back) restarts at each announcement of the peer and at the end of our
//!   own gap.
//! - **Introduce.** Under [`crate::IngressPolicy::KnownPeers`] a peer drops
//!   Warren datagrams from an IP it does not know. A first contact sends one
//!   hello over the relay: it admits the IP it names for a while, one slot per
//!   endpoint id, if the application's introduction policy accepts that id,
//!   spending the sender's budget then a shared one. Between peers that hold
//!   an application connection the announcement carries the introduction
//!   instead, from the sender's own budget and in its own entry, and it is
//!   sent again every time a control connection is adopted, so an
//!   introduction never rests on one stream being read. Neither kind touches
//!   a route.
//!
//! State is bounded (256 peers, one address of each kind and two control
//! connections per peer, 16 waiting control connections, 64 introductions),
//! every lookup is a hash lookup, nothing awaits under the keeper's lock, and
//! a peer's state, its control connections included, goes with its entry.

use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::address_lookup::MemoryLookup;
use iroh::endpoint::{
    AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks, PathId,
    WeakConnectionHandle,
};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId, TransportAddr};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::addr::{is_forwarded_addr, parse_warren_addr, warren_addrs, warren_transport_addr};
use crate::bucket::Bucket;
use crate::endpoint::RESTART_AFTER_GAP;
use crate::ingress::Ingress;
use crate::probe::{ProbeKit, Verdict, call_in, reaches};
use crate::routes::Routes;
use crate::selector::{PeerNames, Tier, tier_of_transport_addr};

/// The control protocol's ALPN. Both peers must accept it for the path to be
/// kept across failover (see [`crate::WarrenEndpoint::path_protocol`]).
pub const PATH_ALPN: &[u8] = b"warren-iroh/path/0";

/// Version byte of every control message (this is v1).
const MESSAGE_VERSION: u8 = 1;
const KIND_ANNOUNCE: u8 = 1;
const KIND_HELLO: u8 = 2;
const KIND_POKE: u8 = 3;
/// Largest message read: version, kind, count, one address.
const MAX_MESSAGE_LEN: usize = 3 + 6;
/// Most peers tracked at once.
const MAX_PEERS: usize = 256;
/// Depth of the queue from the hooks and the control protocol to the
/// keeper's task; what does not fit is dropped (a closed connection is found
/// again by the next pass, an accepted control connection is closed).
const COMMAND_QUEUE: usize = 256;
/// How long a peer the application named but never connected to is kept.
#[cfg(not(test))]
const UNCONNECTED_GRACE: Duration = Duration::from_secs(60);
#[cfg(test)]
pub(crate) const UNCONNECTED_GRACE: Duration = Duration::from_secs(5);

/// How often the keeper works through its peers.
pub(crate) const TICK: Duration = Duration::from_millis(500);
/// Backoff between two attempts of one kind toward one peer.
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// How long a control connection may take to establish.
pub(crate) const DIAL_BUDGET: Duration = Duration::from_secs(4);
/// The longest a connection waits on the relay, once both tunnels carry QUIC
/// again, before a regain control connection reaches the peer over Warren,
/// with one lost dial: the next tick, a first dial that fails at its budget,
/// the first backoff, a second dial at its budget, and the peer's own regain
/// dial still in flight when the gap-end announcement resets it (13.5 s).
/// The backoff runs from the dial's start, so it overlaps the failed dial and
/// the figure is conservative. iroh's path validation (one round trip) comes
/// on top.
#[cfg(test)]
pub(crate) const REGAIN_WORST_CASE: Duration = TICK
    .saturating_add(DIAL_BUDGET)
    .saturating_add(FIRST_BACKOFF)
    .saturating_add(DIAL_BUDGET)
    .saturating_add(DIAL_BUDGET);

/// How long a regain control connection is held for the application
/// connection to move onto the reopened path.
const HOLD_BUDGET: Duration = Duration::from_secs(10);
/// How long an accepted control connection waits for an application
/// connection from the same peer before it is closed.
const PENDING_HOLD: Duration = Duration::from_secs(5);
/// Most accepted control connections waiting for their peer's application
/// connection (one per endpoint id).
const MAX_PENDING: usize = 16;
/// How long one control message may take to arrive once its stream opened.
const MESSAGE_BUDGET: Duration = Duration::from_secs(2);
/// Control message streams a peer is granted, once the reader runs, beyond
/// those it already holds open on one connection. The handshake grants the
/// endpoint-wide credit first (100 streams each way): QUIC fixes it before
/// the ALPN is known, and granted credit cannot be taken back.
const MAX_MESSAGE_STREAMS: u32 = 4;
/// Probes per peer: a burst, then one a minute. A probe sends QUIC Initials
/// to an address a peer only claims, so a peer may aim a few at a host of its
/// choice, never more, whatever it announces.
const PROBE_BURST: f64 = 3.0;
const PROBES_PER_SECOND_PER_PEER: f64 = 1.0 / 60.0;
/// Probes across all peers: a burst, then one every ten seconds.
const PROBE_BURST_GLOBAL: f64 = 10.0;
const PROBES_PER_SECOND: f64 = 0.1;
/// Hellos one connected peer may send: a burst, then one every ten seconds.
/// A peer introduces each address it moves to, which happens rarely.
const PEER_HELLO_BURST: f64 = 3.0;
const PEER_HELLOS_PER_SECOND: f64 = 0.1;
/// Budgets kept for endpoint ids whose peer entry went, so a peer that
/// reconnects finds its spent budget again.
const MAX_RETIRED_BUDGETS: usize = MAX_PEERS;
/// Least time between two dial-backs to one peer.
const DIAL_BACK_INTERVAL: Duration = Duration::from_secs(10);
/// Backoff between two call-ins toward one peer: short, so that the Warren
/// path comes back soon after the peer's tunnel does.
const CALL_IN_FIRST_BACKOFF: Duration = Duration::from_secs(1);
const CALL_IN_MAX_BACKOFF: Duration = Duration::from_secs(4);
/// Call-ins toward one peer: a burst, then one every four seconds, whatever
/// the peer announces to restart the backoff.
const CALL_IN_BURST: f64 = 4.0;
const CALL_INS_PER_SECOND_PER_PEER: f64 = 0.25;
/// Handshakes toward an address a peer's own traffic points at, across all
/// peers: call-ins to a proven address, and the proofs of an accepted peer's
/// address on the IP its traffic comes from. A burst, then one a second.
const CALL_IN_BURST_GLOBAL: f64 = 16.0;
const CALL_INS_PER_SECOND: f64 = 1.0;
/// Call-ins toward an address nothing proved (a peer that moved, or one
/// never proven), across all peers: a burst, then one every ten seconds, the
/// pace of probes, from a budget of their own so that the peers the
/// application dialed keep the probe budget their failover needs.
const AIMED_BURST_GLOBAL: f64 = 10.0;
const AIMED_PER_SECOND: f64 = 0.1;
/// How long a peer's entry exists before it counts as settled. A shared
/// budget keeps half of its burst for settled peers, so ids admitted in a
/// burst (any id, under the default introduction policy) cannot leave none
/// for the peers that were there before them; a new id costs nothing, a
/// minute of holding a connection does.
const SETTLED_AFTER: Duration = Duration::from_secs(60);
/// How long call-ins go on once the peer's latest word is that it has no
/// Warren address. Calling in is worth it while that word may be stale (the
/// peer's tunnel came back but its next announcement is still on its way, a
/// relay that rides the same tunnel can take tens of seconds to carry it), and
/// harmful once the port may belong to someone else: an exit grants a port
/// another subscriber released to a third one only five minutes after the
/// release (warrenguard `NATPMP_PORT_COOLDOWN_SECS`, armed at release and at
/// lease expiry, `warrenguard-natpmp-server` `allocator.rs` `port_eligible`;
/// warren-core doc 99). A minute stays well inside it, with room for the
/// announcement to arrive late and for a call-in already running to end.
pub(crate) const CALL_IN_NO_ADDRESS_LIMIT: Duration = Duration::from_secs(60);
/// Call-ins at the short backoff before the long one takes over: about as
/// long as a connection outlives a silent gap
/// ([`crate::CONNECTION_IDLE_TIMEOUT`]), a call-in and a backoff at a time.
const CALL_IN_PATIENT_TRIES: u32 = 40;
/// The longest a connection we only accepted waits off the Warren path, once
/// both tunnels carry QUIC again, before a call-in reaches the peer: the next
/// tick, a call-in that started just before and fails at its budget, the
/// longest backoff, and the call-in that lands.
#[cfg(test)]
pub(crate) const CALL_IN_WORST_CASE: Duration = TICK
    .saturating_add(crate::probe::PROBE_BUDGET)
    .saturating_add(CALL_IN_MAX_BACKOFF)
    .saturating_add(crate::probe::PROBE_BUDGET);
/// How long a lost Warren path stays selected for a peer, whatever lost it
/// (the peer unreachable, or our own tunnel unable to carry QUIC), before the
/// peer is let go onto the relay (see [`crate::selector::keep_lost_warren`]).
///
/// The hold is short because it is not free. Each path event iroh sees while
/// it lasts reopens the lost path on every connection to the peer, and while
/// a gap lasts that reopened path cannot validate, yet it counts as an open
/// path: when iroh's 30 s idle close comes for the relay path (the relay rides
/// the same tunnel, so it went silent with the gap), the relay is not the
/// last open path any more and is abandoned on this side only. Its
/// abandonment can then only travel on the dead relay itself, so the peer
/// keeps its side of the relay path, and the data it had in flight there is
/// never sent again: the stream stays stuck after the Warren path is back.
/// The first loss comes at least one path idle timeout (6 s) into a gap, a
/// reopened path lives one more, so a hold of 8 s leaves no reopened path
/// open when the relay's idle close comes, 28 s at the earliest.
///
/// A gap longer than the hold comes back by the peer's call-in (see the
/// module documentation). Counted in keeper time: each tick adds at most
/// [`LOSS_STEP_CAP`], so a keeper that stalls for S seconds adds one second
/// for it.
pub(crate) const HOLD_LIMIT: Duration = Duration::from_secs(8);

/// How long a connection must have heard nothing on any path when its Warren
/// path idles out for the loss to count as a silent gap: one and a half
/// keep-alive intervals, which every open path sends, the relay one included,
/// while it carries anything.
const SILENCE: Duration = match crate::PATH_KEEP_ALIVE.checked_mul(3) {
    Some(three) => match three.checked_div(2) {
        Some(silence) => silence,
        None => Duration::ZERO,
    },
    None => Duration::ZERO,
};
/// The smoothed RTT from which an idled Warren path still drained by noq
/// counts as one an acknowledgement across the gap reached: one RTT sample of
/// at least the path idle timeout moves the smoothed RTT by an eighth of it.
/// A path in use never reads that high on a tunnel that carries QUIC.
const STALL_RTT_FLOOR: Duration = match crate::PATH_IDLE_TIMEOUT.checked_div(8) {
    Some(floor) => floor,
    None => Duration::ZERO,
};
/// Connections restarted after a gap whose application has not learnt it
/// yet, across all peers.
const MAX_RESTARTED: usize = MAX_PEERS;

/// How long a stream whose bytes were in flight on a Warren path that idled
/// out in a silent gap may wait for them once the connection is back on
/// Warren: noq resends them only when that path's drain ends, three of its
/// probe timeouts (`srtt + 4 rttvar` each) after the peer's abandonment of it
/// arrived, and an acknowledgement that crossed the gap is one RTT sample `S`
/// of about the time since the connection last heard anything. One sample
/// leaves `srtt = 7/8 srtt0 + S/8` and `rttvar = 3/4 rttvar0 + |srtt0 - S|/4`,
/// so with the RTT before the gap small beside `S` the drain is
/// `3 x (S/8 + S) = 27/8 S`, about 3.4 times the silence (136.8 s after a
/// 40 s gap, measured in process). `silence` is that time. `srtt` is the
/// idled path's smoothed RTT when noq still drains it, which iroh exposes
/// (its RTT variance it does not): `S = 8 srtt`, the same drain, `27 srtt`.
/// The larger of the two figures.
pub(crate) fn stall_bound(silence: Duration, srtt: Option<Duration>) -> Duration {
    let from_silence = silence.saturating_mul(27) / 8;
    let from_rtt = srtt
        .filter(|srtt| *srtt >= STALL_RTT_FLOOR)
        .map_or(Duration::ZERO, |srtt| srtt.saturating_mul(27));
    from_silence.max(from_rtt)
}

/// The id of `conn`'s selected path when it is a Warren one.
fn selected_warren(conn: &Connection) -> Option<PathId> {
    conn.paths()
        .iter()
        .find(|path| {
            path.is_selected() && tier_of_transport_addr(path.remote_addr()) == Tier::Warren
        })
        .map(|path| path.id())
}

/// Whether `conn` lists a Warren path it has not selected.
fn lists_unselected_warren(conn: &Connection) -> bool {
    conn.paths().iter().any(|path| {
        !path.is_selected() && tier_of_transport_addr(path.remote_addr()) == Tier::Warren
    })
}

/// Whether a peer we dialed, whose connections are not all on a Warren path,
/// is due a regain control connection by id: while its lost Warren selection
/// is held, and, once it was released onto the relay, while one of them lists
/// a Warren path it has not selected. That is a path the peer's call-in opened
/// after iroh ran its selection (one that validates later than the call-in's
/// handshake, on a slower path): iroh 1.5 selects again only on a path event
/// or a new connection, so the path stays unselected until something else
/// happens, and on real exits that was this side's next poke of the peer, up
/// to 30 s later (third bench, 2026-12-06: 38.9 s after the forward came back).
/// The control connection by id is that new connection; it goes where iroh
/// routes the peer's id, never to an address the peer chose.
fn wants_regain(released: bool, unselected_warren: bool) -> bool {
    !released || unselected_warren
}

/// A Warren path a connection lost in a silent gap.
#[derive(Clone, Copy)]
struct Lost {
    path: PathId,
    /// When the connection last heard anything before the gap.
    heard: Instant,
}

/// One application connection, and what its Warren paths did.
struct AppConn {
    handle: WeakConnectionHandle,
    /// The Warren path last seen selected on it.
    warren: Option<PathId>,
    /// Datagrams it has received, and when that count last moved.
    received: u64,
    heard: Instant,
    /// The first Warren path it lost in the current silent gap.
    lost: Option<Lost>,
    /// A return the application has not taken yet: how long a stream with
    /// bytes in flight on the idled path may wait.
    stalled: Option<Duration>,
}

impl AppConn {
    fn new(handle: WeakConnectionHandle, now: Instant) -> Self {
        Self {
            handle,
            warren: None,
            received: 0,
            heard: now,
            lost: None,
            stalled: None,
        }
    }

    /// One tick's look at `conn`. Its selected Warren path leaving the path
    /// list (iroh lists open paths only) while the connection heard nothing
    /// on any path for [`SILENCE`] is a Warren path idled out in a silent
    /// gap: the bytes in flight on it wait for noq's drain of it, whichever
    /// path carries the connection afterwards (the relay rides the same
    /// tunnel, and on real exits the connection sometimes comes back on it
    /// alone). Once the connection hears again, on Warren or the relay,
    /// `Some(stall)`, once per gap ([`stall_bound`]). A Warren path
    /// lost while the relay still carried, or a gap shorter than the path
    /// idle timeout, reports nothing.
    fn observe(&mut self, conn: &Connection, now: Instant) -> Option<Duration> {
        let received = conn.stats().udp_rx.datagrams;
        let quiet = now.saturating_duration_since(self.heard);
        let heard = received != self.received;
        if heard {
            self.received = received;
            self.heard = now;
        }
        if let Some(path) = self.warren
            && !conn.paths().iter().any(|listed| listed.id() == path)
        {
            self.warren = None;
            if quiet >= SILENCE && self.lost.is_none() {
                self.lost = Some(Lost {
                    path,
                    heard: now.checked_sub(quiet).unwrap_or(now),
                });
            }
        }
        let selected = selected_warren(conn);
        if selected.is_some() {
            self.warren = selected;
        }
        // Hearing again is the return: on real exits and in the tests the
        // relay can carry a connection whose selection iroh cleared with the
        // idled Warren path and never set again.
        if !heard {
            return None;
        }
        let lost = self.lost.take()?;
        Some(stall_bound(
            now.saturating_duration_since(lost.heard),
            conn.rtt(lost.path),
        ))
    }
}

/// Decides which endpoint ids may introduce themselves.
pub(crate) type IntroductionPolicy = Arc<dyn Fn(EndpointId) -> bool + Send + Sync>;

/// One control message (wire format v1: version, kind, address count of zero
/// or one, then the address as IPv4 and port in network order).
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Message {
    /// The sender's own Warren address, `None` when it has none. Between
    /// peers that hold an application connection it also introduces that
    /// address, so a peer that moved is admitted at its new IP.
    Announce(Option<SocketAddrV4>),
    /// A first contact: the sender's own Warren address, so the receiver
    /// admits its IP before the Warren path is tried.
    Hello(Option<SocketAddrV4>),
    /// Asks the receiver to dial a short control connection back, which makes
    /// the sender's iroh select a path again.
    Poke,
}

impl std::fmt::Debug for Message {
    // A peer's address is never rendered, so no log of a message carries it.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (kind, addr) = match self {
            Self::Announce(addr) => ("Announce", addr.is_some()),
            Self::Hello(addr) => ("Hello", addr.is_some()),
            Self::Poke => ("Poke", false),
        };
        f.debug_struct(kind).field("has_address", &addr).finish()
    }
}

/// Encodes `message`.
pub(crate) fn encode(message: &Message) -> Vec<u8> {
    let (kind, addr) = match message {
        Message::Announce(addr) => (KIND_ANNOUNCE, *addr),
        Message::Hello(addr) => (KIND_HELLO, *addr),
        Message::Poke => (KIND_POKE, None),
    };
    let mut out = Vec::with_capacity(MAX_MESSAGE_LEN);
    out.push(MESSAGE_VERSION);
    out.push(kind);
    out.push(u8::from(addr.is_some()));
    if let Some(addr) = addr {
        out.extend_from_slice(&addr.ip().octets());
        out.extend_from_slice(&addr.port().to_be_bytes());
    }
    out
}

/// Decodes a control message; `None` for anything malformed, including more
/// than one address (a peer's bytes are untrusted input).
pub(crate) fn decode(bytes: &[u8]) -> Option<Message> {
    let addr = match bytes {
        [MESSAGE_VERSION, _, 0] => None,
        [MESSAGE_VERSION, _, 1, a, b, c, d, p1, p2] => Some(SocketAddrV4::new(
            Ipv4Addr::new(*a, *b, *c, *d),
            u16::from_be_bytes([*p1, *p2]),
        )),
        _ => return None,
    };
    match bytes[1] {
        KIND_ANNOUNCE => Some(Message::Announce(addr)),
        KIND_HELLO => Some(Message::Hello(addr)),
        KIND_POKE if addr.is_none() => Some(Message::Poke),
        _ => None,
    }
}

/// Encodes an announcement of `addr`.
#[cfg(test)]
pub(crate) fn encode_announcement(addrs: &[SocketAddrV4]) -> Vec<u8> {
    encode(&Message::Announce(addrs.first().copied()))
}

/// Whether the connection's selected path is a Warren path.
#[must_use]
pub fn is_warren_direct(conn: &Connection) -> bool {
    conn.paths().iter().any(|path| {
        path.is_selected() && tier_of_transport_addr(path.remote_addr()) == Tier::Warren
    })
}

/// Whether `addr` names a Warren endpoint.
#[must_use]
pub fn is_warren_addr(addr: &TransportAddr) -> bool {
    matches!(addr, TransportAddr::Custom(custom) if parse_warren_addr(custom).is_some())
}

/// The longest step one tick adds to a [`LossClock`]: two tick lengths, so a
/// runtime that stalled is not counted as a minute of loss in one step.
const LOSS_STEP_CAP: Duration = TICK.saturating_mul(2);

/// How long a dialed peer's Warren path has been lost, split by whose tunnel
/// could carry QUIC meanwhile. Every tick feeds it the time since the
/// previous tick (capped at [`LOSS_STEP_CAP`]): to `lost_for` while our own
/// tunnel can carry QUIC, to `own_gap_for` while it cannot. Neither is reset
/// by a tick of the other kind, so a tunnel that flaps cannot hold a peer by
/// restarting either count; both clear only when the peer is seen on a
/// Warren-direct path, or with its entry.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct LossClock {
    last_tick: Option<Instant>,
    lost_for: Duration,
    own_gap_for: Duration,
}

impl LossClock {
    /// One tick on a lost path. `Some(own_gap)` once the hold limit is
    /// reached: `true` when our own tunnel was unable to carry QUIC for most
    /// of the hold (the peer never moved, its path is obtainable once our
    /// tunnel carries QUIC again), `false` when the peer was unreachable while
    /// we could reach it.
    pub(crate) fn lost_tick(&mut self, now: Instant, can_dial: bool) -> Option<bool> {
        let step = self.last_tick.map_or(Duration::ZERO, |at| {
            now.saturating_duration_since(at).min(LOSS_STEP_CAP)
        });
        self.last_tick = Some(now);
        if can_dial {
            self.lost_for = self.lost_for.saturating_add(step);
        } else {
            self.own_gap_for = self.own_gap_for.saturating_add(step);
        }
        (self.lost_for.saturating_add(self.own_gap_for) >= HOLD_LIMIT)
            .then_some(self.own_gap_for > self.lost_for)
    }

    /// The peer is on a Warren-direct path: nothing is lost.
    pub(crate) fn direct(&mut self, now: Instant) {
        *self = Self {
            last_tick: Some(now),
            ..Self::default()
        };
    }

    /// A tick where no loss is counted for this peer (not ours to hold):
    /// keeps the next step from spanning it.
    pub(crate) fn idle(&mut self, now: Instant) {
        self.last_tick = Some(now);
    }

    /// A proof of the peer's address: the loss it had while we could reach
    /// it is answered; our own gap time stays counted.
    fn proven(&mut self) {
        self.lost_for = Duration::ZERO;
    }
}

/// Next due time and backoff for one kind of attempt.
#[derive(Default, Clone, Copy)]
struct Retry {
    at: Option<Instant>,
    backoff: Option<Duration>,
    busy: bool,
    /// Attempts since the last reset.
    tries: u32,
}

impl Retry {
    fn due(&self, now: Instant) -> bool {
        !self.busy && self.at.is_none_or(|at| at <= now)
    }

    fn start(&mut self, now: Instant) {
        self.start_within(now, FIRST_BACKOFF, MAX_BACKOFF);
    }

    /// Starts an attempt whose backoff runs from `first` and doubles up to
    /// `max`.
    fn start_within(&mut self, now: Instant, first: Duration, max: Duration) {
        let backoff = self.backoff.unwrap_or(first);
        self.at = Some(now + backoff);
        self.backoff = Some((backoff * 2).min(max));
        self.busy = true;
        self.tries = self.tries.saturating_add(1);
    }

    fn reset(&mut self) {
        self.tries = 0;
        self.at = None;
        self.backoff = None;
    }
}

struct Peer {
    created: Instant,
    /// When this peer last did something worth keeping it for; an inbound
    /// peer with the oldest one is the first evicted from a full table.
    last_useful: Instant,
    /// The application dialed this peer (rather than only accepting it).
    dialed: bool,
    /// Application connections (never the control ones).
    app: Vec<AppConn>,
    /// The Warren address iroh knows the peer under: the one the application
    /// gave. Routed to `proven` by the transport.
    name: Option<SocketAddrV4>,
    /// The peer's one address admitted at the ingress: given by the
    /// application, or proven by a handshake. Replaced when it changes.
    proven: Option<SocketAddrV4>,
    /// The peer's latest accepted announcement.
    announced: Option<SocketAddrV4>,
    /// The latest address the peer announced, kept through an announcement
    /// that it has none (a gap of its tunnel): where a call-in goes for a peer
    /// we only accepted.
    call_in_addr: Option<SocketAddrV4>,
    /// Since when the peer's latest word is that it has no Warren address.
    no_address_since: Option<Instant>,
    /// When it was last granted a token of a shared budget.
    served: Option<Instant>,
    /// The address its probe runs on.
    probing: Option<SocketAddrV4>,
    budgets: Budgets,
    /// The IP its latest hello introduced, admitted until the instant given.
    introduced: Option<(Ipv4Addr, Instant)>,
    /// Since when a client-side application connection has had no Warren
    /// path.
    /// How long this peer's Warren path has been lost.
    loss: LossClock,
    /// Released while our own tunnel could not carry QUIC: becomes
    /// [`Self::rejoinable`] when the tunnel carries it again.
    released_own_gap: bool,
    /// Released onto the relay, and a Warren path is obtainable again: the
    /// application can close its connections and call
    /// [`crate::WarrenEndpoint::restart_peer`].
    rejoinable: bool,
    /// The name is withdrawn, and the peer is poked to dial back, until an
    /// address proves it again.
    release: bool,
    probe: Retry,
    regain: Retry,
    control: Retry,
    poke: Retry,
    /// Our call-ins toward a peer whose connections we only accepted.
    call_in: Retry,
    /// A dial-back is in flight, and when the last one started.
    dial_back_busy: bool,
    dial_back_at: Option<Instant>,
    /// Our announcement still has to reach this peer.
    announce_pending: bool,
    /// The control connections held with this peer: they go with the entry.
    controls: Slots,
    /// Our own address as last delivered to this peer in an announcement.
    delivered_own: Option<Option<SocketAddrV4>>,
    /// The peer ever held a control connection with us.
    speaks_control: bool,
}

/// What a peer may spend, kept beyond its entry (see [`MAX_RETIRED_BUDGETS`]).
struct Budgets {
    probes: Bucket,
    hellos: Bucket,
    call_ins: Bucket,
}

impl Budgets {
    fn new() -> Self {
        Self {
            probes: Bucket::new(PROBE_BURST, PROBES_PER_SECOND_PER_PEER),
            hellos: Bucket::new(PEER_HELLO_BURST, PEER_HELLOS_PER_SECOND),
            call_ins: Bucket::new(CALL_IN_BURST, CALL_INS_PER_SECOND_PER_PEER),
        }
    }

    /// Whether nothing is spent: forgetting it loses nothing.
    fn refilled(&self, now: std::time::Instant) -> bool {
        self.probes.full(now) && self.hellos.full(now) && self.call_ins.full(now)
    }
}

impl Peer {
    fn new(now: Instant, dialed: bool, budgets: Budgets) -> Self {
        Self {
            created: now,
            last_useful: now,
            dialed,
            app: Vec::new(),
            name: None,
            proven: None,
            announced: None,
            call_in_addr: None,
            no_address_since: None,
            served: None,
            probing: None,
            budgets,
            introduced: None,
            loss: LossClock::default(),
            released_own_gap: false,
            rejoinable: false,
            release: false,
            probe: Retry::default(),
            regain: Retry::default(),
            control: Retry::default(),
            poke: Retry::default(),
            call_in: Retry::default(),
            dial_back_busy: false,
            dial_back_at: None,
            announce_pending: true,
            controls: Slots::default(),
            delivered_own: None,
            speaks_control: false,
        }
    }

    /// Whether this peer's client-side application connections all run on a
    /// Warren-direct path (`false` with none).
    fn clients_direct(&mut self) -> bool {
        let clients: Vec<Connection> = self
            .live_app()
            .into_iter()
            .filter(|c| c.side().is_client())
            .collect();
        !clients.is_empty() && clients.iter().all(is_warren_direct)
    }

    /// Where a call-in toward this peer goes, and whether that address is the
    /// one a handshake with the peer's key proved: the proven address, for a
    /// peer we dialed, whose name routes there; for a peer we only accepted,
    /// the latest address it announced (kept through a gap of its tunnel). A
    /// target other than the proven socket address, port included, is one
    /// the peer chose alone (a move, an address not proven yet, another port
    /// of its exit, which may be another subscriber's): it spends the probe
    /// budget, so that a peer aims no more call-ins than probes at a host of
    /// its choice.
    fn call_in_target(&self) -> Option<(SocketAddrV4, bool)> {
        let target = if self.name.is_some() {
            self.proven?
        } else {
            self.call_in_addr?
        };
        is_forwarded_addr(target).then_some((target, self.proven == Some(target)))
    }

    /// Whether the peer was admitted long enough ago to draw on the share
    /// of a shared budget that newcomers leave.
    fn settled(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.created) >= SETTLED_AFTER
    }

    fn live_app(&mut self) -> Vec<Connection> {
        // A closed connection can still be upgraded while a handle lingers.
        self.app.retain(|c| {
            c.handle
                .upgrade()
                .is_some_and(|c| c.close_reason().is_none())
        });
        self.app.iter().filter_map(|c| c.handle.upgrade()).collect()
    }
}

/// An application connect in flight (see [`Keeper::connecting`]).
pub(crate) struct Connecting {
    keeper: Keeper,
    id: EndpointId,
}

impl Drop for Connecting {
    fn drop(&mut self) {
        let mut state = self.keeper.state();
        if let Some(n) = state.connecting.get_mut(&self.id) {
            *n -= 1;
            if *n == 0 {
                state.connecting.remove(&self.id);
            }
        }
    }
}

/// Ingress and route changes decided under the lock, applied after it.
#[derive(Default)]
struct Effects {
    /// An entry that was let go went: a waiter on it must learn so.
    forgotten: bool,
    admit: Vec<Ipv4Addr>,
    withdraw: Vec<Ipv4Addr>,
    names_add: Vec<SocketAddrV4>,
    names_remove: Vec<SocketAddrV4>,
    route: Vec<(SocketAddrV4, SocketAddrV4)>,
}

/// A budget every peer draws on once its own allows, as a backstop behind
/// the per-peer buckets. Peers take from it in turn, the one served longest
/// ago first (see [`grant`]), and a peer that is not settled leaves the last
/// half of the burst to those that are.
struct Shared {
    bucket: Bucket,
    reserve: f64,
}

impl Shared {
    fn new(burst: f64, per_second: f64) -> Self {
        Self {
            bucket: Bucket::new(burst, per_second),
            reserve: (burst / 2.0).floor(),
        }
    }

    fn take(&mut self, now: std::time::Instant, settled: bool) -> bool {
        let keep = if settled { 0.0 } else { self.reserve };
        self.bucket.take_leaving(now, keep)
    }
}

struct State {
    peers: HashMap<EndpointId, Peer>,
    /// Every address bound to a peer (its name, proven address, or probe):
    /// an address bound to one endpoint id is never taken by another.
    claims: HashMap<SocketAddrV4, EndpointId>,
    /// Probes of the peers the application dialed, and only theirs.
    probes: Bucket,
    call_ins: Shared,
    aimed: Shared,
    /// The budgets of endpoint ids whose entry went, with when each was
    /// retired.
    retired: HashMap<EndpointId, (Budgets, Instant)>,
    /// Application connects in flight through the endpoint, per peer.
    connecting: HashMap<EndpointId, usize>,
    /// Connections this endpoint closed to restart them after a gap, until
    /// the application learns it or drops them.
    restarted: VecDeque<WeakConnectionHandle>,
    /// The latest announcement of each peer whose application connection had
    /// not registered yet when it arrived, and when it did: applied when the
    /// connection registers, within [`PENDING_HOLD`], like the control
    /// connection that carried it. The sender counts it delivered once it is
    /// acknowledged and does not send it again until something changes.
    early: HashMap<EndpointId, (Option<SocketAddrV4>, Instant)>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            peers: HashMap::new(),
            claims: HashMap::new(),
            probes: Bucket::new(PROBE_BURST_GLOBAL, PROBES_PER_SECOND),
            call_ins: Shared::new(CALL_IN_BURST_GLOBAL, CALL_INS_PER_SECOND),
            aimed: Shared::new(AIMED_BURST_GLOBAL, AIMED_PER_SECOND),
            retired: HashMap::new(),
            connecting: HashMap::new(),
            restarted: VecDeque::new(),
            early: HashMap::new(),
        }
    }
}

impl State {
    /// `id`'s entry, created when there is room. A full table makes room for
    /// a peer the application dialed by evicting the inbound peer that was
    /// useful longest ago; an inbound newcomer is refused.
    fn entry(&mut self, id: EndpointId, dialed: bool, effects: &mut Effects) -> Option<&mut Peer> {
        if !self.peers.contains_key(&id) {
            if self.peers.len() >= MAX_PEERS {
                if !dialed {
                    return None;
                }
                let victim = self
                    .peers
                    .iter()
                    .filter(|(_, p)| !p.dialed)
                    .min_by_key(|(_, p)| p.last_useful)
                    .map(|(id, _)| *id)?;
                self.remove(victim, effects);
            }
            let budgets = self
                .retired
                .remove(&id)
                .map_or_else(Budgets::new, |(b, _)| b);
            self.peers
                .insert(id, Peer::new(Instant::now(), dialed, budgets));
        }
        let peer = self.peers.get_mut(&id)?;
        peer.dialed |= dialed;
        Some(peer)
    }

    /// `addr` reaches `id`: admit it as the peer's one proven address in
    /// place of the previous one, and route the peer's name there.
    fn prove(&mut self, id: EndpointId, addr: SocketAddrV4, effects: &mut Effects) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let old = peer.proven.replace(addr);
        peer.probe.reset();
        peer.regain.reset();
        peer.loss.proven();
        peer.release = false;
        peer.released_own_gap = false;
        peer.last_useful = Instant::now();
        effects.admit.push(*addr.ip());
        let name = peer.name;
        if let Some(old) = old {
            effects.withdraw.push(*old.ip());
        }
        if let Some(name) = name {
            effects.route.push((name, addr));
            effects.names_add.push(name);
        }
        if let Some(old) = old.filter(|o| Some(*o) != name && *o != addr)
            && self.claims.get(&old) == Some(&id)
        {
            self.claims.remove(&old);
        }
        self.claims.insert(addr, id);
    }

    /// Removes `id` and everything bound to it.
    fn remove(&mut self, id: EndpointId, effects: &mut Effects) {
        let Some(peer) = self.peers.remove(&id) else {
            return;
        };
        for addr in [peer.name, peer.proven, peer.probing].into_iter().flatten() {
            if self.claims.get(&addr) == Some(&id) {
                self.claims.remove(&addr);
            }
        }
        if let Some(proven) = peer.proven {
            effects.withdraw.push(*proven.ip());
        }
        if let Some((ip, _)) = peer.introduced {
            effects.withdraw.push(ip);
        }
        if let Some(name) = peer.name {
            effects.route.push((name, name));
            effects.names_remove.push(name);
        }
        peer.controls.close();
        // Only a peer that was let go can have a waiter that the removal
        // concerns before its next tick: a stranger's inbound entry, never
        // released, wakes nobody.
        effects.forgotten |= peer.release || peer.rejoinable;
        self.retire(id, peer.budgets);
    }

    /// Keeps `id`'s budgets past its entry. A full table first forgets a
    /// budget that refilled meanwhile (nothing is lost), else the one held
    /// longest.
    fn retire(&mut self, id: EndpointId, budgets: Budgets) {
        if self.retired.len() >= MAX_RETIRED_BUDGETS {
            let now = std::time::Instant::now();
            let victim = self
                .retired
                .iter()
                .find(|(_, (b, _))| b.refilled(now))
                .or_else(|| self.retired.iter().min_by_key(|(_, (_, at))| *at))
                .map(|(id, _)| *id);
            if let Some(victim) = victim {
                self.retired.remove(&victim);
            }
        }
        if !budgets.refilled(std::time::Instant::now()) {
            self.retired.insert(id, (budgets, Instant::now()));
        }
    }
}

/// What the hooks and the control protocol ask of the keeper's task.
pub(crate) enum Command {
    /// A control connection a peer opened to us.
    Accepted(Connection),
    /// A control connection we opened (the connect warm-up).
    Opened(Connection),
    /// A peer's application connection closed.
    Closed(EndpointId),
    /// A live peer poked us: dial it back so its iroh selects again.
    DialBack(EndpointId),
}

/// The keeper's shared half: what the hooks and the control protocol hold.
/// It holds no endpoint (the task does), so an endpoint dropped without being
/// closed is not kept alive through its own hooks.
#[derive(Clone)]
pub(crate) struct Keeper {
    state: Arc<Mutex<State>>,
    routes: Routes,
    ingress: Ingress,
    names: PeerNames,
    lookup: MemoryLookup,
    introductions: IntroductionPolicy,
    commands: mpsc::Sender<Command>,
    /// Announcements received, refused or not (for the tests).
    received: Arc<std::sync::atomic::AtomicUsize>,
    /// Bumped each time a peer becomes rejoinable.
    rejoin: Arc<watch::Sender<u64>>,
    /// What the keeper started, for the tests that play an abuse.
    #[cfg(test)]
    pub(crate) started: Arc<Started>,
}

/// Probes and dial-backs started, with each probe's peer and target.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct Started {
    pub(crate) probes: Mutex<Vec<(EndpointId, SocketAddrV4)>>,
    /// Every announcement accepted, in the order the keeper applied it.
    pub(crate) announced: Mutex<Vec<(EndpointId, Option<SocketAddrV4>)>>,
    /// Probe endpoints still closing after their verdict.
    pub(crate) probes_closing: std::sync::atomic::AtomicUsize,
    pub(crate) dial_backs: std::sync::atomic::AtomicUsize,
    /// Every call-in, with its peer and target.
    pub(crate) call_ins: Mutex<Vec<(EndpointId, SocketAddrV4)>>,
    pub(crate) datagrams_dropped: std::sync::atomic::AtomicUsize,
}

impl std::fmt::Debug for Keeper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keeper").finish_non_exhaustive()
    }
}

impl Keeper {
    pub(crate) fn new(
        routes: Routes,
        ingress: Ingress,
        names: PeerNames,
        lookup: MemoryLookup,
        introductions: IntroductionPolicy,
    ) -> (Self, mpsc::Receiver<Command>) {
        let (commands, rx) = mpsc::channel(COMMAND_QUEUE);
        (
            Self {
                state: Arc::default(),
                routes,
                ingress,
                names,
                lookup,
                introductions,
                commands,
                received: Arc::default(),
                rejoin: Arc::new(watch::channel(0).0),
                #[cfg(test)]
                started: Arc::default(),
            },
            rx,
        )
    }

    /// Hands a command to the keeper's task; `false` when it is gone or its
    /// queue is full.
    pub(crate) fn send(&self, command: Command) -> bool {
        self.commands.try_send(command).is_ok()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Applies what a locked section decided, after the lock is released.
    fn apply(&self, effects: Effects) {
        if effects.forgotten {
            self.rejoin.send_modify(|n| *n = n.wrapping_add(1));
        }
        for ip in effects.admit {
            self.ingress.admit(ip);
        }
        for ip in effects.withdraw {
            self.ingress.withdraw(ip);
        }
        for (name, target) in effects.route {
            self.routes.point(name, target);
        }
        if !effects.names_add.is_empty() || !effects.names_remove.is_empty() {
            let mut names = self
                .names
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for name in effects.names_remove {
                names.remove(&name);
            }
            for name in effects.names_add {
                names.insert(name);
            }
        }
    }

    /// Records the Warren address the application gave for `id`: the name
    /// iroh will know the peer under, and its admitted address. The
    /// application is trusted for what it passes (one address: the first); an
    /// address bound to another peer is still refused.
    pub(crate) fn app_supplied(&self, id: EndpointId, addrs: &[SocketAddrV4]) {
        let Some(&addr) = addrs.first() else {
            return;
        };
        let mut effects = Effects::default();
        let fresh = {
            let mut state = self.state();
            if state.claims.get(&addr).is_some_and(|owner| *owner != id) {
                return;
            }
            let Some(peer) = state.entry(id, true, &mut effects) else {
                drop(state);
                self.apply(effects);
                return;
            };
            peer.last_useful = Instant::now();
            if peer.name.is_some() {
                None
            } else {
                peer.name = Some(addr);
                let old = peer.proven.replace(addr);
                if let Some(old) = old {
                    effects.withdraw.push(*old.ip());
                }
                effects.admit.push(*addr.ip());
                effects.names_add.push(addr);
                if let Some(old) = old.filter(|o| *o != addr)
                    && state.claims.get(&old) == Some(&id)
                {
                    state.claims.remove(&old);
                }
                state.claims.insert(addr, id);
                Some(addr)
            }
        };
        self.apply(effects);
        if let Some(name) = fresh {
            self.lookup
                .add_endpoint_info(EndpointAddr::from_parts(id, [warren_transport_addr(name)]));
        }
    }

    /// Adds an out-of-band address to the endpoint's lookup.
    pub(crate) fn lookup_add(&self, addr: EndpointAddr) {
        self.lookup.add_endpoint_info(addr);
    }

    /// Registers an application connection, and its end.
    fn register_app(&self, conn: &Connection) {
        let id = conn.remote_id();
        // An accepted connection counts only for an id the application's
        // introduction policy accepts: one gate for keeping and for hellos.
        if conn.side().is_server() && !(self.introductions)(id) {
            return;
        }
        let handle = conn.weak_handle();
        let watched = handle.clone();
        let mut effects = Effects::default();
        let registered = {
            let mut state = self.state();
            match state.entry(id, conn.side().is_client(), &mut effects) {
                Some(peer) => {
                    peer.app.push(AppConn::new(handle, Instant::now()));
                    peer.announce_pending = true;
                    peer.last_useful = Instant::now();
                    true
                }
                None => false,
            }
        };
        self.apply(effects);
        if registered {
            let early = self.state().early.remove(&id);
            if let Some((addr, at)) = early
                && at.elapsed() < PENDING_HOLD
            {
                self.apply_announce(id, addr);
            }
            let commands = self.commands.clone();
            tokio::spawn(async move {
                let _ = watched.closed().await;
                let _ = commands.try_send(Command::Closed(id));
            });
        }
    }

    /// Whether the application holds a live connection with `id`.
    pub(crate) fn has_app(&self, id: EndpointId) -> bool {
        self.state()
            .peers
            .get_mut(&id)
            .is_some_and(|p| !p.live_app().is_empty())
    }

    /// A first contact's hello: admits the sender's IP for a while, through
    /// the ingress's shared table and budget, if the application's policy
    /// accepts the sender. A peer the application already holds a connection
    /// with introduces itself in its announcements instead.
    fn on_hello(&self, from: EndpointId, addr: Option<SocketAddrV4>) {
        if let Some(addr) = addr.filter(|a| is_forwarded_addr(*a))
            && !self.has_app(from)
            && (self.introductions)(from)
        {
            self.ingress.introduce(from, *addr.ip());
        }
    }

    fn on_announce(&self, from: EndpointId, addr: Option<SocketAddrV4>) {
        self.received
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.apply_announce(from, addr);
    }

    /// Applies a peer's announcement, or keeps it until the peer's
    /// application connection registers.
    fn apply_announce(&self, from: EndpointId, addr: Option<SocketAddrV4>) {
        let mut effects = Effects::default();
        {
            let mut state = self.state();
            let taken = addr.is_some_and(|a| state.claims.get(&a).is_some_and(|o| *o != from));
            if addr.is_some_and(|a| !is_forwarded_addr(a)) || taken {
                return;
            }
            let now = Instant::now();
            let registered = state
                .peers
                .get_mut(&from)
                .is_some_and(|peer| !peer.live_app().is_empty());
            if !registered {
                // Its application connection is still on its way: kept for
                // it, in a table as small as the one its control connection
                // waits in.
                state
                    .early
                    .retain(|_, (_, at)| now.saturating_duration_since(*at) < PENDING_HOLD);
                if state.early.contains_key(&from) || state.early.len() < MAX_PENDING {
                    state.early.insert(from, (addr, now));
                }
                return;
            }
            let Some(peer) = state.peers.get_mut(&from) else {
                return;
            };
            peer.last_useful = now;
            peer.announced = addr;
            if addr.is_some() {
                peer.call_in_addr = addr;
                peer.no_address_since = None;
            } else {
                peer.no_address_since.get_or_insert(now);
            }
            #[cfg(test)]
            self.started
                .announced
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((from, addr));
            peer.probe.reset();
            peer.regain.reset();
            peer.call_in.reset();
            // A peer we let go names a Warren address again: a direct path is
            // obtainable, but iroh 1.5 does not reselect it on a live
            // connection. The application learns it and may restart the peer.
            if peer.release && addr.is_some() && !peer.rejoinable && !peer.clients_direct() {
                peer.rejoinable = true;
                self.rejoin.send_modify(|n| *n = n.wrapping_add(1));
            }
            // The announcement introduces the address it names: a peer that
            // moved is admitted at its new IP, from its own budget and in its
            // own entry, until its traffic there proves it.
            if let Some(addr) = addr
                && peer.proven.map(|p| *p.ip()) != Some(*addr.ip())
                && peer.introduced.map(|(ip, _)| ip) != Some(*addr.ip())
                && peer.budgets.hellos.take(now.into_std())
            {
                effects.admit.push(*addr.ip());
                if let Some((old, _)) = peer
                    .introduced
                    .replace((*addr.ip(), now + crate::ingress::INTRODUCTION_TTL))
                {
                    effects.withdraw.push(old);
                }
            }
            if addr.is_none()
                && let Some(name) = peer.name
            {
                // The peer has no Warren address now: stop holding its lost
                // path.
                peer.release = true;
                effects.names_remove.push(name);
            }
        }
        self.apply(effects);
    }

    /// A probe of `addr` for `id` ended; `reached` when it proved the address.
    fn probe_done(&self, id: EndpointId, addr: SocketAddrV4, reached: bool) {
        let mut effects = Effects::default();
        {
            let mut state = self.state();
            let Some(peer) = state.peers.get_mut(&id) else {
                return;
            };
            if peer.probing != Some(addr) {
                return;
            }
            peer.probing = None;
            peer.probe.busy = false;
            if reached {
                state.prove(id, addr, &mut effects);
            } else if peer.name != Some(addr)
                && peer.proven != Some(addr)
                && state.claims.get(&addr) == Some(&id)
            {
                state.claims.remove(&addr);
            }
        }
        self.apply(effects);
    }

    /// A call-in of `addr` for `id` ended; `reached` when its handshake with
    /// the peer's key completed there. That is the proof a probe gives, so
    /// the address a peer we only accepted announced is proven by it.
    fn call_in_done(&self, id: EndpointId, addr: SocketAddrV4, reached: bool) {
        let mut effects = Effects::default();
        {
            let mut state = self.state();
            let taken = state.claims.get(&addr).is_some_and(|owner| *owner != id);
            let Some(peer) = state.peers.get_mut(&id) else {
                return;
            };
            peer.call_in.busy = false;
            if reached
                && !taken
                && peer.name.is_none()
                && peer.announced == Some(addr)
                && peer.proven != Some(addr)
            {
                state.prove(id, addr, &mut effects);
            }
        }
        self.apply(effects);
    }

    /// Asks the task to dial `from` back, unless one is in flight or the last
    /// started too recently.
    fn request_dial_back(&self, from: EndpointId) {
        {
            let mut state = self.state();
            let Some(peer) = state.peers.get_mut(&from) else {
                return;
            };
            let now = Instant::now();
            if peer.live_app().is_empty()
                || peer.dial_back_busy
                || peer
                    .dial_back_at
                    .is_some_and(|at| now < at + DIAL_BACK_INTERVAL)
            {
                return;
            }
            peer.dial_back_busy = true;
            peer.dial_back_at = Some(now);
        }
        if !self.send(Command::DialBack(from)) {
            self.dial_back_done(from);
        }
    }

    fn dial_back_done(&self, id: EndpointId) {
        if let Some(peer) = self.state().peers.get_mut(&id) {
            peer.dial_back_busy = false;
        }
    }

    /// Whether `id` was let go onto the relay and a Warren path is obtainable
    /// again, its connections not back on Warren meanwhile; `None` when the
    /// endpoint holds no entry for it.
    pub(crate) fn rejoinable(&self, id: EndpointId) -> Option<bool> {
        let mut state = self.state();
        let peer = state.peers.get_mut(&id)?;
        Some(peer.rejoinable && !peer.clients_direct())
    }

    /// The backoff of the next regain toward `id` (for the tests): `None`
    /// once reset, the first step after one attempt.
    #[cfg(test)]
    pub(crate) fn regain_backoff(&self, id: EndpointId) -> Option<Duration> {
        self.state()
            .peers
            .get(&id)
            .and_then(|peer| peer.regain.backoff)
    }

    /// Events bumped so far (for the tests).
    #[cfg(test)]
    pub(crate) fn rejoin_events(&self) -> u64 {
        *self.rejoin.borrow()
    }

    /// Marks an application connect to `id` in flight until the guard drops,
    /// whether the connect completed or its future was dropped.
    pub(crate) fn connecting(&self, id: EndpointId) -> Connecting {
        *self.state().connecting.entry(id).or_insert(0) += 1;
        Connecting {
            keeper: self.clone(),
            id,
        }
    }

    /// The live application connections with `id` (for the tests).
    #[cfg(test)]
    pub(crate) fn app_connections_with(&self, id: EndpointId) -> Vec<Connection> {
        self.state()
            .peers
            .get_mut(&id)
            .map(Peer::live_app)
            .unwrap_or_default()
    }

    /// Takes what the application has yet to learn of `conn`'s return after
    /// a gap: its restart, or how long a stream in flight may wait.
    pub(crate) fn take_return(&self, conn: &Connection) -> Option<crate::WarrenReturn> {
        let id = conn.stable_id();
        let same =
            |handle: &WeakConnectionHandle| handle.upgrade().is_some_and(|c| c.stable_id() == id);
        let mut state = self.state();
        if let Some(at) = state.restarted.iter().position(same) {
            state.restarted.remove(at);
            return Some(crate::WarrenReturn::Restarted);
        }
        let peer = state.peers.get_mut(&conn.remote_id())?;
        let stall = peer
            .app
            .iter_mut()
            .find(|c| same(&c.handle))?
            .stalled
            .take()?;
        Some(crate::WarrenReturn::Stalled { stall })
    }

    /// Wakes each time a peer becomes rejoinable, a peer that was let go is
    /// forgotten, or a connection came back on Warren after a gap that
    /// idled its path out ([`Self::take_return`]).
    pub(crate) fn watch_rejoin(&self) -> watch::Receiver<u64> {
        self.rejoin.subscribe()
    }

    /// Ends the keeper's side of a released peer once the application holds
    /// no connection with it: its control connections close and its entry
    /// goes, so the next connection to it starts fresh, on Warren. The check
    /// and the removal hold one lock, so a connection registering meanwhile
    /// keeps the entry.
    pub(crate) fn restart(&self, id: EndpointId) -> crate::PeerRestart {
        let mut effects = Effects::default();
        {
            let mut state = self.state();
            if state.connecting.contains_key(&id) {
                return crate::PeerRestart::Connecting;
            }
            let Some(peer) = state.peers.get_mut(&id) else {
                return crate::PeerRestart::Unknown;
            };
            // Let go onto the relay, or let go and proven on a new address
            // since (a proof undoes the release, not the relay selection).
            if !peer.release && !peer.rejoinable {
                return crate::PeerRestart::NotReleased;
            }
            if !peer.live_app().is_empty() {
                return crate::PeerRestart::StillConnected;
            }
            state.remove(id, &mut effects);
        }
        self.apply(effects);
        crate::PeerRestart::Restarted
    }

    /// Forgets `id` once its last application connection is gone.
    fn forget_if_idle(&self, id: EndpointId, force: bool) {
        let mut effects = Effects::default();
        {
            let mut state = self.state();
            let Some(peer) = state.peers.get_mut(&id) else {
                return;
            };
            if !force && (!peer.live_app().is_empty() || peer.created.elapsed() < UNCONNECTED_GRACE)
            {
                return;
            }
            state.remove(id, &mut effects);
        }
        self.apply(effects);
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.state().peers.len()
    }

    /// Whether no probe of `claim` for `id` runs and none can start: the
    /// claim is no longer the peer's latest word, or its probe budget is
    /// spent. Read under one lock, as the keeper plans a probe, and once
    /// every probe endpoint has closed, its last datagram sent.
    #[cfg(test)]
    pub(crate) fn probing_settled(&self, id: EndpointId, claim: SocketAddrV4) -> bool {
        let state = self.state();
        let settled = state.peers.get(&id).is_none_or(|peer| {
            peer.probing.is_none()
                && (peer.announced != Some(claim)
                    || !peer.budgets.probes.has(Instant::now().into_std()))
        });
        settled
            && self
                .started
                .probes_closing
                .load(std::sync::atomic::Ordering::Relaxed)
                == 0
    }

    #[cfg(test)]
    pub(crate) fn received(&self) -> usize {
        self.received.load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn ingress_len(&self) -> usize {
        self.ingress.len()
    }

    #[cfg(test)]
    pub(crate) fn proven_of(&self, id: EndpointId) -> Option<SocketAddrV4> {
        self.state().peers.get(&id).and_then(|p| p.proven)
    }

    #[cfg(test)]
    pub(crate) fn admits(&self, ip: Ipv4Addr) -> bool {
        self.ingress.admits(ip)
    }

    /// Whether the probe budget of the dialed peers holds its whole burst.
    #[cfg(test)]
    pub(crate) fn probe_budget_full(&self) -> bool {
        self.state().probes.full(std::time::Instant::now())
    }

    /// The Warren addresses `id`'s application connections have paths on.
    #[cfg(test)]
    pub(crate) fn warren_paths_of(&self, id: EndpointId) -> Vec<SocketAddrV4> {
        let conns = self
            .state()
            .peers
            .get_mut(&id)
            .map(Peer::live_app)
            .unwrap_or_default();
        conns
            .iter()
            .flat_map(|conn| {
                conn.paths()
                    .iter()
                    .filter_map(|path| match path.remote_addr() {
                        TransportAddr::Custom(custom) => parse_warren_addr(custom),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            })
            .collect()
    }
}

/// Records every application connection and the Warren addresses dialed.
#[derive(Debug, Clone)]
pub(crate) struct KeeperHooks(pub(crate) Keeper);

impl EndpointHooks for KeeperHooks {
    async fn before_connect<'a>(
        &'a self,
        remote_addr: &'a EndpointAddr,
        alpn: &'a [u8],
    ) -> BeforeConnectOutcome {
        if alpn != PATH_ALPN {
            let addrs: Vec<SocketAddrV4> = warren_addrs(&remote_addr.addrs).take(1).collect();
            if !addrs.is_empty() {
                self.0.app_supplied(remote_addr.id, &addrs);
            }
        }
        BeforeConnectOutcome::Accept
    }

    async fn after_handshake<'a>(&'a self, conn: &'a Connection) -> AfterHandshakeOutcome {
        if conn.alpn() != PATH_ALPN {
            self.0.register_app(conn);
        }
        AfterHandshakeOutcome::accept()
    }
}

/// The control protocol's handler: register it on the application's router
/// under [`PATH_ALPN`].
#[derive(Debug, Clone)]
pub struct PathProtocol(pub(crate) Keeper);

impl ProtocolHandler for PathProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        // A connection from an id the application holds no connection with
        // takes the queue only while half of it is free, so strangers dialing
        // in a loop never crowd out a connected peer's control connection.
        // A connection that finds no room is dropped, which closes it.
        let id = connection.remote_id();
        if self.0.has_app(id) || self.0.commands.capacity() > COMMAND_QUEUE / 2 {
            let _ = self.0.send(Command::Accepted(connection));
        }
        Ok(())
    }
}

/// Sends one message on a fresh stream of `conn`, waiting until the peer
/// acknowledged all of it (acknowledged, not read: a reader stopped meanwhile
/// loses it, which is why every announcement is sent again on each adopt).
async fn send_message(conn: &Connection, message: &Message) -> bool {
    let send = async {
        let mut stream = conn.open_uni().await.ok()?;
        stream.write_all(&encode(message)).await.ok()?;
        stream.finish().ok()?;
        stream.stopped().await.ok()?;
        Some(())
    };
    matches!(tokio::time::timeout(DIAL_BUDGET, send).await, Ok(Some(())))
}

/// Reads every message the peer sends on `conn` until it closes. One hello
/// per connection counts. A message is one short unidirectional stream that
/// must arrive within [`MESSAGE_BUDGET`], read one at a time; a
/// bidirectional stream is reset and a QUIC datagram dropped (between
/// messages: one that arrives during a read waits in the receive buffer).
/// The peer may open 100 of each stream type, as the handshake granted, all
/// held within the connection's receive window; after those,
/// [`MAX_MESSAGE_STREAMS`] unidirectional ones at a time and no
/// bidirectional one.
async fn read_messages(conn: Connection, keeper: Keeper) {
    conn.set_max_concurrent_bi_streams(0u32.into());
    conn.set_max_concurrent_uni_streams(MAX_MESSAGE_STREAMS.into());
    let from = conn.remote_id();
    let mut hello_seen = false;
    loop {
        let mut stream = tokio::select! {
            uni = conn.accept_uni() => match uni {
                Ok(stream) => stream,
                Err(_) => return,
            },
            bi = conn.accept_bi() => match bi {
                Ok((mut send, mut recv)) => {
                    let _ = send.reset(0u32.into());
                    let _ = recv.stop(0u32.into());
                    continue;
                }
                Err(_) => return,
            },
            // The control protocol has no datagrams, and QUIC keeps unread
            // ones up to the receive buffer when the application turned them
            // on for the whole endpoint.
            datagram = conn.read_datagram() => match datagram {
                Ok(_) => {
                    #[cfg(test)]
                    keeper
                        .started
                        .datagrams_dropped
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    continue;
                }
                Err(_) => return,
            },
        };
        let Ok(Ok(bytes)) =
            tokio::time::timeout(MESSAGE_BUDGET, stream.read_to_end(MAX_MESSAGE_LEN)).await
        else {
            let _ = stream.stop(0u32.into());
            continue;
        };
        match decode(&bytes) {
            Some(Message::Hello(addr)) if !hello_seen => {
                hello_seen = true;
                keeper.on_hello(from, addr);
            }
            Some(Message::Announce(addr)) => keeper.on_announce(from, addr),
            Some(Message::Poke) => keeper.request_dial_back(from),
            _ => {}
        }
    }
}

/// The keeper's task: owns the endpoint handle, the control connections and
/// every dial, probe and announcement. Ends when the [`crate::WarrenEndpoint`]
/// is dropped (its handle aborts it).
pub(crate) struct KeeperTask {
    pub(crate) endpoint: Endpoint,
    pub(crate) keeper: Keeper,
    pub(crate) commands: mpsc::Receiver<Command>,
    pub(crate) kit: ProbeKit,
    pub(crate) own: watch::Receiver<Option<SocketAddrV4>>,
    pub(crate) can_dial: watch::Receiver<bool>,
    /// Whether this endpoint calls in (off only for the tests that play a
    /// peer of an earlier version).
    pub(crate) calls_in: bool,
    /// Whether a connection that came back on Warren with a long drain to
    /// wait is closed for the application to connect again.
    pub(crate) restarts_after_gap: bool,
}

/// Counts a probe endpoint as closing until dropped.
#[cfg(test)]
struct ProbeClosing(Arc<Started>);

#[cfg(test)]
impl ProbeClosing {
    fn open(started: &Arc<Started>) -> Self {
        started
            .probes_closing
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self(Arc::clone(started))
    }
}

#[cfg(test)]
impl Drop for ProbeClosing {
    fn drop(&mut self) {
        self.0
            .probes_closing
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// What a finished background job tells the task.
pub(crate) enum Done {
    Probe(EndpointId, SocketAddrV4, Verdict),
    Regain(EndpointId),
    Control(EndpointId, Option<Connection>),
    Announce(EndpointId, Option<SocketAddrV4>, bool),
    Poke(EndpointId, bool),
    DialBack(EndpointId),
    CallIn(EndpointId, SocketAddrV4, Verdict),
}

/// A control connection the keeper holds, and the task reading it.
struct Held {
    conn: Connection,
    reader: tokio::task::AbortHandle,
}

impl Held {
    fn live(&self) -> bool {
        self.conn.close_reason().is_none()
    }

    fn close(self) {
        self.reader.abort();
        self.conn.close(0u32.into(), b"");
    }
}

/// The control connections held with one peer: at most the one this
/// endpoint dialed and the one the peer dialed. A newer connection of either
/// kind replaces the older at once, so a peer that dials in a loop holds one,
/// and when both sides dial at the same instant each keeps both, reads both,
/// and sends on the one it dialed.
#[derive(Default)]
struct Slots {
    ours: Option<Held>,
    theirs: Option<Held>,
}

impl Slots {
    /// The connection to send on: the one this endpoint dialed, else the
    /// peer's.
    fn live(&self) -> Option<&Connection> {
        [&self.ours, &self.theirs]
            .into_iter()
            .flatten()
            .find(|h| h.live())
            .map(|h| &h.conn)
    }

    fn put(slot: &mut Option<Held>, held: Held) {
        if let Some(old) = slot.replace(held) {
            old.close();
        }
    }

    fn close(self) {
        for held in [self.ours, self.theirs].into_iter().flatten() {
            held.close();
        }
    }
}

impl KeeperTask {
    pub(crate) async fn run(mut self) {
        // Accepted control connections waiting for their peer's application
        // connection: one per endpoint id, a newer one replacing the older.
        let mut pending: HashMap<EndpointId, (Held, Instant)> = HashMap::new();
        let mut readers: JoinSet<()> = JoinSet::new();
        let mut jobs: JoinSet<Done> = JoinSet::new();
        // Probe endpoints closing after their verdict was taken.
        let mut closing: JoinSet<()> = JoinSet::new();
        // The last address announced, for change detection only: what an
        // announcement says is the address at the time it is sent.
        let mut last_announced: Option<SocketAddrV4> = None;
        // Our tunnel could not carry QUIC since the last announcement: the
        // same address coming back must still be announced, or a peer that
        // let us go never learns we are back.
        let mut gapped = false;
        let mut tick = tokio::time::interval(TICK);
        loop {
            tokio::select! {
                command = self.commands.recv() => match command {
                    None => return,
                    Some(Command::Accepted(conn)) => {
                        let id = conn.remote_id();
                        // A peer the application holds a connection with is
                        // adopted whatever waits in pending; pending only
                        // holds ids the introduction policy accepts.
                        if self.keeper.has_app(id) {
                            let reader = readers.spawn(read_messages(conn.clone(), self.keeper.clone()));
                            self.adopt(id, Held { conn, reader }, false);
                        } else if !(self.keeper.introductions)(id)
                            || (!pending.contains_key(&id) && pending.len() >= MAX_PENDING)
                        {
                            conn.close(0u32.into(), b"");
                        } else {
                            let reader = readers.spawn(read_messages(conn.clone(), self.keeper.clone()));
                            if let Some((old, _)) = pending.insert(
                                id,
                                (Held { conn, reader }, Instant::now() + PENDING_HOLD),
                            ) {
                                old.close();
                            }
                        }
                    }
                    Some(Command::Opened(conn)) => {
                        let id = conn.remote_id();
                        let reader = readers.spawn(read_messages(conn.clone(), self.keeper.clone()));
                        self.adopt(id, Held { conn, reader }, true);
                    }
                    Some(Command::Closed(id)) => {
                        if !self.keeper.has_app(id) {
                            self.keeper.forget_if_idle(id, true);
                        }
                    }
                    Some(Command::DialBack(id)) => {
                        #[cfg(test)]
                        self.keeper
                            .started
                            .dial_backs
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        jobs.spawn(dial_back(self.endpoint.clone(), self.keeper.clone(), id));
                    }
                },
                Some(done) = jobs.join_next(), if !jobs.is_empty() => {
                    if let Ok(done) = done {
                        self.on_done(&mut readers, &mut closing, done);
                    }
                }
                Some(_) = closing.join_next(), if !closing.is_empty() => {}
                Some(_) = readers.join_next(), if !readers.is_empty() => {}
                _ = tick.tick() => {
                    // A move is announced and introduced. A tunnel gap that
                    // gives the same address back is not a move, but its end
                    // is announced too: the peer may have let us go meanwhile,
                    // and the regain backoffs restart so the Warren path comes
                    // back within a tick and a dial.
                    let own = *self.own.borrow();
                    if own.is_none() && last_announced.is_some() {
                        gapped = true;
                    }
                    if let Some(own) = own
                        && (last_announced != Some(own) || gapped)
                    {
                        last_announced = Some(own);
                        gapped = false;
                        let mut state = self.keeper.state();
                        for peer in state.peers.values_mut() {
                            peer.announce_pending = true;
                            peer.regain.reset();
                            peer.call_in.reset();
                        }
                    }
                    self.keeper.ingress.prune();
                    self.promote_pending(&mut pending);
                    self.work(&mut jobs);
                }
            }
        }
    }

    /// Holds `held` as the control connection `ours` (dialed here) or the
    /// peer's, in the peer's entry, closing the one it replaces; with no
    /// entry it is closed. The redial backoff is not reset here: only a
    /// delivered announcement shows a connection works.
    fn adopt(&self, id: EndpointId, held: Held, ours: bool) {
        let mut state = self.keeper.state();
        let Some(peer) = state.peers.get_mut(&id) else {
            drop(state);
            held.close();
            return;
        };
        Slots::put(
            if ours {
                &mut peer.controls.ours
            } else {
                &mut peer.controls.theirs
            },
            held,
        );
        peer.announce_pending = true;
        peer.speaks_control = true;
        if ours {
            peer.control.busy = false;
        }
    }

    /// Keeps an accepted control connection once the same peer holds an
    /// application connection; closes it if none comes in time.
    fn promote_pending(&self, pending: &mut HashMap<EndpointId, (Held, Instant)>) {
        let now = Instant::now();
        let ids: Vec<EndpointId> = pending.keys().copied().collect();
        for id in ids {
            let Some((held, deadline)) = pending.remove(&id) else {
                continue;
            };
            if !held.live() {
                held.close();
            } else if self.keeper.has_app(id) {
                self.adopt(id, held, false);
            } else if deadline > now {
                pending.insert(id, (held, deadline));
            } else {
                held.close();
            }
        }
    }

    fn on_done(&self, readers: &mut JoinSet<()>, closing: &mut JoinSet<()>, done: Done) {
        match done {
            Done::Probe(id, addr, verdict) => {
                // Counted before the probe slot frees, so that no reader sees
                // the probing over while its endpoint still has a close to send.
                #[cfg(test)]
                let closed = ProbeClosing::open(&self.keeper.started);
                self.keeper.probe_done(id, addr, verdict.reached);
                closing.spawn(async move {
                    verdict.close().await;
                    #[cfg(test)]
                    drop(closed);
                });
            }
            Done::Regain(id) => {
                if let Some(p) = self.keeper.state().peers.get_mut(&id) {
                    p.regain.busy = false;
                }
            }
            Done::Control(id, conn) => {
                if let Some(p) = self.keeper.state().peers.get_mut(&id) {
                    p.control.busy = false;
                }
                if let Some(conn) = conn {
                    // Every control connection is read: the peer sends on
                    // whichever one it holds, and QUIC acknowledges what no
                    // reader ever sees.
                    let reader = readers.spawn(read_messages(conn.clone(), self.keeper.clone()));
                    self.adopt(id, Held { conn, reader }, true);
                }
            }
            Done::Announce(id, own, delivered) => {
                if let Some(p) = self.keeper.state().peers.get_mut(&id) {
                    p.announce_pending |= !delivered;
                    if delivered {
                        p.delivered_own = Some(own);
                        p.control.reset();
                    }
                }
            }
            // A delivered poke ends nothing: the peer's dial-back, which makes
            // iroh select again, completes its handshake later, and a name
            // routed again before that would hold the lost path through the
            // very selection meant to drop it. A withdrawn name comes back
            // only through `prove`, once an address reaches the peer.
            Done::Poke(id, _delivered) => {
                if let Some(p) = self.keeper.state().peers.get_mut(&id) {
                    p.poke.busy = false;
                }
            }
            Done::DialBack(id) => self.keeper.dial_back_done(id),
            Done::CallIn(id, addr, verdict) => {
                self.keeper.call_in_done(id, addr, verdict.reached);
                closing.spawn(verdict.close());
            }
        }
    }

    /// One pass over the peers, starting whatever is due. The table is
    /// bounded ([`MAX_PEERS`]); the lock is held only to plan, never across
    /// an await, and the addresses other peers are seen from are gathered
    /// outside it.
    fn work(&self, jobs: &mut JoinSet<Done>) {
        let now = Instant::now();
        let can_dial = *self.can_dial.borrow();
        let own = *self.own.borrow();
        // Where each peer's Warren paths are seen from: an address another
        // peer's traffic comes from is never probed for someone else, and a
        // peer's own traffic arriving on a validated path proves that very
        // address is its own.
        let snapshot: Vec<(EndpointId, Vec<Connection>)> = {
            let mut state = self.keeper.state();
            state
                .peers
                .iter_mut()
                .map(|(id, p)| (*id, p.live_app()))
                .collect()
        };
        let mut observed: HashMap<SocketAddrV4, EndpointId> = HashMap::new();
        let mut seen: HashMap<(EndpointId, Ipv4Addr), SocketAddrV4> = HashMap::new();
        for (id, conns) in &snapshot {
            for conn in conns {
                for path in conn.paths().iter() {
                    if let TransportAddr::Custom(custom) = path.remote_addr()
                        && let Some(addr) = parse_warren_addr(custom)
                    {
                        observed.insert(addr, *id);
                        seen.insert((*id, *addr.ip()), addr);
                    }
                }
            }
        }
        let mut idle = Vec::new();
        let mut rejoined = false;
        let mut restart: Vec<Connection> = Vec::new();
        let mut plan: Vec<(EndpointId, Job)> = Vec::new();
        let mut asks: Vec<Ask> = Vec::new();
        let mut effects = Effects::default();
        {
            let mut guard = self.keeper.state();
            let state = &mut *guard;

            // Each address a peer announces as its own while its traffic is
            // seen on that IP: never probed on another peer's word.
            let vouched: HashMap<SocketAddrV4, EndpointId> = state
                .peers
                .iter()
                .filter_map(|(id, p)| {
                    p.announced
                        .filter(|a| seen.contains_key(&(*id, *a.ip())))
                        .map(|a| (a, *id))
                })
                .collect();
            for (id, peer) in &mut state.peers {
                if peer.introduced.is_some_and(|(_, until)| until <= now)
                    && let Some((ip, _)) = peer.introduced.take()
                {
                    effects.withdraw.push(ip);
                }
                let app = peer.live_app();
                if app.is_empty() {
                    if peer.created.elapsed() >= UNCONNECTED_GRACE {
                        idle.push(*id);
                    }
                    continue;
                }
                for tracked in &mut peer.app {
                    let Some(conn) = tracked.handle.upgrade() else {
                        continue;
                    };
                    let Some(stall) = tracked.observe(&conn, now) else {
                        continue;
                    };
                    rejoined = true;
                    if self.restarts_after_gap {
                        restart.push(conn);
                    } else {
                        tracked.stalled = Some(stall);
                    }
                }
                let control = peer.controls.live().cloned();
                let control = control.as_ref();
                let we_dialed = app.iter().any(|c| c.side().is_client());
                if control.is_none() && we_dialed && peer.control.due(now) {
                    peer.control.start(now);
                    plan.push((*id, Job::Control));
                }
                if let Some(control) = control {
                    if peer.announce_pending {
                        peer.announce_pending = false;
                        plan.push((*id, Job::Announce(control.clone(), own)));
                    }
                    if peer.release && peer.poke.due(now) {
                        peer.poke.start(now);
                        plan.push((*id, Job::Poke(control.clone())));
                    }
                }
                let direct = app
                    .iter()
                    .filter(|c| c.side().is_client())
                    .all(is_warren_direct);
                if direct {
                    peer.loss.direct(now);
                    peer.regain.reset();
                    peer.rejoinable = false;
                    peer.released_own_gap = false;
                    // Back on a Warren path that iroh validated with the
                    // peer's keys (its call-in brought it back): the release
                    // is over, unless the peer's latest word is that it has
                    // no Warren address.
                    if we_dialed && peer.announced.is_some() {
                        peer.release = false;
                    }
                } else if we_dialed && peer.name.is_some() {
                    // The hold ends at its limit whoever's tunnel lost the
                    // path; the share of it spent in our own gap says
                    // whether the path is obtainable again once our tunnel
                    // carries QUIC.
                    if let Some(own_gap) = peer.loss.lost_tick(now, can_dial)
                        && !peer.release
                    {
                        peer.release = true;
                        peer.released_own_gap = own_gap;
                    }
                    if can_dial && peer.released_own_gap && peer.release && !peer.rejoinable {
                        // Released during our own gap, which ended: the peer
                        // never moved, its Warren path is obtainable again.
                        peer.released_own_gap = false;
                        peer.rejoinable = true;
                        rejoined = true;
                    }
                } else {
                    peer.loss.idle(now);
                }
                // A connection the peer dialed comes back on Warren only when
                // the peer's iroh selects Warren again, which takes a new
                // connection from us over Warren: a call-in. Only the side
                // that dialed opens paths, so nothing we hold or select can
                // bring it back.
                let serving: Vec<&Connection> =
                    app.iter().filter(|c| c.side().is_server()).collect();
                let mut calling_in = false;
                if !serving.is_empty() {
                    if serving.iter().any(|c| is_warren_direct(c)) {
                        peer.call_in.reset();
                    } else if self.calls_in
                        && can_dial
                        && peer.call_in.due(now)
                        // One handshake toward the peer at a time: a probe
                        // and a call-in of one address cannot both hold its
                        // datagrams.
                        && peer.probing.is_none()
                        // The peer's word that it has no address may be stale
                        // for a while, never for long (see the constant).
                        && peer.no_address_since.is_none_or(|since| {
                            now.saturating_duration_since(since) < CALL_IN_NO_ADDRESS_LIMIT
                        })
                        && let Some((target, proven)) = peer.call_in_target()
                        // Like a probe, a call-in never goes to an address
                        // another peer is bound to, seen from or vouches
                        // for: while it runs, the transport hands every
                        // datagram from its target to it instead of iroh.
                        && state.claims.get(&target).is_none_or(|owner| owner == id)
                        && observed.get(&target).is_none_or(|o| o == id)
                        && vouched.get(&target).is_none_or(|o| o == id)
                    {
                        asks.push(Ask {
                            id: *id,
                            kind: AskKind::CallIn(target),
                            proven,
                        });
                        calling_in = true;
                    }
                }
                // A lost Warren selection is held for a regain only for a peer
                // that can take part in one: one that ever held a control
                // connection with us, which carries its announcement, our poke
                // and its dial-back. iroh 1.5 selects a path again only on a
                // path event or a new connection, so a hold such a peer cannot
                // end would outlive the path, and new connections to it would
                // follow a path that is gone. For any other peer the path's
                // own end lets iroh select the relay.
                if let Some(name) = peer.name {
                    if !peer.release && peer.speaks_control {
                        effects.names_add.push(name);
                    } else {
                        effects.names_remove.push(name);
                    }
                }
                if let Some(announced) = peer.announced
                    && peer.proven != Some(announced)
                {
                    let claimed_by_other = state
                        .claims
                        .get(&announced)
                        .is_some_and(|owner| owner != id);
                    let seen_from_other = observed.get(&announced).is_some_and(|o| o != id)
                        || vouched.get(&announced).is_some_and(|o| o != id);
                    let clock = now.into_std();
                    let may_probe = peer.probing.is_none()
                        && can_dial
                        && peer.probe.due(now)
                        // Our own new address reaches the peer first (its
                        // announcement introduces it), or the peer drops the
                        // probe and the token is lost.
                        && (own.is_none() || peer.delivered_own == Some(own))
                        // A claimant of an address bound to another peer
                        // waits: no token is spent, and the address is never
                        // probed while it stays bound elsewhere.
                        && !claimed_by_other
                        && !seen_from_other;
                    if peer.name.is_none() {
                        // Nothing is routed to a peer we only accepted, and
                        // the paths iroh lists do not prove an address: one
                        // is recorded as it stands when iroh registers it,
                        // which a peer that spoofs its source can move
                        // before its validation. The announced address is
                        // proven like a dialed peer's, by a handshake with
                        // the peer's key over it alone, and only once the
                        // peer's own traffic is seen on its IP.
                        // A call-in that reaches the peer proves the address
                        // as well (see `call_in_done`): no proof runs beside
                        // one.
                        if may_probe
                            && !peer.call_in.busy
                            && !calling_in
                            && seen.contains_key(&(*id, *announced.ip()))
                        {
                            asks.push(Ask {
                                id: *id,
                                kind: AskKind::Proof(announced),
                                proven: false,
                            });
                        }
                    } else if may_probe
                        && peer.budgets.probes.has(clock)
                        && state.probes.take(clock)
                    {
                        peer.budgets.probes.take(clock);
                        peer.probe.start(now);
                        peer.probing = Some(announced);
                        state.claims.insert(announced, *id);
                        plan.push((*id, Job::Probe(announced)));
                    }
                }
                let unselected_warren = !direct
                    && app
                        .iter()
                        .filter(|c| c.side().is_client())
                        .any(lists_unselected_warren);
                if !direct
                    && we_dialed
                    && can_dial
                    && wants_regain(peer.release, unselected_warren)
                    && peer.name.is_some()
                    && peer.regain.due(now)
                {
                    peer.regain.start(now);
                    let clients: Vec<Connection> =
                        app.into_iter().filter(|c| c.side().is_client()).collect();
                    plan.push((*id, Job::Regain(clients)));
                }
            }
            plan.extend(grant(state, asks, now));
            state.restarted.retain(|c| c.upgrade().is_some());
            for conn in &restart {
                if state.restarted.len() == MAX_RESTARTED {
                    state.restarted.pop_front();
                }
                state.restarted.push_back(conn.weak_handle());
            }
        }
        // Closed after the lock, and recorded before the watch moves, so a
        // waiter that wakes finds the restart.
        for conn in restart {
            conn.close(RESTART_AFTER_GAP.into(), b"restart after gap");
        }
        if rejoined {
            self.keeper.rejoin.send_modify(|n| *n = n.wrapping_add(1));
        }
        self.keeper.apply(effects);
        for id in idle {
            self.keeper.forget_if_idle(id, false);
        }
        for (id, job) in plan {
            self.spawn(jobs, id, job);
        }
    }

    fn spawn(&self, jobs: &mut JoinSet<Done>, id: EndpointId, job: Job) {
        let endpoint = self.endpoint.clone();
        match job {
            Job::Control => {
                jobs.spawn(async move {
                    let dialed = tokio::time::timeout(
                        DIAL_BUDGET,
                        endpoint.connect(EndpointAddr::from_parts(id, []), PATH_ALPN),
                    )
                    .await;
                    Done::Control(id, dialed.ok().and_then(Result::ok))
                });
            }
            Job::Announce(control, own) => {
                jobs.spawn(async move {
                    let delivered = send_message(&control, &Message::Announce(own)).await;
                    Done::Announce(id, own, delivered)
                });
            }
            Job::Poke(control) => {
                jobs.spawn(
                    async move { Done::Poke(id, send_message(&control, &Message::Poke).await) },
                );
            }

            Job::Probe(addr) => {
                #[cfg(test)]
                self.keeper
                    .started
                    .probes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((id, addr));
                let kit = self.kit.clone();
                jobs.spawn(async move { Done::Probe(id, addr, reaches(&kit, id, addr).await) });
            }
            Job::Regain(clients) => {
                let keeper = self.keeper.clone();
                jobs.spawn(async move {
                    regain(&endpoint, &keeper, id, &clients).await;
                    Done::Regain(id)
                });
            }
            Job::CallIn(addr) => {
                #[cfg(test)]
                self.keeper
                    .started
                    .call_ins
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((id, addr));
                let kit = self.kit.clone();
                let identity = endpoint.secret_key().clone();
                jobs.spawn(async move {
                    Done::CallIn(id, addr, call_in(&kit, identity, id, addr).await)
                });
            }
        }
    }
}

/// A handshake a peer is due for that draws on a shared budget.
struct Ask {
    id: EndpointId,
    kind: AskKind,
    /// Toward the address a handshake already proved for the peer.
    proven: bool,
}

#[derive(Clone, Copy)]
enum AskKind {
    CallIn(SocketAddrV4),
    /// The proof of an address an accepted peer announced on the IP its
    /// traffic comes from.
    Proof(SocketAddrV4),
}

/// Grants the asks the budgets allow. Each spends from the peer's own
/// bucket (the call-in one toward its proven address, the probe one toward
/// any other), then from a shared budget: the call-in one for a handshake
/// a peer's own traffic points at, the aimed one for a call-in nothing
/// proved. The peer served longest ago goes first, a peer never served
/// counting from its admission, so a stranger admitted later never goes
/// before a peer that waits, and peers that keep asking take turns.
fn grant(state: &mut State, mut asks: Vec<Ask>, now: Instant) -> Vec<(EndpointId, Job)> {
    let clock = now.into_std();
    asks.sort_by_key(|ask| {
        state
            .peers
            .get(&ask.id)
            .map(|peer| peer.served.unwrap_or(peer.created))
    });
    let mut plan = Vec::new();
    for ask in asks {
        let (AskKind::CallIn(target) | AskKind::Proof(target)) = ask.kind;
        if state
            .claims
            .get(&target)
            .is_some_and(|owner| *owner != ask.id)
        {
            continue;
        }
        let Some(peer) = state.peers.get_mut(&ask.id) else {
            continue;
        };
        let settled = peer.settled(now);
        let own = if ask.proven {
            &mut peer.budgets.call_ins
        } else {
            &mut peer.budgets.probes
        };
        let shared = match ask.kind {
            AskKind::CallIn(_) if !ask.proven => &mut state.aimed,
            _ => &mut state.call_ins,
        };
        if !own.has(clock) || !shared.take(clock, settled) {
            continue;
        }
        own.take(clock);
        peer.served = Some(now);
        match ask.kind {
            AskKind::CallIn(target) => {
                // Patient for as long as a connection outlives a silent
                // gap, then at the pace of every other attempt: a peer the
                // relay alone carries for good costs a call-in every 30 s.
                let max = if peer.call_in.tries < CALL_IN_PATIENT_TRIES {
                    CALL_IN_MAX_BACKOFF
                } else {
                    MAX_BACKOFF
                };
                peer.call_in.start_within(now, CALL_IN_FIRST_BACKOFF, max);
                plan.push((ask.id, Job::CallIn(target)));
            }
            AskKind::Proof(target) => {
                peer.probe.start(now);
                peer.probing = Some(target);
                state.claims.insert(target, ask.id);
                plan.push((ask.id, Job::Probe(target)));
            }
        }
    }
    plan
}

enum Job {
    Control,
    Announce(Connection, Option<SocketAddrV4>),
    Poke(Connection),
    Probe(SocketAddrV4),
    Regain(Vec<Connection>),
    CallIn(SocketAddrV4),
}

/// Dials a control connection to the peer by id. It goes out along the
/// remote's selected path, the lost Warren path the selector kept, routed to
/// the peer's proven address; its arrival makes iroh reopen that path on
/// `clients`. Held until one of them runs over Warren.
async fn regain(endpoint: &Endpoint, keeper: &Keeper, peer: EndpointId, clients: &[Connection]) {
    let target = EndpointAddr::from_parts(peer, std::iter::empty());
    let Ok(Ok(control)) =
        tokio::time::timeout(DIAL_BUDGET, endpoint.connect(target, PATH_ALPN)).await
    else {
        return;
    };
    // The peer may take this connection as its control one, so it is read.
    // Landed on the relay, it opened nothing and is not held.
    let warren = is_warren_direct(&control);
    read_during(&control, keeper, async {
        if warren {
            let _ = tokio::time::timeout(HOLD_BUDGET, async {
                while !clients.iter().any(is_warren_direct) {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await;
        }
    })
    .await;
    control.close(0u32.into(), b"");
}

/// Dials the peer back by id, which reopens the Warren path on its
/// connections, and reads what it sends for a moment.
pub(crate) async fn dial_back(endpoint: Endpoint, keeper: Keeper, id: EndpointId) -> Done {
    if let Ok(Ok(conn)) = tokio::time::timeout(
        DIAL_BUDGET,
        endpoint.connect(EndpointAddr::from_parts(id, []), PATH_ALPN),
    )
    .await
    {
        read_during(
            &conn,
            &keeper,
            tokio::time::sleep(Duration::from_millis(200)),
        )
        .await;
        conn.close(0u32.into(), b"");
    }
    Done::DialBack(id)
}

/// Reads `conn` while `hold` runs, inside the caller's task: a reader spawned
/// apart would hold the connection open after the job that dialed it was
/// aborted with the keeper.
async fn read_during(conn: &Connection, keeper: &Keeper, hold: impl Future<Output = ()>) {
    tokio::select! {
        () = read_messages(conn.clone(), keeper.clone()) => {}
        () = hold => {}
    }
}

/// The first-contact hello, on a control connection of its own over the
/// relay, sent before the Warren path is first tried so a peer under
/// [`crate::IngressPolicy::KnownPeers`] admits our IP. `true` once the peer
/// read it.
pub(crate) async fn introduce(
    endpoint: &Endpoint,
    relay_only: EndpointAddr,
    own: SocketAddrV4,
) -> bool {
    let Ok(Ok(conn)) =
        tokio::time::timeout(DIAL_BUDGET, endpoint.connect(relay_only, PATH_ALPN)).await
    else {
        return false;
    };
    let delivered = send_message(&conn, &Message::Hello(Some(own))).await;
    conn.close(0u32.into(), b"");
    delivered
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    #[test]
    fn the_v1_wire_form_is_version_kind_count_then_one_address() {
        let addr = a("95.216.30.1:50123");

        assert_eq!(
            encode(&Message::Announce(Some(addr))),
            vec![1, 1, 1, 95, 216, 30, 1, 0xC3, 0xCB]
        );
        assert_eq!(encode(&Message::Announce(None)), vec![1, 1, 0]);
        assert_eq!(
            encode(&Message::Hello(Some(addr))),
            vec![1, 2, 1, 95, 216, 30, 1, 0xC3, 0xCB]
        );
        assert_eq!(encode(&Message::Poke), vec![1, 3, 0]);
        assert_eq!(
            decode(&encode(&Message::Announce(Some(addr)))),
            Some(Message::Announce(Some(addr)))
        );
        assert_eq!(decode(&[1, 3, 0]), Some(Message::Poke));
    }

    /// Ticks of `TICK` from `start`, `can_dial` per tick, until the hold
    /// limit is reached: the tick count and whether our own gap took most of
    /// the hold.
    fn run_clock(pattern: impl Fn(u32) -> bool, max_ticks: u32) -> Option<(u32, bool)> {
        let start = Instant::now();
        let mut clock = LossClock::default();
        for i in 0..max_ticks {
            if let Some(own_gap) = clock.lost_tick(start + TICK * i, pattern(i)) {
                return Some((i, own_gap));
            }
        }
        None
    }

    fn limit_ticks() -> u32 {
        u32::try_from(HOLD_LIMIT.as_millis() / TICK.as_millis()).unwrap()
    }

    #[test]
    fn an_own_gap_split_by_one_tick_up_phases_ends_the_hold_at_its_limit() {
        // 3 s gaps (6 ticks), each followed by one dialable tick.
        let (ticks, own_gap) = run_clock(|i| i % 7 == 6, 1_000).expect("released");
        assert!(own_gap, "our own gap took most of the hold");
        assert!(
            ticks <= limit_ticks() + 1,
            "released at tick {ticks}, the limit is {} ticks",
            limit_ticks()
        );
    }

    #[test]
    fn alternating_dialable_and_gapped_ticks_end_the_hold_at_its_limit() {
        let (ticks, own_gap) = run_clock(|i| i % 2 == 0, 1_000).expect("released");
        assert!(!own_gap, "the peer was out of reach for half of it");
        assert!(ticks <= limit_ticks() + 1, "released at tick {ticks}");
    }

    #[test]
    fn a_single_late_tick_adds_at_most_the_step_cap() {
        let start = Instant::now();
        let mut clock = LossClock::default();
        assert_eq!(clock.lost_tick(start, true), None);
        assert_eq!(
            clock.lost_tick(start + Duration::from_secs(120), true),
            None
        );
        assert_eq!(clock.lost_for, LOSS_STEP_CAP);
    }

    #[test]
    fn a_direct_path_clears_both_counts_and_a_proof_only_the_lost_one() {
        let start = Instant::now();
        let mut clock = LossClock::default();
        for i in 0..10 {
            clock.lost_tick(start + TICK * i, i % 2 == 0);
        }
        assert!(clock.lost_for > Duration::ZERO && clock.own_gap_for > Duration::ZERO);
        let gap = clock.own_gap_for;
        clock.proven();
        assert_eq!((clock.lost_for, clock.own_gap_for), (Duration::ZERO, gap));
        clock.direct(start + TICK * 10);
        assert_eq!(
            (clock.lost_for, clock.own_gap_for),
            (Duration::ZERO, Duration::ZERO)
        );
    }

    #[test]
    fn a_released_peer_with_an_unselected_warren_path_is_regained() {
        assert!(wants_regain(false, false), "a held selection is regained");
        assert!(
            wants_regain(true, true),
            "a Warren path the peer's call-in opened after iroh selected stays unselected \
             until a new connection: a released peer is dialed by id for it"
        );
        assert!(
            !wants_regain(true, false),
            "a released peer with no Warren path listed waits for its call-in"
        );
    }

    #[test]
    fn the_regain_worst_case_is_a_tick_three_dials_and_one_backoff() {
        assert_eq!(REGAIN_WORST_CASE, Duration::from_millis(13_500));
    }

    #[test]
    fn an_empty_announcement_says_the_peer_has_no_warren_address() {
        assert_eq!(decode(&[1, 1, 0]), Some(Message::Announce(None)));
    }

    #[test]
    fn a_malformed_message_is_refused() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[2, 1, 0]), None, "unknown version");
        assert_eq!(decode(&[1, 9, 0]), None, "unknown kind");
        assert_eq!(decode(&[1, 1, 1, 1, 2, 3]), None, "short body");
        assert_eq!(
            decode(&[1, 3, 1, 1, 2, 3, 4, 5, 6]),
            None,
            "a poke carries no address"
        );
        let mut long = encode(&Message::Announce(Some(a("95.216.30.1:50000"))));
        long.push(0);
        assert_eq!(decode(&long), None, "trailing bytes");
    }

    #[test]
    fn a_message_with_more_than_one_address_is_refused() {
        let two = [
            1, 1, 2, 95, 216, 30, 1, 0xC3, 0xCB, 51, 15, 20, 1, 0xEE, 0x48,
        ];

        assert_eq!(decode(&two), None, "one forwarded socket, one address");
    }

    fn nth(i: usize) -> EndpointId {
        let mut bytes = [1u8; 32];
        bytes[..8].copy_from_slice(&u64::try_from(i).unwrap().to_le_bytes());
        iroh::SecretKey::from_bytes(&bytes).public()
    }

    #[test]
    fn a_full_table_evicts_the_stalest_inbound_peer_for_a_dialed_one() {
        let mut state = State::default();
        let mut effects = Effects::default();
        for i in 0..MAX_PEERS {
            assert!(state.entry(nth(i), i % 2 == 0, &mut effects).is_some());
        }
        let stalest = nth(1);
        state.peers.get_mut(&stalest).unwrap().last_useful =
            Instant::now() - Duration::from_secs(60);

        assert!(
            state.entry(nth(MAX_PEERS), false, &mut effects).is_none(),
            "an inbound newcomer is refused"
        );
        assert!(
            state
                .entry(nth(MAX_PEERS + 1), true, &mut effects)
                .is_some(),
            "a dialed one gets room"
        );
        assert_eq!(state.peers.len(), MAX_PEERS);
        assert!(
            !state.peers.contains_key(&stalest),
            "the stalest inbound peer went"
        );
        assert!(
            (0..MAX_PEERS)
                .step_by(2)
                .all(|i| state.peers.contains_key(&nth(i))),
            "no dialed peer went"
        );
    }

    #[test]
    fn a_peer_that_comes_back_finds_its_budgets_as_it_left_them() {
        let mut state = State::default();
        let mut effects = Effects::default();
        let now = std::time::Instant::now();
        let peer = state.entry(nth(1), true, &mut effects).unwrap();
        for _ in 0..3 {
            assert!(peer.budgets.probes.take(now));
        }
        assert!(peer.budgets.hellos.take(now));

        state.remove(nth(1), &mut effects);
        let peer = state.entry(nth(1), true, &mut effects).unwrap();

        assert!(
            !peer.budgets.probes.has(now),
            "the probe budget is still spent"
        );
        assert!(!peer.budgets.hellos.full(now), "and so is the hello one");
    }

    fn call_in_ask(id: EndpointId) -> Ask {
        Ask {
            id,
            kind: AskKind::CallIn(a("95.216.30.1:50000")),
            proven: true,
        }
    }

    #[test]
    fn newly_admitted_peers_leave_half_of_a_shared_budget_to_settled_ones() {
        let mut state = State::default();
        let mut effects = Effects::default();
        let now = Instant::now();
        let settled = nth(0);
        state.entry(settled, false, &mut effects).unwrap().created =
            now.checked_sub(SETTLED_AFTER).unwrap();
        let newcomers: Vec<EndpointId> = (1..=30).map(nth).collect();
        for id in &newcomers {
            state.entry(*id, false, &mut effects).unwrap();
        }

        let first = grant(
            &mut state,
            newcomers.iter().copied().map(call_in_ask).collect(),
            now,
        );
        let mut again: Vec<Ask> = newcomers.iter().copied().map(call_in_ask).collect();
        again.push(call_in_ask(settled));
        let second = grant(&mut state, again, now);

        assert_eq!(first.len(), 8, "newcomers take half of a burst of 16");
        assert_eq!(
            second.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            vec![settled],
            "the rest goes to the peer that was there before them"
        );
    }

    #[test]
    fn peers_that_keep_asking_take_a_shared_budget_in_turn() {
        let mut state = State {
            call_ins: Shared::new(1.0, 1.0),
            ..State::default()
        };
        let mut effects = Effects::default();
        let now = Instant::now();
        let ids: Vec<EndpointId> = (0..4).map(nth).collect();
        for id in &ids {
            state.entry(*id, false, &mut effects).unwrap().created =
                now.checked_sub(SETTLED_AFTER).unwrap();
        }

        let mut served = Vec::new();
        for round in 0..4 {
            let at = now + Duration::from_secs(round);
            let granted = grant(
                &mut state,
                ids.iter().copied().map(call_in_ask).collect(),
                at,
            );
            assert_eq!(granted.len(), 1, "one token a second");
            served.push(granted[0].0);
        }

        served.sort_by_key(|id| *id.as_bytes());
        let mut all = ids.clone();
        all.sort_by_key(|id| *id.as_bytes());
        assert_eq!(served, all, "each peer was served once in four seconds");
    }

    #[test]
    fn a_message_never_renders_its_address() {
        let rendered = format!("{:?}", Message::Hello(Some(a("95.216.30.1:50123"))));

        assert!(!rendered.contains("95.216"), "{rendered}");
        assert!(!rendered.contains("50123"), "{rendered}");
    }

    #[test]
    fn only_warren_custom_addresses_are_warren() {
        assert!(is_warren_addr(&warren_transport_addr(a(
            "95.216.30.1:50000"
        ))));
        assert!(!is_warren_addr(&TransportAddr::Ip(
            "95.216.30.1:50000".parse().unwrap()
        )));
    }
}
