# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it leaves
the pre-release `0.0.x` line.

## [Unreleased]

### Added

- `WarrenClient::fetch_fleet` reads the signed exit list and the signed
  multihop directory at once and answers a `Fleet`: both documents, plus
  `vouched_exits` and `vouched_entries`, the nodes both of them name and so
  the ones an app may dial. A pinned datapath started within half a minute of
  that read dials from it instead of reading both again.
- `TokenManager::refresh_announcing` calls back as soon as a dial has nothing
  more to wait for: at once when the current epoch is in stock, else once its
  batch is minted, the later epochs still coming.
- `transport::MAX_RESPONSE_LEN` (8 MiB), past which both bundled transports
  refuse an answer, and `reqwest_transport::read_body`, which counts it once
  decompressed. A caller with its own `reqwest` client reads its answers with
  it.
- Authentication `/v2` (warren-core doc 120). The wallet seed also derives
  the account's post-quantum login key and the public half of its anchor
  (`WarrenIdentity::account_keys`, frozen by `vectors/key_derivation_v1.json`).
  A client built by `WarrenClient::builder` logs in at its first signed call,
  registers the account's key set first when the API holds none, and signs
  every call with the session the login granted, renewed before it ends and
  replaced once when the API answers `session_expired`. The composite key
  signs a login or a registration, never a request. An API without `/v2`
  keeps the client on `/v1` for the process, naming its version in
  `X-Warren-Client`. A `401 update_required` is `ClientError::UpdateRequired`
  and `FfiError::UpdateRequired`. A device revocation is signed by the
  account key set under `/v2`, and a client under `/v2` believes only that
  statement. `account_public_keys_from_mnemonic` gives the FFI the two public
  keys a phrase derives.
- The node proof `/v2` (plan rules R16 and R17). A `/v3` directory names each
  node's identity key set (`VerifiedDirectory::node_identities`); a dial to a
  node it names with a key beyond the Ed25519 TLS one requires that node to
  prove the set in band on the dialed connection, before the setup reply is
  read, and refuses it with `MultihopError::RelayIdentity` otherwise (no
  proof, a proof made on another connection or by another key set). A node
  named by its Ed25519 key alone, and every node of a directory read under
  `/v2`, is dialed as before. `MultihopClientTunnel::with_node_identities`
  takes the book a client fills from each directory it verifies.
- An account that moved to another recovery phrase (decision D17) answers
  `401 account_closed`: `ClientError::AccountClosed` and
  `FfiError::AccountClosed`. It is terminal: the client logs in no more and
  every later signed call returns it at once.
- The signed documents are read from their `/v3` routes under the composite
  anchors of the build's channel (`trust_anchors`): the relay list
  (`/v3/exits`), the three issuer directories (`/v3/tokens/keys`,
  `/v3/port-entitlements/keys`, `/v3/browser-proxy/keys`) and the multi-hop
  directory, through the contract's rule (`warren_contract::v3_read`). The
  legacy route is read only when a `/v3` route answers `404`; a document
  the anchors refuse is `ClientError::DocumentRefused`, and another status
  `ClientError::ServerStatus`, never a read of the legacy route. The client
  follows each anchor's succession chain
  (`/v3/anchors/{anchor}/succession`) with its first `/v3` read, whose
  document it judges only under what the chains reached, and after a refused
  document, which it then verifies once more, and keeps the
  generation it reached in an `AnchorStore` (`FileAnchorStore`, or
  `InMemoryAnchorStore` by default) set with
  `WarrenClientBuilder::anchor_store`; a store never trades a chain for one
  behind it or a fork of it (`warren_api::followed::keep_reached`). A fresh
  `/v3` relay list or directory makes the route KEM key envelope required
  under the server anchor at the generation followed
  (`CompositeServer::learned_followed`).
  `WarrenApiClient::read_v3` takes any other `/v3` document under the same
  anchors, and `exit_offers_seal_at` is re-exported at the crate root.
- The `/v3` fallback is sticky (`warren_contract::v3_read::read_v3_sticky`,
  contract `ad4ca5a`). Once a client has verified and taken a document from
  a `/v3` route, a later `404` there is `ClientError::DocumentWithdrawn`,
  never a read of the legacy route. One mark per route, set only by a
  document that passed its verifier and the caller's policy (expiry,
  generation floor), and never cleared. The marks sit beside the followed
  anchors, one set per environment (`FollowedAnchors::v3_seen`), and the
  anchor store keeps them (`AnchorStore::load_seen` and `store_seen`;
  `FileAnchorStore` writes them to `<path>.v3-seen` under an advisory lock,
  so processes sharing a state directory lose none). A `404` also asks the
  store, for a mark another process set since. A marked route the client
  holds no anchor for any more is `ClientError::DocumentRefused`.
  `FollowedAnchors::held_with_store` keeps the marks of a held trust, and
  the builder hands it its `anchor_store`.
- `warren-sdk-ffi`: `FfiError::DocumentWithdrawn { route }` and
  `FfiError::DocumentRefused { route }`, declared last, in place of the
  generic `FfiError::Client` for those two refusals of a `/v3` document.
  The verifier's reason stays on the Rust side.
- `TrustAnchors::from_pins(server_pubkeys_hex, multihop_root_pubkeys_hex)`:
  the anchors of a client that pins its keys itself, pinned as given, and
  the composite anchors of the one environment whose table holds every
  server key pinned, and every multi-hop root pinned when one is. Keys
  compare trimmed and case-insensitive, a blank key is no pin, and no
  environment or more than one gives none (legacy routes only). The Dart
  bridge, `warrend`, the TypeScript native host and the napi addon can
  drop their own copies of that choice. The napi copy follows no anchor
  when no root is pinned (a proxy trusting any root); this one picks the
  environment from the server keys then, so a switch changes that case.

### Changed

- A cold connect waits for fewer round trips, one after the other: the chains
  of the anchors and the first `/v3` document are asked for together, so are
  the device registration, the issuer keys and the current epoch's batch, and
  a first dial starts on the current epoch's tokens instead of the whole
  stock. What each answer must pass is unchanged, and a refused registration
  still leaves nothing in stock.
- The `reqwest` transport accepts gzip answers, which halves the signed
  documents on the wire. Cargo unifies the feature: another `reqwest` 0.12
  client of the same binary asks for gzip too.
- `warren-sdk-ffi` clients follow the composite anchors their pins name
  (`TrustAnchors::from_pins` over the server pin and the multi-hop roots):
  a client pinning an environment's keys reads every signed document from
  `/v3`, the legacy route only on a `404`. With a `state_dir`, the anchor
  generation reached and the `/v3` marks are kept in `anchors` and
  `anchors.v3-seen` there (`FileAnchorStore`), and a directory that cannot
  hold them refuses the build as the other stores do. Without one, the
  marks live as long as the client. `WarrenFfiClient::new` now goes
  through the same option bag as the other constructors. A client whose
  pins name beta with no root pinned has its `/v3` multi-hop directory
  verified under beta's root, the legacy route staying root
  trust-on-first-use.
- A dial left without a session token because the last refresh stopped on
  the signed issuer directory is `ClientError::DocumentRefused` or
  `ClientError::DocumentWithdrawn` (`FfiError::DocumentRefused` and
  `FfiError::DocumentWithdrawn` across the FFI), no longer
  `MultihopError::NoSessionToken`: a forged or withdrawn directory is not a
  lack of subscription.
- `FileAnchorStore` rewrites its chain file under an advisory lock on
  `<path>.lock`, as it does its marks file, so processes sharing a state
  directory drop none of each other's chains. The side files a writer
  left when it died between its write and its rename are removed at the
  next open or write that takes that file's lock, once a minute old; a
  writer still at work holds the lock or wrote its side file seconds ago,
  so its own stay. `FollowedAnchors` hands the store a chain with its
  anchors released, so a store waiting on another process holds up no
  reader.
- `keep_reached`, the rule of every anchor store, joins the chain a
  follower verified to the chain kept for its subject, and compares chains
  by generation instead of by position. A chain claims its entries from
  the first one, each decoding to a statement of a generation above the
  one before, next to it or past a gap; an entry that does not decode,
  names another subject or does not rise ends the claims. When both
  chains carry the same statement bytes at every generation they both
  claim, the store keeps every generation either one claims: a chain that
  starts lower, or one past a gap, adds its generations and drops none of
  the kept ones, so builds that ship different generations, and so keep
  different parts of one chain, share one store. At a generation both
  claim, the entry the follower verified replaces the kept one, so a kept
  entry with damaged signatures no longer stops every restart one
  generation below it. Another statement at a generation both claim is
  checked once: the kept entry there is replayed from the shipped anchor
  after the chain reached below it (`keep_verified`). `FollowedAnchors`
  hands that check to the new `AnchorStore::store_verified`, which
  `InMemoryAnchorStore` and `FileAnchorStore` implement with
  `keep_verified`; its default calls `store`. The follower judges a kept
  entry only when the kept chain holds the generation before it as the
  chain reached does, or when it is the first generation of the chain
  reached; an entry from a build whose history it does not hold counts as
  verified. A kept entry that does not verify was damaged, a statement
  damaged into another one included, and yields to the chain reached from
  there on. A kept entry that verifies, or that the follower cannot judge,
  makes a fork, which leaves the kept chain as it is, however far the
  other goes, by choice: it needs a compromised
  retired key, the store cannot tell which side the API follows, and it
  keeps the chain its followers verified first. The way out is a build
  that ships a generation above the fork, or the removal of the anchors
  file while no process holds a copy of it. A follower whose kept copy could not be read and that was served
  a fork no longer overwrites the chain another process kept.
  `keep_reached`, with no follower to ask, counts every kept entry as
  verified. `keep_read_back` joins a copy a store read back and could not
  verify under the same rule, except that it never replaces an entry's
  signatures and refuses every other statement; `FileAnchorStore` joins
  the chains it holds in memory that way. Claims are looked up by
  generation, and a chain claims no more hex than `MAX_ENVELOPE_LEN`, the
  most a succession route serves, so a forged store file costs one bounded
  pass instead of a quadratic one.
- A `<path>.v3-seen` marks file that cannot be read, holds another shape
  or is empty (a zero-length file a crash of an earlier build left
  included) heals to every route marked, at open or later: a `404` on any
  `/v3` document route is refused from then on, a succession route under
  `/v3/anchors/` is never marked, the file is rewritten whole under its
  lock as `{"all_routes_marked":true}`, and the process logs one warning
  that names no path and none of the bytes read. Read as no mark, the file
  would turn every sticky `/v3` route back into one that falls back to the
  legacy route. `FileAnchorStore::new` no longer refuses such a file, and
  `warren-sdk-ffi` and `warren-bolthole` start on it. A marking on a store
  that healed changes nothing on disk. The form, `V3Seen::all` of
  warren-contract, is an object so that a reader of the route lists alone
  refuses it: this SDK from 45cba53 to db07d63 refuses to open on it,
  closed; from 4724d50 to daa6fee it reads it as no mark, as it reads any
  damaged marks file. `AnchorStore::load_seen` and `store_seen` take and
  return a `V3Seen` (re-exported as `warren_api::V3Seen`) instead of a
  route list, so a store can hold every route marked; `keep_seen` joins
  `V3Seen`s. The contract is pinned at the commit that adds that state.
- `FileGenerationStore` and `FileServerKeyStore` write whole, through a
  side file synced before its rename, under an advisory lock on
  `<path>.lock`, and remove the side files a writer that died left, as
  `FileAnchorStore` does. Each write starts from the file as it is:
  processes sharing a state directory never lower each other's floor in
  the file (a process adopts a higher one at its next store), and of two
  that learn a server pin at once the first one kept is the pin of both.
  A floor or pin file that exists but cannot be read is never written
  over. No lock file of these stores is opened through a link on Unix.
- `FileAnchorStore::new` refuses a store whose directory does not take a
  new file (missing, read-only): its `/v3` marks would last for the
  process only, and a restarted client would take a forged `404` for a
  route the API does not serve. Side files are created new, never
  through a file or a link already there, under a name with 64 random
  bits, so a process id that comes back (a container's first process)
  never meets the side files of an earlier start. `warren-bolthole`
  refuses to start on that refusal, as on an unreadable anchor file,
  instead of running on its own memory.
- The anchor store, the token rotation and the device identity sync their
  side file before renaming it over the file, and the directory after the
  rename on Unix, so a power loss leaves the old file or the new one,
  never a torn one that reads as nothing kept.
- `WarrenApiClient::read_v3`, `relay_list_v3` and `multihop_directory_v3`
  take the caller's acceptance policy (`accept`) and answer a
  `V3Document` (`Accepted`, `NotAccepted`, `Legacy`) instead of an
  `Option`. `AnchorStore` gains `load_seen` and `store_seen`, with no
  default: every store says how long its `/v3` marks live. The side file
  of every SDK file store is now named per writer.
- A client holding no anchor for a `/v3` route checks that route's mark in
  the marks it restored at start, and no longer reads `<path>.v3-seen` at
  each read of it. A mark another process sets meanwhile counts for that
  client from its next start. A `404` still asks the store once.
- A `/v3` multi-hop directory that does not verify, an expired one, or a
  `/v3` route answering a status other than `200` and `404`, is now an
  error rather than a reason to read `/v2`, which handed whoever could spoil
  the `/v3` answer the route the client was leaving. `directory_trust_v3`
  holds the anchors it is given without following them, and takes
  precedence over the anchors `trust_anchors` ships.

### Fixed

- `TokenManager::refresh` answers the failure of the current epoch's mint
  instead of `Ok`, a directory without a key for that epoch included
  (`TokenClientError::MissingEpochKey`): a caller that refreshes on a timer
  took the round for a success and left the wallet without a token until its
  next round. The later epochs are still asked for first. A request that
  reaches no API ends the round at once, rather than one time budget per
  epoch of the horizon. The failure of a later epoch alone still fails no
  round.

- Two calls refused `session_expired` together log in once: the second no
  longer drops the session the first one's login opened.

- `MarkedTransport` refuses an answer past 8 MiB, as the `reqwest` transport
  does.

- The rule that sends a host's traffic to a system tunnel comes into force
  after every exception to it on Linux (engine `f7a6355`), so a program that
  looks up its route by the exclusion mark never reads the host as offline
  while the tunnel comes up.

- A session renewal that fails is tried once more before the call fails, and
  when both fail a session that has not ended yet still carries the call. A
  registration the API could not decide (a `5xx`) keeps the client on `/v1`
  until a retry, `REGISTRATION_RETRY_FIRST_SECS` after the first failure and
  twice the last wait after each later one, up to
  `REGISTRATION_RETRY_MAX_SECS`, rather than for the whole process.

- The userland dial's extra UDP handshake after a carrier win is the
  engine's (`connect_with_fallback_then_udp_again`, engine `c1d52ed`) rather
  than an SDK copy of it, so it also runs when the carrier's TCP connect lost
  a SYN, which is how a silence that ends inside the UDP deadline still left
  a session on the carrier. With that engine the carrier arm of the race also
  ends at the UDP arm's deadline, so a node that answers nothing no longer
  holds a failover for the system's TCP connect timeout.

- The TLS-over-TCP carrier's socket takes the dial's socket bypass before it
  connects, as the UDP carrier always did (the mark on Linux, the bound
  interface on macOS); a dial with no bypass (the userland proxy) leaves it as
  it was. Under a privileged datapath's split routes the carrier went into
  the datapath's own TUN device: on the third bench a supervised TUN
  redialing its restarted exit had its UDP arm refused by the stopping exit
  and then waited on the carrier's SYNs inside the device for over 40 s
  (6 of 6); with the bypass it was back 0.85 to 1.95 s after the restart
  (5 of 5).

- A session-token dial whose wallet's last refresh could not reach the
  issuer (a firewall held at launch, a network not up yet) asks the issuer
  again at once, at most once per 10 s, and waits 5 s for it. Before, the
  dial went out with no token and was refused (`no usable session token`)
  until the retry tick a minute later: every warrend connect over a held
  lockdown block failed in 0.1 s that way on the third bench (5 of 5).

- The marked control-plane transport resolves names through the host's own
  resolvers while a privileged datapath has pushed its in-tunnel resolver
  into `/etc/resolv.conf`: it reads the engine's backup of the host's file
  first. A marked query leaves by the physical link, where the in-tunnel
  resolver answers nothing, so every API call of the system-VPN daemon
  during a session or between two of its sessions (the token refresh, the
  pinned exit list) failed to resolve.

- A datapath's end (the supervised handles' `close()`, `shutdown()` and
  drop, and the TUN handle's) waits at most 250 ms for its tasks to stop once
  aborted, then closes the session anyway. Before, it waited on them without
  a bound, so a task caught in a synchronous section when the stop arrived (a
  short file store, the route probe) held the stop, and the exit was told only
  once that section ended. A robustness bound, not the fix of a measured
  defect: two slow helper disconnects (3.6 s and 5.3 s on a host at load
  average 78 to 155) were never traced to this join. An aborted task is never
  polled again once its current poll waits, so the one left running ends the
  section it is in and cannot complete a redial or a re-open. The totals are
  now 4.25 s at most for a supervised handle whose exit answers nothing (3 s
  for the forwards' deletes, 0.25 s for the join, 1 s for the close) and
  1.25 s for the TUN handle. Tests: a datapath end and a synchronous stop
  with a task that does not yield for 3 s return within the bound and the fake
  exit saw the close (both waited 3.1 s before).

- `start_tun_multihop` on Linux opens the device as `warrensdk0` when it is
  asked for no name. The system-VPN daemon asks for none so the OS picks
  one, which macOS reads back; Linux binds the device to the name asked for
  and the kernel's pick for an empty one was never read back, so the address,
  the routes and the killswitch named no device and every Linux connect
  failed with `ip exited with exit status: 1` (seen running warrend on a
  bench client of the third Hetzner bench).

- The system VPN's TUN datapath now has the graceful end of the supervised
  handles: `TunDatapathHandle::close()` (and `shutdown()` where the host
  cannot `.await`) stops the datapath's tasks, ends the session at its exit
  within the same one-second close budget, and only then reverts the routing,
  DNS and killswitch, the killswitch last, so the close leaves by the carrier
  while every other packet is still blocked. `end_session()` does the same
  end and leaves the routing, DNS and killswitch in place, for a host that
  keeps its block past the process (a lockdown stop) without leaving the
  session open. Before, the handle could only be dropped, which aborted its
  tasks: a daemon that stopped and exited next left the session, and its
  token serial, at the exit for the idle timeout, and a quick reconnect of the
  wallet to another exit was refused as the device limit once five did. The
  end shares the supervised handles' code (`end_gracefully`, now over a list
  of tasks, and one place that runs an end before returning or in the
  background). Tests drive the handle's datapath over a socket pair standing
  in for the device: a stopped datapath whose runtime is then dropped has
  ended its session at the fake exit (red with the old abort-only end), and an
  ended datapath closes its own session and not the wallet's other one.

- A userland datapath comes up beside the connected Warren app, on the app's
  own exit and on any other. Two things kept it down on macOS. The app
  routes its own node outside its tunnel and its firewall passes that address
  for root alone, so a dial that followed the routing table got no answer
  from that node, as an exit or as an entry relay, and stayed in
  `Connecting`. And the app's tunnel interface has an MTU of 1280, which a
  dial started at the default datagram size does not fit: its handshake
  completed and every full-size packet was refused by the interface.
  While the host's route goes through a Warren system tunnel, every dial and
  every network-change rebind of a datapath with no carrier escape of its own
  (the proxy, supervised or not, and a packet device with no
  `socket_bypass`) is now carried inside that tunnel (`DialNesting`, read at
  each dial and each rebind): bound to its interface on macOS
  (`IP_BOUND_IF`) and on Windows (`IP_UNICAST_IF`), where Linux routing does
  it alone. Such a dial starts its path MTU search at the QUIC floor of
  1200 bytes on every system
  (`MultihopClientTunnel::with_carrier_in_tunnel`), and does not arm the
  TLS-over-TCP carrier, whose socket takes no binding and which answers a
  network that blocks UDP, where the tunnel carries UDP. A socket bound into
  the tunnel pins no source address, even when `auto_local_ip` asks for one:
  the routing table's source toward the app's own node is the physical
  card's, which no reply reaches from inside the tunnel. Wherever a source is
  pinned, it is now read through the binding of the socket it is picked for.
  A dial outside any tunnel keeps its transport profile to the last field, a
  loopback, private, link-local or shared-range destination is never nested
  at the dial, and a datapath with its own escape (the TUN datapath, a packet
  device with a `socket_bypass`) keeps it at the dial and at every rebind.
  The rebind does not know its destination, so it nests a datapath on a local
  relay too: that rebind fails and the redial gets it right. Measured on
  macOS only: Windows and a Linux host beside the app are not covered.
  Measured 2026-12-06 in a macOS 26 guest beside the app (beta 1.1.65,
  tunnel MTU 1280), default environment, two runs: with the binding alone a
  cold start was not healthy after 45 s in eight of twelve cells (the app on
  one node or in two hops, the proxy on the app's node or another) and took
  14 to 24 s in the other four; with the floor start all twelve were healthy
  in 1 s, as with the app off, and four `multi` circuits in 2 s at most. Two
  live proxies, one on each of two exits, answered 183 probes of 184 over the
  two runs while the app connected onto the first one's exit, moved to the
  second's, moved back and disconnected, with no redial; the probe lost was
  sent as the app connected onto that proxy's exit. A cold start to the app's
  own node put 646 datagrams on the tunnel interface, the largest of
  1200 bytes, and none on the physical one. `warren-bolthole` with no bypass,
  on the app's node, proved egress in 1 to 3 s. Measured the same day on
  another Mac (its tunnel MTU was not recorded), by a build that carried the
  binding alone: the app on Paris, a `single` proxy on Paris came up and
  egressed in France, where the previous build held `/healthz` at 503 for
  60 s; the app moved Paris to Falkenstein and back under two live proxies,
  0 failed probes of 65 on each, where the first-dial binding alone lost the
  Falkenstein proxy for 20 to 45 s. Not changed by this: 42 downloads of
  10 MB through a nested proxy ran at 0.21 to 2.4 MB/s, 29 of them under
  1 MB/s, where the same proxy with the app off carried 1.9 to 2.8 MB/s and
  the app's tunnel alone 2.6 to 2.8 MB/s.
- `SupervisedProxyHandle::shutdown` and `SupervisedPacketHandle::shutdown`
  now end the session at its exit before they return: on a multi-thread
  tokio runtime they run the graceful end of `close()` in place (bounded as
  it is); on a current-thread runtime the end runs in the background, as a
  drop's does. Before, a stop aborted the supervisor and left the close to a
  background task that a host returning from `main` next never ran, so the
  exit kept the session, and the token serial it holds, until the idle
  timeout (25 s). Five such stops of one wallet within it and the next session
  was refused as the device limit: measured on the third Hetzner bench with
  `live_pinned` (one process per session, spacing 0, same exit): sessions 6
  to 9 refused, the tenth admitted 24 s after the first ended. The browser
  helper's disconnect stops this way and gains with the pin alone. A host that
  only drops its handle (wclaude's `TunnelSession`) still ends in the
  background, which a drop cannot avoid; it owes its exit `shutdown()` or
  `close().await` before it returns.

- Every refusal of the account's own standing now stops a supervised
  datapath at once with its cause, so `first_session` answers it within a
  second instead of waiting out its bound: the device cap
  (`Fatal(DeviceLimit)`), the issuer refusing the device clock
  (`Fatal(ClockSkew)`), a ban (`Fatal(Banned)`, now latched by the token
  refresh like the others), a revoked device (`Fatal(NotAuthorized)`, told
  apart by `WarrenClient::device_revoked`), beside the missing subscription
  (`Fatal(NotAuthorized)`). They were retried in silence: the browser helper
  answered a wallet at its device cap `exit_unreachable` after 30 s. The
  supervisor stops instead of retrying; a consumer starts a new datapath once
  the user acted (freed a device, fixed the clock, the ban lapsed). A 5xx or
  an unreachable API stays a retry with no verdict. One table-driven test
  crosses every standing with the direct dial, the supervised proxy and the
  packet datapath against a recording exit.

- A tunnel that comes back after a silence no longer stays on the
  TLS-over-TCP carrier when the network passes UDP. The dial races UDP
  against the carrier, and the UDP arm gives up after 5 s while the
  carrier's TCP connect retries its SYN on the kernel's schedule, so a dial
  that spans the end of an outage (a gap of the path, or of the exit) is won
  by that SYN. A session on the carrier never returns to UDP, and its
  datagrams stay at the profile's fixed start size, under the 1200 bytes a
  QUIC connection inside the tunnel needs: on the third bench every SDK
  session redialed after a 40 s or 75 s silence ran on the carrier (budget
  1048 or 1128 bytes) for as long as it was watched, and an iroh connection
  through it stayed on the relay. A dial whose race the carrier won only
  after the UDP arm had run out now tries one more UDP handshake within
  1.5 s and keeps it when it answers, dropping the carrier connection before
  any setup is sent on it; a carrier that wins while the UDP arm still runs
  (a network that blocks UDP) is kept as it is, at no added cost
  (`warren-transport` `race_then_udp_again`). On the third bench (exits
  on `v0.6.108`, both peers behind one exit or two, n = 5 per cell), every
  session redialed after a 40 s or 75 s silence now came back on UDP (40 of
  40, against 20 of 20 on the carrier before), its forward on the same port
  after 40 s in 17 of 20 runs and on another after 75 s in all, and the iroh
  connection through it was on Warren 5.4 to 6.6 s after a 40 s silence
  ended (three runs 21.4 to 44.3 s, two of them with the forward mapped
  late, the third the case of the next entry) and 21.3 to 24.3 s after a
  75 s one, where it never came back before. The tunnel itself still comes back only when the
  carrier's TCP connect lands: about 5 s after a 40 s silence, about 19 s
  after a 75 s one.
- `warren-iroh`: a peer let go onto the relay whose call-in opened a Warren
  path that iroh left unselected (the path validated after iroh ran its
  selection, and iroh 1.5 selects again only on a path event or a new
  connection) gets a control connection by id at once, the new connection
  that makes iroh select that path. On the bench such a connection stayed on
  the relay until this side's next poke, 38.9 s after its forward was mapped
  again (1 of 20 runs). The control connection goes where iroh routes the
  peer's id, never to an address the peer chose, and is paced by the regain
  backoff.
- `warren-iroh`: the regain bound is stated for a squeeze and for a silence
  apart, and tested for a silence that replaces either tunnel session, or
  both, with the forward back on another port (`gap_tests`); the crate
  documentation says how long the tunnels take to carry QUIC again in each
  case on real exits, and that an application restarted by
  `restart_after_gap` keeps its endpoint open for the reconnect: the one
  failed first reconnect seen on the bench ("Unable to connect to remote")
  was the harness shutting its router down when the old connection's
  streams ended, under its own connect. Still open: a silence of about 20 s
  that ends the session a few seconds after it is over (3 of 30 runs) comes
  back on Warren 22.7 to 23.4 s after the forward is mapped again (see the
  crate documentation).

- A client that registers a device (the browser helper, wclaude, the apps)
  is now told at once that an account which never subscribed has no
  subscription. warren-api refuses such a wallet's device registration with
  a body-less 403 and then refuses the unregistered device's mint
  `device_unregistered` before it reads any epoch, so the per-epoch
  `not_subscribed` the client latched never came: the helper's connect
  waited out its 30 s bound and answered `exit_unreachable`, and wclaude
  waited 18 s. `WarrenApiClient::register_device` now reads that 403, and a
  later `{"error":"not_subscribed"}` body, as `ClientError::NotSubscribed`;
  `TokenManager` latches it from the registration as it does from the mint,
  stops the pass there, and asks the issuer nothing more. A 403 naming
  anything else, `device_revoked`, the 409 cap and a 503 keep their meaning.
  An account whose subscription ended still registers and is read from the
  mint, as before.

- A failover datapath (`start_proxy_supervised_failover` and its packet
  twin) now judges each candidate circuit on its own. The avoidance was
  keyed by exit: one circuit that failed took every circuit of its exit out
  of the walk for five minutes, which a list holding the same exit through
  two entry relays cannot afford, and with every exit avoided the walk
  dialed the candidate under its cursor again and again. A circuit that
  fails is now set aside alone; a drain, an egress conviction or a refusal
  that asks for another exit sets aside every circuit of that exit; with all
  of them set aside the one that has waited longest is dialed, at the
  supervisor's redial pace, so being set aside orders the candidates and
  never delays a dial. A session that ends is rebuilt on the circuit that
  carried it, whatever became of the circuits listed before it, and circuits
  set aside at the same instant (those of an exit that drains) are dialed in
  turn. A list of one circuit per exit keeps the order it had, which the
  supervisor tests pin: a list of one is redialed while its exit restarts, a
  session that ends is redialed on the exit that carried it, and a list
  where every candidate failed keeps turning.

- A failover datapath now stays on its exit while that exit restarts. An
  exit that restarts closes its sessions and refuses dials until it listens
  again, and the first refused redial sent a list of several exits to the
  next one, where the session stayed. The circuit that carried the last
  session is now redialed, at the redial pace, for 5 s from its first redial
  (`RESTART_GRACE`) before a failed redial counts against it, and the next
  candidate is dialed at once when that grace is over. A candidate that
  never carried a session gets no grace, nor does a refusal that stops the
  datapath, asks for another exit or carries the drain code, and a node that
  answers nothing still gets one dial. Measured on the bench exits on
  2026-12-06 with `WARREN_EXITS=de,fi`, `single`, this build beside `main`:
  across 5 clean restarts of the DE exit the session is back on DE in 0.63
  to 0.68 s, as a list of one exit is (`main`: on FI in 0.10 to 0.12 s, and
  it stays there); across 5 stops of the DE exit's service with its host up
  the session is on FI 5.4 to 8.2 s later and stays there (`main`: 0.05 to
  0.11 s), the longer ones being the stops where the exit process took 2 s
  to end and the redial then in flight held for its 5 s handshake timeout;
  after a kill of the exit nothing changes (back on DE 0.10 to 0.16 s after
  the loss is noticed). A `multi` circuit whose relay starts refusing is
  back through its second relay 5.2 s after the loss is noticed, as before.

### Security

- `WARREN_CIRCUIT=multi` now dials an entry relay. The headless daemons
  (`warren-proxy`, `warren-bolthole`) labelled every candidate `MultiHop` but
  dialed the exit as the directory lists it, so a `multi` circuit was a single
  hop: the exit saw the client address, which the `multi` row of the proxy's
  README promises it never does. Up to `proxy-beta-v0.3.0` and
  `warren-bolthole` 0.2.0 included. Each
  candidate exit is now offered through up to two entry relays, picked under
  the circuit policy by the path-aware selection
  (`select_multihop_entry_among`, with the path-quality advisory); an exit no
  entry may legally front is left out and named in the startup log, and
  when none is left the daemon refuses to start (`CandidateError::NoEntry`)
  rather than dial a single hop under a multi label. An entry relay now
  passes the cross-check an exit already passed: a node the multihop
  directory names and the signed relay list does not is dialed neither as an
  exit nor as the relay of a circuit, where it would be the hop that sees the
  client address. Seen live: with the
  macOS app connected to an exit, a proxy on that same exit never came up
  (the app routes that address outside its tunnel and, per its firewall
  source, passes it for root alone); through an entry it came up in 11 s.
- Behaviour change: a client without a session token no longer contacts an
  exit at all. `WarrenClientBuilder`'s default admission is now
  `SessionAdmission::TokensOnly`; it was `TokensOrWallet` since 2026-09-25
  (`f3a16d6`), which sent the v6 wallet-signed `IpRequest` whenever no token
  was admitted (no subscription, the device cap, a wrong clock, an issuer that
  could not be reached at mint time, an exhausted batch). That request names
  the wallet to the exit, which on one hop also sees the client's address, and
  the exits have refused it since the backends retired the wallet path on
  2026-10-14, so the fallback leaked the account and could no longer succeed.
  `TokensOrWallet` stays as an explicit opt-in for operator tooling, documented
  as such. Every consumer that never set an admission changes with it: the
  `warren-proxy` and `warren-bolthole` binaries (their clients are built in a
  tested `client_builder`), the FFI (`warren-sdk-ffi` exposes no admission
  choice), and any host building `WarrenClient` itself.
- An account the issuer finds without a subscription is now told so instead of
  retrying in silence. The issuer answers the mint with HTTP 200 and a
  per-epoch `not_subscribed`; `TokenManager::not_subscribed()` reads it for the
  current epoch, and the client latches it beside the device cap
  (`WarrenClient::not_subscribed()`). A dial with no token then fails at once
  with the new `ClientError::NotSubscribed`, classified
  `Retryability::Fatal(FatalCause::NotAuthorized)`, so a supervised datapath
  stops and `SupervisedProxyHandle::first_session` returns
  `FirstSessionError::Refused(FatalCause::NotAuthorized)` instead of
  `NotWithin` after its bound. It is not sticky: a refresh that mints (the user
  subscribed) or that cannot reach the issuer (unreachable, a 5xx) clears it,
  and such a transient failure stays a retry. A later epoch refused for a
  subscription that ends before it does not count. The FFI carries it as
  `FfiError::NotSubscribed`, `FfiFatalCause::NotAuthorized` and
  `WarrenFfiClient::not_subscribed()`. `WarrenClient::connect_multihop` (and
  the TUN and bonded dials) now name the device cap, the clock and the missing
  subscription the same way the supervised dials did. No error or log carries
  the wallet, a pubkey or a token.
- `warren-proxy` and `warren-bolthole` stop at once on a terminal refusal
  before their first session (no subscription, the device cap), with the
  operator line and exit code 2 of a terminal control-plane refusal, instead
  of timing out after `connect_timeout` with exit code 1
  (`warren_headless::forward::first_connect`).

- Every multihop session is sealed with the post-quantum X-Wing seal by
  default. `WarrenClientBuilder::min_suite(KemSuite)` (and
  `MultihopClientTunnel::with_min_suite`, `FfiClientOptions::min_suite`) sets
  the seal floor, `KemSuite::XWing768` unless set: a dial to an exit whose
  verified descriptor carries no ML-KEM key is refused before any packet with
  `MultihopError::PostQuantumUnavailable` (reselects; fatal
  `FatalCause::UpdateRequired` on a build without `pq-hpke`), where it used to
  seal classically. `KemSuite::Dhkem` restores the classical seal for an exit
  that publishes no key. `SdkError::is_below_seal_floor` and
  `SdkError::is_update_required` classify the refusal, including an exit's
  `seal-suite-below-floor` setup refusal; the FFI carries them as
  `FfiError::PostQuantumUnavailable`, `FfiError::UpdateRequired` and
  `FfiFatalCause::UpdateRequired`. The engine is pinned at `ac10681`, the
  contract at `eabbad5`, the vectors at `680a4d8`.
  `FfiClientOptions::min_suite` takes the suite's number in the seal suite
  registry (`vectors/kem_suite_v1.json`), not an enum, so a new suite reaches
  the hosts without a new binding; a number this build's registry does not
  hold is refused with `FfiError::UnknownSealSuite`.

- `warren-iroh`: the findings of the audit of the call-in (2026-12-05) are
  closed. Call-ins toward an address nothing proved spend a global budget of
  their own, so strangers the default introduction policy admits never spend
  the probe budget a dialed peer's failover needs; the shared call-in
  budgets serve the peer served longest ago first and keep half of their
  burst for peers admitted a minute or more ago. The faster call-in budget
  applies only to the exact address, port included, a handshake with the
  peer's key proved. A call-in refuses an address another peer is seen from,
  bound to or vouches for, so it never takes that peer's datagrams away from
  iroh. Call-ins stop a minute after the peer said it has no Warren address
  (an exit re-grants a released port after five) and resume with its next
  address. An accepted peer's address is now proven by a handshake with its
  key over the address it announced, no longer by the path iroh lists, whose
  address a peer able to spoof its source can move before validation.
  `WarrenEndpointBuilder::call_in(false)` turns the call-in off. The check of
  a peer's forwarded port follows the engine's NAT-PMP range constants.

- The route KEM key of the token directory's route admission block is used
  only under the API server key's signature (warren-core doc 107 section 6.5,
  `warren_contract::route_kem`). `TokenManager::with_server_pubkey_pins` sets
  the server keys trusted to sign it (the pins the client verifies its relay
  list and multi-hop directory against), and `RouteAdmission::from_info` and
  `from_directory` take those pins and the time. A block that is unsigned,
  signed by no pinned key, expired, or read by a manager with no pin makes
  `route_admission()` return `None`: routes run on tokens, and the engine is
  never handed a key that whoever serves the directory could have chosen.
  `RouteAdmission::info()` returns the signed block it was validated from, so
  a client can keep it across a restart and trust it again only through
  `from_info`. `TokenManager::route_admission_at(now)` withdraws the block
  once its signature ends (`RouteAdmission::valid_until()`), even when no
  refresh could fetch the directory again.

### Added

- The privileged TUN datapath runs supervised: `start_tun_supervised`
  (one exit), `start_tun_supervised_failover` (a priority list, with the
  restart grace of the proxy failover) and `start_tun_supervised_pinned` (an
  exit or a location pinned through the signed exit list, `Strict` or
  `Prefer`), each returning a `SupervisedTunHandle`. The TUN device is the
  sink of the supervisor every supervised datapath shares: a session that
  ends (its exit restarted, its idle timeout, the in-tunnel egress probe) is
  redialed at the engine's pace, a refusal no redial heals stops it with its
  cause, and the device takes each new session's inner addresses (an exit
  that restarts hands new ones) and packet budget (its MTU) before the
  session is published connected. The routes, the DNS push and the kill
  switch stay installed for the handle's whole life, so between two sessions
  only the datapath's own marked sockets leave the host. Before,
  `start_tun_multihop`'s datapath was not watched: a session that died left
  the host on its kill switch over a tunnel that carried nothing, and the
  system-VPN daemon said nothing (an exit restart under warrend on the third
  bench: no traffic and no event for 63 s, until the user disconnected).
  `start_tun_multihop` is unchanged. macOS keys the carrier's escape on the
  first session's endpoint, so its supervised datapath heals a restart but
  refuses a candidate at another endpoint, which
  `SupervisedTunHandle::watch_endpoint_refused` reports; its runtime is not
  validated yet.

- `warren-iroh`: an application learns when a connection carries again, on
  the Warren path or the relay, after a silent gap that idled its Warren path
  out, and how long a stream in flight may still wait: `WarrenEndpoint::warren_returned(&conn)`
  resolves with `WarrenReturn::Stalled { stall }` on the side whose sent
  bytes wait (27/8 of the silence, or 27 times the idled path's RTT while noq
  still drains it, the larger), once per gap. For an application whose
  protocol resumes a transfer by itself,
  `WarrenEndpointBuilder::restart_after_gap(true)` (off by default) closes
  such a connection with `RESTART_AFTER_GAP` once it carries again;
  `warren_returned` resolves with `WarrenReturn::Restarted` on both sides and
  the dialer connects again (in process, after an 8 s gap: data on the new
  connection 0.5 s after the return, where the stream in flight waited
  30 s). A gap shorter than the path idle timeout, or a Warren path lost
  while the relay kept carrying, reports and restarts nothing. The crate
  documentation lists what the application does with either. On real exits
  (third bench, a silent gap of the dialer's tunnel during an upload): the
  stream in flight carried again 71 to 76 s after a 20 s gap, 175 to 205 s
  after 40 s and 337 to 386 s after 75 s; with the policy, data flowed on the
  new connection 1.2 to 1.7 s, 6.2 to 7.5 s and 20.1 to 21.9 s after the gap
  (n = 5 each). The estimate held within 3 s after 20 s gaps and was 14 to
  20 % short after 40 s gaps, which came back on the relay alone.

- `MultihopError::is_drain_refusal` and `SdkError::is_drain_refusal`: whether
  a node of the circuit closed the dial with the exit's drain code, at any
  step. A pinned proxy whose dial an exit refuses this way reads the signed
  exit list again (at most once per 30 s) before its next dial, so a strict
  pin a rollout withdrew is waited for instead of redialled, and a preferring
  one runs through another exit. The refusal used to leave the list unread:
  on a real exit a drained pin was redialled every 8 to 15 s for over 4 min.
- A pinned proxy reads the signed exit list again before a dial whenever the
  one held is two minutes old, and after any failed dial, a session the exit
  closed with its drain code, an egress-dead conviction or a reselect verdict,
  all under one 30 s floor. An exit that refuses or ignores connections while
  it restarts, or that the API deactivated with no drain, is then left by a
  preferring proxy and waited for by a strict one, instead of redialled with
  the state still on the pin. An egress-dead conviction reaches the very next
  pick. `EpochEnd::closed_for_drain` and `warren_transport::DRAIN_CLOSE_LABEL`
  (the close label of the drain code) are new.
- Pinned supervised proxy with an explicit pin policy:
  `WarrenClient::start_proxy_supervised_pinned` takes an `ExitPin` (one exit,
  or a country) and a `PinPolicy`. Every (re)connect picks its exit from the
  signed exit list, re-read after a drain and, while the pin is withdrawn, on
  the desktop daemon's pacing, so an exit a rollout withdraws is never dialled.
  `Strict` (the default) waits for the pin and dials it as soon as it is
  served again; `Prefer` runs through another exit meanwhile and returns once
  the pin stayed servable through the hold. `SupervisedProxyHandle::pin_state`
  and `watch_pin_state` report `PinnedLocationUnavailable` and `OutsidePin`,
  with nothing identifying in them. A dial that fails sends its exit to the
  back of the picks for the drained-exit avoid window, a preferring proxy
  leaves for the pin's own country first, and a list never read is not
  reported as maintenance. The FFI exposes the same as
  `WarrenFfiClient::start_proxy_supervised_pinned` (an `FfiExitPin`, an
  `FfiPinPolicy` and an optional `PinStateObserver`) and
  `WarrenFfiSupervisedProxy::pin_state`. Example: `live_pinned`.
- Bound session setup (warren-core doc 116): `MultihopClientTunnel` dates every
  setup (`IpRequestDated` with the `/v3` proof of possession, or
  `IpRequestV7Dated`) with the clock set by `with_setup_clock`, the device
  clock otherwise, and `WarrenClient` dials with the clock its API calls are
  corrected with (`ServerClock::now`). An exit that answers the dated request
  with the plain `Rejected` predates it and is sent the legacy request from
  then on; one marked so by an earlier dial that refuses the legacy request
  is asked the dated one once more. A `SetupRefused` for a replay or a busy
  exit reselects, and so does a clock refusal from one exit; once a second,
  different exit refused the clock the dial fails with
  `MultihopError::ClockSkew`, fatal with `FatalCause::ClockSkew`.
  `ClockSkewWatch` holds the refusals across dials (one per process by
  default, `with_clock_skew_watch` to give a tunnel its own) and an admitted
  setup clears it. The FFI surfaces the cause as `FfiFatalCause::ClockSkew`,
  declared last, and `warren-headless` tells the operator to set the date and
  time to automatic.
- Device registry (warren-core doc 115): an install registers as a device of
  its account, the account lists its devices, renames them, and revokes one
  from another. `WarrenApiClient::register_device`, `list_devices(this)`,
  `rename_device(id, name)` and `revoke_device(id)` call `POST`, `GET`,
  `PATCH` and `DELETE` on `/v1/devices`. A `403 {"error":"device_revoked"}`
  or `{"error":"device_unregistered"}` answer to a registration, a device
  route or an issuance is `ClientError::DeviceRevoked` or
  `ClientError::DeviceUnregistered`, and a `409` to a registration past the
  account's device cap is `ClientError::DeviceLimitReached`.
  `TokenManager::with_device` and `PortEntitlementManager::with_device` name
  the device on every issue request (`TokenIssueRequest::device_id`) and
  register it at the start of every refresh, which is how a revocation
  reaches a device whose epochs are all stocked within one refresh period.
  An issuer that still answers `device_unregistered` gets one more
  registration and one more request. A `device_revoked` answer drops the
  stock, a batch in flight included, and ends the manager for good:
  `device_revoked()` reads `true`, every later `refresh` returns the
  revocation without a request, and no bundle is restored. The device cap
  ends the pass before any issue request, until another device is revoked.
  A backend without the registry answers the registration `404` and keeps
  issuing. The registry keeps a known device's name, so `device_name()`
  takes the name each registration answer carries (a rename made from
  another device), and `set_device_name` gives a rename to the registration
  that recreates a row the registry deleted. The identity is
  `warren_api::DeviceIdentity`, 16 bytes from the OS CSPRNG and a two-word
  name (adjective and animal, `device::DEVICE_NAME_ADJECTIVES` and
  `DEVICE_NAME_ANIMALS`, 40 words each), drawn in the SDK so every client
  names devices alike; its `Debug` renders no name and a two-byte prefix of
  the identifier. `warren_sdk::kept_device_identity(path)`,
  `keep_device_name` and `forget_device_identity` keep it next to the token
  rotation; `WarrenClientBuilder::device(path, platform, app_version)`
  registers the client with it, and `WarrenClient::device_id`,
  `device_revoked`, `device_limit_reached`, `list_devices`, `rename_device`,
  `revoke_device` and `forget_device` expose it. The name the registry
  answers is kept in the identity file. A wallet's credential batches are
  shared per device, so a client logged in again after a revocation is not
  held back by the revoked one still alive in the process. A dial that finds
  no token on a revoked device, or on one past the cap, fails with that
  cause rather than `NoSessionToken`. The FFI takes
  `FfiClientOptions::device_platform` and `app_version` (with `state_dir`,
  where the identity is kept as `device`), and exports the same calls,
  `FfiDeviceList`, `FfiDevice` (whose `Debug` renders neither name nor
  identifier), `FfiError::DeviceRevoked`, `DeviceLimitReached` and
  `InvalidDeviceId`. warren-bolthole registers its gateway as a `linux`
  device kept in its state directory; once revoked it logs
  `warren_headless::REVOKED_LINE`, forgets the identity and exits 2
  (`Stop::DeviceRevoked`, `wait_for_revocation`).

- Signed requests are stamped with the server's clock when the device's is
  off (forum topic 219: a Windows clock 91 s fast was refused `401` on every
  signed call, and lost its port forwarding, its session tokens and its
  account data). `warren_api::clock::ServerClock` learns the offset from the
  `Date` header of a `401` refusal (never from another answer, which a cache
  can serve with a stale `Date`), and moves the stamp only when the device is
  outside half the contract's `SIGNATURE_WINDOW_SECS`, and forward by at most
  `MAX_FORWARD_CORRECTION_SECS` (15 min); a request refused for its
  timestamp is signed again once when the refusal's `Date` leads to a stamp
  inside the window. `WarrenApiClient::with_server_clock`
  shares one clock between the clients (and other signers) of a wallet, and
  `server_clock()` exposes it. A refusal the correction could not fix is
  `ClientError::ClockSkew { offset_secs }` (FFI: `FfiError::ClockSkew`),
  raised on the contract's `401 {"error":"clock_skew"}` body or on a bare
  `401` whose `Date` shows the stamp outside the window.

- Port-entitlement batches are derived from the wallet like the session
  batches, under their own purpose (`BlindingKey::port_entitlement(seed)`,
  `BLINDING_PURPOSE_PORT_ENTITLEMENT` = `port-entitlement/v1`, frozen by
  `vectors/token_blinding_port_entitlement_v1.json`), instead of the CSPRNG.
  The issuer re-serves an account's epoch batch to whoever sends it bit for
  bit, with freshly minted attribution tags, so a restarted process, a
  reinstall and a second device are served the entitlements the account
  holds instead of `already_issued` for the rest of the 48 h prefetch
  window, during which an exit refusing credential-less Map requests
  (warren-core doc 105) refused every forward. Slot `n` takes place `n` of
  the batch when it is free, so a rule that keeps its slot number across a
  restart (warren-app numbers them) re-presents what the exit already spent
  for its port. `PortEntitlementManager::mark_refused(slot, presented, now)`
  records an exit's refusal of the credential a slot presented and moves the
  slot to a place no slot holds and no exit refused this epoch: another
  device of the wallet holds the same batch, and the exit leases a serial to
  one port fleet-wide. A refusal of a credential the slot no longer presents
  (sent before an epoch boundary) moves nothing. A slot keeps the place it
  moved to across epochs until `PortEntitlementManager::release(slot)`,
  which a rule's end calls; once every free place was refused, the slot
  starts over. The cap stays five ports per subscriber, shared across its
  devices. Two overlapping refreshes stock the re-served batch once. The
  SDK's own forwards mark a refused entitlement and release their slot's
  place, so a forward asked again presents another one.
  Breaking: `PortEntitlementManager::new(client, key)` takes the key and
  panics on another class's; `mint_port_entitlements` is gone
  (`mint_tokens` with the port-entitlement key mints that class).
  `WarrenClientBuilder::port_entitlement_blinding_key` hands the key to a
  client built from a bare signing key
  (`BuildError::NotAPortEntitlementBlindingKey` for another class, checked
  even when the identity carries a seed); without a seed or that key, the
  client's forwards present no entitlement. The FFI wallet handle keeps the
  key beside the session one.
- The session token directory's route admission block (warren-core doc 107
  section 10.2) is read on every refresh: `TokenManager::route_admission()`
  returns it validated as a `RouteAdmission` (the route KEM key checked as a
  usable X25519 point under a non-reserved key id, the most routes one anchor
  admits, and `offers_routes(exit_id)` for the exits that admit routes by
  anchor). A block that is absent, of another version, or unusable reads as
  `None` and never fails the refresh, so routes fall back to tokens. The
  engine, contract and vectors pins move to the route admission release, and
  the five route control messages are replayed from the shared vectors.
- A banned wallet gets the same typed refusal from every call that credits
  time (warren-core doc 105 section 5.3): `register` (voucher redemption),
  `init_apple_payment` and `check_apple_payment` now return
  `ClientError::Banned { reason_code, lapses_at_unix_secs }` on 403
  `{"error":"banned"}` instead of `ServerStatus { status: 403 }`, with
  `lapses_at_unix_secs` `None` when the answer omits it. The server refuses
  before consuming anything: the voucher stays unredeemed and the store
  transaction unclaimed, to be presented again once the ban ends. A 403 with
  another body (the Apple identity mismatch) keeps its `ServerStatus`
  mapping. Across uniffi, `WarrenFfiClient::redeem_voucher` returns
  `FfiError::Banned`. `ClientError::Banned` now displays as "the account is
  banned".
- Every SDK tunnel is admitted on an anonymous v7 session token when the
  wallet has one (`IpRequestV7`, warren-core doc 64), so the exit no longer
  learns the wallet. `WarrenClient` opens one `TokenManager` per wallet and
  API when it is built (at its first dial when built outside a runtime),
  shared by every client of that wallet in the process and refreshed on a
  10-minute timer, a minute when the current epoch is left without a token.
  A dial never asks the issuer: the first one waits up to 10 s for the first
  answer. A dial draws the whole current-epoch batch, leads with a token no
  session of the process holds, and when the exit refuses it (its serial is
  leased on another exit) redials leading with the next one. Bonded legs join
  the token and the address their session was admitted on. Every dial now
  sends the engine's placement hint (`0.0.0.0` for an independent session,
  the session's address for a bonded leg), because an exit renews a serial
  leased on itself and would otherwise put two sessions of one serial, or of
  one wallet, on one inner address.
  `WarrenClientBuilder::session_admission` picks the policy: the default,
  `SessionAdmission::TokensOrWallet`, sends the wallet-signed request once no
  token is admitted, so a wallet shared by more people than it has tokens
  keeps its service (the engine's own supervisor stops on the refusal
  instead); `SessionAdmission::TokensOnly` never names the wallet and fails
  with `MultihopError::NoSessionToken` (retried by a supervisor).
  `MultihopClientTunnel` gains `with_session_tokens` (a `SessionTokenSource`),
  `with_session_admission` and `joining`, `MultihopSession::admission()`
  reports what the exit admitted, and `MultihopMetricsSnapshot::anonymous`
  says whether the exit learned the wallet. `WarrenIdentity` keeps its seed
  until `take_seed()`, which the builder calls to derive the blinding key, so
  a consumer building its identity from a mnemonic needs no change. An
  identity built from a bare signing key has no seed:
  `WarrenClientBuilder::session_blinding_key` hands the client the session
  key instead (`BuildError::NotASessionBlindingKey` for another class), and
  the FFI `WarrenWallet` handle now derives that key at construction, keeps
  it instead of the seed, and passes it on from `WarrenFfiClient::from_wallet`.
  `BlindingKey` is `Clone`. `warren-proxy` logs which of the two admitted its
  session.
- `TokenManager::session_stack(now)` hands one session every token of the
  current epoch, without consuming any, starting at a rotation drawn once per
  manager and leaving out the serials this process's live sessions hold.
  `TokenManager::claim(token)` records such a hold as a `SerialLease`, cloned
  by bonded legs and released with the last of them. Every client of a wallet
  holds the same batch, so the rotation spreads them over its serials, and a
  session the exit refuses on one serial walks on to the next.
- Session and browser-proxy token batches are derived from the wallet instead
  of the CSPRNG, byte for byte as the TypeScript SDK does
  (`vectors/token_blinding_v1.json`). The issuer serves an account's epoch
  batch again to whoever sends it bit for bit, so a second device of the
  wallet, the browser extension and a reinstall that lost its store are all
  served the credentials the account holds instead of `already_issued`.
  Those clients then hold the SAME session tokens and pop them in the same
  order, and an exit leases a serial to one session at a time, so two
  concurrent devices contend for serials until each device draws from its own
  index (warren-core `PROD-READINESS.md` section 7).
  `BlindingKey::session(seed)` / `BlindingKey::browser_proxy(seed)` derive the
  class key from the 32-byte wallet seed (purposes `session/v1` and
  `browser-proxy/v1`, `BLINDING_*` constants). Breaking:
  `TokenManager::new(client, key)` takes the key and mints its class
  (`TokenManager::for_class` is gone), `TokenManager::refresh(now)` takes no
  RNG and replaces `refresh_auto`, `mint_tokens(client, directory, epochs,
  key)` takes the key, and `mint_tokens_for` is replaced by
  `mint_port_entitlements`, the one class still drawn from the CSPRNG.
  `TokenClientError::BlindingDrawOrder` refuses a batch the engine blinded in
  another order than the derivation defines.
- The SDK's own port forwards present the wallet's port entitlement envelope
  (warren-core doc 105), so an exit that refuses a credential-less NAT-PMP Map
  request (engine `requires_credential`, result code 2) keeps granting them.
  `warren_net` gains the credential seam, built on the engine's trailer codec
  (`append_credential_trailer`, re-exported from `warren_wire::natpmp`) rather
  than a copy of it: `CredentialProvider` (the engine client's contract, asked
  once per refresh cycle), `map_with_credential`, and `map_cycle`, which maps
  one or two legs under ONE credential, the second leg on the first leg's
  port, and releases a granted leg when a later one is refused.
  `forward_port_with_suggested`, `forward_port_raw` and `run_refresh` take an
  `Option<CredentialProvider>` (breaking); `forward_port` presents none.
  `PortForwardError::Credential` (a credential the trailer cannot carry,
  nothing sent) and `PortForwardError::is_not_authorized` are new.
  `warren-sdk` opens one `PortEntitlementManager` per wallet and API at the
  wallet's first slot claim (a client that never forwards mints and keeps
  nothing) and keeps it for the life of the process, as warren-app does,
  since a reopened batch would be answered `already_issued` for the whole
  prefetch window. It refreshes every ten minutes while a rule holds a slot
  and stops once none does, and gives every forwarding rule the lowest free
  slot for its whole life (across reconnects for a supervised rule), freed
  with it: `ProxyHandle`, `ProxyForwarder`, `PacketForwarder` and both
  supervised handles all present it. A code-2 refusal surfaces as
  `SdkError::PortForwardRefused { entitlement_presented }`, or as
  `SdkError::Api(ClientError::Banned { .. })` when the issuer has answered
  that the wallet is banned; a supervised rule publishes
  `PortFollowOutcome::NotAuthorized { entitlement_presented }` or
  `PortFollowOutcome::Banned { reason_code, lapses_at_unix_secs }` and keeps
  retrying. Across uniffi: `FfiError::PortForwardRefused` and
  `FfiError::Banned { reason: FfiBanReason, lapses_at_unix_secs }` (the latter
  for any API call answered with a ban). `warren-proxy` and `warren-bolthole`
  log a refused forward once per refusal (`warren_headless::RefusalWatch`,
  `log_refusals`). `WarrenClientBuilder::build_with_transport` now requires
  `T: 'static`.
- A banned wallet gets a typed refusal from issuance (warren-core doc 105):
  `ClientError::Banned { reason_code: BanReasonCode, lapses_at_unix_secs }`
  from `issue_tokens` / `issue_tokens_for` when the issuer answers 403
  `{"error":"banned"}`, for session tokens and port entitlements alike, so an
  app can show the revocation without dialing an exit. Any other status, a 403
  with another body included, keeps its `ServerStatus` mapping.
  `TokenManager::refresh` and `PortEntitlementManager::refresh_auto` return the
  ban (wrapped in `TokenClientError::Api`) instead of swallowing it as a
  per-epoch failure, and stop the pass there with that epoch unsettled, so a
  lifted ban mints at the next tick. The attribution failures below
  (`BadAttributionKey`, `AttributionTag*`) are returned the same way, so a
  broken issuer shows up at refresh instead of as a batch that never fills.
  `BanReasonCode` and `IssuanceRefusal` are re-exported from `warren_api`.
- `WarrenApiClient::account_standing()`: the wallet-signed
  `GET /v1/account/standing`, returning the contract's
  `AccountStandingResponse` (live port-forward abuse strikes with day,
  category, exit country, port and case reference; the threshold and window;
  the ban in force with its lapse date). Meant to be polled on the token
  refresh timer. `AccountStandingResponse`, `AccountStrike`, `AccountBan` and
  `AbuseCategory` are re-exported from `warren_api`.

- Network changes now MIGRATE the live QUIC session instead of always redialing
  it. The supervised proxy datapath arms the engine migration watchdog
  (`warrenguard_transport::migration_watchdog`, re-exported as
  `warren_transport::migration_watchdog`) for each connected epoch: on a moved
  default path it rebinds the session onto a fresh wildcard socket, probes the
  tunnel with DAITA padding, and keeps the epoch when the relay revalidates the
  path (about one RTT, no re-handshake, with the connection-ID rotation quinn
  performs on a local-address change). The redial is now the FALLBACK: when the
  migration does not take within the engine's probe window, the watchdog ends
  the epoch exactly as a network change did before, so nothing regresses when a
  path cannot be migrated. A session riding the TLS-over-TCP carrier is never
  rebound (it has no UDP socket to swap) and redials straight away.
  New session surface: `MultihopSession::rebind_wildcard()`, `local_addr()`,
  `is_over_carrier()`, `force_close_for_reconnect()`, `send_daita_padding()`,
  plus the re-exported `RebindPolicy` / `RebindError`, and
  `PacketSink::multihop_session()` so a supervisor can reach the QUIC path
  behind a datapath.

- The experimental privileged TUN datapath (`start_tun_multihop`) gets the same
  watchdog, which it had no equivalent of at all: a network change used to leave
  it on a 4-tuple that no longer existed until quinn's idle timeout noticed.
  It now migrates the session, with the per-OS escape the datapath already
  installs (the Linux fwmark bypass reapplied to the fresh socket, the macOS
  `<exit>/32` host route reinstalled ahead of the rebind and pinned to the
  gateway resolved at dial time, before the split capture makes `route get
  default` name the tunnel). Having no supervisor to redial it, its fallback
  stops at closing the session, so the caller rebuilds the datapath exactly as
  it already does on any tunnel loss.

- Live datapath observability reachable from the SUPERVISED datapath, which is
  the one every real app holds. `ProxyHandle::metrics` already existed but only
  on the unsupervised handle, so any app needing reconnection could not read the
  counters the engine was already keeping. New:
  `SupervisedProxyHandle::metrics()` and `metrics_reader()` (a cheap cloneable
  `MetricsReader` for a background task, following reconnects), plus
  `MultihopSession::path_quality()` / `carrier()`.
  `MultihopMetricsSnapshot` gains `path: Option<PathQuality>` carrying the outer
  `Carrier` (native QUIC vs the TLS-over-TCP fallback, recorded at the dial
  race), smoothed RTT, the settled PMTU and max inner payload, and quinn's own
  `black_holes`, `lost_packets`, `congestion_events` and PLPMTUD probe counts.
  These are the variables datapath incidents turn on, and none was observable
  from a client before.
  The probe observes WITHOUT owning: quinn closes a connection when its last
  handle drops, so a strong reference in an observability path would extend the
  datapath's lifetime. It holds a weak reference and reports `None` once the
  epoch ends. No change to the shared `warrenguard` engine was needed: the
  carrier race is generic over the connection type, so each leg tags its own
  value and the winner carries the tag.

- ADR-0006 idle cover traffic ("B2-lite"), opt-in via `with_idle_cover(true)` on
  `ClientTunnel` and `MultihopClientTunnel` (off by default). When enabled the
  keep-alive PING is disabled and a caller-spawned `IdleCoverDriver` emits a
  jittered (10-20s), size-varied cover datagram while the tunnel is idle, reusing
  the existing `0xFF` DAITA discriminator (no wire change). This replaces the
  fixed keep-alive beacon, which is a passive traffic-analysis tell that no
  browser produces, while still refreshing the NAT mapping and resetting the idle
  timeout. Real-exit validation against a live exit is still required before
  enabling it by default. New public surface: `IdleCover`, `IdleCoverDriver`,
  `IdleCoverDriverHandle`, `CoverSink`.

### Changed

- **Behaviour change** for direct users of `warren-transport`: a
  `MultihopClientTunnel` admits on `SessionAdmission::TokensOnly` by
  default. Without a token it admits, a dial fails with
  `MultihopError::NoSessionToken` and the exit receives no setup naming the
  wallet; before, it sent the wallet-signed request, which tells the exit the
  session's account. A caller that wants that fallback opts in with
  `with_session_admission(SessionAdmission::TokensOrWallet)`. The engine's
  `SessionAdmission` default turned tokens-only at warrenguard `4a47dd8`, and
  `WarrenClientBuilder` has been tokens-only since `73f44df`; every
  `WarrenClient` dial and every `live_*` example already set the admission
  explicitly, so neither changes.

- **Breaking**: `PinState` reports a session, not a pick, and gains
  `Connecting`. `OnPin` and `OutsidePin` mean a session is up;
  `Connecting` means the proxy dials within a pin the list serves (the first
  dial, a redial, a pinned exit that does not answer, the way back to the
  pin); `PinnedLocationUnavailable` means the list withdraws the pin and no
  session is up. An unpinned proxy reads `OnPin` while a session is up and
  `Connecting` otherwise, and the FFI reads `Connecting` for a proxy shut
  down. A proxy whose pinned exit was dead used to report `OnPin` with no
  egress. The enum is exhaustive, so every `match` on it must add the
  variant. The FFI's `FfiPinState` gains `Connecting`, appended, so the
  ordinals the bindings carry stay put.
- `warren_pin_return::PinReturn::with_hold` sets the first hold of an episode.
- `BondedPacketSink::max_payload` reads its members' budgets each time it is
  asked, instead of the smallest one they had when the bond was built. A
  member's budget falls with a black-hole verdict on its outer connection and
  comes back with the next MTU search; the frozen value kept the TUN pump
  clamping and reflecting fragmentation-needed against a budget the member no
  longer had.
- The pacing of the way back to a withdrawn pin (the jittered re-reads of the
  signed exit list and the hold before the return) moved into its own crate,
  `warren-pin-return`, with its tests. The pinned proxy runs it unchanged, and
  the Warren desktop daemon now runs the same copy instead of its own.
- Breaking: every session rotates its key on its own, on the engine's default
  policy (10 million frames or 30 minutes on one key, whichever comes first),
  the one the production apps run. The SDK used to switch the engine's trigger
  off and leave rotation to a supervisor that nothing ran, so a session kept one
  key for its whole life. A rotation is invisible to the traffic: no packet
  lost, no redial, same inner address and forwarded port.
  `transport::RekeyPolicy` is now the engine's policy type, which
  `MultihopSession::rekey_policy` reads back; the 8 hour value with its
  `doctrine`, `interval`, `overlap` and `is_due` is gone, since nothing drove
  it. `MultihopSession::rekey` rotates ahead of the policy and changes nothing
  while the previous rotation is not over (unacknowledged, or its epoch still
  inside the overlap that lets in-flight replies open).
  `MultihopMetricsSnapshot::epoch` follows the rotations the session makes on
  its own, also on a detached `MultihopMetrics` handle, and
  `MultihopMetricsSnapshot::rekeys` counts them; a handle read after its session
  ended reports the session's last values. The engine moves to `ca649a6`.
- `transport::Method` gains `Patch` (the device rename): a transport that
  matches on the method must map it. warren-contract moves to `7ba209a`,
  whose `TokenIssueRequest` gains `device_id: Option<DeviceId>`, absent from
  the wire when `None`.
- `HttpResponse` carries the answer's `Date` header (`date`) and is
  `#[non_exhaustive]`: a transport builds it with `HttpResponse::new(status,
  body)` and `.with_date(..)`. A transport that does not pass the `Date` on
  leaves a device with a drifted clock refused on every signed call. The
  bundled reqwest and marked transports pass it on.
- `TokenManager::refresh` ends the pass on a `401` from the issuer
  (`ClientError::ClockSkew`, or `ServerStatus` 401) and returns it, instead
  of swallowing it as one epoch's transient failure and reporting a refresh
  that stocked nothing as a success.

- A port-forwarding slot now presents the entitlement ENVELOPE, not a bare
  token (warren-core doc 105): `PortEntitlementManager::credential_for_slot`
  returns the 500-byte `EntitlementEnvelope` encoding (version, token, and the
  attribution tag the issuer minted beside it), which every exit now requires
  on a NAT-PMP Map request. Minting a port-entitlement batch checks each tag
  the way the exit will: one tag per blind signature
  (`TokenClientError::AttributionTagCount`), minted for the batch's epoch
  (`AttributionTagEpoch`), signed under the directory's
  `attribution_verifying_key_hex` (`AttributionTagInvalid`). A directory with
  no usable key fails with `BadAttributionKey` before anything is blinded, so
  the once-per-epoch issuance is not spent on credentials no exit accepts.
  `MintedEpoch` gains `attribution_tags`. A `TokenManager` of the
  port-entitlement class no longer vends, exports or restores bare
  entitlements; the batch stays RAM-only. `AttributionTag` and
  `EntitlementEnvelope` are re-exported from `warren_api`, and
  `vectors/pf_attribution.json` is replayed through the SDK's store and mint
  checks.
- The userspace proxy datapath's inner TCP is now congestion-controlled. smoltcp
  moves from 0.12 to 0.14, the first release whose congestion window actually
  bounds the data in flight (smoltcp #1154 to #1157, #1155), and every inner
  socket is CUBIC explicitly (`socket-tcp-cubic`). Before this every connection
  through the proxy sent as fast as the peer's window allowed, up to a megabyte
  at once into a datagram queue that keeps about 128 KiB on a narrow link, and
  re-sent the whole window at every hole: a member's 1 Mbit/s uplink was offered
  419 MB in 105 minutes with 10 % of the wire packets lost and the PMTU pinned
  at the floor (workspace incident 2026-09-13). On a lossy loopback the same
  256 KiB upload now costs 190 payload packets instead of 468 or never finishing
  (`a_lossy_uplink_does_not_multiply_the_payload_the_client_emits`).
- Minimum supported Rust is 1.91 (smoltcp 0.14's floor); the toolchain pin and
  CI move with it. The wire contracts are pinned by `Cargo.lock`, not by the
  toolchain, so the golden vectors are unaffected.
- `ClientError::AllHostsBlocked` no longer calls itself "possible censorship":
  a host with no network fails the same way, in the same time, and did so 1,752
  times across the wclaude fleet in three days. The message now names both
  causes; a caller that knows whether the host has a route decides.

### Fixed

- `warren-iroh`: an announcement a peer's keeper sent on its control
  connection before this side had registered the peer's application
  connection was dropped, while the sender counted it delivered (it was
  acknowledged) and never sent it again. The keeper sends it as soon as its
  warm-up control connection is up and the application connection registers
  about a round trip later, so on a loaded host an accepted peer's address was
  sometimes never learnt: neither proven nor called in to until the peer's
  address changed. The latest such announcement is now kept, for the 5 s an
  early control connection waits and in a table of the same 16 entries, and
  applied when the application connection registers. It was the flaky
  `a_peer_cannot_aim_our_call_ins_off_its_exit_nor_hurry_them` (no
  announcement applied in 40 s, 1 of 40 runs at 16 tests on 2 CPUs). The
  other flaky test, `an_endpoint_whose_application_turned_the_call_in_off_never_calls_in`,
  failed in its setup in 3 of 192 loaded runs: once logged at the wait for
  the first connection to start on Warren, twice before the first diagnostic
  line, which the wait for the listener to learn the dialer's address (the
  race above) also precedes. Its dialer now holds the relay leg as the other
  dialers that must start on Warren do, and its assertion that nothing else
  brings the connection back, which held in every run that reached it, is
  restored.

- `warren-iroh`: a connection outlives a gap of the tunnel that silences
  every path (the relay rides the same tunnel) for up to five minutes
  (`CONNECTION_IDLE_TIMEOUT`, held only when both peers run it), where QUIC's
  default 30 s ended the listener's side and left the dialer with a
  connection no path could carry (on real exits, 5 of 5 runs of a 75 s
  squeeze). The keeper holds a lost Warren path 8 s, and the side that
  accepted the connection calls in to its peer over Warren, so the
  connection comes back on Warren once both tunnels carry QUIC (within
  14.5 s in process; 0.1 to 3.5 s after the tunnel's budget returned in 40
  real-exit runs). A peer of an earlier version, which never calls in, still
  needs the application cycle (`warren_regainable`, `restart_peer`).
  Correction (2026-12-05, later): those bounds are the connection's and its
  new streams'. A stream that had bytes in flight on the Warren path when the
  gap began waits until noq 1.5 resends them, about 3.4 times the gap (136.8 s
  after a 40 s gap in process), because the idled path's packets count as lost
  only after the peer's abandonment arrives and three PTOs the gap inflated.
  The real-exit squeezes did not show it (data moved again over the relay
  before the budget returned). The fix is noq's; see the crate documentation.

- A pinned proxy treats an exit the signed exit list marks `stale` (it
  stopped reporting to the API, and stays listed active) like a withdrawn
  one, on its first dial as on a redial: `Prefer` runs through another exit
  and returns through the usual hold, `Strict` waits without dialling and
  reads the list on the pacing. The mark used to be dropped when the list was
  verified: on a real exit whose process was stopped, both policies dialled it
  for three minutes with no egress. `Relay::is_stale` and `with_stale` are
  new, and an `ExitQuery` never matches a stale relay. Failed dials alone
  still never move a proxy off its pin, so a dead exit the list has not
  marked yet (61 to 91 s after it died, its last heartbeat then being more
  than 90 s old, plus up to one 30 s read floor and one dial) leaves the
  proxy with no session. The stale mark and the selection rule come from the
  contract (`WarrenRelay::is_stale`, `NodeMarks`, `Candidacy`,
  `stale_marks`), whose pin is advanced to carry them: a mark is believed only
  while its list is younger than the API's 600 s stale window and shows a
  fresh candidate, so an API that stops recording heartbeats, or a blocked API
  after a list that marked an exit stale, moves no client. The marks also
  need at least half the active, weighted fleet fresh, the age runs from the
  first read of a signature and counts a device's sleep, and an exit known
  to serve is tried before one whose mark is not believed.
- A pinned proxy judges the list over the signed directory with the
  contract's `ListJudge`. An exit the directory names and the list does not
  carry (dead past the API's 690 s window, or evicted) is withdrawn while the
  list held shows at least half the fleet fresh, whatever its age and past
  its expiry, and unknown only when most of the fleet is absent or stale in
  the list itself, so an API stall past 690 s no longer leaves every pinned
  proxy waiting while blocking the API never makes an evicted exit dialable.
  Residual: during a genuine API stall an evicted exit the directory still
  names can be dialled; a republished directory, adopted on its own
  generation even beside a list that did not move, is the lasting eviction,
  and a signed eviction marker is not built. Conversely, a pinned exit that
  died, was dropped and has since recovered stays withdrawn while the client
  cannot reach the API, past the list's expiry too: a strict proxy stays
  without service until one successful read of a newer list. A list replaces the one held only
  when its `(generation, signed_at)` is greater (`ListVersion`), a return to
  the pin asks `Candidacy::serves_a_return`, `ExitSelector::read_with_directory`
  judges over the same fleet as the pin, and a cached read saved later than
  now (`ListRead::from_saved_wall`) is unknown.
- **Breaking**: `ExitSelector::new` takes a list whose read time is unknown,
  and believes none of its stale marks; `ExitSelector::read_at` takes the
  read time (`ListRead`), and `fetch_exits` returns a selector read at the
  fetch, which ages while the caller holds it. `select` no longer returns an
  exit weighted to zero.
- An ended epoch's session is closed when the next dial starts, whatever
  ended it (a host rebuild, the way back to a pin, an egress-dead conviction,
  a moved path, a drain), and when the supervisor stops in between. The flows
  on it run through the drain spread or the backoff and end with the epoch,
  as before; what the close adds is that its idle QUIC session no longer
  outlives them. A netstack nobody uses any more now ends and lets go of its
  sink; it used to hold an idle session for ever, and its keep-alives reached
  the exit that was left, about 24 packets a minute on a real exit after a
  return to the pin.
- A supervised datapath reads `Reconnecting` as soon as an epoch ends, through
  the redial backoff, instead of `Connected` over a session that is gone.
- The `live_pinned` example prints the SDK's log lines on stderr, level from
  `RUST_LOG` (default `info`).

### Added

- `PathQuality` reports `sent_packets` (QUIC packets that reached the wire),
  `dg_dropped_aqm` and `dg_dropped_overflow` (outgoing datagrams the send queue
  itself discarded). `packets_sent` counts what the inner stack offered the
  queue, retransmissions included, and on a saturated uplink that alone could
  not separate a lossy path from a dropping queue.
- `scripts/bench/proxy-upload-shaped.sh` and the `bench_proxy` example: the
  proxy datapath uploading through a real exit over a shaped uplink (netem
  bufferbloat, cake) inside a privileged container on the local VM, the shape of
  one Claude Code turn on a member's narrow line.

## [0.0.11] - 2026-06-24

### Changed

- Adopted WarrenGuard protocol v5 in-band client authentication. The client now
  declares its Ed25519 identity in `Setup` and proves possession by signing the
  connection's TLS channel binding (`sign_client_auth`), so the exit no longer
  issues a mutual-TLS `CertificateRequest`. Dropping the client certificate
  removes an active-probing tell while keeping the per-connection binding that
  makes a captured `Setup` useless on any other connection. The pinned engine
  (rev in `.warrenguard-version`) is bumped to `6e4f40c`, and the v5 golden
  vectors are pinned under `vectors/`.

## [0.0.10] - 2026-06-22

### Added

- `WarrenClient::transport_config` (and `with_transport_config` on `ClientTunnel`
  and `MultihopClientTunnel`) inject a caller-supplied transport config,
  re-exported as `warren_transport::TransportConfig`. The default still builds the
  SDK's upstream-quinn settings; a privileged system-VPN build patched to the
  WarrenGuard quinn fork passes the engine's obfuscated QUIC-Initial config
  (`warrenguard_transport_core::warren_transport_config_client`) here to match
  warren-app's anti-DPI handshake. The SDK names no fork-only quinn API, so it
  keeps building on upstream quinn for embedders. See ARCHITECTURE.md "QUIC
  handshake obfuscation".

### Changed

- The WarrenGuard engine crates are now sourced as pinned git dependencies
  (rev in `.warrenguard-version`) instead of bare `../warrenguard` path deps, so
  the SDK is self-resolving as a git dependency for downstream consumers (the
  desktop daemon `warrend`, the Dart `flutter_rust_bridge` binding, the TS napi
  binding) that have no sibling engine checkout. Local dev and CI keep building
  against the sibling `../warrenguard` via a `[patch]` in the workspace manifest.
  This fixes consumption of the SDK by git tag, which the engine extraction had
  broken after v0.0.8.

### Removed

- The hand-written Dart binding under `bindings/dart/` is removed. The Dart and
  Flutter SDK now lives in the sibling repository `warren-sdk-dart` and reuses
  this engine through `flutter_rust_bridge`, so no Dart code remains here. The
  `uniffi` surface (`warren-sdk-ffi`) is unchanged and still serves the
  non-Flutter consumers (Python, Kotlin, Swift).

### Security

- The signed multi-hop directory now verifies the server envelope signature
  BEFORE applying the validity-window (anti-freeze) cap, matching the signed
  relay list, so every anti-freeze decision is made on authenticated fields (a
  tampered `expires_at` can no longer mask a `BadEnvelopeSignature`).
- The SOCKS5 codec rejects a zero-length domain, and the HTTP `CONNECT` authority
  parser rejects malformed IPv6 authorities (unbracketed, zoned, or portless)
  instead of coercing them into a bogus domain name.
- The userspace netstack fails closed on ephemeral-port exhaustion (>16k live
  flows) rather than aliasing two flows onto one port.
- The multi-hop dispatch frame decoder rejects trailing bytes (parity with the
  setup/control codecs), and the size cap is enforced symmetrically on encode.

### Hardening and quality

- `warren_multihop::SessionError` gained a distinct `UnknownEpoch` variant
  (previously folded into `Hpke`), and `ClientSession::seal` now rejects a
  non-current epoch (forward frames only ever seal at the current epoch; the
  retained old epoch is reverse-overlap only).
- The DAITA pump (`DaitaDriver::run`) arms its wake waiter before snapshotting
  the next deadline (`Notified::enable`), making the timer wait race-free against
  concurrent datapath events.
- `SdkError::Daita(String)` was modeled into the typed
  `UnknownDaitaMachine` / `EmptyDaitaPool` / `DaitaConfig` variants.
- The TLS `RpkSigner` now renders only a public-key prefix in `Debug` (manual,
  never derived on a secret-holding type).
- A byte-exact golden vector for a populated `SetupAck.daita_spec` (pinning the
  IEEE-754 `f64` encoding) was added under `vectors/handshake.json`.

### FFI

- `WarrenFfiClient::with_options(.., FfiClientOptions)` exposes the DAITA uplink
  defense (and root pins + persistence) to foreign bindings via a future-proof
  options record, so mobile consumers can enable traffic-analysis defense. The
  generated bindings are CI grep-guarded for the new surface.
- All `start_proxy*` methods take an optional `FfiProxyOptions` (HTTP CONNECT
  listen address, in-tunnel DNS override), so foreign bindings reach the per-proxy
  `ProxyConfig.http` / `dns_server` knobs the Rust facade already had.

### Privileged TUN backend (P6, experimental, NOT real-exit validated)

- New `warren-tun` crate: the foundation for the optional privileged TUN backend.
  Ships only the device-and-root-free, unit-tested parts: OS-agnostic TUN framing
  (`frame`), the routing/killswitch PLAN computation (`plan`: split-default
  capture preserving the carrier route to the exit, an nftables killswitch with a
  v6 leak block), and the `TunIo` device seam + `FramedTun` adapter (`device`).
  The Linux device open (`/dev/net/tun` + `TUNSETIFF`) is behind the
  `experimental-tun` feature with hand-audited `unsafe` and `SAFETY` docs; the
  crate's manifest downgrades `unsafe_code` to `deny` and admits unsafe only under
  that feature (mirroring the `warren-sdk-ffi` boundary exception). The default
  build pulls no new dependency and is unsafe-free.
- The privileged applier landed (feature-gated): `RoutingPlan::to_ip_commands`
  (`ip route replace` argv) and `KillswitchPlan::nft_apply_argv`/`nft_teardown_argv`
  (both unit-tested for the exact argv), executed by `warren_tun::apply`; plus
  the macOS `utun` device open and `gateway::parse_default_gateway` (parses `ip
  route show default`, unit-tested).
- `warren_net::tun_sink` wires the TUN device into the async `PacketSink`:
  `tun_channels` returns a channel-backed `TunPacketSink` plus a `TunBridge`
  worker (`pump_inbound_once`/`pump_outbound_once`), unit-tested end to end over
  an in-memory mock device. `warren-net` stays `unsafe_code = forbid`.
- The real-fd async duplex datapath driver landed (`warren_net::tun_sink::
  TunBridge::run`, Unix, feature-gated): tokio `AsyncFd` + `O_NONBLOCK` multiplexes
  read/write over the full-duplex fd and calls the tested `pump_*_once`.
  Compile-checked on Linux + macOS.
- Windows Wintun device open landed (`warren_tun::device` Windows path, raw
  `LoadLibraryW`/`GetProcAddress` + Wintun adapter/session ring I/O, no
  third-party deps), cross-compile-checked on the Windows target. So all three
  per-OS device backends now compile on their targets.
- Still to do (per CLAUDE.md, not possible from the dev sandbox): end-to-end
  validation of the privileged datapath against a real exit with root + a device.

### Single-hop DAITA

- The negotiated single-hop `SetupAck.daita_spec` is no longer discarded:
  `warren_transport::ClientSession` exposes `negotiated_daita()` and
  `build_daita_state()` (wire spec -> runnable maybenot state) plus the
  `send_cover_traffic()` `0xFF`-dummy primitive.

- The multihop directory root-key pin is now enforced. `WarrenClientBuilder`
  gained `multihop_root_pubkey_pin`, and when at least one root is pinned the
  directory's operational certificate must be signed by a pinned root (the
  facade previously always passed an empty root set, leaving the chain on
  trust-on-first-use terms).
- Strict parsing (`deny_unknown_fields`) on the multihop directory wire structs,
  matching the signed relay list.
- Starting a proxy against an exit that runs no DNS forwarder now fails fast with
  `SdkError::ExitDnsDisabled` unless an override resolver is configured, instead
  of leaving every name lookup silently unresolvable.

### Changed

- `WarrenApiClient::get_multihop_directory` renamed to `fetch_multihop_directory`
  (drops the non-idiomatic `get_` prefix).
- `SignedError::Node(String)` split into the typed variants `InvalidNodeId`,
  `UnrecognizedRole`, `InvalidEndpointAddress`, and `EndpointFamilyMismatch`.
- The supervised proxy now backs off with full jitter (avoiding synchronized
  reconnect waves) via the new `warren_transport::JitterBackoff`.

### Added (userland features)

- DNS result cache in the netstack engine: repeat connects to a host reuse a
  TTL-bounded cached answer instead of re-querying over the tunnel.
- Auto outbound-IP detection: `warren_transport::local_ip_for_endpoint`, tunnel
  `with_auto_local_ip()`, and facade `WarrenClientBuilder::auto_local_ip()` pin the
  QUIC endpoint to the default-route source IP (multi-NIC determinism).
- Session metrics: `MultihopMetricsSnapshot` (bytes/packets/cover-traffic/epoch/
  uptime) on the session, the sink, and `ProxyHandle::metrics()`.
- DAITA cover-traffic primitive: `MultihopSession::send_cover_traffic` emits the
  frozen `0xFF` dummy frame (dropped by the exit) for client-side traffic shaping.
- Multipath connection bonding: `warren_net::BondedPacketSink` plus facade
  `connect_multihop_bonded` / `start_proxy_multihop_bonded` (stripe send, merge
  recv across N same-identity sessions the exit coheres to one sticky IP).
- DAITA traffic-analysis defense, end to end. New clean-room `warren-daita` crate
  (maybenot 2.2.2): the wire `DaitaConfig`, the curated five-machine pool
  (`netflow`/`tamaraw`/`front`/`interspace_server`/`scrambler_server`), and the
  `DaitaState` driver (event -> action -> per-machine timer). `DaitaDriver` pumps
  the scheduled uplink cover traffic over a multihop session, wired into the facade
  opt-in via `WarrenClientBuilder::daita()` / `daita_machine(name)` (auto-spawned in
  `connect_multihop`). Validated live against the real DAITA-active exit.
- Rekey / epoch rotation, end to end: `warren_multihop::ClientSession::rekey`
  (fresh KEM, epoch+1, overlap window) plus the live transport driver
  `MultihopSession::rekey` / `prune_old_epoch` (an `RwLock<ClientSession>` so the
  datapath keeps sealing under `&self`, forward-seq reset per epoch, a per-epoch
  reverse anti-replay map) and `RekeyPolicy` (the 8-hour doctrine). Rekey reuses
  the frame's `epoch` + `encapsulated_key` (no new wire format; the exit re-derives
  its receiver context implicitly).

### Testing

- Real-exit wire-compat validation against the genuine `warren-core` exit run
  locally (gated `real_exit_tests` in `warren-transport`), not just the in-repo
  fake exit:
  - Echo mode (`WARREN_EXIT_BIN`, no root): the sealed-frame datapath and the full
    rekey rotation (epoch switch, overlap window, per-epoch datapath).
  - Full termination mode (`WARREN_EXIT_ADDR`, rooted `--use-tun` exit): the real
    `IpAssign` handshake (a 10.66.0.0/16 IP is assigned), the sticky-IP multipath
    coherence (same identity -> same IP, distinct identity -> distinct IP), a
    DAITA-active exit accepting the client's `0xFF` cover traffic, and the
    `DaitaDriver` emitting maybenot-scheduled padding the exit accepts.

### Performance

- A release profile (thin LTO, `codegen-units = 1`) enables cross-crate inlining
  across the packet datapath's trait seams.
- Per-packet HPKE associated data and export info are built on the stack instead
  of allocating, and the tunnel frame queue is shallower to shed latency.

### Internal

- The signed-list/directory minting helpers are gated behind a `test-helpers`
  feature so they never enter the production-compiled surface.
- `warren-sdk`'s monolithic `lib.rs` was split into `error`, `client`, `proxy`,
  and `supervisor` modules.

## [0.0.1]

- Initial standalone, wire-compatible client SDK: non-custodial identity,
  signed account API, exit discovery (signed relay list + multihop directory),
  QUIC transport, sealed HPKE multihop tunnel, the non-root proxy datapath
  (SOCKS5/HTTP CONNECT, DNS-over-tunnel, IPv6, NAT-PMP port forwarding), and the
  uniffi FFI surface.
