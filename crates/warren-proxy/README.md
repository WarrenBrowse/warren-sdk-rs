# warren-proxy

Headless Warren proxy daemon: the SDK's supervised failover datapath as one
long-running binary, configured entirely from the environment. No root, no
TUN device, no capabilities: the tunnel terminates in an in-process userspace
netstack behind a SOCKS5 listener (plus an optional HTTP proxy), DNS resolves
over the tunnel, and the process keeps itself connected across drops and exit
failures.

Use it where the full desktop daemon is too heavy or too privileged:
containers, servers, NAS boxes, CI. The unprivileged container image
(`ghcr.io/warrenbrowse/warren-proxy`) is this binary and nothing else; the
privileged full-VPN image (`ghcr.io/warrenbrowse/warren-vpn`, kill switch,
netns ownership) is the sibling for the gluetun-style `network_mode:
"service:..."` pattern.

## Release artifacts

A release is one tag of this repository, `proxy-beta-vX.Y.Z` for the beta
channel and `proxy-vX.Y.Z` for prod, published by
`.github/workflows/release-proxy.yml` as a GitHub release:

| asset | platform |
|---|---|
| `warren-proxy-beta-<version>-linux-x86_64-musl.tar.gz` | Linux x86_64, static musl |
| `warren-proxy-beta-<version>-linux-aarch64-musl.tar.gz` | Linux aarch64, static musl |
| `warren-proxy-beta-<version>-macos-aarch64.tar.gz` | macOS arm64 |
| `warren-proxy-beta-<version>-macos-x86_64.tar.gz` | macOS x86_64 |
| `warren-proxy-beta-<version>-windows-x86_64.zip` | Windows x86_64 (`warren-proxy.exe`) |
| `SHA256SUMS` | one line per archive, for `sha256sum -c` |

A prod release drops the `-beta` infix. Each archive holds the one binary, and
the channel is compiled in: a beta build talks to the beta control plane unless
`WARREN_API_URL` says otherwise. The same run pushes the container image
`ghcr.io/warrenbrowse/warren-proxy` (`linux/amd64` and `linux/arm64`), made of
the two Linux binaries of that release.

Release 0.1.0 carries the two Linux archives only. The macOS and Windows
archives are built from the release that follows it.

## Commands

```
warren-proxy                 serve (the default)
warren-proxy healthcheck     probe the running daemon's /healthz
warren-proxy --version       print the build this binary came from
```

An argument that is not one of these is refused: every other knob is an
environment variable, so a flag the daemon does not know would otherwise be
ignored while the operator believed it applied.

## Environment

| variable | default | meaning |
|---|---|---|
| `WARREN_MNEMONIC` / `WARREN_MNEMONIC_FILE` | required | the account recovery phrase; the file variant wins and is what containers should use |
| `WARREN_PROXY_PASSWORD` / `WARREN_PROXY_PASSWORD_FILE` | required | the password every client of the listeners presents (RFC 1929 on SOCKS5, `Proxy-Authorization: Basic` on HTTP); the file variant wins and is what containers should use. 32 to 255 bytes: anyone who reaches the port can ask for proofs keyed by it and guess offline, so generate it (`openssl rand -hex 32`). There is no unauthenticated mode: without it the daemon refuses to start |
| `WARREN_PROXY_USER` | `warren` | the username that goes with it; no colon |
| `WARREN_SOCKS_LISTEN` | `127.0.0.1:1080` | SOCKS5 listener. Anything that reaches the port and knows the password egresses as your account, and the password crosses the network in clear (RFC 1929 and Basic carry it that way), so keep a non-loopback bind on a network you control |
| `WARREN_HTTP_LISTEN` | off | HTTP proxy listener: CONNECT tunnels, and plain `http://` requests forwarded one per connection |
| `WARREN_HEALTH_LISTEN` | `127.0.0.1:9999` | liveness endpoint: `/healthz` (200 only when Connected AND egress verified for the CURRENT epoch: a reconnect clears the proof until a fresh probe passes), `/state`, `/port`; `off`, `none` or empty disables it, and `warren-proxy healthcheck` then exits 0, which also makes the image's `HEALTHCHECK` a no-op: the runtime can no longer tell a wedged daemon from a healthy one |
| `WARREN_EXITS` | all exits | priority list of `cc` or `cc/city` (e.g. `de, se/stockholm`); failover tries them in order, and a session stays on its exit while that exit restarts (it moves to the next one when its exit still refuses after 5 s) |
| `WARREN_CIRCUIT` | `single` | `single` (direct to exit) or `multi` (entry relay then exit, never a direct dial: each exit is offered through up to two entry relays of another country, picked in the whole fleet whatever `WARREN_EXITS` selects, and an exit no relay may front is left out) |
| `WARREN_DNS_SERVER` | exit forwarder | IPv4 resolver queried over the tunnel (needed for `dns_disabled` exits) |
| `WARREN_CONNECT_TIMEOUT` | `90` | seconds allowed for first Connected + verified egress |
| `WARREN_API_URL` | channel default | control-plane override (e.g. the beta host on a prod-built binary) |
| `WARREN_SERVER_PUBKEY_HEX` | compiled pin | relay-list signing key override (bench/rotation) |
| `WARREN_PORT_FORWARD_INTERNAL_PORT` | off | enables NAT-PMP forwarding of a tunnel-side port |
| `WARREN_PORT_FORWARD_PUBLIC_PORT` | the exit chooses | ask the exit for this public port instead of taking whatever it hands out, so a restart republishes the number your peers already have. The exit grants it while the same account still holds it or held it recently; on a conflict the mapping stays unset for that epoch rather than silently becoming another number |
| `WARREN_PORT_FORWARD_PROTOCOL` | `tcp` | `tcp` or `udp`, one transport per daemon: TCP and UDP are two independent mappings, reachable on two public ports of which only one could be announced, and holding two of the exit's per-client forward slots |
| `WARREN_PORT_FORWARD_TARGET` | `127.0.0.1:<internal>` | local socket inbound connections are relayed to |
| `WARREN_PORT_FORWARD_UP_COMMAND` | | run via the platform shell on every grant, `{{PORT}}` substituted (the gluetun up-command shape). The recovery phrase and its file path are removed from the hook child's own environment, so a hook that dumps `env` cannot leak them; a hook that outlives its 30 s budget is killed, on unix with everything it spawned (it runs in its own process group), on Windows the shell alone, so its grandchildren survive |
| `WARREN_PORT_FORWARD_DOWN_COMMAND` | | run when the port is replaced, when the grant is lost, and at shutdown |
| `WARREN_PORT_FORWARD_STATUS_FILE` | | the granted public port, one decimal line, atomically rewritten; removed when the mapping goes away and on every daemon exit. The image ships `/run/warren` writable by the runtime user: put the file there and share that directory with the container that reads it |

Every forward presents one of the account's port entitlements (warren-core
doc 105): the SDK keeps the wallet's per-epoch batch, issued on first use and
topped up every ten minutes while a forward is live, and the forward holds one entitlement for as long
as it lives. The batch is the account's, fleet-wide: a forward refused because
the account's other ports or devices hold it all, or because the account is
suspended, is logged (`port forward refused: ...`) and retried. The engine
implements the atomic TCP+UDP pair (one public port, one credential); the SDK's
supervised forward this daemon uses maps one transport per rule, which is why
`both` is refused. The down command runs and the status file
is removed on every exit, a signal and a terminal refusal alike. The NAT-PMP
mapping is released at the exit rather than left to lapse with its lease, and
the release is bounded: the daemon logs which of the three outcomes it got (the
mapping was deleted, no live mapping was left to delete, or the delete did not
answer inside its budget), and on the last two the exit keeps the public port
until the lease lapses.

Exit codes: `0` clean signal shutdown, `1` configuration or startup failure,
`2` a terminal control-plane refusal, printed with its cause (unauthorized
account, device cap, suspension, opaque policy refusal). There is no code for
"every candidate exit failed": a transient failure never stops the supervisor,
which keeps rotating exits and retrying, so `2` always means a refusal that no
restart and no other exit resolves. Restart on `1`, stop on `2`. An account
with no active subscription gets `2` at once, before any session, and the
daemon never contacts an exit for it: sessions are admitted on the wallet's
anonymous tokens only, so a start without a token sends no request that names
the wallet (since 0.3.0; 0.2.0 sent the wallet-signed request in that case,
which the exits refuse).

## Pointing clients at it

Every client carries the credentials in its proxy URL, for example
`socks5h://warren:<password>@warren-proxy:1080` for curl or a torrent client,
and `http://warren:<password>@warren-proxy:8888` in `HTTPS_PROXY`. The
`socks5h` scheme keeps name resolution inside the tunnel. A wrong or missing
password gets the same refusal as any other, and nothing is forwarded for it.

## Nested-VPN caveats

- Running inside another vendor's VPN squeezes the path: set
  `WARREN_TUNNEL_INITIAL_MTU=1200` (the engine knob) or the QUIC handshake
  black-holes and connects fall back slowly, if at all (validated
  2026-08-15). Beside the Warren desktop app no setting is needed, see below.
- While the host's own route goes through a Warren system tunnel (the Warren
  app connected), every dial to a public address, and every rebind after a
  network change, is carried inside that tunnel: bound to its interface on
  macOS (`IP_BOUND_IF`) and on Windows (`IP_UNICAST_IF`, not measured there),
  by the routing table on Linux (not measured beside the app either). The
  proxy then reaches every exit, the app's own included, which the app
  otherwise keeps for its own daemon (it routes that node outside its tunnel,
  with a firewall pass for root alone). Such a dial starts at the 1200-byte
  QUIC floor, which the app's tunnel interface carries (its MTU is 1280), and
  leaves the TLS-over-TCP carrier unarmed. A live proxy survives the app
  connecting, switching exits (onto the proxy's own exit included) and
  disconnecting, without redialing; a request sent during such a move can
  take 1 to 3 s, and one of 184 timed out at 6 s. Throughput is lower and
  uneven nested: 0.21 to 2.4 MB/s over 42 downloads of 10 MB, 29 of them
  under 1 MB/s, where the app's tunnel alone carried 2.6 to 2.8 MB/s
  (measured 2026-12-06, see the record below).
- A node that answers nothing (a host that is down) holds
  a dial until the system gives up its TCP connect (75 s measured on macOS,
  about 130 s on Linux), and only then is the next candidate of the list
  dialed: the next exit of a `single` list, the second relay of a `multi`
  circuit. A daemon whose list starts on such a node spends its first-connect
  budget there and exits 1 at the default `WARREN_CONNECT_TIMEOUT` of 90: set
  it to 240 on such a host (measured 2026-12-06 on Linux). A node that
  refuses the dial costs 5 s at most.

## Live validation record

2026-08-15, macOS arm64 against the beta network: supervised failover rotated
past a broken/hairpinned candidate to `Connected`; SOCKS5 and HTTP CONNECT
egress verified (exit IP observed on both, distinct from the host path);
`/healthz` gating on verified egress; NAT-PMP grant observed (public port
49587), status file + up-command fired, inbound reachability proven end to
end (HTTP fetch from outside through `exit:49587` to a local server on the
forward target), down-command fired on SIGTERM.

2026-12-06, macOS 26 guest (Tart, arm64) beside the Warren app beta 1.1.65
connected on the beta network, the app's tunnel interface at MTU 1280, the
proxy run by an unprivileged user with the default environment: cold start
healthy in 1 s with the app off, on DE, on NL and in two hops (entry NL, exit
DE), toward the app's node and toward another one each time (8 cells, egress
address of the asked exit observed in each). Two live proxies (DE and NL)
answered 46 of 46 probes each, one every 2 s, while the app connected to DE,
moved to NL, moved back to DE and disconnected; each log holds one
`tunnel up` line. A cold start to the app's node: 646 datagrams captured on
the tunnel interface, largest payload 1200 bytes, none from the proxy on the
physical interface. 10 MB downloads, three rounds, app on DE: 2.58 to
2.81 MB/s through the app's tunnel alone, 0.43 to 0.83 MB/s through a proxy
nested to DE, 0.38 to 2.0 MB/s through a proxy nested to NL. Six small
requests per cell took 0.10 to 0.21 s with the app off and 0.13 to 0.45 s
nested, except NL beside the app on NL (0.13 to 1.9 s). A second guest the
same day, with the build of these commits on that hour's `main`: the same
8 cells healthy in 1 s; `WARREN_CIRCUIT=multi` toward DE and toward NL, the
app on DE then on NL, healthy in 2 s at most (4 cells); two live proxies
through the same app moves answered 45 and 46 of 46 probes, the one lost
(6 s timeout) sent as the app connected onto that proxy's exit, one
`tunnel up` line per log; `warren-bolthole` on the app's node healthy in
1 s. Over both guests, 42 downloads of 10 MB through a nested proxy ran at
0.21 to 2.4 MB/s, 29 of them under 1 MB/s, and 12 with the app off at 1.9 to
2.8 MB/s. Not covered: the app in its bind mode (this guest's network makes
the app fall back to its route exception), Windows, and a Linux host beside
the app.
