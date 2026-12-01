# warren-sdk-rs: Project Rules for Claude Code

Standalone Rust client SDK for the Warren VPN. This repo is the reference
implementation of the Warren client protocol; the same SDK is reimplemented in
TypeScript, Dart, Python, Kotlin, Swift and Java. Read `ARCHITECTURE.md` for the
layering.

> Shared Warren rules (single source of truth: WarrenBrowse/warren-workspace).
> They resolve when this repo is checked out inside the workspace (mani sync);
> cloned standalone, the imports just warn harmlessly.
@../shared/rules/00-conventions.md
@../shared/rules/10-tdd.md
@../shared/rules/20-errors-secrets.md
@../shared/rules/30-git-commits.md
@../shared/rules/40-wire-vectors.md

## Prime directive: engine-backed, no backend dependency, wire-compatible

1. **No dependency on the private backend (`warren-core`).** This SDK never
   imports a `warren-core` crate; `../warren-core` is read-only reference
   material only. The data-plane primitives (wire frames, identity, multihop
   HPKE, DAITA, TUN, TLS) come from the **shared open-source engine**
   `warrenguard` (AGPL-3.0, sibling checkout `../warrenguard`): the SDK's
   `warren-{wire,identity,multihop,daita,tun,tun-core}` crates are thin
   re-exports of the matching `warrenguard-*` engine crates, so there is a
   single source of truth for the protocol primitives rather than a duplicate
   reimplementation. The SDK keeps its own control-plane (`warren-api`,
   `-discovery`, `-sdk`, `-sdk-ffi`) and userland transport (`warren-transport`,
   `-net`), which are intentionally SDK-specific (non-root userland datapath).
   The wire-facing client-to-server contract has a second neutral home,
   `warren-contract` (sibling git-dep patched to the local checkout, pinned by `.warren-contract-version`,
   depends only on `warrenguard-wire`): it owns the SS58 address codec, the
   X-Warren canonical signing message plus header names, and the HTTP `/v1`
   DTOs. `warren-identity` re-exports its `ss58` and `auth` modules (as
   `ss58` and `signing`) and `warren-api` re-exports its `dto`; `warren-core`
   depends on the same crate, so this contract cannot drift between the SDK and
   the backend either.
2. **Wire compatibility is non-negotiable** (shared wire-vectors rule, imported
   above); this repo is the reference implementation the sibling SDKs replay
   against.
3. **Portability in concept.** Keep each layer mappable to the other languages:
   no clever Rust-only constructs in the public surface, narrow async seams, and
   plain serializable types at boundaries (the FFI layer depends on this).

## Bumping a sibling pin: the version file is not the pin

The engine and contract siblings are **git-deps with an explicit `rev`**, and a
`[patch]` at the foot of `Cargo.toml` redirects them to your local checkout. So
`.warrenguard-version` / `.warren-contract-version` are only half the pin: the
build resolves through the patch and every test passes locally while the
declared `rev` still points at the old commit. Nothing on your machine can see
the divergence, and CI's lockstep gate is what fails.

Bump the version file and the matching `rev = "..."` lines together (19 of them
for warrenguard), then re-run the tests. Same check CI runs:

```sh
rev="$(tr -d '[:space:]' < .warrenguard-version)"
grep -E 'warrenguard\.git.*\brev = "' Cargo.toml | grep -v "rev = \"${rev}\"" || echo "in lockstep"
```

## Testing specifics (in addition to the shared TDD rule)

- Async tests use `#[tokio::test]`; networking regression tests use
  `flavor = "multi_thread"`.
- Local fake-device tests are necessary but not sufficient for tunnel features:
  the real behavior is validated against a real exit before claiming it works.

## CI runners

Linux and Windows jobs run on GitHub-hosted runners, on pinned labels
(`ubuntu-24.04`, `ubuntu-24.04-arm`, `windows-2025`); the macOS legs run on the
self-hosted macOS ARM64 runners. The Windows jobs (ci.yml `windows`, and
`build-windows` of release-bolthole.yml and of release-proxy.yml) run
`scripts/ci/windows/*.sh` in Git Bash, each step under
`scripts/ci/windows/watchdog.sh` (the logic of
warren-app's copy), which `test-watchdog.sh` enforces over the workflow files.
`Swatinem/rust-cache` is only for hosted jobs: ci.yml's header records why it
must never go on a self-hosted macOS job.

## Code style and lints

- Edition 2024, MSRV 1.91 (pinned in `rust-toolchain.toml`). The floor is
  smoltcp 0.14, the first release whose TCP congestion window bounds the data
  in flight; warren-core stays on 1.89 and does not compile this datapath.
- `unsafe_code = "forbid"` workspace-wide. Zero exceptions.
- Native `async fn in trait`; no `async-trait` macro unless a `dyn` async trait
  is genuinely required.
- Before any commit, all four gates must be green:
  ```bash
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  cargo deny check
  ```
  A fifth runs by itself: `scripts/git-precommit.sh` (called by the shared
  pre-commit hook on a commit that touches Rust or a manifest) lints the
  workspace for `x86_64-pc-windows-gnu`, which catches code that is dead only
  under the Windows cfg before CI's Windows job does. Once per machine:
  `rustup target add x86_64-pc-windows-gnu --toolchain 1.91.0` and mingw-w64
  (`brew install mingw-w64`); the first run takes about 6 minutes. Without
  them the gate warns and lets the commit through (CI still enforces it).
- Coverage target: 80% line coverage on library code
  (`cargo llvm-cov --workspace --summary-only`).

## Crate layout

One crate per layer under `crates/` (see `ARCHITECTURE.md`). The public surface
lives in `src/lib.rs` (re-exports plus crate docs); modules are split by concern.
Applications depend only on `warren-sdk`, which re-exports the layers.
