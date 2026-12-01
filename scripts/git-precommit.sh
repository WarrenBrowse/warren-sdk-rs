#!/bin/sh
# warren-sdk-rs commit gate, invoked by the shared pre-commit hook.
#
# Lints the workspace for Windows from a macOS or Linux host, so code that is
# dead or broken only under the Windows cfg is caught before the push.
#
# Why: several crates gate code on `any(target_os = "macos", target_os =
# "linux")` (warren-iroh's delaying test proxy, the host egress and route
# backends). A test helper whose only callers sit behind that cfg is dead code
# on Windows, so `-D warnings` fails ci.yml's Windows job while every local
# clippy and both other CI legs pass. It reddened main twice in one day
# (2026-11-30 `test_relay_through_proxy`, 2026-12-01 `set_delay` and
# `RELAY_LEG_DELAY`); this exact command reproduces the second in 8 s warm.
#
# The GNU Windows target sees the same cfgs as CI's MSVC one (no crate of this
# workspace reads `target_env`) and needs no Windows SDK: clippy never links,
# and the C the build scripts compile (ring, blake3) only needs mingw-w64.
# The first run builds the dependency tree for the target (about 6 min on the
# Mac Studio); later runs take seconds.
#
# Fails open on a machine that cannot run it (no Rust toolchain, no Windows
# target, no mingw-w64): a warning names what to install and the commit goes
# through, since ci.yml's Windows job enforces the same check. A clippy finding
# on a machine that can run it refuses the commit.
#
# Bypass for one commit: WARREN_SKIP_WINDOWS_LINT=1 git commit ...
# Tested by scripts/test-git-precommit.sh.
set -eu
cd "$(git rev-parse --show-toplevel)"

[ "${WARREN_SKIP_WINDOWS_LINT:-0}" = 1 ] && exit 0

case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) exit 0 ;; # the native clippy already sees Windows
esac

git diff --cached --name-only --diff-filter=ACMRD |
    grep -qE '\.rs$|(^|/)Cargo\.(toml|lock)$|^rust-toolchain\.toml$' || exit 0

# clippy reads the working tree while the commit is the index: an unstaged or
# untracked Rust edit would make the verdict about something not committed.
if ! git diff --quiet -- '*.rs' '*Cargo.toml' Cargo.lock ||
    [ -n "$(git ls-files --others --exclude-standard -- '*.rs')" ]; then
    echo "pre-commit: unstaged or untracked Rust in the tree, skipping the Windows lint" >&2
    exit 0
fi

target=x86_64-pc-windows-gnu
channel=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
missing=""
if sysroot=$(rustc --print sysroot 2> /dev/null); then
    [ -d "$sysroot/lib/rustlib/$target" ] ||
        missing="${missing}
    rustup target add $target --toolchain $channel"
else
    missing="${missing}
    rustup toolchain install $channel --target $target"
fi
command -v x86_64-w64-mingw32-gcc > /dev/null 2>&1 ||
    missing="${missing}
    brew install mingw-w64   (Debian/Ubuntu: apt install gcc-mingw-w64-x86-64)"
if [ -n "$missing" ]; then
    echo "pre-commit: WARNING: skipping the Windows lint, this machine lacks what it needs:$missing" >&2
    echo "  CI still enforces it (ci.yml's windows job); install the above to catch it before the push." >&2
    exit 0
fi

echo "pre-commit: cargo clippy --target $target (the Windows cfg)" >&2
if ! cargo clippy --quiet --locked --workspace --all-targets --all-features \
    --target "$target" -- -D warnings; then
    echo "ERROR: clippy fails for Windows; ci.yml's windows job would go red." >&2
    echo "  Code used only under a non-Windows cfg must carry the same cfg." >&2
    exit 1
fi
