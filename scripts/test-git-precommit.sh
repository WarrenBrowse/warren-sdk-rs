#!/usr/bin/env bash
# Tests for the Windows lint gate in scripts/git-precommit.sh.
#
#   bash scripts/test-git-precommit.sh
#
# The gate is local convenience: ci.yml's Windows job is the enforcement. So a
# machine without the Windows target or mingw-w64 gets a warning naming the
# install command and its commit goes through, while a real clippy finding on a
# machine that has both still refuses the commit.
#
# Each case runs the script in a throwaway repo, with a PATH that holds only the
# system tools it needs plus stubs: `rustc` answers a fake sysroot, `cargo`
# records its arguments and exits with $STUB_CLIPPY_RC, and the mingw compiler
# is present or not.
set -euo pipefail

gate="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/git-precommit.sh"
tmp="$(mktemp -d -t git-precommit-test.XXXXXX)"
trap 'rm -rf "$tmp"' EXIT INT TERM

failures=0
fail() {
	printf '  FAIL %s\n' "$1"
	failures=$((failures + 1))
}
ok() { printf '  ok   %s\n' "$1"; }

# The system tools the gate and git need, and nothing else of the host's PATH.
sys="$tmp/sys"
mkdir -p "$sys"
for tool in git sh sed grep uname cat dirname basename env tr; do
	src="$(command -v "$tool")" || {
		echo "missing host tool: $tool" >&2
		exit 1
	}
	ln -s "$src" "$sys/$tool"
done

repo="$tmp/repo"
git init -q "$repo"
git -C "$repo" config user.name precommit-test
git -C "$repo" config user.email precommit-test@example.invalid
printf '[toolchain]\nchannel = "1.91.0"\n' > "$repo/rust-toolchain.toml"
printf 'fn main() {}\n' > "$repo/main.rs"
git -C "$repo" add rust-toolchain.toml main.rs

# run_gate <target present: 0|1> <mingw present: 0|1> <rustc present: 0|1>
# Sets $rc, $err (stderr) and $cargo_args (empty when cargo never ran).
run_gate() {
	local stubs="$tmp/stubs" sysroot="$tmp/sysroot"
	rm -rf "$stubs" "$sysroot" "$tmp/cargo-args"
	mkdir -p "$stubs" "$sysroot/lib/rustlib"
	[ "$1" = 1 ] && mkdir -p "$sysroot/lib/rustlib/x86_64-pc-windows-gnu"
	if [ "$3" = 1 ]; then
		printf '#!/bin/sh\necho "%s"\n' "$sysroot" > "$stubs/rustc"
	fi
	# shellcheck disable=SC2016 # the stub expands these, not this script
	printf '#!/bin/sh\necho "$*" > "%s"\nexit "${STUB_CLIPPY_RC:-0}"\n' \
		"$tmp/cargo-args" > "$stubs/cargo"
	if [ "$2" = 1 ]; then
		printf '#!/bin/sh\nexit 0\n' > "$stubs/x86_64-w64-mingw32-gcc"
	fi
	chmod +x "$stubs"/*
	rc=0
	err="$(cd "$repo" && PATH="$stubs:$sys" sh "$gate" 2>&1 > /dev/null)" || rc=$?
	cargo_args="$(cat "$tmp/cargo-args" 2> /dev/null || true)"
}

# A machine without the Windows target: warned, let through.
run_gate 0 1 1
if [ "$rc" = 0 ] && [ -z "$cargo_args" ] &&
	printf '%s' "$err" | grep -q 'rustup target add x86_64-pc-windows-gnu --toolchain 1.91.0' &&
	printf '%s' "$err" | grep -qi 'CI'; then
	ok "a missing Windows target warns with the install command and lets the commit through"
else
	fail "missing target: rc=$rc cargo='$cargo_args' stderr: $err"
fi

# A machine without mingw-w64: warned, let through.
run_gate 1 0 1
if [ "$rc" = 0 ] && [ -z "$cargo_args" ] &&
	printf '%s' "$err" | grep -q 'brew install mingw-w64' &&
	printf '%s' "$err" | grep -qi 'CI'; then
	ok "a missing mingw-w64 warns with the install command and lets the commit through"
else
	fail "missing mingw: rc=$rc cargo='$cargo_args' stderr: $err"
fi

# A machine without a Rust toolchain at all.
run_gate 0 0 0
if [ "$rc" = 0 ] && [ -z "$cargo_args" ] &&
	printf '%s' "$err" | grep -qi 'CI'; then
	ok "a machine without rustc warns and lets the commit through"
else
	fail "missing rustc: rc=$rc cargo='$cargo_args' stderr: $err"
fi

# Both present and clippy finds something: refused.
STUB_CLIPPY_RC=101 run_gate 1 1 1
if [ "$rc" != 0 ] && printf '%s' "$cargo_args" | grep -q -- '--target x86_64-pc-windows-gnu'; then
	ok "a clippy finding for Windows refuses the commit"
else
	fail "clippy finding: rc=$rc cargo='$cargo_args' stderr: $err"
fi

# Both present and clippy is clean: through, after linting for Windows.
STUB_CLIPPY_RC=0 run_gate 1 1 1
if [ "$rc" = 0 ] && printf '%s' "$cargo_args" | grep -q -- '--target x86_64-pc-windows-gnu'; then
	ok "a clean Windows clippy lets the commit through"
else
	fail "clean clippy: rc=$rc cargo='$cargo_args' stderr: $err"
fi

# The bypass skips the lint even where clippy would refuse.
WARREN_SKIP_WINDOWS_LINT=1 STUB_CLIPPY_RC=101 run_gate 1 1 1
if [ "$rc" = 0 ] && [ -z "$cargo_args" ]; then
	ok "WARREN_SKIP_WINDOWS_LINT=1 skips the lint"
else
	fail "bypass: rc=$rc cargo='$cargo_args' stderr: $err"
fi

if [ "$failures" -gt 0 ]; then
	echo "git-precommit.sh: $failures failure(s)"
	exit 1
fi
echo "git-precommit.sh: ok"
