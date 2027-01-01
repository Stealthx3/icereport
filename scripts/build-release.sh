#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# build-release.sh ffi|relay — build the C library or the relay server as it is released.
# The files are in $CARGO_TARGET_DIR/release (default: target, or relay/target).
#
# They hold no path of this machine, which often contains a person's user name: a panic message or a
# backtrace names crates/icereport-core/src/json.rs or sha2-0.11.3/src/lib.rs, without the folders
# before it. scripts/check-build-paths.sh checks the result. Cargo's own `trim-paths` can replace
# this once the pinned toolchain has it.
set -euo pipefail
cd -P "$(dirname "$0")/.."
root="$PWD"
case "${1:-}" in
  ffi) args=(-p icereport-ffi) ;;
  relay) cd relay; args=() ;;
  *) echo "usage: build-release.sh ffi|relay" >&2; exit 2 ;;
esac
cargo fetch --locked # so that the registry's folders exist
flags=(); cflags=()
strip() { # FROM TO; where several match, the last one counts
  flags+=("--remap-path-prefix=$1=$2"); cflags+=("$(printf %q "-ffile-prefix-map=$1=$2")")
}
strip "$root" ""
# Relay server: cargo names its own files from relay/ on.
[ "$1" = relay ] && strip src relay/src
for r in "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/; do strip "$(cd -P "$r" && pwd)" ""; done
# The standard library's source, where it is installed: as its own release names it.
commit="$(rustc -vV | sed -n 's/^commit-hash: //p')"
strip "$(rustc --print sysroot)/lib/rustlib/src/rust" "/rustc/$commit"
IFS=' ' read -ra own <<< "${RUSTFLAGS:-}"
CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${own[*]:+${own[*]}$'\x1f'}${flags[*]}")"
# The C and assembly in the ring crate, through the cc crate.
export CARGO_ENCODED_RUSTFLAGS CC_SHELL_ESCAPED_FLAGS=1 CFLAGS="${CFLAGS:-} ${cflags[*]}"
cargo build --locked --release "${args[@]}"
