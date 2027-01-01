#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# check-build-paths.sh — the released C library and relay server hold no path of the machine that
# built them, as released and with debug information, and still name the crates' source files.
set -euo pipefail
cd "$(dirname "$0")/.."
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
cargo_home="${CARGO_HOME:-$HOME/.cargo}"; rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
# This machine's folders, and what such folders look like on any other.
printf '%s\n' "$PWD" "$HOME/" "$cargo_home" "$rustup_home" "$(rustc --print sysroot)" \
  /home/ /Users/ /root/ '\Users\' registry/src/ .cargo/ .rustup/ > "$t/paths"
status=0
check() { # FILE WHAT NAME…: no build path in FILE, and each NAME (a regular expression) in it
  local f="$1" what="$2"; shift 2
  # Debug information may be compressed, which would hide a path.
  objcopy --decompress-debug-sections "$f" "$t/plain"
  strings -a -n 4 "$t/plain" > "$t/strings"
  if grep -F -f "$t/paths" "$t/strings" | sort -u > "$t/found"; then
    echo "build-paths: FAIL $what holds $(wc -l < "$t/found") strings with a build path, such as:"
    head -n 12 "$t/found" | cut -c1-200; status=1
  fi
  for n in "$@"; do
    if grep -oE -m1 "$n" "$t/strings" > "$t/name"; then echo "build-paths: $what names $(head -n1 "$t/name")"
    else echo "build-paths: FAIL $what names no source file like $n"; status=1; fi
  done
}
for debug in false true; do
  export CARGO_PROFILE_RELEASE_DEBUG="$debug"
  if [ "$debug" = true ]; then with=" with debug information"; export CARGO_PROFILE_RELEASE_STRIP=none
  else with=""; fi
  export CARGO_TARGET_DIR="$PWD/target/build-paths/debug-$debug"
  bash scripts/build-release.sh ffi
  bash scripts/build-release.sh relay
  r="$CARGO_TARGET_DIR/release"
  for f in libicereport.so libicereport.a; do
    check "$r/$f" "$f$with" '(^|[^/a-z])crates/icereport-ffi/src/lib\.rs' '(^|[^/a-z])crates/icereport-core/src/[a-z_]+\.rs'
  done
  check "$r/icereport-relay-server" "the relay server$with" '(^|[^/a-z])relay/src/main\.rs' \
    '(^|[^/a-z])crates/icereport-relay/src/[a-z_]+\.rs' '(^|[^/a-z])rustls-[0-9.]+/src/[a-z0-9_/]+\.rs'
done
[ "$status" = 0 ] && echo "build-paths: OK"
exit "$status"
