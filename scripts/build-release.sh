#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# build-release.sh ffi|relay — build the C library or the relay server as it is released.
# The files are in $CARGO_TARGET_DIR/release (default: target, or relay/target).
set -euo pipefail
cd "$(dirname "$0")/.."
case "${1:-}" in
  ffi) args=(-p icereport-ffi) ;;
  relay) cd relay; args=() ;;
  *) echo "usage: build-release.sh ffi|relay" >&2; exit 2 ;;
esac
cargo build --locked --release "${args[@]}"
