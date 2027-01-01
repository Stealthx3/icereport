#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# gen-header.sh — writes include/icereport.h from crates/icereport-ffi with cbindgen.
#   scripts/gen-header.sh           write it
#   scripts/gen-header.sh --check   fail, and print the difference, when it isn't up to date
set -euo pipefail
cd "$(dirname "$0")/.."
out=include/icereport.h
new="$(mktemp)"; trap 'rm -f "$new"' EXIT
(cd crates/icereport-ffi && cbindgen --quiet --config cbindgen.toml --output "$new" .)
sed -i '/^\/\/ # Safety$/d' "$new"  # a Rust heading; the rules under it stay
if [ "${1:-}" = --check ]; then
  diff -uN "$out" "$new" || { echo "gen-header: $out is not up to date; run scripts/gen-header.sh"; exit 1; }
  echo "gen-header: up to date"
else
  cp "$new" "$out"; echo "gen-header: wrote $out"
fi
