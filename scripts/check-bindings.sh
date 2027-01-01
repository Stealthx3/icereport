#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# check-bindings.sh — each language binding against the released library: tests/bindings.
# The address sanitizer also finds what a binding doesn't free.
set -euo pipefail
cd "$(dirname "$0")/.."
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
export CARGO_TARGET_DIR="$PWD/target/c-abi" # shared with check-c-abi.sh
bash scripts/build-release.sh ffi
so="$CARGO_TARGET_DIR/release/libicereport.so"
echo "== C++ (include/icereport.hpp)"
warn=(-Wall -Wextra -Wshadow -Werror -pedantic)
c++ -std=c++17 "${warn[@]}" -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -Iinclude \
  tests/bindings/runner.cpp -o "$t/runner" -ldl
python3 -I tests/bindings/conformance.py include/icereport.hpp "$t/runner" "$so"
echo "bindings: OK"
