#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# build-wasm.sh — both WebAssembly builds (docs/WASM.md), into target/wasm/:
#   browser/icereport.js, icereport_bg.wasm, icereport.d.ts    an ES module (wasm-bindgen)
#   component/icereport.wasm                                   a component that imports nothing
# Needs wasm-bindgen and wasm-tools in the versions below (scripts/provision.sh, ci.yml).
set -euo pipefail
cd "$(dirname "$0")/.."
need() { [ "$($1 --version | awk '{print $2}')" = "$2" ] || { echo "build-wasm: needs $1 $2"; exit 1; }; }
need wasm-bindgen 0.2.132
need wasm-tools 1.264.0
out=target/wasm
rm -rf "$out/browser" "$out/component"; mkdir -p "$out/browser" "$out/component"
build() {
  cargo build --locked --profile wasm --target wasm32-unknown-unknown -p icereport-wasm --features "$1" --target-dir "$out/build-$1"
}
module() { echo "$out/build-$1/wasm32-unknown-unknown/wasm/icereport_wasm.wasm"; }

build browser
wasm-bindgen "$(module browser)" --target web --out-dir "$out/browser" --out-name icereport
build component
wasm-tools component new "$(module component)" -o "$out/component/icereport.wasm"
wasm-tools validate "$out/component/icereport.wasm"
stat -c 'build-wasm: %s bytes  %n' "$out/browser/icereport_bg.wasm" "$out/component/icereport.wasm"
