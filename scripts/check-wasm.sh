#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# check-wasm.sh — builds both WebAssembly builds, checks what they import and how big they are, and
# runs the same test on each in Node: the conformance vectors, a report from values to receipt, and
# the gate's refusals. The component runs through jco, which turns it into an ES module.
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "wasm: FAIL $*"; exit 1; }
for f in browser component; do
  cargo clippy --locked --target wasm32-unknown-unknown -p icereport-wasm --features "$f" -- -D warnings
done
bash scripts/build-wasm.sh
out=target/wasm

# A component that imports nothing can reach no network, file, clock or random source (P6).
wit="$(wasm-tools component wit "$out/component/icereport.wasm")"
grep -qE '^ *export icereport:host/api@' <<<"$wit" || fail "the component doesn't export icereport:host/api"
! grep -E '^ *import ' <<<"$wit" || fail "the component imports something (above)"
# The browser module may import only wasm-bindgen's own glue.
imports="$(wasm-tools print "$out/browser/icereport_bg.wasm" | sed -nE 's/^ *\(import "([^"]+)" "([^"]+)".*/\1 \2/p')"
echo "$imports"
! grep -vE '^\./icereport_bg\.js __(wbindgen_(throw|init_externref_table|cast)|wbg_Error|wbg___wbindgen_throw)_?[0-9a-f_]*$' <<<"$imports" || fail "the browser build imports more than its glue (above)"
# The size budget of Gate 5: under 1.5 MB per target.
for w in browser/icereport_bg.wasm component/icereport.wasm; do
  [ "$(stat -c %s "$out/$w")" -lt 1500000 ] || fail "$w is over 1.5 MB"
done

npx --yes @bytecodealliance/jco@1.44.0 transpile "$out/component/icereport.wasm" -o "$out/component/js" --name icereport
for b in browser component; do
  node crates/icereport-wasm/tests/run.mjs "$b" > "$out/$b.out" || { cat "$out/$b.out"; fail "$b"; }
  diff -u examples/report.expected "$out/$b.out" || fail "$b printed another report than the C example"
done
echo "wasm: OK"
