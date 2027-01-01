#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# gate.sh — the quality bar (docs/PLAN.md §2). Runs inside the lab guest:
#   scripts/lab.sh run 'bash scripts/gate.sh'
set -euo pipefail
cd "$(dirname "$0")/.."
. "$HOME/.cargo/env" 2>/dev/null || true
PY="${ICEREPORT_PY:-$HOME/.venv-spec/bin/python}"
step() { printf '\n== %s\n' "$*"; }
# Always from scratch: the sync into the guest gives a file its old timestamp back, so cargo would
# keep what it built from a later, deliberately broken version of that file.
step "clean";   rm -rf target relay/target fuzz/target
step "spec: schemas, catalog, profiles, rule packs, vectors"
"$PY" -I tools/check_spec.py
step "spec: generated files are up to date"
before=$(find spec -type f -name '*.json' -print0 | sort -z | xargs -0 sha256sum)
for g in gen_catalog gen_profiles gen_validate_vectors gen_prepare_vectors gen_consent_vectors gen_render_vectors; do "$PY" -I "tools/$g.py" >/dev/null; done
after=$(find spec -type f -name '*.json' -print0 | sort -z | xargs -0 sha256sum)
[ "$before" = "$after" ] || { diff <(echo "$before") <(echo "$after") || true; echo "gate: spec/ differs from its generators"; exit 1; }
step "fmt";     cargo fmt --all --check
step "clippy";  cargo clippy --workspace --all-targets --locked -- -D warnings
step "test";    cargo test --workspace --locked
step "test, as released"; cargo test --workspace --locked --release
step "wasm";    cargo build --locked --target wasm32-unknown-unknown -p icereport-core -p icereport-consent -p icereport-wasm
step "C ABI: header, exports, example"; bash scripts/gen-header.sh --check; bash scripts/check-c-abi.sh
step "language bindings"; bash scripts/check-bindings.sh
step "release archive"; bash scripts/package-release.sh
step "relay server (its own workspace)"
(cd relay && cargo fmt --check && cargo clippy --locked -q --all-targets -- -D warnings && cargo test --locked -q && cargo deny --log-level error check && cargo audit -q --deny warnings)
step "no build paths in released files"; bash scripts/check-build-paths.sh
step "fuzz targets build (nightly)"
if command -v cargo-fuzz >/dev/null 2>&1 || cargo +nightly fuzz --version >/dev/null 2>&1; then
  (cd fuzz && cargo +nightly fuzz build -O --target "$(rustc +nightly -vV | sed -n 's/^host: //p')" >/dev/null)
else
  echo "gate: cargo-fuzz not installed; skipped (the nightly Fuzz workflow builds them)"
fi
step "core purity"; bash scripts/check-core-purity.sh
step "deny";    cargo deny --locked check
step "audit";   cargo audit --deny warnings
printf '\ngate: PASS\n'
