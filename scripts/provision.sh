#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# provision.sh — idempotent setup of the build guest (lab-icereport-main). Runs inside the guest only.
# Usage: scripts/lab.sh run 'bash scripts/provision.sh'
# Installs: build deps, Rust by rust-toolchain.toml (with the wasm targets), cargo-deny, cargo-audit,
# cargo-fuzz (on a nightly), cbindgen, wasm-bindgen-cli, wasm-tools, Node and check-jsonschema for the spec files.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential pkg-config git curl jq python3 python3-venv \
  libssl-dev nodejs npm >/dev/null
# Keep the thin disk thin.
sudo systemctl enable --now fstrim.timer >/dev/null 2>&1 || true
if ! command -v rustup >/dev/null && [ ! -x "$HOME/.cargo/bin/rustup" ]; then
  curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none
fi
. "$HOME/.cargo/env"
grep -q 'cargo/env' "$HOME/.bashrc" || echo '. "$HOME/.cargo/env"' >> "$HOME/.bashrc"
# rust-toolchain.toml pins the version, components and targets; `rustup show` installs them.
cd "$(dirname "$0")/.."
rustup show active-toolchain >/dev/null 2>&1 || rustup toolchain install
rustup show >/dev/null
rustup toolchain install nightly --profile minimal >/dev/null 2>&1 || true
# cbindgen's output is checked in (include/icereport.h), so its version is pinned, as in ci.yml.
cbindgen --version 2>/dev/null | grep -qx "cbindgen 0.29.4" || cargo install --locked cbindgen --version 0.29.4 --quiet
# These two are pinned too: scripts/build-wasm.sh checks them.
wasm-bindgen --version 2>/dev/null | grep -q " 0.2.132" || cargo install --locked wasm-bindgen-cli --version 0.2.132 --quiet
wasm-tools --version 2>/dev/null | grep -q " 1.264.0" || cargo install --locked wasm-tools --version 1.264.0 --quiet
for tool in cargo-deny cargo-audit cargo-fuzz; do
  command -v "$tool" >/dev/null || cargo install --locked "$tool" --quiet
done
# JSON Schema checks for spec/ (a venv, so the system Python stays untouched).
if [ ! -x "$HOME/.venv-spec/bin/check-jsonschema" ]; then
  python3 -m venv "$HOME/.venv-spec"
  "$HOME/.venv-spec/bin/pip" install -q check-jsonschema
fi
rustc --version; cargo deny --version; cargo audit --version; cargo fuzz --version
cbindgen --version; wasm-bindgen --version; "$HOME/.venv-spec/bin/check-jsonschema" --version
