#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# fuzz.sh — run the cargo-fuzz targets (PLAN 1.7) with the canary oracle, in the lab guest or
# the nightly CI job. A crash or a leak fails the run; the failing input is in
# fuzz/artifacts/<target>/. Save it under fuzz/regressions/<target>/ (with a prepare vector if it
# is a leak) before fixing it: tests/fuzz_regressions.rs replays that folder on every test run.
#
#   scripts/fuzz.sh [seconds-per-target] [target…]     (default 300 s, every target)
set -euo pipefail
cd "$(dirname "$0")/.."
. "$HOME/.cargo/env" 2>/dev/null || true
secs="${1:-300}"; shift || true
[[ "$secs" =~ ^[1-9][0-9]*$ ]] || { echo "fuzz: seconds must be a positive integer" >&2; exit 2; }
all=(json_roundtrip request_parse prepare_input scrub_canary c_abi)
targets=("$@"); [ ${#targets[@]} -gt 0 ] || targets=("${all[@]}")
for t in "${targets[@]}"; do
  [[ " ${all[*]} " == *" $t "* ]] || { echo "fuzz: unknown target: $t" >&2; exit 2; }
done

# Seeds: the spec's example requests, and every vector's input re-serialized.
mkdir -p fuzz/corpus/{json_roundtrip,request_parse,prepare_input,scrub_canary,c_abi}
for f in spec/examples/requests/*.json; do
  for t in json_roundtrip request_parse c_abi; do cp "$f" "fuzz/corpus/$t/$(basename "$f")"; done
done
python3 -I - <<'PY'
import json, pathlib
for p in sorted(pathlib.Path("spec/vectors/prepare").glob("*.json")):
    inp = json.loads(p.read_text())["input"]
    doc = json.dumps(inp, ensure_ascii=False).encode()
    pathlib.Path(f"fuzz/corpus/prepare_input/{p.stem}.json").write_bytes(doc)
    pathlib.Path(f"fuzz/corpus/c_abi/{p.stem}.json").write_bytes(doc)
    for k in range(12):
        pathlib.Path(f"fuzz/corpus/scrub_canary/{p.stem}-{k}").write_bytes(bytes([k, 128]) + doc)
for p in sorted(pathlib.Path("spec/vectors/validate").glob("*.json")):
    inp = json.loads(p.read_text())["input"]
    doc = inp["request_text"].encode() if "request_text" in inp else json.dumps(inp["request"]).encode()
    pathlib.Path(f"fuzz/corpus/request_parse/{p.stem}.json").write_bytes(doc)
for p in sorted(pathlib.Path("spec/vectors/consent").glob("*.json")):
    inp = json.loads(p.read_text())["input"]
    for m in ("token", "ledger"):
        if m in inp:
            pathlib.Path(f"fuzz/corpus/c_abi/{p.stem}-{m}.json").write_bytes(json.dumps(inp[m]).encode())
PY

cd fuzz
# cargo-fuzz defaults --target to the triple it was built for; a prebuilt musl cargo-fuzz (as CI
# installs) would then build for a target the toolchain lacks. Build for the toolchain's host.
host="$(rustc +nightly -vV | sed -n 's/^host: //p')"
status=0
for t in "${targets[@]}"; do
  echo "== fuzz $t (${secs}s)"
  log="$(mktemp)"
  rc=0
  cargo +nightly fuzz run --target "$host" "$t" "corpus/$t" -- -max_total_time="$secs" -max_len=16384 -rss_limit_mb=2048 >"$log" 2>&1 || rc=$?
  grep -E '^(#[0-9]+ +(DONE|INITED)|Done [0-9]+ runs|==[0-9]+==|SUMMARY|.*panicked|.*survived|Test unit written)' "$log" | tail -n 20 || true
  if [ "$rc" -ne 0 ] || ls "artifacts/$t"/* >/dev/null 2>&1; then
    tail -n 40 "$log"; echo "fuzz: FAIL $t (exit $rc; inputs in fuzz/artifacts/$t/)"; status=1
  else
    echo "fuzz: OK $t"
  fi
  rm -f "$log"
done
exit "$status"
