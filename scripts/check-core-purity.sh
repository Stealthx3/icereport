#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# check-core-purity.sh — the core crates use no network, filesystem, process, thread, environment
# or async facilities (CLAUDE.md engineering rules, P6, threats T01 and T72), and depend on no
# third-party crate outside scripts/core-deps.allow. Run from the repo root (in the lab guest).
set -euo pipefail
cd "$(dirname "$0")/.."
core=(icereport-spec icereport-core icereport-consent icereport-connectors icereport-api)
fail=0
for c in "${core[@]}"; do
  if grep -rnE 'std::(fs|net|process|thread|env)\b|\btokio\b|\basync[[:space:]]+fn\b|\.await\b|unsafe[[:space:]]*\{' "crates/$c/src"; then
    echo "core-purity: FAIL $c uses a forbidden facility (above)"; fail=1
  fi
  deps=$(cargo tree -p "$c" -e normal --prefix none --format '{p}' --locked | awk '{print $1}' | sort -u | grep -v '^icereport-' || true)
  for d in $deps; do
    if ! grep -qx "$d" scripts/core-deps.allow; then echo "core-purity: FAIL $c depends on $d (not in scripts/core-deps.allow)"; fail=1; fi
  done
done
[ "$fail" = 0 ] && echo "core-purity: OK (${core[*]})"
exit "$fail"
