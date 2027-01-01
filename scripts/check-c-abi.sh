#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# check-c-abi.sh — the shared library exports exactly the functions the header declares, the soname
# is there when asked for, and the C example builds as C and C++ and runs against both libraries.
set -euo pipefail
cd "$(dirname "$0")/.."
h=include/icereport.h
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
fail() { echo "c-abi: FAIL $*"; exit 1; }

declared="$(grep -v '^ *//' "$h" | grep -oE '\bicereport_[a-z_0-9]+\(' | tr -d '(' | sort -u)"
[ -n "$declared" ] || fail "no function in $h"
export CARGO_TARGET_DIR="$PWD/target/c-abi"
cargo build --locked --release -p icereport-ffi --features soname
so="$CARGO_TARGET_DIR/release/libicereport.so"
exported="$(nm -D --defined-only "$so" | awk '{print $3}' | sort -u)"
diff <(echo "$declared") <(echo "$exported") || fail "the exports (>) aren't the header's functions (<)"
abi="$(sed -n 's/^#define ICEREPORT_ABI_VERSION //p' "$h")"
readelf -d "$so" | grep -q "soname: \[libicereport.so.$abi\]" || fail "soname isn't libicereport.so.$abi"

ln -s "$so" "$t/libicereport.so.$abi"
warn=(-Wall -Wextra -Werror -pedantic)
cc -std=c99 "${warn[@]}" -Iinclude examples/c/report.c "$so" -o "$t/shared"
c++ -std=c++11 "${warn[@]}" -Iinclude -x c++ examples/c/report.c -x none "$so" -o "$t/cpp"
cc -std=c99 "${warn[@]}" -Iinclude examples/c/report.c "$CARGO_TARGET_DIR/release/libicereport.a" -lpthread -ldl -lm -o "$t/static"
for b in shared cpp static; do
  LD_LIBRARY_PATH="$t" "$t/$b" > "$t/$b.out" || { cat "$t/$b.out"; fail "the example failed ($b)"; }
done
for b in shared cpp static; do diff -u examples/report.expected "$t/$b.out" || fail "$b printed another report"; done
echo "c-abi: OK ($(echo "$declared" | wc -l) functions, soname libicereport.so.$abi, $(stat -c %s "$so") bytes)"
