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

# Kotlin and JNA in the versions IceBreaker ships, kept in target/. Needs Java 21.
echo "== Kotlin (bindings/kotlin)"
tools="$PWD/target/kotlin-tools"; mkdir -p "$tools"
get() { # URL SHA256 FILE
  [ -f "$tools/$3" ] || curl -sSfL --retry 3 -o "$tools/$3" "$1"
  echo "$2  $tools/$3" | sha256sum -c --quiet || { rm -f "$tools/$3"; exit 1; }
}
get https://repo1.maven.org/maven2/net/java/dev/jna/jna/5.14.0/jna-5.14.0.jar \
  34ed1e1f27fa896bca50dbc4e99cf3732967cec387a7a0d5e3486c09673fe8c6 jna-5.14.0.jar
get https://github.com/JetBrains/kotlin/releases/download/v2.3.20/kotlin-compiler-2.3.20.zip \
  222ba516cdc4052ce0be9d2ec6adf3c5c64fc53156d7dd91d1f5317809431b98 kotlin-2.3.20.zip
[ -d "$tools/kotlin-2.3.20" ] || {
  python3 -I -m zipfile -e "$tools/kotlin-2.3.20.zip" "$t/kotlin" && mv "$t/kotlin" "$tools/kotlin-2.3.20"
}
export JAVA_HOME="${JAVA_HOME_21_X64:-${JAVA_HOME:-/usr/lib/jvm/java-21-openjdk-amd64}}"
"$JAVA_HOME/bin/java" -version 2>&1 | head -n1
jars="$tools/jna-5.14.0.jar:$tools/kotlin-2.3.20/kotlinc/lib/kotlin-stdlib.jar"
bash "$tools/kotlin-2.3.20/kotlinc/bin/kotlinc" -Werror -jvm-target 17 -cp "$jars" -d "$t/kotlin.jar" \
  bindings/kotlin/*.kt tests/bindings/Runner.kt
python3 -I tests/bindings/conformance.py bindings/kotlin/Icereport.kt \
  "$JAVA_HOME/bin/java" -cp "$t/kotlin.jar:$jars" icereport.RunnerKt "$so"
echo "bindings: OK"
