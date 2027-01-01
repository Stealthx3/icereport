#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# package-release.sh — the release archive, and a check of it from a clean folder.
# Output: target/dist/icereport-<version>-linux-x86_64.tar.gz and its .sha256. It publishes nothing.
# The same source gives the same archive, byte for byte (docs/RELEASE.md).
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "package: FAIL $*"; exit 1; }
target=x86_64-unknown-linux-gnu
[ "$(rustc -vV | sed -n 's/^host: //p')" = "$target" ] || fail "only on $target"
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)"
name="icereport-$version-linux-x86_64"
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
export CARGO_TARGET_DIR="$PWD/target/c-abi" # shared with check-c-abi.sh
bash scripts/build-release.sh ffi

D="$t/$name"; doc="$D/share/doc/icereport"
mkdir -p "$D"/{lib,include,share/icereport/kotlin} "$doc/third-party"
install -m755 "$CARGO_TARGET_DIR/release/libicereport.so" "$D/lib/libicereport.so.1"
ln -s libicereport.so.1 "$D/lib/libicereport.so"
install -m644 include/icereport.h include/icereport.hpp include/icereport_platform.hpp "$D/include/"
install -m644 bindings/kotlin/*.kt "$D/share/icereport/kotlin/"
install -m644 LICENSE-MIT LICENSE-APACHE NOTICE "$doc/"
install -m644 examples/c/report.c "$doc/"
python3 -I tools/third_party_licences.py "$target" > "$doc/third-party/crates.txt"
std="$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html"
[ -f "$std" ] || fail "no licences of the standard library at $std"
install -m644 "$std" "$doc/third-party/rust-standard-library.html"
# Ubuntu 24.04, core24 snaps and the Flatpak runtimes both apps use have at least glibc 2.39.
glibc="$(objdump -T "$D/lib/libicereport.so.1" | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -n1)"
[ "$(printf '%s\n' GLIBC_2.39 "$glibc" | sort -V | tail -n1)" = GLIBC_2.39 ] || fail "needs $glibc"
sed "s/@VERSION@/$version/g; s/@GLIBC@/${glibc#GLIBC_}/g" scripts/release-readme.txt > "$doc/README.txt"
(cd "$D" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs sha256sum) > "$t/SHA256SUMS"
mv "$t/SHA256SUMS" "$doc/SHA256SUMS"

mkdir -p target/dist
out="$PWD/target/dist/$name.tar.gz"
tar -C "$t" --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 --mode=u+rwX,go+rX,go-w \
  -cf "$t/a.tar" "$name"
gzip -9n < "$t/a.tar" > "$out"
(cd target/dist && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")

# From here on only what is in the archive, unpacked elsewhere.
R="$t/clean/$name"; mkdir "$t/clean"; tar -C "$t/clean" -xzf "$out"
(cd "$R" && sha256sum -c --quiet share/doc/icereport/SHA256SUMS) || fail "the checksums inside"
cc -std=c99 -Wall -Wextra -Werror -I"$R/include" "$R/share/doc/icereport/report.c" \
  -L"$R/lib" -licereport -o "$t/report"
LD_LIBRARY_PATH="$R/lib" "$t/report" > "$t/report.out" || fail "the example"
c++ -std=c++17 -Wall -Wextra -Werror -I"$R/include" tests/bindings/runner.cpp -o "$t/runner" -ldl
python3 -I tests/bindings/conformance.py "$R/include/icereport.hpp" "$t/runner" "$R/lib/libicereport.so.1" > "$t/tests" \
  || { cat "$t/tests"; fail "the binding's tests"; }
got="$(printf 'version 0\n' | "$t/runner" "$R/lib/libicereport.so.1" | tail -n1)"
[ "$got" = "$version" ] || fail "the library says it is $got, not $version"
# Every file the README names is there.
while read -r f; do [ -e "$R/$f" ] || fail "README.txt names $f"; done \
  < <(sed -n 's/^  \([a-z]*\/[^ ]*\) .*/\1/p' "$R/share/doc/icereport/README.txt")

(cd "$R" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs stat -c '%9s  %n')
cat "$R/share/doc/icereport/SHA256SUMS"
sed -n '/^$/,/^$/p' "$R/share/doc/icereport/third-party/crates.txt"
echo "package: OK, needs $glibc; $(stat -c %s "$out") bytes; $(cat "$out.sha256")"
