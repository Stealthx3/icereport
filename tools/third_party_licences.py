#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Prints the licences of everything compiled into libicereport that isn't icereport's own.

    third_party_licences.py TARGET

Each text stands once, under the crates it belongs to. A crate without a licence file is an error:
somebody has to look at it. The standard library's own list is a file beside the compiler.
"""
import json
import pathlib
import re
import subprocess
import sys


def cargo(*args):
    return subprocess.run(["cargo", *args], check=True, capture_output=True, text=True).stdout


def main():
    target = sys.argv[1]
    tree = cargo("tree", "--locked", "-p", "icereport-ffi", "--target", target, "--prefix", "none",
                 "--edges", "normal,no-proc-macro", "--format", "{p}")
    used = {(n, v) for n, v in re.findall(r"^(\S+) v(\S+)", tree, re.M)}
    packages = json.loads(cargo("metadata", "--locked", "--format-version", "1"))["packages"]
    texts, lines = {}, []
    for p in sorted(packages, key=lambda p: (p["name"], p["version"])):
        if (p["name"], p["version"]) not in used or p["source"] is None:
            continue
        name = f"{p['name']} {p['version']}"
        lines.append(f"{name}: {p['license']}, {p['repository']}")
        folder = pathlib.Path(p["manifest_path"]).parent
        files = [f for f in sorted(folder.iterdir())
                 if f.is_file() and re.match(r"(?i)(licen[cs]e|copying|copyright|notice|unlicense)", f.name)]
        if not files:
            sys.exit(f"no licence file in {name}")
        found = [f.read_text(encoding="utf-8").strip().replace("\r\n", "\n") for f in files]
        # Not a choice: this one always applies.
        if "AND Unicode-3.0" in p["license"] and not any("UNICODE LICENSE" in t for t in found):
            sys.exit(f"no Unicode licence in {name}")
        for text in found:
            texts.setdefault(text, []).append(name)
    assert lines, "no crate found"
    print("libicereport holds these Rust crates. Where a crate offers a choice (\"OR\"), icereport takes")
    print("it under MIT. The Rust standard library is in rust-standard-library.html.\n")
    print("\n".join(lines))
    for text, names in texts.items():
        print(f"\n{'=' * 80}\n{', '.join(dict.fromkeys(names))}\n{'=' * 80}\n\n{text}")


if __name__ == "__main__":
    main()
