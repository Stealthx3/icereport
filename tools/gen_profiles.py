#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Writes spec/catalog/profiles.json (icereport.profiles/1). Edit the table, run
`python3 -I tools/gen_profiles.py`, and commit both files."""
import json, pathlib

def b(id, granularity=None, lines=None):
    e = {"id": id}
    if granularity: e["granularity"] = granularity
    if lines: e["lines"] = lines
    return e

APP = [b("app.version"), b("app.build"), b("app.channel")]
OS = [b("os.family"), b("os.version", "major"), b("os.arch"), b("runtime.sandbox")]

PROFILES = [
  dict(category="crash", description="The app crashed, panicked or threw. Needs the build, the fault and the events just before it.",
       visibility="any", max_bytes=32768, fingerprint_max_bits=12,
       baseline=APP + [b("error.kind"), b("error.code"), b("error.message"), b("error.stacktrace"), b("log.tail", lines=200)] + OS + [b("time.occurred", "hour")]),
  dict(category="ui", description="Something looks or behaves wrong on screen. Needs the screen, the display class and the user's words.",
       visibility="any", max_bytes=32768, fingerprint_max_bits=16,
       baseline=[b("app.version"), b("app.build"), b("app.component"), b("os.family"), b("os.version", "major"), b("os.desktop"),
                 b("display.resolution", "class"), b("display.scale"), b("locale.language"), b("user.description"), b("user.steps"), b("attach.screenshot")]),
  dict(category="performance", description="Slow, stuttering or using too much. Needs hardware bands, not exact models, plus timing context.",
       visibility="any", max_bytes=32768, fingerprint_max_bits=20,
       baseline=APP + OS + [b("hw.cpu", "vendor"), b("hw.ram", "band"), b("hw.gpu", "family"), b("hw.gpu_driver", "major"), b("app.uptime", "bucket"), b("log.tail", lines=200), b("media.playback"), b("user.description")]),
  dict(category="data-integrity", description="Data was lost, corrupted or shown wrongly. Needs the error, the state and the steps.",
       visibility="any", max_bytes=32768, fingerprint_max_bits=8,
       baseline=[b("app.version"), b("app.build"), b("error.code"), b("error.message"), b("log.tail", lines=200), b("app.state"), b("user.steps"), b("os.family")]),
  dict(category="network", description="A request failed or a server couldn't be reached. Needs the error and the link type, not the network's configuration.",
       visibility="any", max_bytes=16384, fingerprint_max_bits=8,
       baseline=[b("app.version"), b("error.code"), b("network.error"), b("network.type"), b("os.family"), b("runtime.sandbox"), b("log.tail", lines=100)]),
  dict(category="install", description="Install, update or start-up failed. Needs the platform in more detail than other categories.",
       visibility="any", max_bytes=16384, fingerprint_max_bits=16,
       baseline=[b("app.version"), b("app.channel"), b("os.family"), b("os.version", "minor"), b("os.distro"), b("os.arch"), b("runtime.sandbox"),
                 b("runtime.libraries"), b("error.message"), b("log.tail", lines=200)]),
  dict(category="security", description="A suspected vulnerability. Never posted publicly: private vulnerability reporting or a private connector only.",
       visibility="private_only", max_bytes=32768, fingerprint_max_bits=8,
       baseline=[b("app.version"), b("app.build"), b("os.family"), b("os.version", "major"), b("user.description"), b("user.steps")]),
  dict(category="custom", description="Anything else. A minimal baseline, so every extra field needs its purpose.",
       visibility="any", max_bytes=16384, fingerprint_max_bits=8,
       baseline=[b("app.version"), b("os.family"), b("user.description")]),
]

root = pathlib.Path(__file__).resolve().parent.parent
doc = {"schema": "icereport.profiles/1", "version": "1.0.0", "profiles": PROFILES}
(root / "spec/catalog/profiles.json").write_text(json.dumps(doc, indent=2) + "\n")
print(f"profiles.json: {len(PROFILES)} profiles")
