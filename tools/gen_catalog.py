#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Writes spec/catalog/fields.json, the standard field catalog (icereport.catalog/1).

The catalog is data; this script exists so the entries stay terse and consistent. Edit the
table below, run `python3 -I tools/gen_catalog.py`, and commit both files.
"""
import json, pathlib

def lvl(i, d, bits=None):
    e = {"id": i, "description": d}
    if bits is not None:
        e["fingerprint_bits"] = bits
    return e

def f(id, cls, typ, title, desc, source="host", max_bytes=128, params=None, **kw):
    scrub = "binary" if typ == "binary" else ("full" if typ in ("text", "log", "stacktrace", "json", "attachment") else "validate")
    e = {"id": id, "class": cls, "type": typ, "title": title, "description": desc,
         "source": source, "scrub": scrub}
    e.update(kw)
    p = list(params or [])
    if "granularity" in kw and "granularity" not in p:
        p.insert(0, "granularity")
    e["params"] = p
    e["max_bytes"] = max_bytes
    return e

LADDER_VENDOR = lambda b: {"levels": [lvl("vendor", "Vendor only, e.g. AMD", b[0]), lvl("family", "Vendor and family or series", b[1]), lvl("model", "The exact model string", b[2])], "default": "family"}

FIELDS = [
  # S0: not about the user or device
  f("app.id", "S0", "token", "App id", "The app's reverse-DNS id or package name."),
  f("app.version", "S0", "version", "App version", "The app's version string."),
  f("app.build", "S0", "token", "App build", "Build id or source revision of the app binary."),
  f("app.channel", "S0", "enum", "Release channel", "The channel this build came from.", values=["stable", "beta", "nightly", "dev"]),
  f("app.flags", "S0", "token_list", "Feature flags", "Feature flags or experiments enabled in this build or session.", max_bytes=2048),
  f("app.component", "S0", "token", "Component", "The app's own name for the screen, module or subsystem involved."),
  f("app.uptime", "S0", "integer", "App uptime", "Seconds since the app started.", granularity={"levels": [lvl("bucket", "under 1 min, 10 min, 1 h, 1 day, or longer"), lvl("exact", "Whole seconds")], "default": "bucket"}),
  f("error.kind", "S0", "enum", "Error kind", "What sort of failure the host observed.", values=["crash", "panic", "exception", "assertion", "hang", "oom", "other"]),
  f("error.code", "S0", "token", "Error code", "The app's own error code or symbolic name."),
  f("report.repro", "S0", "enum", "Reproducibility", "How often the problem happens, as the user or host judged it.", values=["always", "sometimes", "once", "unknown"]),
  # S1: device quasi-identifiers
  f("os.family", "S1", "enum", "OS family", "The operating system family.", source="platform", values=["linux", "windows", "macos", "ios", "android", "freebsd", "web", "other"], fingerprint_bits=2),
  f("os.version", "S1", "version", "OS version", "The operating system version.", source="platform", granularity={"levels": [lvl("major", "Major version, e.g. 15", 3), lvl("minor", "Major and minor, e.g. 15.2", 5), lvl("full", "The full version and build", 8)], "default": "major"}),
  f("os.distro", "S1", "token", "Linux distribution", "Distribution id from os-release (ID), e.g. debian, fedora.", source="platform", fingerprint_bits=4),
  f("os.arch", "S1", "enum", "CPU architecture", "The process's CPU architecture.", source="platform", values=["x86_64", "aarch64", "armv7", "x86", "riscv64", "wasm32", "other"], fingerprint_bits=1),
  f("os.desktop", "S1", "token", "Desktop session", "Desktop or session type, e.g. gnome, kde, sway, gamescope.", source="platform", fingerprint_bits=3),
  f("runtime.sandbox", "S1", "enum", "Sandbox", "The packaging sandbox the app runs in.", source="platform", values=["none", "flatpak", "snap", "appimage", "msix", "app_sandbox", "android", "browser", "other"], fingerprint_bits=1),
  f("runtime.libraries", "S1", "token_list", "Library versions", "Versions of libraries the app loaded, as name/version tokens, e.g. qt/6.8.2.", fingerprint_bits=3, max_bytes=2048),
  f("device.form_factor", "S1", "enum", "Form factor", "The device's form factor.", source="platform", values=["desktop", "laptop", "handheld", "tv", "phone", "tablet", "other"], fingerprint_bits=2),
  f("device.model", "S1", "token", "Device model", "The device's model, for phones, handhelds and prebuilt machines.", source="platform", granularity=LADDER_VENDOR((3, 6, 10))),
  f("hw.cpu", "S1", "token", "CPU", "The processor.", source="platform", granularity=LADDER_VENDOR((2, 5, 9))),
  f("hw.cpu_cores", "S1", "integer", "CPU cores", "Logical CPU count.", source="platform", granularity={"levels": [lvl("band", "1-2, 3-4, 5-8, 9-16, 17 or more", 2), lvl("exact", "The exact count", 3)], "default": "band"}),
  f("hw.ram", "S1", "integer", "Memory", "Installed memory in MiB.", source="platform", granularity={"levels": [lvl("band", "under 4, 4-8, 8-16, 16-32, 32-64, 64 GiB or more", 2), lvl("exact", "MiB", 4)], "default": "band"}),
  f("hw.gpu", "S1", "token", "GPU", "The graphics adapter in use.", source="platform", granularity=LADDER_VENDOR((2, 5, 9))),
  f("hw.gpu_driver", "S1", "token", "GPU driver", "Graphics driver name and version, e.g. mesa/25.0.3.", source="platform", granularity={"levels": [lvl("name", "Driver name only", 2), lvl("major", "Name and major version", 4), lvl("full", "Name and full version", 7)], "default": "major"}),
  f("display.resolution", "S1", "token", "Display resolution", "Resolution of the display showing the app, as WIDTHxHEIGHT.", source="platform", granularity={"levels": [lvl("class", "sd, hd, fhd, qhd, uhd or other", 2), lvl("exact", "WIDTHxHEIGHT", 6)], "default": "class"}),
  f("display.refresh", "S1", "integer", "Refresh rate", "Refresh rate in Hz.", source="platform", granularity={"levels": [lvl("band", "under 60, 60, 61-120, over 120", 1), lvl("exact", "Whole Hz", 3)], "default": "band"}),
  f("display.scale", "S1", "integer", "Display scale", "UI scale factor in percent.", source="platform", fingerprint_bits=2),
  f("display.hdr", "S1", "boolean", "HDR", "Whether the display is in an HDR mode.", source="platform", fingerprint_bits=1),
  f("display.count", "S1", "integer", "Display count", "Number of connected displays.", source="platform", fingerprint_bits=1),
  f("locale.language", "S1", "token", "UI language", "BCP 47 language subtag of the UI, e.g. en.", source="platform", fingerprint_bits=4),
  f("locale.region", "S1", "token", "Locale region", "BCP 47 region subtag of the locale, e.g. CA. Formatting only; never used for location.", source="platform", fingerprint_bits=6),
  f("locale.timezone", "S1", "token", "Time zone", "The device's time zone.", source="platform", granularity={"levels": [lvl("offset", "UTC offset, e.g. UTC-08:00", 4), lvl("zone", "IANA zone name", 6)], "default": "offset"}),
  f("network.type", "S1", "enum", "Network type", "The kind of network link in use.", source="platform", values=["none", "ethernet", "wifi", "cellular", "vpn", "other"], fingerprint_bits=2),
  f("time.occurred", "S1", "token", "Time of the problem", "When the problem happened, RFC 3339 in UTC. Linkable to server logs, hence S1.", granularity={"levels": [lvl("day", "Date only", 0), lvl("hour", "Date and hour", 0), lvl("minute", "To the minute", 0), lvl("exact", "As given, to the millisecond", 0)], "default": "hour"}),
  # S2: free or machine text that may hold PII
  f("error.message", "S2", "text", "Error message", "The error's message text.", max_bytes=4096),
  f("error.stacktrace", "S2", "stacktrace", "Stack trace", "The stack trace or backtrace of the fault.", max_bytes=32768, params=["max_bytes"]),
  f("log.tail", "S2", "log", "Log tail", "The last lines of the app's log before the report.", params=["lines", "window_seconds", "max_bytes"], defaults={"lines": 200}, max_lines=5000, max_bytes=65536),
  f("log.excerpt", "S2", "log", "Log excerpt", "Log lines the host chose around the fault.", params=["lines", "max_bytes"], defaults={"lines": 100}, max_lines=2000, max_bytes=32768),
  f("network.error", "S2", "text", "Network error", "The failing request's error, status and URL (query strings and userinfo are scrubbed).", max_bytes=4096),
  f("app.state", "S2", "json", "App state", "Host-chosen JSON describing app state at the time.", max_bytes=16384, params=["max_bytes"]),
  f("app.config", "S2", "json", "App settings", "Host-chosen JSON snapshot of the app's settings.", max_bytes=16384, params=["max_bytes"]),
  f("media.playback", "S2", "json", "Playback state", "For media apps: player state, container, codecs, tracks and decoder path. Stream URLs are scrubbed.", max_bytes=16384, params=["max_bytes"]),
  f("user.description", "S2", "text", "User's description", "What the user wrote about the problem. MIN-008 flags PII the scrubber finds in it.", max_bytes=8192),
  f("user.steps", "S2", "text", "Steps to reproduce", "Steps to reproduce, as the user wrote them.", max_bytes=8192),
  f("attach.inputcaps", "S2", "attachment", "InputCaps report", "InputCaps' input-device report (inc_snapshot_report_json), rebuilt from its allowlist (spec/caps.md) with device identifiers re-keyed per report. Size is measured after the rebuild, so ask InputCaps for up to 1 MiB.", formats=["inputcaps-report-v1"], max_bytes=60000, params=["max_bytes"]),
  f("attach.displaycaps", "S2", "attachment", "DisplayCaps report", "DisplayCaps' display report (dc_snapshot_report_json), rebuilt from its allowlist (spec/caps.md) with endpoint ids, serials and sink keys re-keyed per report. Size is measured after the rebuild, so ask DisplayCaps for up to 1 MiB.", formats=["displaycaps-report-v1"], max_bytes=120000, params=["max_bytes"]),
  # S3: high-risk content
  f("attach.screenshot", "S3", "binary", "Screenshot", "A screenshot. Metadata is stripped; the host marks regions to mask; sent only with S3 consent and a preview.", media_types=["image/png", "image/jpeg", "image/webp"], max_bytes=1048576, params=["max_bytes"]),
  f("file.excerpt", "S3", "text", "File excerpt", "An excerpt of a user file.", max_bytes=16384, params=["max_bytes"]),
  f("network.config", "S3", "json", "Network configuration", "Proxy, DNS and interface configuration.", max_bytes=8192),
  f("location.precise", "S3", "token", "Precise location", "Latitude and longitude, only when the bug is about location.", max_bytes=64),
  f("clipboard.content", "S3", "text", "Clipboard", "Clipboard text, only when the bug is about the clipboard.", max_bytes=8192),
]

def main():
    root = pathlib.Path(__file__).resolve().parent.parent
    doc = {"schema": "icereport.catalog/1", "version": "1.1.0", "fields": FIELDS}
    ids = [x["id"] for x in FIELDS]
    assert len(ids) == len(set(ids)), "duplicate id"
    (root / "spec/catalog/fields.json").write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    print(f"fields.json: {len(FIELDS)} fields")

if __name__ == "__main__":
    main()
