#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Writes the `prepare` conformance vectors in spec/vectors/prepare/.

Each case's expected scrubbed values, placeholder types, detectors and findings are written by
hand here from spec/draft.md. The script only does the mechanical parts: it finds each expected
placeholder in the expected string to fill in ledger offsets and lengths, counts the summary,
measures the payload in RFC 8785 form, and fills defaults from the catalog. So the vectors don't
come from the Rust implementation; when the two disagree, the spec text settles it.

Usage: python3 -I tools/gen_prepare_vectors.py
"""
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "spec/vectors/prepare"
CATALOG = {f["id"]: f for f in json.loads((ROOT / "spec/catalog/fields.json").read_text())["fields"]}
KEY = "0f1e2d3c4b5a69788796a5b4c3d2e1f000112233445566778899aabbccddeeff"
FIXED = {"report_key": KEY, "now": "2026-12-26T12:00:00.000Z", "nonce": "00112233445566778899aabbccddeeff"}

PSEUDO = {"USERNAME", "EMAIL", "NAME", "DEVICE", "HOSTNAME", "ACCOUNT", "IDENTIFIER", "IP", "MAC", "ID", "PHONE"}
CONF = {
    "pattern.email": 95, "pattern.ipv4": 90, "pattern.ipv6": 85, "pattern.mac": 90, "pattern.uuid": 80,
    "pattern.phone": 75, "pattern.card": 95, "pattern.iban": 95, "pattern.ssn": 80, "pattern.gps": 85,
    "pattern.url_userinfo": 95, "pattern.url_query": 70, "path.home": 90, "path.unc": 90,
    "secret.prefix": 95, "secret.jwt": 95, "secret.private_key": 95, "secret.bearer": 95, "secret.kv": 95,
    "json.secret_key": 95, "secret.entropy": 60,
}


def conf(detector):
    return 100 if detector.startswith("known.") else CONF[detector]


def jcs(v):
    # Field ids and keys here are ASCII, so Python's sorted keys equal RFC 8785's UTF-16 order.
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def ledger_for(field, value, marks):
    """marks: list of (path, part, type, detector) in document order; offsets come from finding
    each placeholder, left to right, in the string at that path."""
    out = []
    cursor = {}
    for path, part, typ, det in marks:
        s = resolve(value, path, part)
        start = cursor.get((path, part), 0)
        token = f"<{typ}#" if typ in PSEUDO else f"<{typ}>"
        off_chars = s.index(token, start)
        end = s.index(">", off_chars) + 1
        cursor[(path, part)] = end
        off = len(s[:off_chars].encode())
        length = len(s[off_chars:end].encode())
        out.append({
            "field": field, "path": path, "part": part, "offset": off, "length": length,
            "type": typ, "detector": det, "mode": "pseudonymize" if typ in PSEUDO else "redact",
            "confidence": conf(det),
        })
    out.sort(key=lambda e: (e["path"].encode(), 0 if e["part"] == "key" else 1, e["offset"]))
    return out


def resolve(value, path, part):
    if path == "":
        return value
    cur = value
    toks = [t.replace("~1", "/").replace("~0", "~") for t in path.split("/")[1:]]
    for i, t in enumerate(toks):
        last = i == len(toks) - 1
        if isinstance(cur, list):
            cur = cur[int(t)]
        elif last and part == "key":
            return t
        else:
            cur = cur[t]
    return cur


def draft(category, fields, findings=(), policy="warn", budget=32768):
    """fields: list of (id, status, value_or_reason, marks[, level]); a kept laddered field's level
    is the catalog default unless given."""
    out_fields, ledger, payload = [], [], {}
    for fid, status, x, marks, *lvl in fields:
        f = {"id": fid, "class": CATALOG[fid]["class"], "status": status}
        if status == "kept":
            f["value"] = x
            if "granularity" in CATALOG[fid]:
                f["level"] = lvl[0] if lvl else CATALOG[fid]["granularity"]["default"]
            payload[fid] = x
            ledger += ledger_for(fid, x, marks or [])
        elif status == "dropped":
            f["reason"] = x
        out_fields.append(f)
    counts = {}
    for e in ledger:
        counts[e["type"]] = counts.get(e["type"], 0) + 1
    return {"draft": {
        "schema": "icereport.draft/1", "category": category, "policy": policy,
        "budget": {"max_bytes": budget, "payload_bytes": len(jcs(payload).encode())},
        "fields": out_fields, "ledger": ledger,
        "summary": [{"type": t, "count": c} for t, c in sorted(counts.items())],
        "findings": sorted(findings, key=lambda f: (f["code"], f["field"])),
    }}


def F(fid, purpose=None, **params):
    f = {"id": fid}
    if purpose:
        f["purpose"] = purpose
    if params:
        f["params"] = params
    return f


def req(category, *fields, **extra):
    return {"schema": "icereport.request/1", "category": category, "fields": list(fields), **extra}


def vec(id, description, input, expect, canaries=None, tags=None, spec=None):
    v = {
        "schema": "icereport.vector/1", "id": id, "kind": "prepare", "description": description,
        "spec": spec or ["draft.md#scrubber"], "requires": {"catalog": "1.0.0"}, "fixed": FIXED,
        "input": input, "expect": expect,
    }
    if canaries:
        v["canaries"] = canaries
    if tags:
        v["tags"] = tags
    return v


def ok(output):
    return {"outcome": "ok", "output": output}


def err(*errors):
    return {"outcome": "error", "errors": [{"code": c, "path": p} for c, p in errors]}


def MIN(code, field, reason=None):
    f = {"code": code, "field": field}
    if reason:
        f["reason"] = reason
    return f


VECTORS = [
    vec("prep-email-pseudonym", "An email address in the user's description becomes <EMAIL#1>; MIN-008 flags it.",
        {"request": req("crash", F("user.description", "what the user saw")),
         "values": {"user.description": "Mail to dana.lee@example.com failed twice"}},
        ok(draft("crash", [("user.description", "kept", "Mail to <EMAIL#1> failed twice",
                            [("", "value", "EMAIL", "pattern.email")])],
                 [MIN("MIN-008", "user.description")])),
        canaries=["dana.lee@example.com"], tags=["canary"]),

    vec("prep-known-name-variants", "A known display name is matched in its separator and case variants, all as one pseudonym.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "Sync failed for Avery Quinn (avery.quinn, AveryQuinn); retrying"},
         "known_values": [{"kind": "display_name", "value": "Avery Quinn"}]},
        ok(draft("crash", [("error.message", "kept", "Sync failed for <NAME#1> (<NAME#1>, <NAME#1>); retrying",
                            [("", "value", "NAME", "known.display_name")] * 3)])),
        canaries=["Avery Quinn", "avery.quinn", "AveryQuinn"], tags=["canary"], spec=["draft.md#scrubber", "draft.md#input"]),

    vec("prep-home-paths", "User segments of Linux and Windows home paths become one USERNAME pseudonym.",
        {"request": req("crash", F("error.stacktrace", "locate the fault")),
         "values": {"error.stacktrace": "at load (/home/codespace/src/app.rs:42)\nat open (C:\\Users\\codespace\\AppData\\Local\\app.dll)"}},
        ok(draft("crash", [("error.stacktrace", "kept",
                            "at load (/home/<USERNAME#1>/src/app.rs:42)\nat open (C:\\Users\\<USERNAME#1>\\AppData\\Local\\app.dll)",
                            [("", "value", "USERNAME", "path.home")] * 2)])),
        canaries=["codespace"], tags=["canary"]),

    vec("prep-validated-dropped", "A validated S0 value that contains a known username is dropped, not partly redacted; an S0 value of the wrong type is dropped too; a field without a value is absent.",
        {"request": req("crash", F("app.version", "match the build"), F("app.component", "where it failed"),
                        F("app.build", "match the build"), F("os.family", "platform")),
         "values": {"app.version": "2.0.1", "app.component": "home-kestrel7", "app.build": 20261226},
         "known_values": [{"kind": "username", "value": "kestrel7"}]},
        ok(draft("crash", [("app.version", "kept", "2.0.1", None), ("app.component", "dropped", "detector", None),
                           ("app.build", "dropped", "type", None), ("os.family", "absent", None, None)],
                 [MIN("MIN-004", "app.component", "detector"), MIN("MIN-004", "app.build", "type")])),
        canaries=["kestrel7"], tags=["canary"], spec=["draft.md#scrubber", "catalog.md#value-encoding"]),

    vec("prep-log-secrets", "Secrets in a log are redacted whole: a key=value password, a bearer token, an AWS access key id and a JWT.",
        {"request": req("crash", F("log.tail", "events before the fault")),
         "values": {"log.tail": "boot ok\nlogin password=hunter2!x\nGET /api Authorization: Bearer zq81mmx0Lk2pQ7\nkey AKIAIOSFODNN7EXAMPLE\njwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl\n"}},
        ok(draft("crash", [("log.tail", "kept",
                            "boot ok\nlogin password=<SECRET>\nGET /api Authorization: <SECRET> <SECRET>\nkey <SECRET>\njwt <SECRET>",
                            [("", "value", "SECRET", "secret.kv"), ("", "value", "SECRET", "secret.kv"),
                             ("", "value", "SECRET", "secret.bearer"), ("", "value", "SECRET", "secret.prefix"),
                             ("", "value", "SECRET", "secret.jwt")])])),
        canaries=["hunter2!x", "zq81mmx0Lk2pQ7", "AKIAIOSFODNN7EXAMPLE", "eyJzdWIiOiIxMjM0In0"], tags=["canary"]),

    vec("prep-log-line-cap", "A log keeps only its last `lines` lines, before scrubbing.",
        {"request": req("crash", F("log.tail", "events before the fault", lines=2)),
         "values": {"log.tail": "line one from 192.0.2.10\nline two\nline three\nline four"}},
        ok(draft("crash", [("log.tail", "kept", "line three\nline four", [])])),
        canaries=["192.0.2.10"], tags=["canary"], spec=["draft.md#scrubber", "request.md#normalized-form"]),

    vec("prep-json-walk", "A JSON value is walked: a secret-keyed member is redacted whole, strings are scrubbed, a non-integer number becomes its RFC 8785 string.",
        {"request": req("crash", F("app.state", "what the app held")),
         "values": {"app.state": {"session": {"token": "a1b2c3d4", "owner": "rowan@example.org"}, "items": 3, "ratio": 1.5}}},
        ok(draft("crash", [("app.state", "kept",
                            {"session": {"token": "<SECRET>", "owner": "<EMAIL#1>"}, "items": 3, "ratio": "1.5"},
                            [("/session/token", "value", "SECRET", "json.secret_key"),
                             ("/session/owner", "value", "EMAIL", "pattern.email")])])),
        canaries=["a1b2c3d4", "rowan@example.org"], tags=["canary"], spec=["draft.md#scrubber", "draft.md#output"]),

    vec("prep-allowlist", "An allowlisted address survives; another address in the same text doesn't.",
        {"request": req("network", F("network.error", "the failure")),
         "values": {"network.error": "timeout to 198.51.100.7 via 192.0.2.33"},
         "allowlist": ["198.51.100.7"]},
        ok(draft("network", [("network.error", "kept", "timeout to 198.51.100.7 via <IP#1>",
                              [("", "value", "IP", "pattern.ipv4")])])),
        canaries=["192.0.2.33"], tags=["canary"]),

    vec("prep-card-in-steps", "A payment card number is redacted (not pseudonymized); MIN-008 because it's in the user's own steps.",
        {"request": req("data-integrity", F("user.steps", "how to reproduce")),
         "values": {"user.steps": "1. Paid with 4111 1111 1111 1111\n2. Order vanished"}},
        ok(draft("data-integrity", [("user.steps", "kept", "1. Paid with <CARD>\n2. Order vanished",
                                     [("", "value", "CARD", "pattern.card")])],
                 [MIN("MIN-008", "user.steps")])),
        canaries=["4111 1111 1111 1111"], tags=["canary"]),

    vec("prep-escape-evasion", "Escapes and a zero-width space can't hide an address: normalization runs first, and the payload carries the normalized text.",
        {"request": req("crash", F("user.description", "what the user saw")),
         "values": {"user.description": "write to s\\u0061m%40example.net or sam\u200b.k@example.net"}},
        ok(draft("crash", [("user.description", "kept", "write to <EMAIL#1> or <EMAIL#2>",
                            [("", "value", "EMAIL", "pattern.email")] * 2)],
                 [MIN("MIN-008", "user.description")])),
        canaries=["sam@example.net", "sam.k@example.net"], tags=["canary", "evasion"]),

    vec("prep-device-ids", "IPv6, MAC and UUID values in a log become pseudonyms; the loopback address stays.",
        {"request": req("network", F("log.excerpt", "the failing exchange")),
         "values": {"log.excerpt": "peer 2001:db8::4:1 mac 00:00:5e:00:53:af\nsession 3f2c8a10-7d4e-4b1a-9c3e-2a6b8d0f1e55 on 127.0.0.1"}},
        ok(draft("network", [("log.excerpt", "kept", "peer <IP#1> mac <MAC#1>\nsession <ID#1> on 127.0.0.1",
                              [("", "value", "IP", "pattern.ipv6"), ("", "value", "MAC", "pattern.mac"),
                               ("", "value", "ID", "pattern.uuid")])])),
        canaries=["2001:db8::4:1", "00:00:5e:00:53:af", "3f2c8a10-7d4e-4b1a-9c3e-2a6b8d0f1e55"], tags=["canary"]),

    vec("prep-attachment-format", "An attachment in a format the field doesn't accept is dropped.",
        {"request": req("ui", F("attach.inputcaps", "controller state")),
         "values": {"attach.inputcaps": {"format": "inputcaps-report-v9", "devices": []}}},
        ok(draft("ui", [("attach.inputcaps", "dropped", "format", None)],
                 [MIN("MIN-004", "attach.inputcaps", "format")])),
        spec=["draft.md#output", "catalog.md#attachments-from-icesuite-libraries"]),

    # prep-granularity-pending is retired (generalization landed); its id is not reused.
    vec("prep-generalize-hardware", "Hardware values supplied at their finest level are generalized to the requested (or default) level, which the draft records; the finest level is kept as given.",
        {"request": req("performance", F("hw.gpu", "GPU path"), F("hw.cpu", "CPU path", granularity="model"),
                        F("hw.ram", "memory pressure"), F("hw.cpu_cores", "threading"),
                        F("display.resolution", "render size"), F("display.refresh", "frame pacing"),
                        F("os.version", "platform"), F("hw.gpu_driver", "driver bugs")),
         "values": {"hw.gpu": "ExampleCo-Vista-X100", "hw.cpu": "ExampleCo-Zen-9000", "hw.ram": 16384,
                    "hw.cpu_cores": 8, "display.resolution": "2560x1440", "display.refresh": 144,
                    "os.version": "6.12.4-arch1", "hw.gpu_driver": "exdrv-550.54.14"}},
        ok(draft("performance", [("hw.gpu", "kept", "ExampleCo-Vista", None), ("hw.cpu", "kept", "ExampleCo-Zen-9000", None, "model"),
                                 ("hw.ram", "kept", "16-32GiB", None), ("hw.cpu_cores", "kept", "5-8", None),
                                 ("display.resolution", "kept", "qhd", None), ("display.refresh", "kept", ">120", None),
                                 ("os.version", "kept", "6", None), ("hw.gpu_driver", "kept", "exdrv-550", None)])),
        spec=["catalog.md#generalization", "draft.md#output"]),

    vec("prep-generalize-time", "A UTC timestamp is cut to the hour by default; a UTC offset is kept at the offset level; uptime falls into its bucket.",
        {"request": req("crash", F("time.occurred", "match server logs"), F("locale.timezone", "local-time bugs"),
                        F("app.uptime", "long-run bugs")),
         "values": {"time.occurred": "2026-12-26T09:41:07.123Z", "locale.timezone": "UTC-08:00", "app.uptime": 4000}},
        ok(draft("crash", [("time.occurred", "kept", "2026-12-26T09Z", None), ("locale.timezone", "kept", "UTC-08:00", None),
                           ("app.uptime", "kept", "1h-1d", None)])),
        spec=["catalog.md#generalization"]),

    vec("prep-generalize-unreadable", "A value the generalization rule can't read is dropped, never sent at a finer level: a zone name at the offset level, a non-UTC timestamp, a resolution that isn't WIDTHxHEIGHT.",
        {"request": req("ui", F("locale.timezone", "local-time bugs"), F("time.occurred", "match server logs"),
                        F("display.resolution", "layout")),
         "values": {"locale.timezone": "Etc/Example", "time.occurred": "2026-12-26T09:41:07+01:00", "display.resolution": "widescreen"}},
        ok(draft("ui", [("locale.timezone", "dropped", "type", None), ("time.occurred", "dropped", "type", None),
                        ("display.resolution", "dropped", "type", None)],
                 [MIN("MIN-004", "display.resolution", "type"), MIN("MIN-004", "locale.timezone", "type"),
                  MIN("MIN-004", "time.occurred", "type")])),
        spec=["catalog.md#generalization"]),

    vec("prep-value-unrequested", "A value for a field the request doesn't list is ignored and never read (P2): it appears nowhere in the draft.",
        {"request": req("crash", F("app.version", "match the build")),
         "values": {"app.version": "2.0.1", "x.demo.notes": "spare-canary-91fe"}},
        ok(draft("crash", [("app.version", "kept", "2.0.1", None)])),
        canaries=["spare-canary-91fe"], tags=["canary"], spec=["draft.md#input"]),

    vec("prep-request-error", "Request errors keep their codes, under /request.",
        {"request": req("crash", F("os.mac_address")), "values": {}},
        err(("REQ_UNKNOWN_FIELD", "/request/fields/0/id")), spec=["draft.md#input-errors", "request.md#validation"]),

    vec("prep-known-other", "A known value of kind `other` is matched like the others, as IDENTIFIER.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "license KX-4471-QZ rejected"},
         "known_values": [{"kind": "other", "value": "KX-4471-QZ"}]},
        ok(draft("crash", [("error.message", "kept", "license <IDENTIFIER#1> rejected",
                            [("", "value", "IDENTIFIER", "known.other")])])),
        canaries=["KX-4471-QZ"], tags=["canary"], spec=["draft.md#input"]),
]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.json"):
        old.unlink()
    for v in VECTORS:
        (OUT / f"{v['id']}.json").write_text(json.dumps(v, indent=2, ensure_ascii=False) + "\n")
    print(f"prepare vectors: {len(VECTORS)}")


if __name__ == "__main__":
    main()
