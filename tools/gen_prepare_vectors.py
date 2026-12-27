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
PROFILES = {p["category"]: p for p in json.loads((ROOT / "spec/catalog/profiles.json").read_text())["profiles"]}
VAGUE = {"analytics", "bug", "bugs", "data", "debug", "debugging", "diagnostic", "diagnostics", "fix", "general",
         "help", "improve", "improvement", "improvements", "info", "information", "logging", "misc", "n/a", "na",
         "needed", "none", "other", "quality", "required", "support", "tbd", "telemetry", "testing", "todo"}
KEY = "0f1e2d3c4b5a69788796a5b4c3d2e1f000112233445566778899aabbccddeeff"
FIXED = {"report_key": KEY, "now": "2026-12-26T12:00:00.000Z", "nonce": "00112233445566778899aabbccddeeff"}

PSEUDO = {"USERNAME", "EMAIL", "NAME", "DEVICE", "HOSTNAME", "ACCOUNT", "IDENTIFIER", "IP", "MAC", "ID", "PHONE"}
CONF = {
    "pattern.email": 95, "pattern.ipv4": 90, "pattern.ipv6": 85, "pattern.mac": 90, "pattern.uuid": 80,
    "pattern.phone": 75, "pattern.card": 95, "pattern.iban": 95, "pattern.ssn": 80, "pattern.gps": 85,
    "pattern.url_userinfo": 95, "pattern.url_query": 70, "path.home": 90, "path.unc": 90,
    "secret.prefix": 95, "secret.jwt": 95, "secret.private_key": 95, "secret.bearer": 95, "secret.kv": 95,
    "json.secret_key": 95, "secret.entropy": 60, "decode.base64": 90,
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
        "findings": list(findings),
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


def vague(p):
    p = p.strip().rstrip(".!?").strip().lower()
    return len(p) < 8 or p in VAGUE


def request_findings(req):
    """draft.md#findings, request-level codes, written from the spec text (a second
    implementation, so the Rust one is checked against something other than itself)."""
    prof = PROFILES[req["category"]]
    base = {b["id"]: b for b in prof["baseline"]}
    custom = {c["id"]: c for c in req.get("custom_fields", [])}
    out, bits = [], 0
    for f in req["fields"]:
        fid, params, e = f["id"], f.get("params", {}), CATALOG.get(f["id"])
        if fid not in base:
            out.append(MIN("MIN-001", fid))
        level = None
        if e and "granularity" in e:
            levels = [l["id"] for l in e["granularity"]["levels"]]
            level = params.get("granularity", e["granularity"]["default"])
            if fid in base:
                bl = base[fid].get("granularity", e["granularity"]["default"])
                if levels.index(level) > levels.index(bl):
                    out.append(MIN("MIN-002", fid, "granularity"))
        if e and fid in base and "lines" in base[fid]:
            lines = params.get("lines", e.get("defaults", {}).get("lines"))
            if lines is not None and lines > base[fid]["lines"]:
                out.append(MIN("MIN-003", fid, "lines"))
        cls = custom[fid]["class"] if fid in custom else e["class"]
        if cls == "S3":
            out.append(MIN("MIN-006", fid, "s3"))
        if "purpose" not in f:
            out.append(MIN("MIN-007", fid, "missing"))
        elif vague(f["purpose"]):
            out.append(MIN("MIN-007", fid, "vague"))
        if e and e["class"] == "S1":
            if "granularity" in e:
                bits += next(l["fingerprint_bits"] for l in e["granularity"]["levels"] if l["id"] == level)
            else:
                bits += e.get("fingerprint_bits", 0)
    if req.get("budget", {}).get("max_bytes", 32768) > prof["max_bytes"]:
        out.append({"code": "MIN-003", "reason": "budget"})
    if bits > prof["fingerprint_max_bits"]:
        out.append({"code": "MIN-005", "reason": "fingerprint"})
    return out


def finalize(expect, request, effective=None, trimmed=()):
    """Adds what follows from the request: request-level findings (against the trimmed request
    under auto-trim), the payload check, `blocking`, the policy, the effective budget and the
    hand-written `trimmed` log."""
    if expect["outcome"] != "ok":
        return expect
    eff = effective or request
    d = expect["output"]["draft"]
    d["policy"] = request.get("policy", "warn")
    budget = eff.get("budget", {}).get("max_bytes", 32768)
    d["budget"]["max_bytes"] = budget
    fs = [dict(f) for f in d["findings"]] + request_findings(eff)
    if d["budget"]["payload_bytes"] > budget:
        fs.append({"code": "MIN-003", "reason": "payload"})
    for f in fs:
        f["blocking"] = d["policy"] == "strict"
    d["findings"] = sorted(fs, key=lambda f: (f["code"], f.get("field", "").encode(), f.get("reason", "")))
    d["trimmed"] = list(trimmed)
    return expect


def vec(id, description, input, expect, canaries=None, tags=None, spec=None, effective=None, trimmed=()):
    expect = finalize(expect, input["request"], effective, trimmed) if "request" in input else expect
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

    vec("prep-findings-purpose-s3", "Request-level findings come whether or not a value does: a missing purpose and a vague one (MIN-007), and an S3 field (MIN-006).",
        {"request": req("ui", F("user.description"), F("attach.screenshot", "debug")), "values": {}},
        ok(draft("ui", [("user.description", "absent", None, None), ("attach.screenshot", "absent", None, None)])),
        spec=["draft.md#findings"]),

    vec("prep-findings-fingerprint", "Exact hardware models together could fingerprint a device: their bits sum above the crash profile's threshold (MIN-005), and none is in the baseline (MIN-001).",
        {"request": req("crash", F("hw.gpu", "graphics path", granularity="model"), F("hw.cpu", "instruction set bugs", granularity="model"),
                        F("device.model", "device-specific bugs", granularity="model")), "values": {}},
        ok(draft("crash", [("hw.gpu", "absent", None, None), ("hw.cpu", "absent", None, None), ("device.model", "absent", None, None)])),
        spec=["draft.md#findings", "profiles.md#how-findings-use-the-profile"]),

    vec("prep-policy-strict", "Under strict, every finding blocks submit(): here a baseline field asked for finer than the baseline (MIN-002).",
        {"request": req("crash", F("app.version", "match the build"), F("os.version", "platform differences", granularity="full"), policy="strict"),
         "values": {"app.version": "2.0.1", "os.version": "6.12.4"}},
        ok(draft("crash", [("app.version", "kept", "2.0.1", None), ("os.version", "kept", "6.12.4", None, "full")])),
        spec=["draft.md#policies"]),

    vec("prep-policy-auto-trim", "Under auto-trim the request is fixed before collecting: a baseline field coarsened to the baseline level, a log cut to the baseline's lines, the budget lowered to the profile's; each change is logged and its finding is gone.",
        {"request": req("crash", F("os.version", "platform differences", granularity="full"),
                        F("log.tail", "events before the fault", lines=500), budget={"max_bytes": 65536}, policy="auto-trim"),
         "values": {"os.version": "6.12.4", "log.tail": "start\nload config\ncrash"}},
        ok(draft("crash", [("os.version", "kept", "6", None, "major"), ("log.tail", "kept", "start\nload config\ncrash", [])])),
        effective=req("crash", F("os.version", "platform differences", granularity="major"),
                      F("log.tail", "events before the fault", lines=200), budget={"max_bytes": 32768}, policy="auto-trim"),
        trimmed=[{"action": "coarsen", "field": "os.version", "from": "full", "to": "major"},
                 {"action": "lines", "field": "log.tail", "from": 500, "to": 200},
                 {"action": "budget", "from": 65536, "to": 32768}],
        spec=["draft.md#policies"]),

    vec("prep-auto-trim-fingerprint", "Under auto-trim, S1 fields are coarsened one level at a time, the most identifying first, until the fingerprint clears the threshold; each field's log entry keeps its first and last level.",
        {"request": req("network", F("os.version", "platform differences", granularity="full"),
                        F("hw.gpu", "graphics path", granularity="model"), budget={"max_bytes": 16384}, policy="auto-trim"),
         "values": {"os.version": "6.12.4", "hw.gpu": "ExampleCo-Vista-X100"}},
        ok(draft("network", [("os.version", "kept", "6", None, "major"), ("hw.gpu", "kept", "ExampleCo-Vista", None, "family")])),
        effective=req("network", F("os.version", "platform differences", granularity="major"),
                      F("hw.gpu", "graphics path", granularity="family"), budget={"max_bytes": 16384}, policy="auto-trim"),
        trimmed=[{"action": "coarsen", "field": "hw.gpu", "from": "model", "to": "family"},
                 {"action": "coarsen", "field": "os.version", "from": "full", "to": "major"}],
        spec=["draft.md#policies"]),

    vec("prep-auto-trim-payload", "Under auto-trim, a payload over the budget loses kept fields outside the baseline, last first, until it fits.",
        {"request": req("custom", F("app.version", "match the build"), F("error.message", "the error shown"),
                        F("user.description", "what the user saw"), budget={"max_bytes": 1024}, policy="auto-trim"),
         "values": {"app.version": "2.0.1", "error.message": "retry " * 170, "user.description": "It froze after the update"}},
        ok(draft("custom", [("app.version", "kept", "2.0.1", None), ("error.message", "dropped", "trimmed", None),
                            ("user.description", "kept", "It froze after the update", [])])),
        trimmed=[{"action": "drop", "field": "error.message"}],
        spec=["draft.md#policies"]),

    # Regression cases (CLAUDE.md: every leak becomes a permanent case before it is fixed),
    # found while building the 1.6 evasion suite.
    vec("prep-regress-homoglyph-known", "Regression: a known username written with a Cyrillic homoglyph (U+0430 for a) must still match.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "login by m\u0430rlowe failed"},
         "known_values": [{"kind": "username", "value": "marlowe"}]},
        ok(draft("crash", [("error.message", "kept", "login by <USERNAME#1> failed", [("", "value", "USERNAME", "known.username")])])),
        canaries=["marlowe", "m\u0430rlowe"], tags=["canary", "evasion", "regression"]),

    vec("prep-regress-double-encoded-email", "Regression: a double percent-encoded @ (%2540) must not hide an address.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "contact rowan%2540example.org"}},
        ok(draft("crash", [("error.message", "kept", "contact <EMAIL#1>", [("", "value", "EMAIL", "pattern.email")])])),
        canaries=["rowan@example.org", "rowan%40example.org"], tags=["canary", "evasion", "regression"]),

    vec("prep-regress-json-escaped-url", "Regression: JSON-escaped slashes (\\/) must not hide URL credentials.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "fetch https:\\/\\/svc:hunter9x@example.com\\/v1"}},
        ok(draft("crash", [("error.message", "kept", "fetch https://<CREDENTIALS>@example.com/v1",
                            [("", "value", "CREDENTIALS", "pattern.url_userinfo")])])),
        canaries=["hunter9x"], tags=["canary", "evasion", "regression"]),

    vec("prep-regress-name-across-lines", "Regression: a known display name broken across a log line, or written surname first with a comma, must still match.",
        {"request": req("crash", F("log.tail", "events before the fault")),
         "values": {"log.tail": "owner Quinn, Avery\neditor Avery\nQuinn"},
         "known_values": [{"kind": "display_name", "value": "Avery Quinn"}]},
        ok(draft("crash", [("log.tail", "kept", "owner <NAME#1>\neditor <NAME#1>",
                            [("", "value", "NAME", "known.display_name")] * 2)])),
        canaries=["Quinn, Avery", "Avery\nQuinn"], tags=["canary", "evasion", "regression"]),

    vec("prep-regress-base64-email", "Regression: an address inside a base64 token must be found; the whole token is replaced.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "payload cm93YW5AZXhhbXBsZS5vcmc= end"}},
        ok(draft("crash", [("error.message", "kept", "payload <EMAIL#1> end", [("", "value", "EMAIL", "decode.base64")])])),
        canaries=["rowan@example.org", "cm93YW5AZXhhbXBsZS5vcmc"], tags=["canary", "evasion", "regression"]),

    # Found by the 1.6 corpus and property tests.
    vec("prep-regress-unspaced-name", "Regression: a known name inside text written without spaces (Chinese) must match without word boundaries.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "用户王伟登录失败"},
         "known_values": [{"kind": "display_name", "value": "王伟"}]},
        ok(draft("crash", [("error.message", "kept", "用户<NAME#1>登录失败", [("", "value", "NAME", "known.display_name")])])),
        canaries=["用户王伟登录失败"], tags=["canary", "locale-zh", "regression"]),

    vec("prep-regress-greek-final-sigma", "Regression: a Greek name in capitals must match its known lower-case form, final sigma included.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "by ΝΊΚΟΣ ΠΑΠΑΔΟΠΟΎΛΟΥ"},
         "known_values": [{"kind": "display_name", "value": "Νίκος Παπαδοπούλου"}]},
        ok(draft("crash", [("error.message", "kept", "by <NAME#1>", [("", "value", "NAME", "known.display_name")])])),
        canaries=["ΝΊΚΟΣ ΠΑΠΑΔΟΠΟΎΛΟΥ", "Παπαδοπούλου"], tags=["canary", "locale-el", "regression"]),

    vec("prep-regress-multiword-surname", "Regression: a two-word surname written first, with a comma, must match.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "lookup de Vries, Daan failed"},
         "known_values": [{"kind": "display_name", "value": "Daan de Vries"}]},
        ok(draft("crash", [("error.message", "kept", "lookup <NAME#1> failed", [("", "value", "NAME", "known.display_name")])])),
        canaries=["de Vries, Daan", "de Vries"], tags=["canary", "locale-nl", "regression"]),

    vec("prep-regress-entropy-secret", "Regression: an unprefixed 40-character random token at 4.43 bits per character must be redacted (low confidence: MIN-004).",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "retry for mLmxRyVSnm2makQXmHjCqrCEyLRQQppM4O9oCymw"}},
        ok(draft("crash", [("error.message", "kept", "retry for <SECRET>", [("", "value", "SECRET", "secret.entropy")])],
                 [MIN("MIN-004", "error.message", "low-confidence")])),
        canaries=["mLmxRyVSnm2makQXmHjCqrCEyLRQQppM4O9oCymw"], tags=["canary", "regression"]),

    vec("prep-regress-card-before-number", "Regression: a card number followed by another number must still be found.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "#23 5503890455915491 0x0760d3eb0b6d in paint"}},
        ok(draft("crash", [("error.message", "kept", "#23 <CARD> 0x0760d3eb0b6d in paint", [("", "value", "CARD", "pattern.card")])])),
        canaries=["5503890455915491"], tags=["canary", "regression"]),

    vec("prep-regress-card-after-number", "Regression: a card number right after another number (one digit run) must still be found.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "frame 27 3523 0199 5133 6322 0x1e8b"}},
        ok(draft("crash", [("error.message", "kept", "frame 27 <CARD> 0x1e8b", [("", "value", "CARD", "pattern.card")])])),
        canaries=["3523 0199 5133 6322"], tags=["canary", "regression"]),

    vec("prep-regress-card-after-word", "Regression: digits ending a word (sha256) must not start a card match, which left the card's last group in the output.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "sha256 4539 0000 0003 0009 74c7"}},
        ok(draft("crash", [("error.message", "kept", "sha256 <CARD> 74c7", [("", "value", "CARD", "pattern.card")])])),
        canaries=["4539 0000 0003 0009"], tags=["canary", "regression"]),

    vec("prep-regress-card-after-short-number", "Regression: a short number before a spaced card (wl_surface@374) must not start the match, which left the card's last group in the output.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "wl_surface@374 4556 0000 0008 0002 committed"}},
        ok(draft("crash", [("error.message", "kept", "wl_surface@374 <CARD> committed", [("", "value", "CARD", "pattern.card")])])),
        canaries=["4556 0000 0008 0002"], tags=["canary", "regression"]),

    vec("prep-regress-card-mixed-separators", "Regression: a four-digit number and a space before a dashed card must not start the match (one separator per card), which left the card's last group in the output.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "cache: 4021 5105-0000-0000-0003 entries"}},
        ok(draft("crash", [("error.message", "kept", "cache: 4021 <CARD> entries", [("", "value", "CARD", "pattern.card")])])),
        canaries=["5105-0000-0000-0003"], tags=["canary", "regression"]),

    vec("prep-regress-card-overlapped-by-id", "Regression: a 4-4-4 digit run passing the Aadhaar check just before a card took the overlap and left the card's last groups in the output.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "cache: 9109 4215 0021 6514 2257 entries"}},
        ok(draft("crash", [("error.message", "kept", "cache: 9109 <CARD> entries", [("", "value", "CARD", "pattern.card")])])),
        canaries=["4215 0021 6514 2257"], tags=["canary", "regression"]),

    vec("prep-regress-overlapping-cards", "Regression: a digit run holding two overlapping valid cards (3613 5154 9600 1173 3233) must be replaced whole, not just the first card.",
        {"request": req("crash", F("error.message", "the error shown")),
         "values": {"error.message": "cache: 3613 5154 9600 1173 3233 entries"}},
        ok(draft("crash", [("error.message", "kept", "cache: <CARD> entries", [("", "value", "CARD", "pattern.card")])])),
        canaries=["5154 9600 1173 3233", "3613 5154 9600 1173"], tags=["canary", "regression"]),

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
