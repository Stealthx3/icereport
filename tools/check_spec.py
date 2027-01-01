#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Validates everything under spec/ and rule-packs/: each document against its schema, plus the
cross-references a JSON Schema can't express. Exit 0 when clean, 1 on any problem.

Usage: python3 -I tools/check_spec.py        (needs the `jsonschema` package, draft 2020-12)
"""
import json
import pathlib
import re
import sys

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = ROOT / "spec"
problems = []


def load(path):
    def no_dupes(pairs):
        keys = [k for k, _ in pairs]
        dup = {k for k in keys if keys.count(k) > 1}
        if dup:
            raise ValueError(f"duplicate keys {sorted(dup)}")
        return dict(pairs)

    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_dupes)
    except ValueError as e:
        problems.append(f"{path.relative_to(ROOT)}: {e}")
        return None


def validator(name):
    schema = load(SPEC / "schema" / name)
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as e:
        problems.append(f"spec/schema/{name}: invalid schema: {e.message}")
    return Draft202012Validator(schema)


def check(v, path, doc=None):
    doc = load(path) if doc is None else doc
    if doc is None:
        return None
    for err in sorted(v.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        where = "/" + "/".join(str(p) for p in err.absolute_path)
        problems.append(f"{path.relative_to(ROOT)}{where}: {err.message[:200]}")
    return doc


REQ = validator("request-1.schema.json")
CAT = validator("catalog-1.schema.json")
PRO = validator("profiles-1.schema.json")
PACK = validator("rulepack-1.schema.json")
VEC = validator("vector-1.schema.json")
DRAFT = validator("draft-1.schema.json")
TOKEN = validator("token-1.schema.json")
LEDGER = validator("ledger-1.schema.json")
DECISION = validator("consent-1.schema.json")
HTTP = validator("http-1.schema.json")

# Catalog
catalog = check(CAT, SPEC / "catalog/fields.json") or {"fields": []}
fields = {f["id"]: f for f in catalog["fields"]}
if len(fields) != len(catalog["fields"]):
    problems.append("spec/catalog/fields.json: duplicate field id")
for f in catalog["fields"]:
    g = f.get("granularity")
    if g:
        ids = [l["id"] for l in g["levels"]]
        if g["default"] not in ids:
            problems.append(f"catalog {f['id']}: default {g['default']} is not a level")
        if len(set(ids)) != len(ids):
            problems.append(f"catalog {f['id']}: duplicate level")
        if f["class"] == "S1" and any("fingerprint_bits" not in l for l in g["levels"]):
            problems.append(f"catalog {f['id']}: S1 ladder level without fingerprint_bits")
    if "lines" in f["params"] and "lines" not in f.get("defaults", {}):
        problems.append(f"catalog {f['id']}: lines param without defaults.lines")

# Caps intake: every attachment format has its allowlist (spec/caps.md)
for f in catalog["fields"]:
    for fmt in f.get("formats", []):
        path = SPEC / "caps" / f"{fmt}.json"
        if not path.exists():
            problems.append(f"catalog {f['id']}: format {fmt} has no allowlist at spec/caps/{fmt}.json")
            continue
        doc = json.loads(path.read_text())
        if doc.get("schema") != "icereport.caps-allowlist/1" or doc.get("format") != fmt:
            problems.append(f"spec/caps/{fmt}.json: schema or format member is wrong")
        if not re.fullmatch(r"[0-9a-f]{40}", str((doc.get("generated_from") or {}).get("commit"))):
            problems.append(f"spec/caps/{fmt}.json: generated_from.commit must be a full commit id")

# Profiles
profiles = check(PRO, SPEC / "catalog/profiles.json") or {"profiles": []}
cats = [p["category"] for p in profiles["profiles"]]
want = REQ.schema["$defs"]["category"]["enum"]
if sorted(cats) != sorted(want):
    problems.append(f"profiles.json: categories {sorted(cats)} != request categories {sorted(want)}")
for p in profiles["profiles"]:
    seen = set()
    for b in p["baseline"]:
        fid = b["id"]
        if fid in seen:
            problems.append(f"profile {p['category']}: {fid} twice")
        seen.add(fid)
        f = fields.get(fid)
        if not f:
            problems.append(f"profile {p['category']}: unknown field {fid}")
            continue
        if "granularity" in b and b["granularity"] not in [l["id"] for l in f.get("granularity", {}).get("levels", [])]:
            problems.append(f"profile {p['category']}: {fid} granularity {b['granularity']} not on its ladder")
        if "lines" in b and "lines" not in f["params"]:
            problems.append(f"profile {p['category']}: {fid} has no lines param")
    bits = 0
    for b in p["baseline"]:
        f = fields.get(b["id"])
        if f and f["class"] == "S1":
            if "granularity" in f:
                lv = b.get("granularity", f["granularity"]["default"])
                bits += next((l.get("fingerprint_bits", 0) for l in f["granularity"]["levels"] if l["id"] == lv), 0)
            else:
                bits += f.get("fingerprint_bits", 0)
    if bits > p["fingerprint_max_bits"]:
        problems.append(f"profile {p['category']}: baseline fingerprint {bits} bits > fingerprint_max_bits {p['fingerprint_max_bits']}")

# Example requests: schema-valid, and only catalog ids or declared custom ids
for path in sorted((SPEC / "examples/requests").glob("*.json")):
    doc = check(REQ, path)
    if not doc:
        continue
    custom = {c["id"] for c in doc.get("custom_fields", [])}
    for i, fr in enumerate(doc["fields"]):
        if fr["id"] not in fields and fr["id"] not in custom:
            problems.append(f"{path.relative_to(ROOT)}: fields/{i} {fr['id']} not in catalog")

# Rule packs
for path in sorted((ROOT / "rule-packs").glob("**/*.json")):
    doc = check(PACK, path)
    if doc and path.stem != f"{doc['id']}-{doc['version']}":
        problems.append(f"{path.relative_to(ROOT)}: file name must be <id>-<version>.json")

# Vectors: schema-valid, unique ids, file name = id, request inputs schema-valid where expected ok
ids = {}
for path in sorted((SPEC / "vectors").glob("**/*.json")):
    doc = check(VEC, path)
    if not doc:
        continue
    vid = doc["id"]
    if vid in ids:
        problems.append(f"{path.relative_to(ROOT)}: id {vid} also in {ids[vid]}")
    ids[vid] = path.relative_to(ROOT)
    if path.stem != vid:
        problems.append(f"{path.relative_to(ROOT)}: file name must be the id")
    if path.parent.name != doc["kind"]:
        problems.append(f"{path.relative_to(ROOT)}: must sit in spec/vectors/{doc['kind']}/")
    if doc["kind"] == "validate" and "request" in doc["input"]:
        valid = not any(True for _ in REQ.iter_errors(doc["input"]["request"]))
        codes = {x["code"] for x in doc["expect"].get("errors", [])}
        pass1 = codes & {"REQ_TOO_LARGE", "REQ_JSON", "REQ_SCHEMA_ID", "REQ_SHAPE"}
        if (doc["expect"]["outcome"] == "ok" or not pass1) and not valid:
            problems.append(f"{path.relative_to(ROOT)}: request fails the schema but expect says it passes pass 1")
        if "REQ_SHAPE" in codes and valid:
            problems.append(f"{path.relative_to(ROOT)}: expects REQ_SHAPE but the request is schema-valid")
        if doc["expect"]["outcome"] == "ok":
            check(REQ, path, doc["expect"]["output"]["request"])
    if doc["kind"] == "prepare":
        if "request" in doc["input"] and not doc["expect"].get("errors", [{}])[0].get("code", "").startswith("REQ_"):
            check(REQ, path, doc["input"]["request"])
        if doc["expect"]["outcome"] == "ok":
            check(DRAFT, path, doc["expect"]["output"]["draft"])
    if doc["kind"] == "render":
        if "RENDER_DRAFT_SHAPE" not in {x["code"] for x in doc["expect"].get("errors", [])}:
            check(DRAFT, path, doc["input"]["draft"])
        if doc["expect"]["outcome"] == "ok":
            check(HTTP, path, doc["expect"]["output"]["http"])
    if doc["kind"] == "consent":
        # Inputs a vector deliberately breaks are exempt from their schema.
        codes = {x["code"] for x in doc["expect"].get("errors", [])}
        inp = doc["input"]
        if "token" in inp and "CONSENT_TOKEN_SHAPE" not in codes:
            check(TOKEN, path, inp["token"])
        if "CONSENT_DRAFT_SHAPE" not in codes:
            check(DRAFT, path, inp["draft"])
        if not codes & {"LEDGER_SHAPE"}:
            check(LEDGER, path, {"schema": "icereport.ledger/1", "entries": inp.get("ledger", [])})
        if doc["expect"]["outcome"] == "ok":
            out = doc["expect"]["output"]["decision"]
            check(DECISION, path, out)
            check(LEDGER, path, {"schema": "icereport.ledger/1", "entries": [out["ledger_entry"]]})
    for c in doc.get("canaries", []):
        if c in json.dumps(doc.get("expect", {}), ensure_ascii=False):
            problems.append(f"{path.relative_to(ROOT)}: canary {c!r} appears in expect")

if problems:
    print("\n".join(problems))
    print(f"check_spec: {len(problems)} problem(s)")
    sys.exit(1)
print(f"check_spec: clean · {len(fields)} fields · {len(cats)} profiles · {len(ids)} vectors")
