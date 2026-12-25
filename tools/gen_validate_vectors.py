#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Writes the `validate` conformance vectors in spec/vectors/validate/.

The expected outputs are computed here from spec/request.md's rules and the catalog, so the
first vectors don't depend on hand-typed normalized forms. This script is a Phase 0 aid, not an
implementation: from Phase 1 the Rust core must reproduce these files byte for byte, and any
disagreement is settled against the spec text, not this script.

Usage: python3 -I tools/gen_validate_vectors.py
"""
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "spec/vectors/validate"
CATALOG = {f["id"]: f for f in json.loads((ROOT / "spec/catalog/fields.json").read_text())["fields"]}
CATALOG_VERSION = json.loads((ROOT / "spec/catalog/fields.json").read_text())["version"]


def normalize(req):
    """spec/request.md#normalized-form, for a request already known to be valid."""
    custom = {c["id"]: c for c in req.get("custom_fields", [])}
    fields = []
    for fr in req["fields"]:
        out = {"id": fr["id"]}
        if "purpose" in fr:
            out["purpose"] = fr["purpose"]
        params = dict(fr.get("params", {}))
        if fr["id"] in custom:
            c = custom[fr["id"]]
            params.setdefault("max_bytes", c.get("max_bytes", 262144 if c["type"] == "binary" else 4096))
        else:
            e = CATALOG[fr["id"]]
            if "granularity" in e:
                params.setdefault("granularity", e["granularity"]["default"])
            if "lines" in e.get("defaults", {}):
                params.setdefault("lines", e["defaults"]["lines"])
            params.setdefault("max_bytes", e["max_bytes"])
        out["params"] = params
        fields.append(out)
    return {
        "schema": req["schema"],
        "category": req["category"],
        "fields": fields,
        "custom_fields": req.get("custom_fields", []),
        "budget": {"max_bytes": req.get("budget", {}).get("max_bytes", 32768)},
        "policy": req.get("policy", "warn"),
    }


def vec(id, description, spec, input, expect, canaries=None, tags=None):
    v = {"schema": "icereport.vector/1", "id": id, "kind": "validate", "description": description,
         "spec": spec, "requires": {"catalog": CATALOG_VERSION}, "input": input, "expect": expect}
    if canaries:
        v["canaries"] = canaries
    if tags:
        v["tags"] = tags
    return v


def ok(id, description, req, spec=None, **kw):
    return vec(id, description, spec or ["request.md#normalized-form"], {"request": req},
               {"outcome": "ok", "output": {"request": normalize(req)}}, **kw)


def err(id, description, input, errors, spec=None, **kw):
    errors = sorted(errors, key=lambda e: (e["path"].encode(), e["code"]))
    return vec(id, description, spec or ["request.md#validation"], input,
               {"outcome": "error", "errors": errors}, **kw)


def e(code, path=""):
    return {"code": code, "path": path}


def R(category, fields, **extra):
    r = {"schema": "icereport.request/1", "category": category, "fields": fields}
    r.update(extra)
    return r


F = lambda id, purpose=None, **params: dict({"id": id}, **({"purpose": purpose} if purpose else {}), **({"params": params} if params else {}))

CANARY = "canary.user.7f3a@example.invalid"

VECTORS = [
    ok("ok-crash-minimal", "The development plan's crash example normalizes with every default made explicit.",
       json.loads((ROOT / "spec/examples/requests/crash-minimal.json").read_text())),
    ok("ok-defaults-only", "A request with no budget, policy or params gets the defaults: 32768 bytes, warn, each field's default level, lines and cap.",
       R("performance", [F("os.version"), F("hw.ram"), F("log.excerpt"), F("user.description")])),
    ok("ok-custom-fields", "Custom fields keep their definitions; their only param is max_bytes, from the definition or 4096.",
       json.loads((ROOT / "spec/examples/requests/custom-field-strict.json").read_text())),
    ok("ok-extensions-dropped", "extensions members are ignored and dropped from the normalized form; an unused custom definition is allowed.",
       R("custom", [F("app.version", "match the build")], extensions={"x_trace_id": "build-42"},
         custom_fields=[{"id": "x.demo.unused", "class": "S0", "type": "boolean", "description": "Defined but not requested"}])),
    ok("ok-attachment-inputcaps", "An InputCaps attachment with its own cap, as IceBreaker would ask for it.",
       json.loads((ROOT / "spec/examples/requests/icebreaker-controller-ui.json").read_text())),
    err("err-duplicate-field", "The same field requested twice: the later one is the error.",
        {"request": R("crash", [F("app.version"), F("os.family"), F("app.version")])},
        [e("REQ_DUPLICATE_FIELD", "/fields/2/id")]),
    err("err-unknown-field", "A standard-namespace id the catalog doesn't have is refused, not ignored; the error carries no raw text from the request.",
        {"request": R("crash", [F("app.version"), F("os.hostname", f"reach {CANARY}")])},
        [e("REQ_UNKNOWN_FIELD", "/fields/1/id")], canaries=[CANARY], tags=["canary"]),
    err("err-custom-undeclared", "A custom id with no definition in custom_fields.",
        {"request": R("custom", [F("x.demo.thing")])},
        [e("REQ_CUSTOM_UNDECLARED", "/fields/0/id")]),
    err("err-custom-duplicate", "Two definitions with the same id.",
        {"request": R("custom", [F("x.demo.flag")], custom_fields=[
            {"id": "x.demo.flag", "class": "S0", "type": "boolean", "description": "A flag"},
            {"id": "x.demo.flag", "class": "S0", "type": "boolean", "description": "The same flag"}])},
        [e("REQ_CUSTOM_DUPLICATE", "/custom_fields/1/id")]),
    err("err-custom-class-text", "Free text declared S1 is refused: text needs at least S2.",
        {"request": R("custom", [F("x.demo.note")], custom_fields=[
            {"id": "x.demo.note", "class": "S1", "type": "text", "description": "A note"}])},
        [e("REQ_CUSTOM_CLASS", "/custom_fields/0/class")]),
    err("err-custom-class-binary", "A binary declared S2 is refused: binaries need S3.",
        {"request": R("custom", [F("x.demo.photo")], custom_fields=[
            {"id": "x.demo.photo", "class": "S2", "type": "binary", "media_types": ["image/png"], "description": "A photo"}])},
        [e("REQ_CUSTOM_CLASS", "/custom_fields/0/class")]),
    err("err-param-unsupported", "lines on a field that has no lines param.",
        {"request": R("crash", [F("app.version", lines=10)])},
        [e("REQ_PARAM_UNSUPPORTED", "/fields/0/params/lines")]),
    err("err-param-custom-granularity", "Custom fields accept only max_bytes.",
        {"request": R("custom", [F("x.demo.level", granularity="exact")], custom_fields=[
            {"id": "x.demo.level", "class": "S0", "type": "integer", "description": "A level"}])},
        [e("REQ_PARAM_UNSUPPORTED", "/fields/0/params/granularity")]),
    err("err-param-granularity", "A granularity that isn't on the field's ladder.",
        {"request": R("crash", [F("os.version", granularity="exact")])},
        [e("REQ_PARAM_VALUE", "/fields/0/params/granularity")]),
    err("err-param-lines-over-max", "More lines than the entry's max_lines (log.excerpt allows 2000).",
        {"request": R("crash", [F("log.excerpt", lines=3000)])},
        [e("REQ_PARAM_VALUE", "/fields/0/params/lines")]),
    err("err-param-max-bytes-over-entry", "A max_bytes above the entry's own cap (error.stacktrace: 32768).",
        {"request": R("crash", [F("error.stacktrace", max_bytes=40000)])},
        [e("REQ_PARAM_VALUE", "/fields/0/params/max_bytes")]),
    err("err-sorted-errors", "Several semantic errors are all reported, sorted by path then code.",
        {"request": R("crash", [F("os.mac_address"), F("app.version", lines=5), F("os.mac_address"), F("x.demo.missing")])},
        [e("REQ_UNKNOWN_FIELD", "/fields/0/id"), e("REQ_PARAM_UNSUPPORTED", "/fields/1/params/lines"),
         e("REQ_DUPLICATE_FIELD", "/fields/2/id"), e("REQ_UNKNOWN_FIELD", "/fields/2/id"),
         e("REQ_CUSTOM_UNDECLARED", "/fields/3/id")]),
    err("err-json-malformed", "Not well-formed JSON.",
        {"request_text": '{"schema": "icereport.request/1", "category": "crash", "fields": [ {"id": "app.version"} '},
        [e("REQ_JSON")]),
    err("err-json-duplicate-key", "A duplicate object key is refused, because parsers disagree on which one wins.",
        {"request_text": '{"schema":"icereport.request/1","category":"crash","category":"security","fields":[{"id":"app.version"}]}'},
        [e("REQ_JSON")]),
    err("err-too-large", "A document over 65,536 bytes is refused before parsing.",
        {"request_text": json.dumps(R("crash", [F("app.version", "x" * 280)]), separators=(",", ":")) + " " * 65536},
        [e("REQ_TOO_LARGE")]),
    err("err-schema-id-missing", "No schema member.",
        {"request": {"category": "crash", "fields": [{"id": "app.version"}]}},
        [e("REQ_SCHEMA_ID")]),
    err("err-schema-id-future", "A future major version is refused, not read as version 1.",
        {"request": {"schema": "icereport.request/2", "category": "crash", "fields": [{"id": "app.version"}]}},
        [e("REQ_SCHEMA_ID")]),
    err("err-shape-not-object", "A request that isn't an object.",
        {"request": ["icereport.request/1"]},
        [e("REQ_SCHEMA_ID")]),
    err("err-shape-unknown-member", "A misspelt member is refused (closed documents), so a typo can't widen collection.",
        {"request": R("crash", [F("app.version")], budget={"maxbytes": 4096})},
        [e("REQ_SHAPE")]),
    err("err-shape-category", "A category outside the list.",
        {"request": R("crash-report", [F("app.version")])},
        [e("REQ_SHAPE")]),
    err("err-shape-custom-id-short", "A custom id needs x.<app>.<name>: x.<name> is refused.",
        {"request": R("custom", [F("x.thing")], custom_fields=[{"id": "x.thing", "class": "S0", "type": "boolean", "description": "A thing"}])},
        [e("REQ_SHAPE")]),
    err("err-shape-custom-attachment", "Custom fields can't use the attachment type.",
        {"request": R("custom", [F("x.demo.report")], custom_fields=[{"id": "x.demo.report", "class": "S2", "type": "attachment", "description": "A report"}])},
        [e("REQ_SHAPE")]),
    err("err-shape-no-fields", "At least one field.",
        {"request": R("crash", [])},
        [e("REQ_SHAPE")]),
]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.json"):
        old.unlink()
    for v in VECTORS:
        (OUT / f"{v['id']}.json").write_text(json.dumps(v, indent=2, ensure_ascii=False) + "\n")
    print(f"validate vectors: {len(VECTORS)}")


if __name__ == "__main__":
    main()
