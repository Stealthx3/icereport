#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Writes spec/caps/<format>.json, the Caps intake allowlists, from the Caps libraries' own
snapshot schemas plus the override table below.

Every object member the schema names becomes an explicit rule; nothing is kept by default.
Strings become `label`, closed string sets become `enum`, numbers and booleans `scalar`; a
member a later schema adds isn't listed until this is run again and reviewed.
The override table is the reviewed part: it re-keys identifiers, drops paths, free text,
timestamps and provenance, and fixes the rules for names and CEC addresses.

The schemas live in the libraries' repositories (LGPL), so they are read, never copied here:

  python3 tools/gen_caps_allowlists.py <inputcaps schema file> <displaycaps schema file>

Take them from each library's main branch (`git show main:schema/<library>-snapshot-v1.schema.json`).

The output is committed; `tools/check_spec.py` checks every catalog attachment format has one.
"""

import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DROP = "drop"
ID = {"id": "ID"}

# Finding codes from the libraries' core rule packs (rules-core.json); a code outside the list
# is dropped (and counted), never passed.
INPUTCAPS_CODES = ["CEC_KEYS_NOT_FORWARDED", "DUPLICATE_INPUT", "FALLBACK_DRIVER", "GRABBED_DEVICE",
                   "HIDDEN_BY_REMAPPER", "IR_PROTOCOL_OFF", "LOW_BATTERY", "NODE_NO_ACCESS",
                   "SANDBOX_PERMISSION_MISSING", "SLOW_LINK", "STICK_DRIFT", "UNMAPPED_CONTROLLER"]
DISPLAYCAPS_CODES = ["ADAPTER_IN_PATH", "ALLM_AVAILABLE", "APP_FORMAT_BELOW_PATH", "BIT_DEPTH_REDUCED",
                     "CHROMA_SUBSAMPLED", "CLIENT_PROTOCOL_SKEW", "CONTENT_EXCEEDS_PATH",
                     "DECODE_DRIVER_MISSING_IN_SANDBOX", "DECODE_SOFTWARE_ONLY", "DEVICE_PERMISSION_DENIED",
                     "DYNAMIC_HDR_NO_PATH", "FRL_DISABLED_BY_DRIVER", "HDR_AVAILABLE_NOT_ENABLED",
                     "HDR_LUMINANCE_UNKNOWN", "HDR_WITHOUT_WIDE_COLOR", "LINK_TMDS_CAPPED", "NO_COLOR_MANAGEMENT",
                     "RANGE_MISMATCH", "RANGE_SETTING_INEFFECTIVE", "REFRESH_MISMATCH", "SANDBOX_PERMISSION_MISSING",
                     "SINK_CHAIN_NARROWS", "SINK_CHANGED", "SINK_DATA_SUSPECT", "SINK_EDID_FIXED", "SINK_NOT_PRESENT",
                     "VRR_CAPABLE_NOT_ENABLED", "VRR_RANGE_NARROW", "X11_NO_HDR"]

EVIDENCE = {"object": {"label": "token", "value": "scalar", "provenance": DROP}, "required": ["label"]}

# The sentences DisplayCaps' link maths produce (displaycaps-link choose.rs, drm/link.rs). `{}` takes
# numbers, units and format names only.
LINK_PHRASES = [
    "DP-to-HDMI adapter (its TMDS limit is not known)",
    "MST hub or dock (bandwidth shared with other streams)",
    "the GPU's TMDS limit is not known: the sink's is used",
    "the mode has no timing (pixel clock unknown)",
    "the sink doesn't take {} for this mode",
    "the sink takes {} at {} bits at most",
    "DSC needs both ends: source {}, sink {}",
    "the DisplayPort link rate is unknown",
    "{} too slow even with DSC at 8 bpp",
    "DisplayPort {}×{} carries {}, needs {}",
    "TMDS needs {} (limit {})",
    "TMDS can't carry {} at {} bits",
    "the TMDS limit is unknown",
    "the sink has no FRL",
    "the driver has no FRL support",
    "whether the driver has FRL on is unknown",
    "the GPU's highest FRL rate is unknown",
    "no FRL rate common to both ends",
    "{} carries {}, needs {}",
]

# Whole definitions replaced.
COMMON_DEFS = {
    "Sensitive": ID,
    "Provenance": DROP,
    "Source": DROP,
    "Hint": DROP,
    "ProbeScope": DROP,
    "Evidence": EVIDENCE,
}
INPUTCAPS_DEFS = {**COMMON_DEFS, "DeviceId": ID, "DeviceName": "name",
                  "FindingCode": {"enum": INPUTCAPS_CODES}}
DISPLAYCAPS_DEFS = {**COMMON_DEFS, "EndpointId": ID, "FindingCode": {"enum": DISPLAYCAPS_CODES}}

# Members replaced, by (definition, member); "#" is the snapshot root. A dotted member reaches
# into an inline object; "variant:<name>" removes a tagged variant.
COMMON_MEMBERS = {
    ("#", "taken_at_ms"): DROP,
    ("#", "scope"): DROP,
    ("SnapshotSource", "name"): DROP,
    ("Availability", "detail"): DROP,
    ("PermissionGap", "fix"): DROP,
    ("AppliedQuirk", "description"): DROP,
    ("AppliedQuirk", "origin"): DROP,
    ("AppliedQuirk", "reference"): DROP,
    ("QuirkEffect", "text"): DROP,
    ("Hop", "label"): DROP,
    ("Loss", "detail"): DROP,
    ("Finding", "hint"): DROP,
    ("CecDevice", "osd_name"): "text",
    ("CecDevice", "physical_address"): "cec_address",
}
INPUTCAPS_MEMBERS = {
    **COMMON_MEMBERS,
    ("SessionInfo", "seat"): DROP,
    ("LircInfo", "socket"): DROP,
    ("LircInfo", "device"): DROP,
    ("LircRemote", "name"): DROP,
    ("LircRemote", "file"): DROP,
    ("CecAdapter", "skipped"): DROP,
    ("CecAdapter", "physical_address"): "cec_address",
    ("DeviceIdentity", "sdl_guid"): DROP,
    ("Node", "path"): DROP,
    ("IrReceiver", "lirc_node"): DROP,
    ("QuirkEffect", "device"): DROP,
    ("ShadowLink", "evidence"): DROP,
    ("Origin", "virtual.creator"): DROP,
    ("ControllerMapping", "name"): DROP,  # the user's own mapping database can name it
    ("ControllerMapping", "mapping"): DROP,  # starts with the SDL GUID
    ("CorrelationId", "cec.physical_address"): "cec_address",
    ("CorrelationId", "variant:sysfs"): DROP,
}
DISPLAYCAPS_MEMBERS = {
    **COMMON_MEMBERS,
    ("Endpoint", "name"): DROP,
    ("SinkIdentity", "sink_key"): {"value": ID},
    ("ChainDevice", "evidence"): DROP,
    ("DdcCapabilities", "raw"): DROP,
    ("CecBus", "physical_address"): "cec_address",
    ("DecodeDevice", "render_node"): DROP,
    ("DecodeDevice", "name"): DROP,
    ("DriverGap", "detail"): DROP,
    ("GraphicsDriverSource", "detail"): DROP,
    ("Recommendation", "unverified"): DROP,
    ("RejectedFormat", "reason"): {"phrases": LINK_PHRASES},
    ("LinkState", "limited_by"): {"array": {"phrases": LINK_PHRASES}},
    ("ModuleParameter", "value"): "param",
    ("CorrelationId", "mutter_monitor.connector"): "connector_name",
    ("VcpResult", "detail"): DROP,
    ("CorrelationId", "drm_connector.name"): "connector_name",
    ("CorrelationId", "wl_output.name"): "connector_name",
    ("CorrelationId", "randr_output.name"): "connector_name",
    ("CorrelationId", "sink_key.key"): ID,
    ("CompositorOutput", "output_name"): {"value": "connector_name"},
}
DEVICE_DEFS = {"Device"}


class Gen:
    def __init__(self, schema, def_overrides, member_overrides):
        self.schema = schema
        self.defs = schema["$defs"]
        self.def_overrides = def_overrides
        self.members = member_overrides
        self.out = {}
        self.used_members = set()

    def ref_name(self, node):
        return node["$ref"].split("/")[-1]

    def is_value_wrapper(self, name):
        d = self.defs[name]
        alts = d.get("oneOf", [])
        return name.startswith("Value") and alts and "value" in alts[0].get("properties", {})

    def rule(self, node, owner, path=""):
        if "$ref" in node and "properties" not in node:
            name = self.ref_name(node)
            if name in self.def_overrides:
                return self.def_overrides[name]
            if self.is_value_wrapper(name):
                return {"value": self.rule(self.defs[name]["oneOf"][0]["properties"]["value"], owner, path)}
            self.define(name)
            return {"ref": name}
        for key in ("anyOf", "oneOf"):
            if key in node and "properties" not in node:
                alts = [a for a in node[key] if a.get("type") != "null"]
                if len(alts) == 1:
                    return self.rule(alts[0], owner, path)
                return self.union(alts, owner, path)
        if "enum" in node:
            return {"enum": [v for v in node["enum"] if v is not None]}
        if "const" in node:
            return {"enum": [node["const"]]}
        t = node.get("type")
        if isinstance(t, list):
            t = next((x for x in t if x != "null"), None)
        if t == "string":
            return "label"
        if t in ("integer", "number", "boolean"):
            return "scalar"
        if t == "array":
            return {"array": self.rule(node.get("items", {}), owner, path)}
        if t == "object" and "properties" in node:
            return {"object": self.members_of(node, owner, path)}
        if t == "object":
            return DROP  # a free-form map: nothing to allowlist
        raise SystemExit(f"{owner}{path}: unhandled schema node {json.dumps(node)[:200]}")

    def members_of(self, node, owner, path, skip=()):
        props = [(k, v, owner, path) for k, v in node.get("properties", {}).items()]
        if "$ref" in node:  # flattened: the referenced definition's members join in, as its own
            ref = self.ref_name(node)
            props += [(k, v, ref, "") for k, v in self.defs[ref].get("properties", {}).items()]
        out = {}
        for k, v, owner, path in props:
            if k in skip:
                continue
            key = next((x for x in ((owner, f"{path}{k}"), (owner, k)) if x in self.members), None)
            if key:
                self.used_members.add(key)
                out[k] = self.members[key]
            else:
                out[k] = self.rule(v, owner, f"{path}{k}.")
        return out

    def union(self, alts, owner, path):
        consts = [a["const"] for a in alts if "const" in a]
        objs = [a for a in alts if "const" not in a]
        parts = []
        if consts:
            parts.append({"enum": consts})
        if objs:
            tag = self.discriminator(objs)
            if tag:
                variants = {}
                for a in objs:
                    name = a["properties"][tag]["const"]
                    vkey = (owner, f"variant:{name}")
                    if vkey in self.members:
                        self.used_members.add(vkey)
                        variants[name] = DROP
                        continue
                    variants[name] = self.members_of(a, owner, f"{path}{name}.", skip=(tag,))
                parts.append({"tagged": {"tag": tag, "variants": variants}})
            elif len(objs) == 1:
                parts.append({"object": self.members_of(objs[0], owner, path)})
            else:
                raise SystemExit(f"{owner}{path}: objects without a discriminator")
        return parts[0] if len(parts) == 1 else {"either": parts}

    def discriminator(self, objs):
        keys = None
        for a in objs:
            ks = {k for k, v in a.get("properties", {}).items() if "const" in v}
            keys = ks if keys is None else keys & ks
        return sorted(keys)[0] if keys else None

    def define(self, name):
        if name in self.out:
            return
        self.out[name] = None  # mark, for recursion
        node = self.defs[name]
        r = self.rule(node, name)
        if name in DEVICE_DEFS and isinstance(r, dict) and "object" in r:
            r = {"device": r["object"]}
        if name == "CorrelationKey":  # nothing left without its id
            r = {**r, "required": ["id"]}
        self.out[name] = r

    def snapshot(self):
        root = {"type": "object", "properties": self.schema["properties"]}
        return {"object": self.members_of(root, "#", "")}

    def check_overrides(self):
        unused = set(self.members) - self.used_members
        if unused:
            raise SystemExit(f"overrides that match nothing in the schema: {sorted(unused)}")


def envelope(fmt, summary_items_key, policies):
    return {"object": {
        "format": {"enum": [fmt]}, "library_version": "token", "schema_version": "token",
        "generation": "scalar",
        "redaction": {"object": {p: {"enum": ["keep", "hash", "mask"]} for p in policies}},
        "summary": {"object": {summary_items_key: DROP,  # filled in by main()
                               "findings": {"array": {"ref": "Finding"}}}},
        "snapshot": {"ref": "#"},
        "truncated": "scalar",
    }}


def build(schema_path, fmt, producer, def_overrides, member_overrides, summary_key, policies, extra):
    schema = json.loads(pathlib.Path(schema_path).read_text())
    g = Gen(schema, def_overrides, member_overrides)
    snap = g.snapshot()
    g.define("Finding")
    g.check_overrides()
    version = next(v for k, v in schema.items() if k.startswith("x-") and k.endswith("schema-version"))
    defs = {"#": snap, **{k: v for k, v in sorted(g.out.items())}}
    return {
        "schema": "icereport.caps-allowlist/1",
        "format": fmt,
        "producer": producer,
        "generated_from": f"{schema['$id']} {version}",
        "schema_major": int(version.split(".")[0]),
        **extra,
        "wrapper": {
            "confidence": [a["const"] for a in schema["$defs"]["Confidence"]["oneOf"]],
            "reason": [a["const"] for a in schema["$defs"]["UnknownReason"]["oneOf"]],
        },
        "defs": defs,
        "root": envelope(fmt, summary_key, policies),
    }


def main():
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    inputcaps, displaycaps = map(pathlib.Path, sys.argv[1:])
    ic = build(inputcaps, "inputcaps-report-v1",
               "InputCaps inc_snapshot_report_json, report format v1",
               INPUTCAPS_DEFS, INPUTCAPS_MEMBERS, "devices",
               ["serials", "bluetooth_addresses", "device_names"], {"device_index": ["snapshot", "devices"]})
    # Summary entries: the members InputCaps' and DisplayCaps' report builders copy from the
    # snapshot, under the same rules.
    dev = ic["defs"]["Device"]["device"]
    ic["root"]["object"]["summary"]["object"]["devices"] = {"array": {"device": {
        k: dev[k] for k in ("id", "class", "transport", "origin")} | {"name": ic["defs"]["DeviceIdentity"]["object"]["name"]}}}
    dc = build(displaycaps, "displaycaps-report-v1",
               "DisplayCaps dc_snapshot_report_json, report format v1",
               DISPLAYCAPS_DEFS, DISPLAYCAPS_MEMBERS, "endpoints", ["serials", "device_names"], {})
    ep = dc["defs"]["Endpoint"]["object"]
    dc["root"]["object"]["summary"]["object"]["endpoints"] = {"array": {"object": {
        k: ep[k] for k in ("id", "class", "connector", "status")} | {"model": {"value": "label"}}}}
    for doc in (ic, dc):
        path = ROOT / "spec/caps" / f"{doc['format']}.json"
        path.write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n")
        print(f"{path.relative_to(ROOT)}: {len(doc['defs'])} definitions")


if __name__ == "__main__":
    main()
