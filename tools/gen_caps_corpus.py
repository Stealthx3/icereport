#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Writes the synthetic Caps intake corpus (crates/icereport-core/tests/caps/*.json).

Each case is a report in the shape InputCaps or DisplayCaps 1.1 and 1.2 export
(`inc_snapshot_report_json`, `dc_snapshot_report_json`), built from their published
schemas, with a canary in every place an identifier, a name, a path or free text can
appear. Every value is synthetic; the shapes
follow the libraries' schemas and fixtures, which aren't copied here. `canaries` must not survive the intake; `survivors`
must (the technical facts a report exists for); `omitted`, where given, is the exact count the draft
must carry; `joins` lists pairs of paths that must
carry the same placeholder (one device seen twice in one report).

Run: python3 tools/gen_caps_corpus.py
"""

import json
import pathlib

OUT = pathlib.Path(__file__).resolve().parent.parent / "crates/icereport-core/tests/caps"
T = 1795262765032  # a read time: timestamps must not survive either


def prov(layer, source):
    return {"layer": layer, "source": source, "read_at_ms": T}


def known(value, layer="device", source=None, confidence="measured"):
    return {"state": "known", "value": value, "confidence": confidence,
            "provenance": prov(layer, source or {"kind": "file", "path": "/sys/class/canaryuser/x"})}


def unknown(reason, detail):
    return {"state": "unknown", "reason": reason, "detail": detail}


def avail(state="read"):
    return {"state": state}


# --- InputCaps ---------------------------------------------------------------------------

BT_CLEAR = "00:00:5E:00:53:2A"        # documentation range (RFC 7042)
BT_HASH = "sha256:c0ffee00c0ffee01"
BT_ID = "input:bluetooth-c0ffee00c0ffee01/054c:0ce6"
USB_ID = "input:usb-1-4/045e:0b12"
WIN_ID = "input:win-0badc0de0badc0de/045e:0b13"
WIN_BT_ID = "input:win-0badc0de0badc0df/054c:0ce6"
CONTAINER = "0badc0de-1b4d-4c8e-9a7f-2d3e4f5a6b7c"
WIN_SERIAL_HASH = "sha256:5e7a10000badc0de"
BT_NAME = "Canary Controller of Zephyrine"
# SDL's GUID holds a checksum of the name (bytes 2 and 3), or the name's first 11 bytes when the
# vendor or product is 0.
SDL_GUID = "0500a1b24c050000e60c000000810000"
SDL_GUID_NAMED = "050000005a657068797227732050616400"
APP_ID = "org.example.CanaryApp"


SCOPE = {"device_classes": {"select": "all"}, "devices": {"select": "only", "items": [BT_ID, USB_ID]},
         "layers": {"select": "all"}, "fields": {"select": "all"}, "app_apis": {"select": "all"}}


def evdev(path):
    return {"kind": "evdev", "path": path, "role": "primary", "access": avail(),
            "capabilities": known({"event_types": ["key", "abs"], "keys": 17,
                                   "abs_axes": ["x", "y", "rx", "ry"], "rel_axes": [], "ff_effects": ["rumble"],
                                   "properties": [], "abs_info": [{"axis": "x", "min": -32768, "max": 32767,
                                                                   "fuzz": 16, "flat": 128, "resolution": 0}],
                                   "repeat": None})}


def finding(code, device, evidence_value, related=()):
    return {"code": code, "severity": "warning", "device": device, "related": list(related),
            "app_api": "sdl", "layer": "mapping", "confidence": "inferred",
            "evidence": [{"label": "d.mapping.state", "value": "unmapped",
                          "provenance": prov("mapping", {"kind": "derived", "from": "the SDL database"})},
                         {"label": "d.identity.name", "value": evidence_value,
                          "provenance": prov("device", {"kind": "file", "path": "/sys/devices/canaryuser"})}],
            "hint": {"text": f"run as canaryuser: flatpak override --device=all {APP_ID}", "distro_family": "debian"}}


def input_device(id, transport, bustype, name, uniq, correlation, nodes, origin="physical"):
    return {
        "id": id, "class": known("gamepad"), "other_classes": [], "origin": origin,
        "identity": {"bustype": known(bustype), "vendor": known(0x054C if "054c" in id else 0x045E),
                     "product": known(0x0CE6), "version": known(0x8111), "name": known({"plain": name}),
                     "uniq": uniq, "sdl_guid": SDL_GUID},
        "transport": known(transport),
        "nodes": nodes,
        "driver": known({"name": "playstation", "module": "hid_playstation", "fallback": False}),
        "hid": known({"applications": ["gamepad"], "reports": [{"kind": "input", "id": 1, "bytes": 64}],
                      "vendor_defined": False}),
        "mapping": known({"state": "mapped", "source": "bundled", "matched": "exact",
                          "name": "PS5 Controller", "mapping": f"{SDL_GUID},PS5 Controller,a:b0"}),
        "leds": known([{"name": "input17:rgb:indicator", "color": "rgb", "function": "indicator", "max_brightness": 255}]),
        "battery": known({"capacity_percent": 80, "capacity_level": None, "status": "discharging", "present": True},
                         source={"kind": "file", "path": f"/sys/class/power_supply/ps-controller-battery-{BT_CLEAR.lower()}"}),
        "link": known({"usb_speed_mbps": None, "polling_interval_us": 1000, "max_report_rate_hz": 1000}),
        "keyboard": None,
        "ir": None,
        "drift": known([{"axis": "x", "center": 0, "rest": 210, "flat": 128, "fuzz": 16,
                         "offset_percent": 1, "sampled": True, "drifting": False}]),
        "quirks": [{"id": "ds5-bt-rumble", "description": "rumble off over Bluetooth, set by canaryuser",
                    "origin": "/opt/canarytree/quirks", "reference": "https://example.com/canary-issue",
                    "effects": [{"effect": "specific_driver", "driver": "playstation", "module": "hid_playstation"},
                                {"effect": "note", "text": "canaryuser wrote this"}]}],
        "shadow_of": None,
        "correlation": correlation,
        "layers": [{"layer": "device", "availability": avail()},
                   {"layer": "kernel_driver", "availability": {"state": "unknown", "reason": "permission_denied",
                                                               "detail": "/dev/input/event17 is root-only for canaryuser"}}],
        "paths": [{"app_api": "sdl", "hops": [{"layer": "nodes", "label": "/dev/input/event17", "availability": avail(),
                                               "losses": [{"kind": "blocked", "detail": "canaryuser lacks access",
                                                           "finding": "NODE_NO_ACCESS"}]}],
                   "reaches_app": avail(), "duplicates": [USB_ID]}],
    }


def inputcaps_linux():
    bt = input_device(
        BT_ID, "bluetooth", 5, BT_NAME, {"kind": "bluetooth_address", "clear": BT_CLEAR},
        [{"id": {"kind": "sysfs", "path": "/sys/devices/virtual/misc/uhid/canarynode"}, "confidence": "measured"},
         {"id": {"kind": "hid", "name": "hidraw-dualsense"}, "confidence": "measured"},
         {"id": {"kind": "bluetooth", "address": {"kind": "bluetooth_address", "clear": BT_CLEAR.lower()}},
          "confidence": "measured"}],
        [evdev("/dev/input/event17")])
    usb = input_device(
        USB_ID, "usb", 3, "ExampleCo Pad Pro", {"kind": "serial", "clear": "CNRYUSB55501"},
        [{"id": {"kind": "usb", "port": "1-4"}, "confidence": "measured"},
         {"id": {"kind": "cec", "physical_address": "1.0.0.0"}, "confidence": "measured"}],
        [evdev("/dev/input/event9")])
    virtual = input_device(
        "input:virtual-input31/28de:11ff", "virtual", 3, "Canary Virtual Pad", None, [], [evdev("/dev/input/event31")],
        origin={"virtual": {"via": "uinput", "creator": known(
            "steam_input", "remapper", {"kind": "derived", "from": "canary-remapper-proc"}, "inferred")}})
    usb["keyboard"] = {"layout": known("us,de"), "analogue_switches": known(False)}
    usb["shadow_of"] = {"device": BT_ID, "confidence": "inferred", "evidence": "same name as Canary Controller of Zephyrine"}
    snapshot = {
        "schema_version": "1.1.0", "library_version": "1.1.0", "generation": 3, "taken_at_ms": T,
        "source": {"kind": "live", "name": "canaryuser-desktop"},
        "scope": SCOPE,
        "redaction": {"serials": "keep", "bluetooth_addresses": "keep", "device_names": "keep"},
        "layers": [{"layer": "environment", "availability": avail()}],
        "environment": {
            "os": known({"id": "debian", "version_id": "13", "family": "debian"}, "environment"),
            "kernel": known("6.12.48+deb13-amd64", "environment"),
            "sandbox": known({"kind": "flatpak", "granted": ["--device=input", "system-talk-name=org.example.Remapper"],
                              "missing": [{"permission": "--device=all", "layers": ["nodes"], "required": True,
                                           "fix": f"flatpak override --user --device=input {APP_ID}",
                                           "hides": [USB_ID]}]}, "environment"),
            "session": known({"seat": "seat-canary", "session_type": "wayland", "active": True, "gamescope": False},
                             "seat", {"kind": "dbus_property", "service": "org.freedesktop.login1",
                                      "path": "/org/freedesktop/login1/session/canaryuser",
                                      "interface": "org.freedesktop.login1.Session", "property": "Type"}),
        },
        "remappers": [{"remapper": "steam_input", "info": known({"running": True, "version": "1.0"}, "remapper")}],
        "remotes": {
            "lirc": known({"running": True, "socket": "/run/canarytree/lircd", "driver": "default",
                           "device": "/dev/lirc0",
                           "remotes": [{"name": "Canary Living Room", "codes": 44,
                                        "file": "/opt/canarytree/lircd.conf.d/canary.conf"}]}, "remapper"),
            "cec": known([{"node": "cec0", "driver": "cec-gpio", "physical_address": 4096,
                           "logical_addresses": [{"address": 4, "device_type": "playback"}],
                           "rc_capable": True, "rc_passthrough": True, "rc_device": "rc1",
                           "devices": [{"logical": {"address": 0, "device_type": "tv"}, "physical_address": 0,
                                        "osd_name": "Living Room TV", "vendor_id": "0x0000f0", "vendor": "ExampleCo"}],
                           "skipped": "canaryuser's adapter is busy"}], "remapper"),
        },
        "devices": [bt, usb, virtual],
        "findings": [finding("UNMAPPED_CONTROLLER", BT_ID, BT_NAME, related=[USB_ID])],
    }
    summary = [{"id": d["id"], "class": d["class"], "name": d["identity"]["name"], "transport": d["transport"],
                "origin": d["origin"]} for d in snapshot["devices"]]
    report = {"format": "inputcaps-report-v1", "library_version": "1.1.0", "schema_version": "1.1.0",
              "generation": 3, "redaction": {"serials": "hash", "bluetooth_addresses": "hash", "device_names": "mask"},
              "summary": {"devices": summary, "findings": snapshot["findings"]},
              "snapshot": snapshot, "truncated": False}
    return {
        "description": "InputCaps 1.1 on Linux: a Bluetooth pad left in the clear, a virtual USB pad, LIRC and CEC",
        "field": "attach.inputcaps",
        "canaries": [BT_CLEAR, BT_CLEAR.lower(), "c0ffee00c0ffee01", "CNRYUSB55501", BT_NAME, APP_ID, "canaryuser",
                     "event17", "event9", "Canary Living Room", "canary-remapper-proc", "Canary Virtual Pad", "event31", SDL_GUID, "PS5 Controller", "seat-canary", "canary-issue",
                     "canarynode", "canarytree", "1.0.0.0", str(T)],
        "survivors": ["gamepad", "hid_playstation", "Living Room TV", "ExampleCo Pad Pro", "6.12.48+deb13-amd64",
                      "UNMAPPED_CONTROLLER", "ds5-bt-rumble", "hidraw-dualsense", "steam_input",
                      '"creator":{"confidence":"inferred","state":"known","value":"steam_input"}', "--device=input", "--device=all", "us,de"],
        "joins": [["/snapshot/devices/0/identity/uniq", "/snapshot/devices/0/correlation/1/id/address"],
                  ["/summary/devices/0/id", "/snapshot/devices/0/id"],
                  ["/snapshot/devices/1/id", "/snapshot/devices/0/paths/0/duplicates/0"],
                  ["/snapshot/devices/0/id", "/snapshot/findings/0/device"]],
        "numbers": {"/snapshot/devices/1/correlation/1/id/physical_address": 4096,
                    "/snapshot/remotes/cec/value/0/physical_address": 4096,
                    "/snapshot/remotes/cec/value/0/devices/0/physical_address": 0},
        "report": report,
    }


def inputcaps_windows():
    pad = input_device(
        WIN_ID, "usb", 3, "ExampleCo Pad Pro", {"kind": "serial", "redacted": WIN_SERIAL_HASH},
        [{"id": {"kind": "pnp_container", "id": {"kind": "serial", "clear": CONTAINER}}, "confidence": "measured"},
         {"id": {"kind": "usb", "port": "Port_#0004.Hub_#0001"}, "confidence": "measured"}],
        [{"kind": "hidraw", "path": "\\\\?\\HID#VID_045E&PID_0B13#7&CNRYINST01&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}",
          "role": "primary", "access": avail(), "capabilities": None}])
    bt = input_device(
        WIN_BT_ID, "bluetooth", 5, BT_NAME, {"kind": "bluetooth_address", "redacted": BT_HASH},
        [{"id": {"kind": "pnp_container", "id": {"kind": "serial", "redacted": "sha256:0badc0de0badc0df"}},
          "confidence": "measured"},
         {"id": {"kind": "bluetooth", "address": {"kind": "bluetooth_address", "redacted": BT_HASH}},
          "confidence": "measured"}],
        [])
    snapshot = {
        "schema_version": "1.2.0", "library_version": "1.2.0", "generation": 1, "taken_at_ms": T,
        "source": {"kind": "live"}, "scope": SCOPE, "redaction": {"serials": "hash", "bluetooth_addresses": "hash", "device_names": "mask"},
        "layers": [], "environment": {"os": known({"id": "windows", "version_id": "10.0.26100", "family": "windows"}, "environment"),
                                      "kernel": known("10.0.26100", "environment"),
                                      "sandbox": known({"kind": "none"}, "environment"), "session": None},
        "remappers": [], "remotes": None, "devices": [pad, bt],
        "findings": [finding("DUPLICATE_INPUT", WIN_ID, "\\\\?\\HID#VID_045E&PID_0B13#7&CNRYINST01")],
    }
    summary = [{"id": d["id"], "class": d["class"], "name": d["identity"]["name"], "transport": d["transport"],
                "origin": d["origin"]} for d in snapshot["devices"]]
    return {
        "description": "InputCaps 1.2 on Windows: hashed serials and addresses, a pnp_container id in the clear",
        "field": "attach.inputcaps",
        "canaries": ["0badc0de", CONTAINER, "5e7a10000badc0de", "c0ffee00c0ffee01", "CNRYINST01", BT_NAME, "canaryuser"],
        "survivors": ["windows", "10.0.26100", "ExampleCo Pad Pro", "DUPLICATE_INPUT"],
        "joins": [["/snapshot/devices/1/identity/uniq", "/snapshot/devices/1/correlation/1/id/address"]],
        "numbers": {},
        "report": {"format": "inputcaps-report-v1", "library_version": "1.2.0", "schema_version": "1.2.0",
                   "generation": 1, "redaction": snapshot["redaction"],
                   "summary": {"devices": summary, "findings": snapshot["findings"]},
                   "snapshot": snapshot, "truncated": False},
    }


# --- DisplayCaps -------------------------------------------------------------------------

MON_SERIAL = "CNRY-MON-SN-88"
MON_HASH = "sha256:feedface00000001"
WIN_EP = "win:DISPLAY\\EXC1234\\5&1A2B3C4D&0&UID4352"


def identity(serial):
    return {"manufacturer_id": known("EXC", "sink_chain"), "manufacturer_name": unknown("not_exposed", "canaryuser"),
            "product_code": known(4660, "sink_chain"), "model_name": known("ExampleCo View 27", "sink_chain"),
            "serial": serial, "sink_key": known("EXC-1234-feedface00000001", "sink_chain")}


def displaycaps():
    linux = {
        "id": "card1-HDMI-A-1", "class": "external", "connector": known("hdmi", "host_hardware"),
        "status": known("connected", "kms"), "name": None,
        "correlation": [{"id": {"kind": "drm_connector", "name": "card1-HDMI-A-1"}, "confidence": "measured"},
                        {"id": {"kind": "kms_connector", "card": "card1", "id": 98}, "confidence": "measured"},
                        {"id": {"kind": "sink_key", "key": "EXC-1234-feedface00000001"}, "confidence": "measured"},
                        {"id": {"kind": "wl_output", "name": "Canary-Desk-Output"}, "confidence": "measured"},
                        {"id": {"kind": "mutter_monitor", "connector": "HDMI-1", "vendor": "EXC",
                                "product": "ExampleCo View 27", "serial": {"kind": "serial", "redacted": MON_HASH}},
                         "confidence": "measured"}],
        "sink": {"identity": identity({"kind": "serial", "clear": MON_SERIAL}),
                 "edid": known({"version": "1.4", "length": 256, "extensions": ["cta-861"], "checksums_valid": True,
                                "manufactured": "2024-w12", "interface": "hdmi_a", "range_limits": None,
                                }, "sink_chain"),
                 "video": {"modes": known([{"width": 3840, "height": 2160, "refresh_millihz": 60000, "interlaced": False,
                                            "timing": None, "vic": 97, "hdmi_vic": None, "preferred": True,
                                            "ycbcr420": "also", "sources": ["cta_vic"]}], "sink_chain"),
                           "vrr": None, "color_formats": None, "hdr": None, "colorimetry": None,
                           "quantization": None, "link": None, "decode": None},
                 "link": known({"max_tmds_character_rate_khz": 600000, "max_frl": None, "max_dp": None,
                                "dsc": None, "allm": True, "max_bpc": 12}, "sink_chain"),
                 "chain": known([{"kind": "receiver", "identity": identity({"kind": "serial", "clear": "CNRY-AVR-SN-21"}),
                                  "confidence": "inferred", "evidence": "canaryuser's receiver"}], "sink_chain"),
                 "quirks": [{"id": "exc-hdr-peak", "description": "set by canaryuser", "origin": "bundled",
                             "reference": None, "effects": [{"effect": "peak_luminance", "nits": 400},
                                                            {"effect": "note", "text": "canaryuser"}]}]},
        "layers": [
            {"layer": "host_hardware", "availability": avail(), "caps": {},
             "detail": {"layer": "host_hardware", "gpu": known({"card": "card1", "pci_vendor": 4098, "pci_device": 29695,
                                                                "pci_slot": "0000:03:00.0", "vendor_name": "ExampleCo Graphics",
                                                                "driver": "amdgpu"}, "host_hardware"),
                        "connector_index": 1}},
            {"layer": "kernel_driver", "availability": avail(), "caps": {},
             "detail": {"layer": "kernel_driver", "driver": known("amdgpu", "kernel_driver"),
                        "version": known("6.12.48", "kernel_driver"),
                        "parameters": known([{"name": "drm.edid_firmware", "value": "HDMI-A-1:edid/canary-desk.bin"},
                                             {"name": "amdgpu.dcfeaturemask", "value": "0x8"}], "kernel_driver"),
                        "features": []}},
            {"layer": "link", "availability": avail("partial"), "caps": {},
             "detail": {"layer": "link", "signal": known({"kind": "tmds", "character_rate_khz": 594000}, "link"),
                        "color_format": known("rgb", "link"), "bit_depth": known(8, "link"),
                        "required_kbps": known(14256000, "link"), "capacity_kbps": known(14400000, "link"),
                        "limited_by": ["the GPU's TMDS limit is not known: the sink's is used",
                                       "FRL is off in the driver (amdgpu on Linux 7.3 turns FRL on only with dcfeaturemask bit 0x400)"],
                        "rejected": [{"color_format": "rgb", "bit_depth": 10, "dsc": False,
                                      "reason": "TMDS needs 742.5 MHz (limit 600.0 MHz); the sink has no FRL"},
                                     {"color_format": "ycbcr444", "bit_depth": 10, "dsc": False,
                                      "reason": "TMDS needs 1188.0 MHz (limit 600.0 MHz); FRL is off in the driver (amdgpu on "
                                                "Linux 7.2 turns FRL on only with dcfeaturemask bit 0x400)"},
                                     {"color_format": "rgb", "bit_depth": 12, "dsc": False,
                                      "reason": "the sink has no FRL; canary-reason for canaryuser"}]}},
            {"layer": "compositor", "availability": avail(), "caps": {},
             "detail": {"layer": "compositor", "compositor": "kwin", "output_name": known("Canary-Desk-Output", "compositor"),
                        "enabled": known(True, "compositor"), "rgb_range": known("Limited 16:235", "compositor")}},
            {"layer": "decode", "availability": avail(), "caps": {},
             "detail": {"layer": "decode", "devices": [{"api": "va_api", "render_node": "/dev/dri/renderD128", "card": "card1",
                                                        "kernel_driver": "amdgpu", "name": "Canary GPU of canaryuser",
                                                        "driver": "radeonsi", "drives_endpoint": True,
                                                        "profiles": known([], "decode"), "driver_gap": None}]}},
            {"layer": "sink_chain", "availability": avail(), "caps": {},
             "detail": {"layer": "sink_chain",
                        "ddc": known({"bus": "i2c-5", "bus_matched_by_edid": True, "features": [],
                                      "capabilities": known({"raw": f"(prot(monitor)type(LCD)model(EXC27)serial({MON_SERIAL}))",
                                                             "model": "EXC27", "display_type": "LCD", "mccs_version": "2.2",
                                                             "commands": [1, 2], "features": []}, "sink_chain")}, "sink_chain"),
                        "cec": known({"adapter": "cec1", "physical_address": 4096, "own_logical_addresses": [4],
                                      "devices": [{"logical_address": 5, "device_type": "audio_system",
                                                   "physical_address": 0, "osd_name": "Den Receiver",
                                                   "vendor_id": "0x0000f0", "vendor": "ExampleCo",
                                                   "power_status": "on", "cec_version": "1.4"}]}, "sink_chain")}},
        ],
        "effective": [{"presentation_path": "direct_kms", "availability": avail(), "caps": {}, "limited_by": []}],
        "paths": [{"presentation_path": "direct_kms", "content": None, "bottleneck": 1,
                   "hops": [{"kind": "sink", "label": f"ExampleCo View 27 ({MON_SERIAL})",
                             "format": known({"width": 3840, "height": 2160, "rate_millihz": 60000, "color_format": "rgb",
                                              "bit_depth": 10, "hdr": None, "colorimetry": None, "range": None}, "link"),
                             "rate_kbps": None, "ceiling_kbps": None,
                             "losses": [{"kind": "bit_depth", "detail": f"{MON_SERIAL} caps 8 bpc", "finding": "BIT_DEPTH_REDUCED"}]}]}],
    }
    windows = {
        "id": WIN_EP, "class": "external", "connector": known({"other": "hdmi"}, "host_hardware"),
        "status": known("connected", "host_hardware"), "name": known("Canary Office Monitor", "host_hardware"),
        "correlation": [], "sink": None, "layers": [], "effective": [], "paths": [],
    }
    findings = [{"code": "BIT_DEPTH_REDUCED", "severity": "info", "endpoint": "card1-HDMI-A-1",
                 "presentation_path": "direct_kms", "hop": "sink", "confidence": "measured",
                 "evidence": [{"label": "e.sink.serial", "value": MON_SERIAL,
                               "provenance": prov("sink_chain", {"kind": "file", "path": "/sys/class/drm/card1-HDMI-A-1/edid"})},
                              {"label": "e.link.max_bpc", "value": 8,
                               "provenance": prov("kms", {"kind": "command", "name": "drm_info"})}],
                 "hint": {"text": "canaryuser should try another cable", "distro_family": "debian", "compositor": None}},
                {"code": "SINK_CHANGED", "severity": "info", "endpoint": WIN_EP, "presentation_path": None,
                 "hop": "sink", "confidence": "inferred", "evidence": [], "hint": None}]
    snapshot = {
        "schema_version": "1.2.0", "generation": 7, "taken_at_ms": T, "source": {"kind": "live", "name": "canaryuser"},
        "scope": {"endpoint_classes": {"select": "all"}, "endpoints": {"select": "only", "items": [WIN_EP]},
                  "layers": {"select": "all"}, "fields": {"select": "all"}, "presentation_paths": {"select": "all"}},
        "redaction": {"serials": "keep", "device_names": "keep"},
        "layers": [{"layer": "kms", "availability": avail()}],
        "environment": {"os": known({"id": "debian", "version_id": "13", "family": "debian"}, "environment"),
                        "kernel": known("6.12.48+deb13-amd64", "environment"),
                        "sandbox": known({"kind": "flatpak", "granted": ["--device=dri"], "missing": [
                            {"permission": "--device=all", "layers": ["kms"], "required": True,
                             "fix": f"flatpak override --device=dri {APP_ID}"}]}, "environment"),
                        "session": known({"kind": "wayland", "protocols": ["wp_color_manager_v1@1", "RANDR 1.6"],
                                          "compositor": {"kind": "kwin", "name": "kwin_wayland", "version": "6.4.1"}}, "environment"),
                        "graphics_driver": known({"origin": "host", "detail": "canaryuser's PPA"}, "environment")},
        "endpoints": [linux, windows],
        "content": None,
        "recommendations": [{"endpoint": "card1-HDMI-A-1", "presentation_path": "direct_kms",
                             "mode": {"width": 3840, "height": 2160, "refresh_millihz": 60000, "interlaced": False,
                                      "timing": None, "vic": 97, "hdmi_vic": None, "preferred": True,
                                      "ycbcr420": "also", "sources": ["cta_vic"]},
                             "color_format": "rgb", "bit_depth": 8, "hdr": None, "target_peak_nits": 400,
                             "compromises": [], "unverified": [f"canaryuser's {MON_SERIAL}"]}],
        "findings": findings,
    }
    summary = [{"id": e["id"], "class": e["class"], "connector": e["connector"], "status": e["status"],
                "model": e["sink"]["identity"]["model_name"] if e["sink"] else None} for e in snapshot["endpoints"]]
    return {
        "description": "DisplayCaps 1.2: a Linux HDMI sink with serials, sink keys, DDC and CEC, and a Windows endpoint",
        "field": "attach.displaycaps",
        "canaries": [MON_SERIAL, "feedface00000001", "CNRY-AVR-SN-21", "5&1A2B3C4D", "UID4352", "Canary Office Monitor",
                     "canaryuser", APP_ID, "renderD128",
                     "Canary GPU", "canary-desk", "canary-reason", str(T)],
        "survivors": ["ExampleCo View 27", "Den Receiver", "card1-HDMI-A-1", "amdgpu", "EXC27", "BIT_DEPTH_REDUCED", "kwin_wayland",
                      "wp_color_manager_v1@1", "RANDR 1.6", "Limited 16:235", "--device=dri", "exc-hdr-peak", "cta-861",
                      "the sink has no FRL", "FRL is off in the driver (amdgpu on Linux 7.2 turns", "FRL is off in the driver (amdgpu on Linux 7.3 turns", "the GPU's TMDS limit is not known", "0x8"],
        "joins": [["/summary/endpoints/1/id", "/snapshot/endpoints/1/id"],
                  ["/snapshot/endpoints/0/sink/identity/sink_key/value", "/snapshot/endpoints/0/correlation/2/id/key"]],
        "numbers": {"/snapshot/endpoints/0/layers/5/detail/cec/value/physical_address": 0x1000,
                    "/snapshot/endpoints/0/layers/5/detail/cec/value/devices/0/physical_address": 0},
        "report": {"format": "displaycaps-report-v1", "library_version": "1.2.0", "schema_version": "1.2.0",
                   "generation": 7, "redaction": {"serials": "hash", "device_names": "mask"},
                   "summary": {"endpoints": summary, "findings": findings},
                   "snapshot": snapshot, "truncated": False},
    }


def displaycaps_windows():
    """What DisplayCaps 1.2 reports on Windows (its windows/endpoints.rs): DWM, the DXGI and GDI
    presentation paths, the display driver hop and a Plug and Play container."""
    w = lambda v, layer="host_hardware", confidence="measured": known(v, layer, {"kind": "api", "api": "Win32", "call": "canaryuser"}, confidence)
    mode = {"width": 3840, "height": 2160, "refresh_millihz": 60000, "interlaced": False, "timing": None, "vic": None,
            "hdmi_vic": None, "preferred": False, "ycbcr420": "no", "sources": ["os"]}
    fmt = {"width": 3840, "height": 2160, "rate_millihz": 60000, "color_format": "rgb", "bit_depth": 10, "hdr": None,
           "colorimetry": None, "range": None}

    def path(name):
        return {"presentation_path": name, "content": None, "bottleneck": None,
                "hops": [{"kind": "display_driver", "label": "canaryuser's driver", "format": w(fmt, "kernel_driver"),
                          "rate_kbps": None, "ceiling_kbps": None, "losses": []}]}

    endpoint = {
        "id": WIN_EP, "class": "external", "connector": w("hdmi"), "status": w("connected"), "name": None,
        "correlation": [{"id": {"kind": "pnp_container", "id": {"kind": "serial", "clear": CONTAINER}}, "confidence": "measured"}],
        "sink": {"identity": identity({"kind": "serial", "redacted": MON_HASH}), "edid": unknown("not_exposed", "canaryuser"),
                 "video": {"modes": w([], "sink_chain"), "vrr": None, "color_formats": None, "hdr": None, "colorimetry": None,
                           "quantization": None, "link": None, "decode": None},
                 "link": unknown("not_exposed", "canaryuser"), "chain": w([], "sink_chain"), "quirks": []},
        "layers": [
            {"layer": "kernel_driver", "availability": avail(), "caps": {},
             "detail": {"layer": "kernel_driver", "driver": w("amdkmdag", "kernel_driver"),
                        "version": w("31.0.21921.1000", "kernel_driver"), "parameters": unknown("not_exposed", "canaryuser"),
                        "fallback": True, "features": []}},
            {"layer": "compositor", "availability": avail(), "caps": {},
             "detail": {"layer": "compositor", "compositor": "dwm", "output_name": w("\\\\.\\DISPLAY1", "compositor"),
                        "enabled": w(True, "compositor"), "mode": w(mode, "compositor"), "hdr_enabled": w(False, "compositor"),
                        "hdr_available": w(True, "compositor"), "composition_bit_depth": w(16, "compositor", "inferred")}},
            {"layer": "decode", "availability": avail(), "caps": {},
             "detail": {"layer": "decode", "devices": [{"api": "d3d11", "render_node": None, "card": None, "kernel_driver": None,
                                                        "name": "Canary GPU of canaryuser", "driver": None,
                                                        "drives_endpoint": True, "profiles": w([], "decode"), "driver_gap": None}]}},
        ],
        "effective": [{"presentation_path": "dxgi_exclusive_fullscreen", "availability": avail(), "caps": {}, "limited_by": []}],
        "paths": [path("dxgi_flip_hdr"), path("dxgi_flip"), path("gdi")],
    }
    findings = [{"code": "EDID_MISSING", "severity": "warning", "endpoint": WIN_EP, "presentation_path": "dxgi_flip_hdr",
                 "hop": "display_driver", "confidence": "measured",
                 # A list and a string are evidence icereport never keeps, not something it left out.
                 "evidence": [{"label": "e.sink.hdr.formats", "value": ["hdr10"], "provenance": prov("sink_chain", {"kind": "derived", "from": "the EDID of canaryuser"})},
                              {"label": "e.sink.model", "value": "ExampleCo View 27 of canaryuser",
                               "provenance": prov("sink_chain", {"kind": "derived", "from": "the EDID of canaryuser"})}],
                 "hint": None}]
    snapshot = {
        "schema_version": "1.2.0", "generation": 1, "taken_at_ms": T, "source": {"kind": "live"},
        "scope": {"endpoint_classes": {"select": "all"}, "endpoints": {"select": "only", "items": [WIN_EP]},
                  "layers": {"select": "all"}, "fields": {"select": "all"}, "presentation_paths": {"select": "all"}},
        "redaction": {"serials": "hash", "device_names": "mask"}, "layers": [],
        "environment": {"os": w({"id": "windows", "version_id": "10.0.26100", "family": "windows"}, "environment"),
                        "kernel": w("10.0.26100", "environment"), "sandbox": w({"kind": "none"}, "environment"),
                        "session": unknown("not_exposed", "canaryuser"), "graphics_driver": None},
        "endpoints": [endpoint], "content": None,
        "recommendations": [{"endpoint": WIN_EP, "presentation_path": "dxgi_flip", "mode": mode, "color_format": "rgb",
                             "bit_depth": 10, "hdr": None, "target_peak_nits": None, "compromises": [], "unverified": [],
                             "changes_desktop_mode": True}],
        "findings": findings,
    }
    summary = [{"id": WIN_EP, "class": "external", "connector": endpoint["connector"], "status": endpoint["status"],
                "model": endpoint["sink"]["identity"]["model_name"]}]
    return {
        "description": "DisplayCaps 1.2 on Windows: DWM, DXGI and GDI paths, the display driver hop, a container id in the clear",
        "field": "attach.displaycaps",
        "canaries": [CONTAINER, "0badc0de", "feedface00000001", "5&1A2B3C4D", "UID4352", "canaryuser", "Canary GPU", str(T)],
        "survivors": ["dxgi_flip_hdr", '"dxgi_flip"', "dxgi_exclusive_fullscreen", '"gdi"', '"dwm"', '"display_driver"',
                      '"d3d11"', '"fallback":true', '"changes_desktop_mode":true', "hdr_available", "composition_bit_depth",
                      "EDID_MISSING", "31.0.21921.1000", "10.0.26100", '"value":"DISPLAY1"', "e.sink.hdr.formats"],
        "joins": [["/summary/endpoints/0/id", "/snapshot/endpoints/0/id"],
                  ["/snapshot/endpoints/0/id", "/snapshot/findings/0/endpoint"]],
        "numbers": {}, "omitted": 0,
        "report": {"format": "displaycaps-report-v1", "library_version": "1.2.0", "schema_version": "1.2.0", "generation": 1,
                   "redaction": snapshot["redaction"], "summary": {"endpoints": summary, "findings": findings},
                   "snapshot": snapshot, "truncated": False},
    }


# --- Review cases ------------------------------------------------------------------------

def report_of(snapshot, version, truncated=False):
    summary = [{"id": d["id"], "class": d["class"], "name": d["identity"]["name"], "transport": d["transport"],
                "origin": d["origin"]} for d in snapshot["devices"]]
    return {"format": "inputcaps-report-v1", "library_version": version, "schema_version": version, "generation": 1,
            "redaction": {"serials": "hash", "bluetooth_addresses": "hash", "device_names": "mask"},
            "summary": {"devices": summary, "findings": snapshot["findings"]},
            "snapshot": None if truncated else snapshot, "truncated": truncated}


def inputcaps_uhid(truncated=False):
    """Bluetooth LE devices as InputCaps reports them: BlueZ makes them through uhid, so their sysfs
    path is under /sys/devices/virtual/ and InputCaps says transport `virtual`, origin uhid, id
    `virtual-inputN` (assemble.rs; its lab-sim fixture has the same shape, there with bus 3)."""
    def uhid(n, ids, bus, name, addr):
        d = input_device(f"input:virtual-input{n}/{ids}", "virtual", bus, name,
                         {"kind": "bluetooth_address", "redacted": addr}, [], [evdev(f"/dev/input/event{n}")],
                         origin={"virtual": {"via": "uhid", "creator": None}})
        return d
    pad = uhid(218, "054c:0ce6", 3, "Canary Pad of Zephyrine", "sha256:ab1e000000000001")
    keyboard = uhid(219, "0000:0000", 5, "Canary Keyboard of Zephyrine", "sha256:ab1e000000000002")
    keyboard["identity"]["sdl_guid"] = SDL_GUID_NAMED
    # A bus InputCaps doesn't recognize falls back to `platform`; without a known bus type (or a
    # snapshot to look it up in) that may be Bluetooth.
    odd = input_device("input:platform-canary-node/1234:0001", "platform", 25, "Canary Odd Keyboard", None, [], [])
    odd["identity"]["bustype"] = unknown("read_error", "canaryuser")
    other = input_device("input:platform-i8042/0001:0001", "platform", 17, "AT Translated Keyboard", None, [], [])
    # The summary alone says USB; the snapshot's bus type says Bluetooth. The snapshot wins.
    split = input_device("input:usb-3-1/1234:0002", "usb", 5, "Canary Split Verdict", None, [], [])
    wired = input_device("input:usb-3-2/045e:0b12", "usb", 3, "ExampleCo Wired Pad", None, [], [])
    snapshot = {
        "schema_version": "1.1.0", "library_version": "1.1.0", "generation": 1, "taken_at_ms": T,
        "source": {"kind": "live"}, "scope": SCOPE,
        "redaction": {"serials": "hash", "bluetooth_addresses": "hash", "device_names": "mask"},
        "layers": [], "environment": None, "remappers": [], "remotes": None,
        "devices": [pad, keyboard, odd, other, wired] + ([] if truncated else [split]), "findings": [],
    }
    return {
        "description": "InputCaps 1.1: Bluetooth LE devices through uhid, and transports that can't be told"
                       + (", in a report cut to its summary" if truncated else ""),
        "field": "attach.inputcaps",
        "canaries": ["Canary", "Zephyrine", "ab1e0000", SDL_GUID_NAMED, "canary-node", "canaryuser"],
        "survivors": ["ExampleCo Wired Pad"] + ([] if truncated else ["AT Translated Keyboard"]),
        "joins": [], "numbers": {},
        "report": report_of(snapshot, "1.1.0", truncated),
    }


def inputcaps_self_built():
    """Text a person sets themselves in places that look technical: a self-built kernel's local
    version, the system keyboard layout (a long name and a short first name), and a product name with the
    unit's serial in it."""
    pad = input_device("input:usb-3-2/045e:0b12", "usb", 3, "ExampleCo Pad 4F1A2B3C4D5E6F70", None, [], [])
    board = input_device("input:usb-3-3/045e:0b13", "usb", 3, "ExampleCo Keyboard", None, [], [])
    snapshot = {
        "schema_version": "1.2.0", "library_version": "1.2.0", "generation": 1, "taken_at_ms": T,
        "source": {"kind": "live"}, "scope": SCOPE,
        "redaction": {"serials": "hash", "bluetooth_addresses": "hash", "device_names": "mask"},
        "layers": [],
        "environment": {"os": known({"id": "gentoo", "version_id": "2.17", "family": "other"}, "environment"),
                        "kernel": known("6.12.48-zephyrines-pc", "environment"),
                        "sandbox": known({"kind": "none"}, "environment"), "session": None},
        "remappers": [], "remotes": None, "devices": [pad, board], "findings": [],
    }
    pad["keyboard"] = {"layout": known("us,zephyrine-dvorak"), "analogue_switches": known(False)}
    board["keyboard"] = {"layout": known("us,jane"), "analogue_switches": known(False)}
    return {
        "description": "InputCaps 1.2: a self-built kernel's name, a keyboard layout of the user's own, a serial in a product name",
        "field": "attach.inputcaps",
        "canaries": ["zephyrine", "jane", "4F1A2B3C4D5E6F70", "canaryuser"],
        "survivors": ['"6.12.48"', "hid_playstation"],
        "joins": [["/summary/devices/0/id", "/snapshot/devices/0/id"]], "numbers": {},
        # The kernel's suffix, both layouts and the name; the summary's copy of the name isn't counted again.
        "omitted": 4,
        "report": report_of(snapshot, "1.2.0"),
    }


CANARY_NUMBERS = [67, 65, 78, 8675309]


def planted(base, spots):
    """`base` with one unknown member at each spot; the case records how many."""
    case = json.loads(json.dumps(base))
    for i, (path, key, value) in enumerate(spots):
        at = case["report"]
        for step in path.split("/"):
            at = at[int(step)] if isinstance(at, list) else at[step]
        assert isinstance(at, dict) and key not in at, path
        at[key] = value
    case["description"] = base["description"] + ", with members no schema has"
    case["canaries"] += ["canary-plant", "canary_plant", "8675309"]
    # The summary repeats the snapshot, so the draft counts the larger of the two.
    case["planted"] = len([p for p, _, _ in spots if not p.startswith("summary")])
    case["off_schema"] = True
    return case


def inputcaps_planted():
    dev = "snapshot/devices/1"
    return planted(inputcaps_linux(), [
        ("snapshot/environment/os/value", "host", "canary-plant"),
        (f"{dev}/driver/value", "unit", "canary-plant"),
        (f"{dev}/hid/value/reports/0", "bytes_raw", CANARY_NUMBERS),
        (f"{dev}/battery/value", "canary_plant_key", True),
        (f"{dev}/leds/value/0", "nested", {"canary_plant": {"deeper": ["canary-plant", CANARY_NUMBERS]}}),
        (f"{dev}/nodes/0/capabilities/value/abs_info/0", "calibration", CANARY_NUMBERS),
        (f"{dev}/link", "canary_plant_in_wrapper", "canary-plant"),
        ("snapshot/remappers/0/info/value", "command", "canary-plant"),
        ("summary/devices/0", "alias", "canary-plant"),
        ("summary", "canary_plant_table", [{"host": "canary-plant"}]),
        ("snapshot", "canary_plant_section", {"edid": CANARY_NUMBERS}),
    ])


def displaycaps_planted():
    ep = "snapshot/endpoints/0"
    return planted(displaycaps(), [
        (f"{ep}/sink/edid/value", "edid", CANARY_NUMBERS),
        (f"{ep}/sink/edid/value", "raw", "AP///////wAQrBJ0Q05SWQ=="),
        (f"{ep}/sink/edid/value", "bytes", "00ffffffffffff0010ac1274434e5259"),
        (f"{ep}/sink/video/modes/value/0", "unit", "canary-plant"),
        (f"{ep}/sink/video", "canary_plant_caps", {"serial": "canary-plant"}),
        (f"{ep}/layers/0/detail/gpu/value", "host", "canary-plant"),
        (f"{ep}/layers/5/detail/ddc/value", "asset_tag", "canary-plant"),
        (f"{ep}/effective/0", "canary_plant_note", CANARY_NUMBERS),
        (f"{ep}/paths/0/hops/0/format/value", "window", "canary-plant"),
        ("snapshot/environment/session/value/compositor", "user", "canary-plant"),
    ]) | {"canaries": displaycaps()["canaries"] + ["canary-plant", "canary_plant", "8675309", "AP///////wAQrBJ0Q05SWQ",
                                                   "00ffffffffffff0010ac1274434e5259"]}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    cases = {"inputcaps-linux": inputcaps_linux(), "inputcaps-windows": inputcaps_windows(),
             "displaycaps": displaycaps(), "displaycaps-windows": displaycaps_windows(),
             "inputcaps-self-built": inputcaps_self_built(), "inputcaps-uhid": inputcaps_uhid(),
             "inputcaps-uhid-truncated": inputcaps_uhid(truncated=True),
             "inputcaps-planted": inputcaps_planted(), "displaycaps-planted": displaycaps_planted()}
    for name, case in cases.items():
        (OUT / f"{name}.json").write_text(json.dumps(case, indent=1, ensure_ascii=False) + "\n")
    print(f"caps corpus: {len(cases)} cases")


if __name__ == "__main__":
    main()
