# Caps intake: `icereport.caps-allowlist/1`

Attachments from the Caps libraries (InputCaps, DisplayCaps; AudioCaps once it publishes a report format) are **rebuilt from an allowlist**, not scrubbed in place. The owner's rule of 30 Dec 2026: the Caps libraries collect what the app asks for, and leave censoring to the app; icereport does it. So everything a Caps library returns is raw, including what the library already redacted. Requirements CAPS-1 to CAPS-6: [`docs/CAPS-INTAKE.md`](../docs/CAPS-INTAKE.md).

| Format | Field | Allowlist |
| --- | --- | --- |
| `inputcaps-report-v1` | `attach.inputcaps` | [caps/inputcaps-report-v1.json](caps/inputcaps-report-v1.json) |
| `displaycaps-report-v1` | `attach.displaycaps` | [caps/displaycaps-report-v1.json](caps/displaycaps-report-v1.json) |

Every `attachment` format in the catalog has an allowlist (`tools/check_spec.py` checks it). An attachment whose format has none is dropped (`format`), never passed through.

## Where it runs

In `prepare()`, for an `attachment` field, after the format check, the depth check and the raw size check:

1. **Rebuild.** A new value is built from the allowlist's `root` rule. Only members the allowlist names are copied; everything else, including members a later library version adds, is left behind. If the value doesn't fit the root rule, the field is dropped (`type`).
2. **Re-key.** Members under an `id` rule are replaced by per-report pseudonyms (below), each with a ledger entry (detector `caps.id`, confidence 100, offset 0).
3. **Scrub.** The full JSON scrub runs over the rebuilt value, as for any `json` field: every string, keys included.
4. **Size.** The field's `max_bytes` applies to the result, as before.

The rebuilt value holds raw text until step 3; it is wiped with the input.

## Pseudonyms {#pseudonyms}

An identifier becomes `<ID#n>` (serials, device and endpoint ids, container ids, sink keys, the libraries' `sha256:` hashes) or `<MAC#n>` (a Bluetooth address, or a sensitive value of kind `bluetooth_address`). Numbers come from the report's pseudonym key, as for every other placeholder ([draft.md](draft.md#placeholders)): within one report the same value gets the same number, wherever it appears, so a device's summary entry, its snapshot entry, its findings and the paths that name it still match. Across reports nothing carries over: numbers are positional, and no part of a placeholder derives from the device.

The value is canonicalized before numbering, so `00:00:5E:00:53:2A` and `00:00:5e:00:53:2a` are one address (CAPS-4). A library's hash and the clear value it hashes get different numbers: icereport doesn't recompute library hashes.

A library's masked value (`"redacted": "redacted"`) carries nothing to re-key and is dropped.

**Why re-key and not drop** (CAPS-6, and InputCaps 1.2's Windows serials, Bluetooth addresses and `pnp_container` ids, `clear` or `redacted` by the app's choice). The libraries' hashes are unsalted: the same device gives the same hash in every report and every app, and a short structured value can be found by guessing. Re-keying removes both properties, as dropping would, but keeps the one thing a bug report needs from an identifier: which entries in this report are the same device.

## Rules {#rules}

An allowlist document:

```json
{ "schema": "icereport.caps-allowlist/1", "format": "<format id>", "producer": "<text>",
  "defs": { "<name>": <rule>, ... }, "root": <rule> }
```

`null` passes every rule unchanged. A rule that doesn't fit its value omits the member (in an object), the element (in an array), or fails the enclosing rule where noted.

| Rule | Keeps |
| --- | --- |
| `"scalar"` | A number or boolean |
| `"token"` | A number, boolean, or a string matching the catalog's token pattern (no spaces, at most 128 bytes) |
| `"text"` | A number, boolean or any string. Used only for model names, vendor names and CEC on-screen names (CAPS-5); the full scrub still runs over it |
| `"tech"` | A technical subtree, recursively: numbers, booleans, and strings that are tokens of at most 64 bytes with no run of 12 or more hex digits. Members named `provenance`, `detail`, `evidence`, `description`, `text`, `reference`, `raw`, `label`, `path` or `syspath` are dropped, and so is any object holding `clear` or `redacted` (a library's sensitive value) |
| `"cec_address"` | A CEC physical address as an integer 0–65535: an integer, or the dotted form of four hex digits (`1.0.0.0` → 4096), so no address detector reads it as an IP address (CAPS-2) |
| `"name"` | A device name: a string, or `{"plain": string}`. Dropped inside a Bluetooth device (CAPS-4); a library's `personal` name is dropped |
| `{"id": "ID"}`, `{"id": "MAC"}` | An identifier, re-keyed: a string, or a library's sensitive value `{"kind", "clear"}` / `{"kind", "redacted"}` (kind `bluetooth_address` gives `MAC`) |
| `{"object": {member: rule, ...}, "required": [...]}` | An object with only the listed members; fails if a `required` member didn't survive |
| `{"device": {member: rule, ...}}` | As `object`, for a device: a device whose transport is `bluetooth` or whose bus type is 5 is a Bluetooth device for the `name` rules inside it |
| `{"array": rule}` | An array; elements that don't fit are omitted |
| `{"value": rule}` | A Caps `Value` wrapper: keeps `state`, `confidence` and `reason`; its `value` through the rule (failing the wrapper if it doesn't fit); drops `provenance` and `detail` |
| `{"tagged": {"tag": key, "variants": {name: members-or-rule}}}` | An object chosen by its `tag` member: an object of member rules (the tag kept), or one rule for the whole object. An unknown variant fails |
| `{"either": [rule, ...]}` | The first rule that fits. Alternatives must not hold `id` rules |
| `{"ref": name}` | The rule in `defs` |

## What each allowlist keeps

Both keep the report envelope (`format`, versions, `generation`, the library's `redaction` policy, `truncated`), the summary, and the snapshot's technical content: capabilities, drivers, modes, links, layers and their availability, paths and losses (codes and kinds), findings (code, severity, confidence, the entities they name, re-keyed, and evidence labels with scalar values). They never keep: timestamps (`taken_at_ms`, `read_at_ms`), provenance, file and device paths, hop labels, `detail` and hint text, quirk descriptions and origins, sandbox fix commands (they hold the app's own id), the probe scope, LIRC sockets, devices and remote names, virtual-device creators, the session's seat, DDC capability strings, decode render nodes, or Windows endpoint names.

| Allowlist | Re-keyed |
| --- | --- |
| `inputcaps-report-v1` | Device ids (all forms, including `bluetooth-<hash>`, `win-<hash>`); `uniq`; correlation `bluetooth` addresses and `pnp_container` ids; ids named by findings, shadows, duplicates and sandbox gaps |
| `displaycaps-report-v1` | Endpoint ids (including Windows `win:` instance ids); sink and chain serials; `sink_key` (it holds the serial's hash); correlation `sink_key` and `mutter_monitor` serials; endpoints named by findings and recommendations |

Correlation keys of kind `sysfs` are dropped (a path).
