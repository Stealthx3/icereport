# Caps intake: `icereport.caps-allowlist/1`

Attachments from the Caps libraries (InputCaps, DisplayCaps; AudioCaps once it publishes a report format) are **rebuilt from an allowlist**, not scrubbed in place. The owner's rule of 30 Dec 2026: the Caps libraries collect what the app asks for, and leave censoring to the app; icereport does it. So everything a Caps library returns is raw, including what the library already redacted. Requirements CAPS-1 to CAPS-6: [`docs/CAPS-INTAKE.md`](../docs/CAPS-INTAKE.md).

| Format | Field | Allowlist |
| --- | --- | --- |
| `inputcaps-report-v1` | `attach.inputcaps` | [caps/inputcaps-report-v1.json](caps/inputcaps-report-v1.json) |
| `displaycaps-report-v1` | `attach.displaycaps` | [caps/displaycaps-report-v1.json](caps/displaycaps-report-v1.json) |

Every `attachment` format in the catalog has an allowlist (`tools/check_spec.py` checks it). An attachment whose format has none is dropped (`format`), never passed through.

## Where it runs

In `prepare()`, for an `attachment` field, after the format check, the depth check and a 1 MiB cap on the raw report:

1. **Version.** The report's `schema_version`, and its snapshot's, must have the allowlist's `schema_major`. Another major version, or none, drops the whole field (`unsupported`, with a `MIN-004` finding).
2. **Rebuild.** A new value is built from the allowlist's `root` rule. Only members the allowlist names are copied, **at every depth**; no rule keeps a subtree it doesn't list. If the value doesn't fit the root rule, the field is dropped (`type`).
3. **Re-key.** Members under an `id` rule are replaced by per-report pseudonyms (below), each with a ledger entry (detector `caps.id`, confidence 100, offset 0).
4. **Scrub.** The full JSON scrub runs over the rebuilt value, as for any `json` field: every string, keys included.
5. **Size.** The field's `max_bytes` applies to the result, not to the raw report, so provenance doesn't count. A result still over it keeps its summary: `snapshot` becomes `null`, `truncated` becomes `true`, and the ledger entries inside the snapshot go. Under `auto-trim` the same happens to a report that doesn't fit the budget, before any field is dropped ([draft.md](draft.md#policies)). If the summary alone is over, the field is dropped (`size`).

The rebuilt value holds raw text until step 4; it is wiped with the input.

## What was left out {#omitted}

A kept attachment's draft field carries `omitted`: **at least** how many members and array elements were left out because the allowlist doesn't know them or refused their value. It never says which: an unknown member's name can itself be personal. The member is absent when the count is 0. It is a lower bound:

- An unknown member counts once, whatever is inside it.
- The summary repeats facts from the snapshot, so of the two counts only the larger is used.
- A device name refused in the summary isn't counted when the snapshot keeps the same device's name: a summary entry has no bus type, so a `platform` device's name fails there ([below](#names)) and nothing is lost.
- A value cut short (a kernel's own suffix) counts once.

Not counted, because nothing unexpected was left out: members the allowlist knows and never keeps (rule `drop`: provenance, paths, free text; they are listed in the allowlist, the same for every report), evidence that is text (rule `fact`), unknown members that are `null`, and values the library had already masked (`"redacted": "redacted"`).

A snapshot given up for size isn't counted either. The value shows it: `snapshot` is `null` and `truncated` is `true`.

The draft is the preview the user sees and the consent token covers, so a host shows both with the field. The string table has the texts (`attachment.omitted`, "Details left out: at least 4.", and `attachment.summary_only`), and `Strings::attachment_notes` picks them. The issue prints the count above the attachment ([render.md](render.md#body)).

## Pseudonyms {#pseudonyms}

An identifier becomes `<ID#n>` (serials, device and endpoint ids, container ids, sink keys, the libraries' `sha256:` hashes) or `<MAC#n>` (a Bluetooth address, or a sensitive value of kind `bluetooth_address`). Numbers come from the report's pseudonym key, as for every other placeholder ([draft.md](draft.md#placeholders)): within one report the same value gets the same number, wherever it appears, so a device's summary entry, its snapshot entry, its findings and the paths that name it still match. Across reports nothing carries over: numbers are positional, and no part of a placeholder derives from the device.

The value is canonicalized before numbering, so `00:00:5E:00:53:2A` and `00:00:5e:00:53:2a` are one address (CAPS-4). A library's hash and the clear value it hashes get different numbers: icereport doesn't recompute library hashes.

A replayed capture carries its own numbers in place of identifiers (`redacted-serial-1`, `container1`). They mean something only inside that capture, so the field id is mixed in before numbering: two reports in one draft don't join on them. Some library releases hash those numbers, which then look like a real device's hash, so the text alone doesn't decide. When the raw `snapshot.source.kind` is `fixture`, the field id is mixed into **every** identifier of that report. The cost is that two captures of one machine no longer join on real hashes either. A report without a snapshot doesn't say where it came from: there only values shaped like a capture's numbers are treated this way.

A library's masked value (`"redacted": "redacted"`) carries nothing to re-key and is dropped.

**Why re-key and not drop** (CAPS-6, and InputCaps 1.2's Windows serials, Bluetooth addresses and `pnp_container` ids, `clear` or `redacted` by the app's choice). The libraries' hashes are unsalted: the same device gives the same hash in every report and every app, and a short structured value can be found by guessing. Re-keying removes both properties, as dropping would, but keeps the one thing a bug report needs from an identifier: which entries in this report are the same device.

## Rules {#rules}

An allowlist document:

```json
{ "schema": "icereport.caps-allowlist/1", "format": "<format id>", "producer": "<text>",
  "generated_from": { "schema": "<the schema's id>", "version": "<its version>",
                      "repository": "<url>", "commit": "<the commit it was read at>" },
  "schema_major": 1,
  "device_index": ["snapshot", "devices"],
  "wrapper": { "confidence": ["..."], "reason": ["..."] },
  "defs": { "<name>": "<rule>" }, "root": "<rule>" }
```

`tools/gen_caps_allowlists.py` writes both documents from the libraries' own snapshot schemas: every member the schema names gets an explicit rule, closed string sets become `enum`, and a reviewed override table in the script covers identifiers, names, paths and free text. A member a later library version adds is unknown, so left out and counted, until the script is run on the new schema and the result reviewed.

A schema can change without a new version number, so `generated_from` names the commit. `tools/gen_caps_allowlists.py --check` fetches each library's main branch and says when it would give another list; CI runs it as a warning, and a release needs it clean.

`null` passes every rule but `drop`. A value that doesn't fit its rule is left out and counted.

| Rule | Keeps |
| --- | --- |
| `"drop"` | Nothing. A member that is known and never kept; not counted |
| `"scalar"` | A number or boolean |
| `"fact"` | A number or boolean. Text and lists are known and never kept, so not counted. Used for finding evidence |
| `"token"` | A string matching the catalog's token pattern (no spaces, at most 128 bytes) |
| `"label"` | A string of 1 to 64 printable ASCII characters without `/` or `\`: `--device=input`, `RANDR 1.6`, `Limited 16:235` |
| `"text"` | Any string. Used only for CEC on-screen names (CAPS-5) |
| `"param"` | A kernel module parameter's value: a decimal or `0x` number of at most 10 digits, `Y` or `N`. A firmware file name (`drm.edid_firmware`) isn't one |
| `"kernel"` | A kernel release's version and known distribution suffixes (`6.12.48+deb13-amd64`, `6.11.4-301.fc41.x86_64`), up to the first part that is neither: a self-built kernel's own suffix goes (`6.12.48-my-pc` → `6.12.48`) |
| `"layout"` | Keyboard layouts as comma-separated codes of 2 or 3 lower-case letters (`us,de`), or one of the longer standard codes `latam`, `brai` and `custom`. Any other name may be the user's own |
| `"cec_address"` | A CEC physical address as an integer 0–65535: an integer, or the dotted form of four hex digits (`1.0.0.0` → 4096), so no address detector reads it as an IP address (CAPS-2) |
| `"connector_name"` | A connector name the kernel or display server generates (`card1-HDMI-A-1`, `eDP-1`, `DP-1-2`, `Virtual-1`, `HEADLESS-1`, `XWAYLAND0`), from a closed list of types. Windows' `\\.\DISPLAY1` becomes `DISPLAY1`. A virtual output's user-chosen name isn't one |
| `"name"` | A device name, `{"plain": string}`, only for a device known not to be Bluetooth ([below](#names)). A library's `personal` name is refused, and so is a name with a long hex run (a serial in a product name) |
| `{"enum": [...]}` | A string in the list |
| `{"phrases": [...]}` | One of the libraries' fixed sentences, or several joined with `; `. `{}` in a template stands for numbers, units and format names only |
| `{"id": "ID"}`, `{"id": "MAC"}` | An identifier, re-keyed: a string, or a library's sensitive value `{"kind", "clear"}` / `{"kind", "redacted"}` (kind `bluetooth_address` gives `MAC`) |
| `{"object": {member: rule, ...}, "required": [...]}` | An object with only the listed members; left out if a `required` member didn't survive |
| `{"device": {member: rule, ...}}` | As `object`, and decides the `name` rules inside it. Another `device` inside it, at any depth, is a document error |
| `{"array": rule}` | An array; elements that don't fit are left out |
| `{"value": rule}` | A Caps `Value` wrapper: `state` (`known` or `unknown`), `confidence` and `reason` from the document's closed lists, and `value` through the rule (without it, the wrapper goes). `provenance` and `detail` are known and never kept |
| `{"tagged": {"tag": key, "variants": {name: members}}}` | An object chosen by its `tag` member, with that variant's members; a variant can be `"drop"` |
| `{"either": [rule, ...]}` | The first rule that fits. An alternative that holds an `id`, `name` or `device` rule, at any depth, is a document error |
| `{"ref": name}` | The rule in `defs` |

`token` and `label` refuse a string with 12 or more hex digits in a row or `sha256:` in it: a serial, a hash or raw bytes, never a capability. The full scrub still runs over everything these rules keep.

### Names fail closed {#names}

A Bluetooth device's name is often its owner's (CAPS-4), and the libraries don't always say that a device is Bluetooth: BlueZ makes Bluetooth LE keyboards and pads through uhid, which InputCaps 1.1 reports as `virtual`, sometimes with a USB bus type (1.2 reports them as `physical` with transport `bluetooth`). So a name is kept only when the device is **known not to be Bluetooth**:

- its `origin` is `physical` (uhid and uinput devices are virtual), and
- its bus type isn't Bluetooth (5) or virtual (6), and
- its transport is `usb`, `dongle`, `i2c`, `infrared` or `cec`; or `platform` with a known bus type, because `platform` is also InputCaps' answer for a bus it doesn't recognize.

A summary entry carries no bus type, so it needs the snapshot's verdict as well: the device with the same id under `device_index` must pass the same test, and an id the snapshot doesn't have fails. A report without a snapshot is judged on the summary entry alone, where `platform` fails.

SDL's GUID (`sdl_guid`) is never kept: it holds a checksum of the device's name, or the name's first 11 bytes when the vendor or product is 0. The mapping string starts with the same GUID, and its name can come from the user's own mapping file, so both go too.

## What each allowlist keeps

Both keep the report envelope (`format`, versions, `generation`, the library's `redaction` policy, `truncated`), the summary, and the snapshot's technical content: capabilities, drivers, modes, links, layers and their availability, paths and losses, link rejection reasons, sandbox permissions, findings (code, severity, confidence, the entities they name, re-keyed, and evidence labels with scalar values). They never keep: timestamps (`taken_at_ms`, `read_at_ms`), provenance, file and device paths, hop labels, `detail` and hint text, quirk descriptions and origins, sandbox fix commands (they hold the app's own id), the probe scope, LIRC sockets, devices and remote names, the session's seat, DDC capability strings, decode device names and render nodes, or Windows endpoint names.

| Allowlist | Re-keyed |
| --- | --- |
| `inputcaps-report-v1` | Device ids (all forms, including `bluetooth-<hash>`, `win-<hash>`); `uniq`; correlation `bluetooth` addresses and `pnp_container` ids; ids named by findings, shadows, duplicates and sandbox gaps |
| `displaycaps-report-v1` | Endpoint ids (including Windows `win:` instance ids); sink and chain serials; `sink_key` (it holds the serial's hash); correlation `sink_key` and `mutter_monitor` serials; endpoints named by findings and recommendations |

Correlation keys of kind `sysfs` are dropped (a path).
