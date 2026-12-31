# Caps intake: what icereport censors in Caps data

Status: requirements for PLAN 4.6, recorded 30 Dec 2026; built on 31 Dec as the allowlists in [`spec/caps.md`](../spec/caps.md). How each requirement is met is under [Implementation](#implementation).

## The rule

The owner's rule (30 Dec 2026): the Caps libraries (AudioCaps, DisplayCaps, InputCaps, and the IceCaps bundle) collect what the app they are bundled with asks for, and leave censoring to the app. icereport does that censoring for every report.

So icereport treats **everything a Caps library returns as raw**: snapshots, captures, EDID bytes, findings, and values the library has already "redacted". The library's own redaction is not trusted, kept or relied on. icereport decides, in one place, what is kept, numbered, re-keyed or dropped. The same rules apply whichever library or version produced the data.

Caps data enters the way every platform value does: through `prepare()`'s `values` or a binding's platform collector (PLAN 1.2, 4.2). Nothing reaches a connector without going through the scrubber (P2), and the requirements below are scrubber rules plus a Caps field profile in the catalog.

## Requirements

Each requirement comes from a finding in IceSuite's Caps refinement pass 1 (30 Dec 2026). Each ships with a permanent corpus case (synthetic data only), added before the rule.

| Id | Finding | Requirement |
| --- | --- | --- |
| CAPS-1 | C-14: AudioCaps captures keep the titles of what was playing | A capture is kept by allowlist, never by denylist. From an audio graph dump, only device, node and endpoint objects are kept, and only their technical keys (kind, format, channels, rates, ports, driver, the session manager's marker). Stream and client objects are dropped whole, so `media.name`, `media.title`, `application.name`, process names and window titles never leave the machine. Corpus case: a dump with a playing stream whose title and app name are canaries |
| CAPS-2 | C-15: three redaction rule sets, and an address scheme that links one capture to the next | One rule set in icereport, applied to all Caps data: hardware addresses (MAC, Bluetooth) become numbers per report from the documentation range (`00:00:5E:00:53:xx`), the same address getting the same number within one report and an unrelated number in the next; serials are numbered per report, never hashed; UUIDs are zeroed; email addresses, host names and user names are replaced; IP addresses are replaced; version numbers are kept. The leak check lets through only the documentation range, never a prefix such as `02:`. A CEC physical address is normalized to a number before the IP detector runs, so no exception for the dotted form is needed |
| CAPS-3 | C-16: DisplayID serials in EDID | Raw EDID bytes are dropped by default; the parsed manufacturer id, product code, model name, year and capabilities are kept. If a host requests the raw blob, icereport clears the base block's numeric serial and serial descriptor and, in DisplayID extension blocks, the product serial (tags 0x00, 0x20), the tile serial (0x12, 0x28) and the ContainerID (0x29), then fixes each block's checksum. Corpus case: an EDID with a DisplayID block carrying all three |
| CAPS-4 | C-17: Bluetooth names in the clear | A Bluetooth device name or alias is personal (often chosen by its owner): dropped, or replaced with `bluetooth device N` per report. Bluetooth addresses are brought to one form (upper case, colon-separated) before numbering, so a headset's audio endpoint and its buttons join within a report |
| CAPS-5 | C-22: CEC on-screen names | A CEC device's on-screen name (`osd_name`) is kept as collected, with the vendor id and device type. The owner decided it is not personal: asked "Is a CEC device's on-screen name personal?", they answered "No, keep it plain". Like every value, it still passes the scrubber's general detectors, so an email address or a known identifier inside a name is still replaced |
| CAPS-6 | C-36: unsalted short hashes, reversible by guessing and the same across apps; the serial's hash in the sink key | A library's stable hash (`sha256:` and 16 hex digits) is a raw identifier: it is replaced like the value it stands for (numbered per report), never forwarded. A sink key that contains a serial or its hash is dropped or rebuilt without it. No device identifier, hashed or not, goes into the report fingerprint, so dedupe can't link one person's reports through their hardware. Nothing icereport emits is stable across reports or apps |

## Decisions in this note (reversible, owner's veto open)

- **Numbering, not salting, for CAPS-6.** The refinement offered a per-app salt. A salted hash still links every report one app files about one device. Numbering per report links nothing, and a report doesn't need a stable device key: a host that wants to correlate keeps that on the user's machine.
- **Drop by default for CAPS-3 and CAPS-4.** Dropping can be relaxed later without a leak; keeping can't be undone once a report is public.

## Where it lands

- PLAN 4.6, alongside the consumers' bindings (4.2), since IceBreaker and IceFin Player bundle the Caps libraries. It is in the 0.x scope.
- The catalog gets Caps fields (`source: platform`) with these rules as their scrub profile, and the threat model gets a row for Caps data.
- The rules follow the PII Redaction Standard v1.1 in `docs/standards/`.

## Implementation {#implementation}

Built 31 Dec 2026 (PLAN 4.6): attachments are rebuilt from per-format allowlists ([`spec/caps.md`](../spec/caps.md)), identifiers are re-keyed per report, and the full JSON scrub runs over what is left. Tested against a synthetic corpus in the shape of InputCaps 1.1 and 1.2 and DisplayCaps 1.2, Linux and Windows (`crates/icereport-core/tests/caps.rs`, `tools/gen_caps_corpus.py`).

| Id | How |
| --- | --- |
| CAPS-1 | AudioCaps has no report format yet, so no AudioCaps attachment is accepted. Its allowlist will leave out stream and client objects when it publishes one |
| CAPS-2 | One rule set, in the allowlist interpreter, for every Caps format. Addresses, serials and ids become `<MAC#n>` / `<ID#n>` placeholders numbered per report, rather than numbers from the documentation range: the scrubber already numbers every other identifier that way, and one scheme means one leak check (no placeholder can be mistaken for a real address). CEC physical addresses become integers. Paths, emails, host and user names are never copied, and the full scrub catches any left in kept text |
| CAPS-3 | DisplayCaps doesn't export raw EDID, and the allowlist names every EDID member it keeps, so raw bytes in a later version are unknown and left out, whatever their name or form (string, hex or number array). No field accepts raw EDID, so the "clear the serials in the blob" path isn't needed |
| CAPS-4 | A device's name is kept only when the device is known not to be Bluetooth ([spec](../spec/caps.md#names)): uhid and other virtual devices, and transports that can't be told, count as Bluetooth, and a summary entry needs the snapshot's verdict too. `sdl_guid` and the mapping string go, since they carry the name or its checksum. Bluetooth addresses are canonicalized before numbering, so one device's audio and buttons match within a report |
| CAPS-5 | `osd_name` is kept as `text` (owner: "No, keep it plain"), then fully scrubbed |
| CAPS-6 | Library hashes (`sha256:`, and the bare hashes inside device ids and sink keys) are re-keyed like the values they stand for, including InputCaps 1.2's Windows serials, Bluetooth addresses and `pnp_container` ids whether `clear` or `redacted`. The report fingerprint uses only error fields (spec/render.md#fingerprint), never an attachment |

