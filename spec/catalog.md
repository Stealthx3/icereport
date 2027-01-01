# Field catalog: `icereport.catalog/1`

The catalog lists every standard field id with its sensitivity class, value type, granularity ladder and limits. Catalog version **1.1.0** (1.1.0 adds `attach.displaycaps`): [catalog/fields.json](catalog/fields.json) (generated from `tools/gen_catalog.py`), schema [schema/catalog-1.schema.json](schema/catalog-1.schema.json).

## Sensitivity classes

| Class | Meaning | Examples | Scrubbing |
| --- | --- | --- | --- |
| **S0** | Not about the user or device | app version, build, channel, feature flags, error code | Validated against the type; never free text |
| **S1** | Device quasi-identifier | OS version, device model, CPU, GPU, locale, time zone, screen size | Validated; generalized down the ladder; summed for the fingerprint check (MIN-005) |
| **S2** | Free or machine text that may hold PII | logs, stack traces, error messages, app state, the user's description, library reports | Every scrubber stage, fail closed |
| **S3** | High-risk content | screenshots, file excerpts, network configuration, precise location, clipboard | Every stage (or metadata stripping for binaries); sent only under an S3 consent token, always with a preview |

A consent token names the classes it covers; `submit()` refuses a draft with a kept field above the token's classes (`CONSENT_CLASS`, [consent.md](consent.md#gate)), and MIN-006 warns about S3 fields earlier, at `prepare()`.

## Entry members

| Member | Meaning |
| --- | --- |
| `id`, `title`, `description` | The field's id and its plain-language name and meaning (used by the notice generator) |
| `class` | S0–S3 |
| `type` | Value type, below |
| `source` | `host`: only the host can supply it. `platform`: a binding's platform collector may supply it when the host doesn't. The core itself collects nothing (no filesystem, no OS calls) |
| `scrub` | `validate`, `full` or `binary` (below) |
| `values` | Allowed values, for `enum` |
| `media_types` | Allowed media types, for `binary` |
| `formats` | Accepted attachment formats, for `attachment` |
| `granularity` | A ladder of levels, coarsest first, each with `fingerprint_bits` for S1, and the `default` level |
| `fingerprint_bits` | For an S1 field without a ladder |
| `params` | Which request params the field accepts |
| `defaults.lines`, `max_lines` | Default and maximum line counts for log fields |
| `max_bytes` | The field's own size cap (UTF-8 bytes of the encoded value; decoded bytes for binaries) |

The schema enforces the safety pairings: free-text types (`text`, `log`, `stacktrace`, `json`, `attachment`) are at least S2 and always fully scrubbed; `binary` is always S3; every S1 field carries fingerprint bits.

## Value types and encoding {#value-encoding}

How a value travels in `prepare()`'s input (and in `prepare` vectors). A value that doesn't match its type is **dropped**, with a finding; it is never passed through as text.

| Type | JSON encoding | Validation (`scrub: validate`) |
| --- | --- | --- |
| `enum` | string | one of `values` |
| `integer` | integer, within ±(2^53 − 1) | — |
| `boolean` | `true` / `false` | — |
| `version` | string | `^[0-9A-Za-z][0-9A-Za-z.+~_-]{0,63}$` |
| `token` | string | `^[0-9A-Za-z][0-9A-Za-z./:+_-]{0,127}$` (no spaces, no `@`, no free text) |
| `token_list` | array of up to 64 tokens | each a `token` |
| `text` | string | — (full scrub) |
| `log` | string, lines separated by `\n` | — (full scrub, line by line; the line cap applies before scrubbing) |
| `stacktrace` | string | — (full scrub, frame-aware) |
| `json` | any JSON value, nesting depth ≤ 32 | — (full scrub of every string, keys included) |
| `attachment` | object with a string member `format`, plus the producer's members | `format` must be in `formats`; then full scrub as `json` |
| `binary` | `{ "media_type": "image/png", "base64": "…" }` | media type in `media_types`; metadata stripped |

Token patterns are deliberately narrow, so an S0 or S1 field can't smuggle free text. Validation has a second step: the known-value, path, pattern and secret detectors also run over every validated value, and **any hit drops the value** (MIN-004) instead of redacting it, because a host or user name inside an S0 field means the field is being misused. So `app.component: "home-alice"` with the known value `alice` is dropped, not sent as `home-<USERNAME>`.

## Granularity

S1 fields (and a few S0 ones) carry a ladder from coarse to fine. The request picks a level (`params.granularity`); the profile says the coarsest level usually enough. Asking for a finer level than the profile's raises MIN-002; `auto-trim` moves the value down to the profile's level. The rules for moving a value down are below.

**Fingerprint bits** are rough, deliberately conservative estimates of how much each S1 value narrows down a device, in whole bits. They are summed across the requested S1 fields at their requested levels and compared with the profile's `fingerprint_max_bits` (MIN-005). The sum over-counts, because the fields are correlated (a GPU model says a lot about the driver); that errs toward warning. Each profile's own baseline clears its threshold, which `tools/check_spec.py` checks.

### Generalization {#generalization}

The host supplies a laddered value at its **finest** level; `prepare()` moves it down to the requested level and records the level in the draft (`level`). Coarser levels are strings, whatever the field's type. A value the rule can't read is dropped (`type`), never sent finer than requested. Detectors run on the value as supplied, before generalizing. Rules are idempotent where the coarser form is itself a valid input.

| Field | Level | Rule |
| --- | --- | --- |
| `app.uptime` (seconds) | `bucket` | `<1m`, `1m-10m`, `10m-1h`, `1h-1d`, `>=1d` (each bound exclusive above) |
| `os.version` | `major`, `minor` | The first one or two dot-separated alphanumeric runs: `6.12.4-arch1` → `6`, `6.12` |
| `device.model`, `hw.cpu`, `hw.gpu` | `vendor`, `family` | The host writes models as words joined by `-` or `_`, vendor first (`ExampleCo-Vista-X100`). `vendor` is the first word; `family` runs up to the first word containing a digit, and is at least the vendor (`ExampleCo-Vista`) |
| `hw.gpu_driver` | `name`, `major` | The name is what comes before the first `-`, `_` or `/` followed by a digit; `major` adds the version's first number: `exdrv-550.54.14` → `exdrv`, `exdrv-550`. No version: the whole value |
| `hw.cpu_cores` | `band` | `1-2`, `3-4`, `5-8`, `9-16`, `>=17` (0 is `type`) |
| `hw.ram` (MiB) | `band` | `<4GiB`, `4-8GiB`, `8-16GiB`, `16-32GiB`, `32-64GiB`, `>=64GiB` |
| `display.refresh` (Hz) | `band` | `<60`, `60`, `61-120`, `>120` |
| `display.resolution` | `class` | `WIDTHxHEIGHT` classed by the shorter side: under 720 `sd`, under 1080 `hd`, under 1440 `fhd`, under 2160 `qhd`, under 4320 `uhd`, else `other` |
| `locale.timezone` | `offset` | The value must already be `UTC±HH:MM`: icereport carries no time-zone database, so the host converts a zone to its current offset |
| `time.occurred` | `day`, `hour`, `minute` | A UTC timestamp `YYYY-MM-DDTHH:MM[:SS[.fff]]Z` cut to `YYYY-MM-DD`, `YYYY-MM-DDTHHZ` or `YYYY-MM-DDTHH:MMZ`. Other offsets are `type`: the host converts to UTC |

## Custom fields

Hosts define their own fields as `x.<app>.<name>` in the request's `custom_fields`, each with a class, a type and a description (shown in the notice). The same safety rules apply (`REQ_CUSTOM_CLASS`): free-text types need at least S2, binaries need S3. Custom fields can't use the `attachment` type; a library report the host wants to attach goes through a catalog `attach.*` field, or as `json`.

## Attachments from IceSuite libraries

An `attach.<producer>` field carries a report produced by another library, under a format id the producer owns (`<name>-v<major>`). icereport checks `format`, enforces `max_bytes`, **rebuilds the report from the format's allowlist** ([caps.md](caps.md)), re-keying device identifiers per report, and then scrubs the result as JSON, keys included, whatever redaction the producer already did. A format without an allowlist is never accepted.

- **`attach.inputcaps`** accepts `inputcaps-report-v1`, InputCaps' `inc_snapshot_report_json(snap, max_bytes)` output (1.0 to 1.2), as is. The host asks InputCaps for up to 1 MiB (`max_bytes`): icereport measures the field's own `max_bytes` (default 60,000) after the rebuild, and keeps the summary if the rebuilt report is still over it. An InputCaps report already cut to its summary (`"truncated": true`) goes as is. This makes InputCaps' provisional shape the agreed one (InputCaps PLAN open item).
- **`attach.displaycaps`** (catalog 1.1.0) accepts `displaycaps-report-v1`, DisplayCaps' `dc_snapshot_report_json(snap, max_bytes)` output (1.1 and 1.2), on the same terms (default `max_bytes` 60,000, since GitHub cuts an issue at 65,536 characters and the person approved the whole report). A two-monitor report is about 74 kB rebuilt, mostly mode lists, so it goes as its summary; a host with a destination that takes more can ask for more. The report's own budget (32,768 by default) still applies.
- AudioCaps gets its own `attach.*` entry in a minor catalog version when it publishes a report format; until then an AudioCaps snapshot can't be attached (CAPS-1: its allowlist will leave out stream and client objects, which hold media titles and application names).

## Standard fields in 1.0.0

| Id | Class | Type | Ladder (default first in bold) |
| --- | --- | --- | --- |
| `app.id`, `app.version`, `app.build`, `app.component`, `error.code` | S0 | token / version | — |
| `app.channel`, `error.kind`, `report.repro` | S0 | enum | — |
| `app.flags` | S0 | token_list | — |
| `app.uptime` | S0 | integer | **bucket**, exact |
| `os.family`, `os.arch`, `runtime.sandbox`, `device.form_factor`, `network.type` | S1 | enum | — |
| `os.version` | S1 | version | **major**, minor, full |
| `os.distro`, `os.desktop`, `locale.language`, `locale.region` | S1 | token | — |
| `runtime.libraries` | S1 | token_list | — |
| `device.model`, `hw.cpu`, `hw.gpu` | S1 | token | vendor, **family**, model |
| `hw.gpu_driver` | S1 | token | name, **major**, full |
| `hw.cpu_cores`, `hw.ram`, `display.refresh` | S1 | integer | **band**, exact |
| `display.resolution` | S1 | token | **class**, exact |
| `display.scale`, `display.count` | S1 | integer | — |
| `display.hdr` | S1 | boolean | — |
| `locale.timezone` | S1 | token | **offset**, zone |
| `time.occurred` | S1 | token | day, **hour**, minute, exact |
| `error.message`, `network.error`, `user.description`, `user.steps` | S2 | text | — |
| `error.stacktrace` | S2 | stacktrace | — |
| `log.tail` (200 lines), `log.excerpt` (100 lines) | S2 | log | — |
| `app.state`, `app.config`, `media.playback` | S2 | json | — |
| `attach.inputcaps`, `attach.displaycaps` | S2 | attachment | — |
| `attach.screenshot` | S3 | binary | — |
| `file.excerpt`, `clipboard.content` | S3 | text | — |
| `network.config` | S3 | json | — |
| `location.precise` | S3 | token | — |

`media.playback`, `hw.gpu_driver`, `display.hdr`, `os.desktop` and `runtime.sandbox` are there for the first consumers, IceFin Player and IceBreaker (media playback, GPU paths, HDR, Linux desktops, Flatpak and Snap).
