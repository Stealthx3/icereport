# Draft: `icereport.draft/1`

`prepare()` takes a validated request, the host's values, the identifiers the host already knows and an allowlist, and returns a **draft**: the scrubbed payload, the redaction ledger and the findings. Nothing in a draft is a raw value. The host shows the draft as the preview, and `submit()` (Phase 2) sends only what the draft holds.

Schema: [schema/draft-1.schema.json](schema/draft-1.schema.json). Vectors: [vectors/prepare/](vectors/prepare/).

## Input {#input}

| Member | Meaning |
| --- | --- |
| `request` | An `icereport.request/1` document ([request.md](request.md)); it is validated first |
| `values` | Required. An object: field id → value, encoded per [catalog.md](catalog.md#value-encoding). A requested field with no value is `absent`; a value for a field the request doesn't list is ignored and never read (P2), then wiped |
| `known_values` | Up to 64 `{ "kind", "value" }`: identifiers the host already knows. `kind` is `username`, `email`, `display_name`, `device_name`, `hostname`, `account_id` or `other`. Never part of the output; zeroized after `prepare()` |
| `allowlist` | Up to 256 strings the host marks as safe (its package names, class names, API hostnames) |
| `fixed.report_key` | The per-report pseudonym key (32 bytes). A real host gets a random one per report and discards it after `prepare()` |

### Input errors

The request's own errors keep their codes, with paths under `/request` (a document error has path `/request`). The other members:

| Code | Path | When |
| --- | --- | --- |
| `PREP_INPUT` | the member | `request` or `values` is missing, `values` isn't an object, `known_values` or `allowlist` isn't an array or is too long |
| `PREP_KNOWN_VALUE` | `/known_values/N` | Not `{kind, value}` with a known kind and a string value of 1–256 characters |
| `PREP_ALLOWLIST` | `/allowlist/N` | Not a string of 1–256 characters |

A value of the wrong type is **not** an input error: that field is dropped with a finding, and the rest of the report goes ahead.

## Output {#output}

```json
{
  "schema": "icereport.draft/1",
  "category": "crash",
  "policy": "warn",
  "budget": { "max_bytes": 32768, "payload_bytes": 112 },
  "fields": [
    { "id": "app.version", "class": "S0", "status": "kept", "value": "2.0.1" },
    { "id": "app.component", "class": "S0", "status": "dropped", "reason": "detector" },
    { "id": "user.description", "class": "S2", "status": "kept", "value": "Mail <EMAIL#1> failed" },
    { "id": "os.family", "class": "S1", "status": "absent" }
  ],
  "ledger": [
    { "field": "user.description", "path": "", "part": "value", "offset": 5, "length": 9,
      "type": "EMAIL", "detector": "pattern.email", "mode": "pseudonymize", "confidence": 95 }
  ],
  "summary": [ { "type": "EMAIL", "count": 1 } ],
  "findings": [
    { "code": "MIN-004", "field": "app.component", "reason": "detector", "blocking": false },
    { "code": "MIN-008", "field": "user.description", "blocking": false }
  ]
}
```

- **`fields`**: one entry per requested field, in request order. `status` is `kept` (with `value`, `level` for a laddered field, and `omitted` for an attachment whose allowlist left members out: at least how many, never which; the preview shows it, [caps.md](caps.md#omitted)), `dropped` (with `reason`) or `absent` (no value given).
- **`reason`** for a dropped field: `type` (doesn't match its type, or a number with no exact form), `detector` (a validated S0/S1 value hit a detector, catalog.md), `size` (over the field's `max_bytes` after the line cap and after scrubbing), `depth` (JSON nested deeper than 32), `format` (an attachment format the field doesn't accept), `unsupported` (this build can't scrub the field with confidence: binaries, until metadata stripping lands, and attachments whose schema has a major version the allowlist wasn't written for), `trimmed` (dropped by `auto-trim` to fit the budget).
- **`level`**: on a kept field with a granularity ladder, the level its value is at; values at a coarser level than the finest were generalized ([catalog.md](catalog.md#generalization)).
- **`ledger`**: every replacement, never the original. `path` is a JSON Pointer to the string inside the field's scrubbed value (`""` for a string value), `part` is `value` or `key` (a JSON object key), `offset` and `length` are the placeholder's position in that scrubbed string in **UTF-8 bytes**. Ordered by field (request order), then path (bytewise), then `key` before `value`, then offset.
- **`summary`**: replacements counted by type, sorted by type.
- **`findings`**: see [Findings](#findings).
- **`trimmed`**: what `auto-trim` changed, in order (empty under the other policies). See [Policies](#policies).
- **`budget.payload_bytes`**: the UTF-8 length of the RFC 8785 form of the payload, the object `{ <field id>: <scrubbed value> }` over kept fields.
- **Numbers.** Conformance outputs carry only safe integers (vectors.md), so a number in a `json` or `attachment` value that isn't an integer within ±(2^53 − 1) travels as a **string** holding its RFC 8785 (ECMAScript) form: `1.5` → `"1.5"`, `1e21` → `"1e+21"`. A non-finite number drops the field (`type`).

## Findings {#findings}

Each finding has a `code`, the `field` it is about (absent for a report-wide finding), a `reason` where the code has several, and `blocking`. They are sorted by code, then field (report-wide first), then reason. Request-level findings depend only on what was asked for, measured against the category's profile ([profiles.md](profiles.md)), whether or not a value came; value-level ones come from scrubbing.

| Code | `reason` | Raised when |
| --- | --- | --- |
| `MIN-001` | — | A requested field isn't in the category's baseline (custom fields never are) |
| `MIN-002` | `granularity` | A baseline field with a ladder is requested at a finer level than the baseline's (the catalog default when the baseline names none) |
| `MIN-003` | `lines` | A baseline log field asks for more lines than the baseline's `lines` |
| `MIN-003` | `budget` | Report-wide: the request's budget is above the profile's `max_bytes` |
| `MIN-003` | `payload` | Report-wide: the payload's RFC 8785 size is over the (effective) budget |
| `MIN-003` | `size` | A field was dropped for size |
| `MIN-004` | drop reason | A field was dropped for `type`, `detector`, `depth`, `format` or `unsupported` |
| `MIN-004` | `low-confidence` | A kept field holds a replacement under confidence 70 |
| `MIN-005` | `fingerprint` | Report-wide: the requested S1 fields' fingerprint bits at their requested levels sum above the profile's `fingerprint_max_bits` (a field's bits are its level's, or the entry's for an S1 field without a ladder; custom fields count 0 and carry MIN-001) |
| `MIN-006` | `s3` | An S3 field is requested. It is sent only under an S3 consent token, with a preview; Phase 2 checks the token at `submit()`, so `prepare()` warns early |
| `MIN-007` | `missing` / `vague` | No purpose, or a vague one: under 8 characters once trimmed, or (lower-cased, without trailing `.`, `!`, `?`) one of: analytics, bug, bugs, data, debug, debugging, diagnostic, diagnostics, fix, general, help, improve, improvement, improvements, info, information, logging, misc, n/a, na, needed, none, other, quality, required, support, tbd, telemetry, testing, todo |
| `MIN-008` | — | `user.description` or `user.steps` needed any replacement |

## Policies {#policies}

- **`warn`** (default): every finding has `blocking: false`; the host decides.
- **`strict`**: every finding has `blocking: true`; `submit()` (Phase 2) refuses the draft until each is acknowledged or fixed.
- **`auto-trim`**: before collecting, `prepare()` applies the profile's fixes to the request, logging each in `trimmed`, then measures findings against the trimmed request (`blocking: false`):
  1. `coarsen`: a baseline field requested finer than the baseline's level moves to it (`from`, `to`: levels);
  2. `lines`: a baseline log field is cut to the baseline's `lines` (`from`, `to`: counts);
  3. `budget`: a budget above the profile's `max_bytes` is lowered to it (`from`, `to`: bytes);
  4. `coarsen` again, while the fingerprint is above the threshold: the S1 field with the most bits at its level that can still move down goes one level coarser (request order breaks ties). One `coarsen` entry per field keeps its first `from` and its last `to`;
  5. after scrubbing, while the payload is over the budget: kept attachments outside the baseline keep only their summary, last first (`summary`: `snapshot` becomes `null` and `truncated` `true`, [caps.md](caps.md#where-it-runs));
  6. while it is still over: kept fields outside the baseline are dropped, last first (`drop`, reason `trimmed`, no finding of their own).

  What can't be fixed this way (MIN-001, a fingerprint with nothing left to coarsen) stays as a finding.

## Scrubber {#scrubber}

Free-text values (`scrub: full`) go through every stage. Validated values (`scrub: validate`) are type-checked, then run past the same detectors: **any** hit drops the field (`detector`); nothing is replaced inside an S0/S1 value. The payload carries the normalized text.

1. **Normalize.** Decode `\uXXXX`, `\xXX` and `%XX` escapes whose result is a printable ASCII character, and the JSON escape `\/`, in up to three passes (so `%2540` becomes `@`); apply Unicode NFKC; strip zero-width and invisible characters (U+00AD, U+180E, U+200B–U+200F, U+202A–U+202E, U+2060–U+2064, U+FEFF).
2. **Parse.** A `json` or `attachment` value is walked: every string, object keys included, is scrubbed on its own; a member whose key names a secret (`password`, `token`, `api_key`, `secret`, `authorization`, `cookie`, … or a key ending `_<name>`) has its scalar value replaced whole. Integers of 13 or more digits are checked by the card detector. `log` values are capped to their last `lines` lines before scrubbing, and then to `max_bytes` by dropping their oldest lines (before scrubbing and again after it). In text, `key=value` and `key: value` pairs with a secret key are found by stage 6.
3. **Known values** (strongest). Each known value is split into words at separators (`.`, `_`, `-`, space) and lower-to-upper case changes, and matched case-insensitively with at most one separator between the words (`.`, `_`, `-`, any whitespace including a line break, or `,` with an optional space), at word boundaries (the characters around a match aren't letters or digits). So `john.smith` also matches `JohnSmith`, `john_smith`, `JOHN SMITH` and `John` at a line end followed by `Smith`. A `display_name` also matches surname first (`Smith, John`). Comparison folds Cyrillic and Greek letters that look like Latin ones (`а`, `е`, `о`, `р`, `с`, `х`, `ο`, `α`, …) to them, so homoglyphs can't hide a known value. A value with fewer than 2 characters is ignored.
4. **Paths.** The user segment after `/home/`, `/Users/` and `<drive>:\Users\` (any slashes, case-insensitive) becomes `USERNAME`, unless it is `Public`, `Shared`, `Default` or `Guest`; the server of a UNC path (`\\server\share`) becomes `HOSTNAME`.
5. **Patterns.** Email (not inside a URL authority, where the userinfo rule applies); IPv4 (not loopback or `0.0.0.0`); IPv6 (needs `::` or eight groups); MAC; UUID (`ID`, not the nil UUID); phone numbers (`+` and 8–15 digits; the North American `(ddd) ddd-dddd`, `ddd-ddd-dddd`, `ddd.ddd.dddd`; or 7–15 digits in national form after `tel`, `phone`, `mobile`, `cell`, `fax`, `call`, `telefon` or `telefono`); payment cards (13–19 digits, a known issuer prefix, Luhn; one run, or groups of four with a shorter last group, or 4-6-5 / 4-6-4, with one separator throughout; the shortest valid candidate from each group start, overlapping cards merging); IBAN (mod 97, at the country's registered length); national ids (`NATIONAL_ID`): US SSN, Spanish DNI/NIE (check letter), UK National Insurance number, Swedish personnummer (Luhn), Indian Aadhaar (Verhoeff; not when another digit group touches it), French NIR (mod 97 key); GPS coordinate pairs (`LOCATION`); URL userinfo (`CREDENTIALS`) and query values (`URL_QUERY`). **Encoded values:** a base64 token (standard or URL-safe, 16+ characters) that decodes to printable text is scanned by stages 3–6 (not the entropy check); if anything is found, the whole token is replaced as the first hit's type (`decode.base64`, confidence 90; one level deep).
6. **Secrets.** Known token prefixes (GitHub, GitLab, AWS, Slack, Stripe, OpenAI, Anthropic, Google API, npm), JWTs, private-key blocks, `Bearer` and `Basic` credentials, `key=value` pairs with a secret key, and unbroken tokens of 32 or more `[A-Za-z0-9_=-]` characters with upper case, lower case and digits and a Shannon entropy of at least 4.25 bits per character, not starting `_Z` or `_R` (mangled symbols) (confidence 60: MIN-004).
7. *(NER: after v1.0.)*
8. **Allowlist.** A hit lying wholly inside an occurrence of an allowlist entry (case-sensitive) is not replaced. Known values and secrets are never allowlisted.

**Overlaps.** Hits are taken by start offset, then the longest, then stage order (known values, paths, patterns, secrets); a hit inside one already taken is discarded, and a hit that overlaps it and runs past its end extends it (keeping its type), so no part of any detected value is left unreplaced.

**Replacement.** Pseudonymized types become `<TYPE#n>`: `USERNAME`, `EMAIL`, `NAME`, `DEVICE`, `HOSTNAME`, `ACCOUNT`, `IDENTIFIER`, `IP`, `MAC`, `ID`, `PHONE`. Redacted types become `<TYPE>`: `CARD`, `IBAN`, `NATIONAL_ID`, `LOCATION`, `SECRET`, `CREDENTIALS`, `URL_QUERY`. `n` counts per type from 1, in order of first appearance across the report (fields in request order; within a field, document order, key before value, then offset). Two hits are the same pseudonym when HMAC-SHA-256(report_key, type ‖ 0x00 ‖ canonical form) agree: the canonical form is the matched text in lower case, with separators removed for `USERNAME`, `NAME`, `DEVICE`, `HOSTNAME`, `ACCOUNT` and `IDENTIFIER`. A known `username` and the same user in a path are one pseudonym.

| Detector id | Type | Mode | Confidence |
| --- | --- | --- | --- |
| `known.<kind>` | by kind: `USERNAME`, `EMAIL`, `NAME`, `DEVICE`, `HOSTNAME`, `ACCOUNT`, `IDENTIFIER` (for `other`) | pseudonymize | 100 |
| `path.home` / `path.unc` | `USERNAME` / `HOSTNAME` | pseudonymize | 90 |
| `pattern.email` | `EMAIL` | pseudonymize | 95 |
| `pattern.ipv4` / `pattern.ipv6` | `IP` | pseudonymize | 90 / 85 |
| `pattern.mac` | `MAC` | pseudonymize | 90 |
| `pattern.uuid` | `ID` | pseudonymize | 80 |
| `pattern.phone` | `PHONE` | pseudonymize | 75 |
| `pattern.card` | `CARD` | redact | 95 |
| `pattern.iban` | `IBAN` | redact | 95 |
| `pattern.ssn` / `pattern.uk_nino` | `NATIONAL_ID` | redact | 80 |
| `pattern.es_dni`, `pattern.se_personnummer`, `pattern.in_aadhaar`, `pattern.fr_nir` | `NATIONAL_ID` | redact | 90 |
| `decode.base64` | the inner hit's type | its mode | 90 |
| `pattern.gps` | `LOCATION` | redact | 85 |
| `pattern.url_userinfo` / `pattern.url_query` | `CREDENTIALS` / `URL_QUERY` | redact | 95 / 70 |
| `secret.prefix`, `secret.jwt`, `secret.private_key`, `secret.bearer`, `secret.kv`, `json.secret_key` | `SECRET` | redact | 95 |
| `secret.entropy` | `SECRET` | redact | 60 |

The rules above are the Phase 1 baseline. Every leak found becomes a `prepare` vector tagged `regression` before it is fixed, and detector changes that alter an existing vector's output need a new catalog or draft minor version.
