# Wire request: `icereport.request/1`

Every report starts as a request the host builds. It names a category and lists the fields it wants, each with a purpose. icereport reads nothing outside that list (P2), and returns minimization findings before anything can be submitted (P4).

Schema: [schema/request-1.schema.json](schema/request-1.schema.json). Examples: [examples/requests/](examples/requests/).

```json
{
  "schema": "icereport.request/1",
  "category": "crash",
  "fields": [
    { "id": "app.version",      "purpose": "match the build" },
    { "id": "os.family",        "purpose": "platform-specific bug" },
    { "id": "error.stacktrace", "purpose": "locate the fault" },
    { "id": "log.tail",         "purpose": "events before the fault", "params": { "lines": 200 } }
  ],
  "budget": { "max_bytes": 32768 },
  "policy": "warn"
}
```

## Members

| Member | Required | Meaning |
| --- | --- | --- |
| `schema` | yes | Always `icereport.request/1` |
| `category` | yes | One of `crash`, `ui`, `performance`, `data-integrity`, `network`, `install`, `security`, `custom`. Selects the profile findings are measured against ([profiles.md](profiles.md)). `security` is never sent to a public destination |
| `fields` | yes | 1–64 field requests, in the order the payload and notice will show them |
| `fields[].id` | yes | A standard id from the catalog, or a custom `x.<app>.<name>` id declared in `custom_fields` |
| `fields[].purpose` | no | Why the field is needed (1–280 characters). Shown in the notice and the audit record. Missing or vague: finding MIN-007 |
| `fields[].params` | no | `granularity`, `lines`, `window_seconds`, `max_bytes`, each only where the catalog entry lists it |
| `custom_fields` | no | Up to 32 definitions of the host's own fields: id, class, value type, description, and `values` for enums, `media_types` for binaries |
| `budget.max_bytes` | no | Upper bound (1 KiB–1 MiB, default 32 KiB) on the scrubbed payload's canonical size. Over budget: MIN-003 |
| `policy` | no | `warn` (default), `strict` or `auto-trim` |
| `extensions` | no | Up to 16 `x_…` members that consumers ignore; never collected or sent |

The request carries **no values**. Values come later, at `prepare()`, from the host or a platform collector, and only for the fields listed here. Known values (the identifiers the scrubber matches) are passed separately and never appear in a request. This keeps the request safe to log, store and show to the user.

## Defaults

A consumer **must** apply these when a member is absent, and **must** produce the same output as if the member had been given explicitly:

| Member | Default |
| --- | --- |
| `budget.max_bytes` | 32768 |
| `policy` | `warn` |
| `fields[].params.granularity` | the catalog entry's `default` level |
| `fields[].params.lines` | the catalog entry's `defaults.lines` |
| `fields[].params.max_bytes` | the catalog entry's `max_bytes` |

## Validation

Validation happens in two passes, in this order. A request that fails either pass is rejected; `prepare()` returns the errors and collects nothing.

**Pass 1, document.** Stops at the first failure and returns exactly one error, with path `""`:

| Code | When |
| --- | --- |
| `REQ_TOO_LARGE` | The document is over 65,536 bytes (JSON) before parsing |
| `REQ_JSON` | Not well-formed JSON (RFC 8259), not UTF-8 (a byte-order mark is refused too), an object has a duplicate key, or arrays and objects nest deeper than 128 |
| `REQ_SCHEMA_ID` | `schema` is missing, not a string, or not `icereport.request/1` |
| `REQ_SHAPE` | The document fails the JSON Schema. Implementations may add a human-readable detail, but conformance compares only the code, because schema validators locate errors differently |

**Pass 2, semantics.** Runs only on a document that passed pass 1. Reports **every** error, each with a JSON Pointer (RFC 6901) to the offending value, sorted by path (bytewise) and then by code:

| Code | Path points at | When |
| --- | --- | --- |
| `REQ_DUPLICATE_FIELD` | the later `fields/N/id` | The same id is requested twice |
| `REQ_UNKNOWN_FIELD` | `fields/N/id` | A standard-namespace id that the consumer's catalog doesn't contain |
| `REQ_CUSTOM_UNDECLARED` | `fields/N/id` | An `x.` id with no definition in `custom_fields` |
| `REQ_CUSTOM_DUPLICATE` | the later `custom_fields/N/id` | Two definitions share an id |
| `REQ_CUSTOM_CLASS` | `custom_fields/N/class` | The class is too low for the type: `text`, `log`, `stacktrace` and `json` need at least S2, and `binary` needs S3 |
| `REQ_PARAM_UNSUPPORTED` | `fields/N/params/<name>` | The catalog entry (or custom definition) doesn't accept that parameter. Custom fields accept only `max_bytes` |
| `REQ_PARAM_VALUE` | `fields/N/params/<name>` | `granularity` isn't a level of the field's ladder, or `lines`/`max_bytes` exceeds the entry's own maximum (`max_lines`, `max_bytes`; for a custom field, its definition's `max_bytes`, else 4096, or 262144 for `binary`) |

A custom definition that no field requests is allowed and has no effect.

An id the consumer doesn't know is an error, never ignored: an old consumer meeting a newer catalog's field refuses the request instead of collecting less (or more) than the host expects.

## Normalized form

A request that passes validation has one normalized form, which is what `prepare()` works from, what the audit record stores, and what `validate` vectors compare:

1. `budget` becomes `{ "max_bytes": <value or 32768> }` and `policy` is always present.
2. `custom_fields` is always present (`[]` when absent), in the order given.
3. Every field gets a `params` object holding, in addition to what was given:
   - `granularity`: the requested level, or the entry's default, when the entry has a ladder;
   - `lines`: the requested count, or the entry's `defaults.lines`, when the entry has one;
   - `max_bytes`: the requested cap, or the entry's `max_bytes`. A custom field's default is its definition's `max_bytes`, else 4096 (262144 for `binary`).
4. `purpose` stays only where it was given; it is never invented.
5. `extensions` is dropped.

Members keep their request order inside arrays; object key order doesn't matter, because comparisons use the canonical form.

## What the request does not decide

- **Consent.** A request can ask for S3 fields; whether they may be sent is decided by the consent token at `submit()` (MIN-006 warns early).
- **Destination.** The connector comes from the host's configuration (`icereport.toml`), never from the request, so a request can't redirect a report.
- **Region.** The host passes the region to the consent toolkit; the request has no location member, and icereport never infers one.

## Encoding

JSON as above, or deterministic CBOR with the same data model (see [README.md](README.md#conventions-shared-by-every-document)). The 65,536-byte limit applies to the JSON form; a CBOR request is limited to 49,152 bytes.
