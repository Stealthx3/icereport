# Conformance vectors: `icereport.vector/1`

One shared set of input/output vectors proves that every binding and port behaves the same. A vector gives an input, fixes everything that would otherwise be random or time-dependent, and states the exact expected result. An implementation passes a vector when its result, serialized canonically, is **byte-identical** to the vector's `expect`, and no canary appears in any output.

Schema: [schema/vector-1.schema.json](schema/vector-1.schema.json). Vectors: [vectors/](vectors/).

**This format is frozen** (Phase 0 gate, accepted 2026-12-26). After the gate, the envelope, the kinds, their inputs, the fixed values and the comparison rules change only with a new major version (`icereport.vector/2`). Adding vectors, adding a kind's output schema, and adding *optional* input members are not changes to the format.

## Layout

```
spec/vectors/
  validate/<id>.json
  prepare/<id>.json
  render/<id>.json
  consent/<id>.json
```

- One vector per file; the file name is the vector's `id`, and the folder is its `kind`.
- Ids are lower-case kebab-case, unique across the suite, and never reused: a retired vector's id stays retired.
- Every leak ever found becomes a `prepare` vector tagged `regression` **before** it is fixed (CLAUDE.md), and is never removed.

## Envelope

| Member | Required | Meaning |
| --- | --- | --- |
| `schema` | yes | `icereport.vector/1` |
| `id` | yes | Unique id; the file name |
| `kind` | yes | `validate`, `prepare`, `render` or `consent` |
| `description` | yes | What the vector checks, in one or two sentences |
| `spec` | yes | The spec sections it pins down (`request.md#validation`) |
| `requires` | no | Minimum catalog, profile and rule-pack versions. A consumer with older contents reports the vector **skipped**, never passed |
| `fixed` | per kind | `report_key` (pseudonym HMAC key, 32 bytes hex), `now` (RFC 3339 UTC, milliseconds), `nonce` (16 bytes hex), `receipt_id` (26 base-32 characters) |
| `input` | yes | Kind-specific, below |
| `expect` | yes | `{ "outcome": "ok", "output": {…} }` or `{ "outcome": "error", "errors": [{ "code", "path" }, …] }` |
| `canaries` | no | Planted fake identifiers that must not appear in any output |
| `tags` | no | Free labels: `canary`, `evasion`, `regression`, `locale-de`, … |

## Kinds

| Kind | Input | Output on `ok` | Fixed values | Output schema defined in |
| --- | --- | --- | --- | --- |
| `validate` | `request` (any JSON value) or `request_text` (the raw document) | `{ "request": <normalized request> }` ([request.md](request.md#normalized-form)) | none | Phase 0 (this spec) |
| `prepare` | `request`, `values` (by field id, encoded per [catalog.md](catalog.md#value-encoding)), `known_values`, `allowlist` | `{ "draft": … }`: the scrubbed payload, redaction ledger and findings | `report_key`, `now`, `nonce` | Phase 1 (`icereport.draft/1`) |
| `render` | `draft`, `connector` (`id`, `config`) | `{ "http": … }`: the HTTP request description the host would execute | as needed | Phase 3 (`icereport.http/1`, [render.md](render.md#http)) |
| `consent` | `draft`, `token`, `ledger`, `rule_packs` (`id@version`), `region`, `connector_caps`; optional `keys`, `signals`, `notice` (added in Phase 2) and `destination` (added in Phase 4) ([consent.md](consent.md#conformance-vectors)) | `{ "decision": … }`: accepted, with what may be sent | `now`, `receipt_id` | Phase 2 (`icereport.consent/1`, [consent.md](consent.md#decision)) |

Until a kind's output schema exists, its vectors may only expect `error` outcomes whose codes are already defined; an `ok` vector for that kind waits for the schema.

## How a runner executes a vector

1. Load the catalog, profiles and rule packs the implementation ships. If they're older than `requires`, report **skipped**.
2. Replace the implementation's random and clock sources with `fixed`. An implementation that can't do this for a value can't pass the vectors that fix it; it must not fake them.
3. Run the operation the kind names, with `input`.
4. Build the result object: `{ "outcome": "ok", "output": … }` or `{ "outcome": "error", "errors": […] }`, errors sorted by `path` (bytewise) then `code`, each error reduced to `code` and `path`.
5. Serialize the result and `expect` with RFC 8785 (JCS) and compare the bytes.
6. Search every output for every canary, case-insensitively after Unicode NFKC: the result, any human-readable error detail, any ledger or audit record, and anything the implementation logged. A hit fails the vector, even if step 5 passed.

A runner reports per vector: `pass`, `fail` (with both canonical forms), or `skipped` (with the reason). The suite passes when nothing fails; skipped vectors are listed in the report.

## Canonical comparison

- **Encoding:** RFC 8785 (JCS), UTF-8, on both sides. Never compare pretty-printed JSON or rely on key order.
- **Numbers:** outputs contain only integers within ±(2^53 − 1); a non-integer number in an output is itself a failure.
- **Strings:** compared as code points after JCS escaping. Implementations must not normalize output strings beyond what the spec's scrubber stages do; NFKC applies to scrubber input, not to the comparison.
- **Errors:** only `code` and `path` are compared. Human-readable detail may differ between implementations but must not contain canaries or raw values.
- **Binary values:** base64 (RFC 4648 §4, with padding) inside JSON, as in the value encoding.

## Determinism rules for implementations

These follow from byte-identical comparison and bind every implementation:

- No output may depend on hash-map iteration order, locale, time zone, thread scheduling or the host's random source when `fixed` provides the value.
- Pseudonyms derive from `report_key` only, so the same input yields the same `<EMAIL#1>` everywhere.
- Lists in outputs have a defined order (request order for fields; offset order for ledger entries; code then path for findings), stated where each output schema is defined.

## Writing vectors

- Use synthetic values only, never real ones (PII Redaction Standard). Canaries look like the identifier they test (`canary.user.7f3a@example.com`), use the reserved example.com, example.org and example.net domains (RFC 2606) and documentation address ranges (RFC 5737, RFC 3849), and are unique per vector.
- Prefer many small vectors over a few large ones: a failing small vector names its own fault.
- `tools/check_spec.py` (run by `scripts/gate.sh`) checks every vector against the schema, that ids are unique and match their file names, that each sits in its kind's folder, and that no canary appears in its own `expect`.
