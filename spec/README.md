# icereport specification

The spec is icereport's real contract. The Rust core is its reference implementation; every binding and port must agree with it, and the conformance vectors prove that they do.

| Document | What it defines | Version id |
| --- | --- | --- |
| [request.md](request.md), [schema/request-1.schema.json](schema/request-1.schema.json) | The wire request a host sends to `prepare()` | `icereport.request/1` |
| [catalog.md](catalog.md), [catalog/fields.json](catalog/fields.json), [schema/catalog-1.schema.json](schema/catalog-1.schema.json) | Standard field ids, sensitivity classes, value types, granularity ladders | `icereport.catalog/1` |
| [profiles.md](profiles.md), [catalog/profiles.json](catalog/profiles.json), [schema/profiles-1.schema.json](schema/profiles-1.schema.json) | Category baselines that minimization findings measure against | `icereport.profiles/1` |
| [rule-packs.md](rule-packs.md), [schema/rulepack-1.schema.json](schema/rulepack-1.schema.json), [`../rule-packs/`](../rule-packs/) | Jurisdiction and strategy rule packs | `icereport.rulepack/1` |
| [draft.md](draft.md), [schema/draft-1.schema.json](schema/draft-1.schema.json) | What `prepare()` returns: the scrubbed payload, redaction ledger and findings | `icereport.draft/1` |
| [consent.md](consent.md), [schema/token-1.schema.json](schema/token-1.schema.json), [schema/ledger-1.schema.json](schema/ledger-1.schema.json), [schema/consent-1.schema.json](schema/consent-1.schema.json) | Consent tokens, the consent ledger, the `submit()` gate and its decision | `icereport.token/1`, `icereport.ledger/1`, `icereport.consent/1` |
| [notice.md](notice.md), [strings/en.json](strings/en.json) | The plain-language notice and its localizable string tables | `icereport.notice/1`, `icereport.strings/1` |
| [caps.md](caps.md), [caps/](caps/) | Caps intake: the allowlists that rebuild attachments from the Caps libraries | `icereport.caps-allowlist/1` |
| [signals.md](signals.md) | Privacy signals (GPC, OS diagnostics, managed policy, GPP) and how platform values map to them | — |
| [render.md](render.md), [schema/http-1.schema.json](schema/http-1.schema.json) | Connectors: request descriptions, GitHub issue rendering and transport modes | `icereport.http/1`, `icereport.relay/1` |
| [relay.md](relay.md) | The self-host relay's protocol and checks | `icereport.relay/1`, `icereport.relay-response/1` |
| [vectors.md](vectors.md), [schema/vector-1.schema.json](schema/vector-1.schema.json), [vectors/](vectors/) | Conformance vectors: layout, canonical encoding, comparison | `icereport.vector/1` (frozen at the Phase 0 gate) |

The threat model is in [`../docs/threat-model.md`](../docs/threat-model.md).

Key words **must**, **must not**, **should** and **may** are used as in RFC 2119.

## Conventions shared by every document

**Encoding.** Every document is UTF-8 JSON (RFC 8259). Producers **must not** emit duplicate object keys; consumers **must** reject a document with duplicate keys, because parsers disagree on which one wins.

**Canonical form.** Wherever two implementations must produce byte-identical output (vector outputs, fingerprints, hashes), the output is serialized with the JSON Canonicalization Scheme (RFC 8785, "JCS"): keys sorted by UTF-16 code units, no insignificant whitespace, shortest number form. To keep JCS unambiguous across languages, **outputs never contain non-integer numbers**; any ratio or confidence is an integer (for example per-mille, `0`–`1000`), and integers stay within ±(2^53 − 1).

**CBOR.** The same data model may be carried as CBOR (RFC 8949) for size. A CBOR encoding **must** be deterministic (RFC 8949 §4.2.1: preferred integer and length forms, map keys in bytewise lexicographic order of their encodings, definite lengths), use only major types 0–5 and 7 (no tags; `true`, `false` and `null` only from the simple values), and carry text as UTF-8 text strings, never byte strings, except for fields whose catalog type is `binary`. A CBOR document and its JSON twin are the same document.

**Identifiers.**
- Field ids are dotted lower-case segments: `^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`, at most 96 characters. Ids beginning with `x.` are custom fields (see the catalog); all other prefixes are reserved for the standard catalog.
- Finding codes are `MIN-NNN`; error codes are upper snake case with a document prefix (`REQ_`, `VEC_`, `PACK_`).
- Document ids and versions follow `icereport.<kind>/<major>`. A major version changes only with an incompatible change. Catalog, profile and rule-pack *contents* also carry a semantic version (`"version": "1.0.0"`) so additions don't need a new major.

**Unknown members.** Request, catalog, profile and rule-pack documents are closed: an unknown member is an error (`additionalProperties: false`), so a typo can never silently widen collection. The one exception is a member named `x_…` inside an `extensions` object, which consumers ignore.

**Sizes.** Hard limits are part of the spec, not an implementation detail; each document lists its own. A document over a hard limit is rejected before it is parsed further.

## Versioning and compatibility

- A new standard field, category, rule-pack element or vector kind is a **minor** change to the content version. Old consumers reject the unknown id with a clear error; they never ignore it.
- Removing or renaming anything, or changing a field's sensitivity class to a *lower* class, is a **major** change.
- Raising a field's class (for example S1 to S2) is allowed in a minor change, because it only makes the system stricter.

## Validating

The JSON Schemas use draft 2020-12. In the lab, `scripts/gate.sh` validates every schema, example, catalog, profile, rule pack and vector (`check-jsonschema`), and the `icereport-spec` crate's tests check the cross-references a schema can't express (every profile field exists in the catalog, every vector id is unique, and so on).
