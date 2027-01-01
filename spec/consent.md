# Consent: tokens, the ledger and the `submit()` gate

`submit()` sends nothing unless the host passes a **consent token** it minted after the user consented, and the token covers everything the draft would send under the rules that apply to the user (P1, threat-model goal G3). icereport never draws UI and never decides consent: the host draws the screens and records the user's answer; icereport supplies the token format, the ledger, the rule logic and the check. Schemas: [schema/token-1.schema.json](schema/token-1.schema.json), [schema/ledger-1.schema.json](schema/ledger-1.schema.json), [schema/consent-1.schema.json](schema/consent-1.schema.json). The `consent` conformance vectors pin every rule below.

## Flow

1. The host resolves the rule packs for the user's region ([rule-packs.md](rule-packs.md#resolution)) and shows the preview and the notice.
2. The user consents. The host mints a token (`icereport_consent::mint`) with its signing key, copying `destination` from the `destination_id` of the notice it showed, and appends a `grant` entry to its consent ledger.
3. The host calls `submit(draft, token, ledger, context, connector)`. The gate checks the token against the draft, the ledger, the resolved rules, the privacy signals, and the connector's capabilities and destination. On success `submit()` appends the `use` entry to the ledger **before** the connector runs, so a retry or a concurrent call with the same report token is refused inside `submit()`; the host then persists the ledger. On failure the ledger is unchanged and nothing reaches the connector.

The core has no clock, random source or storage: the host passes `now`, a fresh `nonce` per token and a fresh `receipt_id` per submission, and stores the ledger itself.

## Token: `icereport.token/1` {#token}

```json
{
  "schema": "icereport.token/1",
  "kid": "host-2026-12",
  "nonce": "00112233445566778899aabbccddeeff",
  "issued_at": "2026-12-27T10:00:00.000Z",
  "expires_at": "2026-12-27T10:10:00.000Z",
  "scope": "report",
  "draft": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "category": "crash",
  "classes": ["S0", "S1", "S2"],
  "destination": { "id": "github:example-org/example-app", "via": "direct" },
  "basis": "consent",
  "capture": { "method": "user_action", "preview": true },
  "notice": "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
  "profile": { "packs": ["strategy-a@0.1.0"], "region": "DE" },
  "separate": ["public_destination"],
  "subject": { "child": false, "parental_consent": false },
  "sig": "hmac-sha256:…"
}
```

| Member | Meaning |
| --- | --- |
| `kid` | Which of the host's signing keys signed it (1–64 of `A–Z a–z 0–9 . _ -`), so keys can rotate |
| `nonce` | 16 random bytes, lower-case hex, fresh for every token |
| `issued_at`, `expires_at` | `YYYY-MM-DDTHH:MM:SS.sssZ`, UTC; `expires_at` is after `issued_at` |
| `scope` | `report`: this one draft, used once. `standing`: any draft of `category` until it expires or is withdrawn, where every rule that applies allows standing consent |
| `draft` | `report` scope only: `sha256:` and the lower-case hex SHA-256 of the draft's RFC 8785 form, so the token covers exactly the preview the user saw. Absent for `standing` |
| `category` | The request category the user consented to |
| `classes` | The sensitivity classes granted, sorted, unique, at least one |
| `destination` | Where the user agreed to send, and through whom: the `destination_id` of the notice they saw ([below](#destination)) |
| `basis` | The lawful basis: `consent`, `legitimate_interest`, `contract` or `legal_obligation` (the rule-pack bases) |
| `capture` | `method`: `user_action`, `standing_setting` or `parental`; `preview`: whether the user saw the scrubbed preview |
| `notice` | `sha256:` and the hex SHA-256 of the notice text the user was shown |
| `profile` | The resolved rule packs (`id@version`, sorted) and the region (`DE`, `US-CA` or `unknown`) the host consented under |
| `separate` | Separate consents the user gave: `cross_border`, `sensitive_data`, `public_destination` (sorted, unique, may be empty) |
| `subject` | `child`: the host knows the user is under the resolved `age.child_under`; `parental_consent`: a parent consented |
| `sig` | `hmac-sha256:` and the unpadded base64url HMAC-SHA-256, under the key named by `kid`, of the RFC 8785 form of the token without `sig` |

Unknown members are errors. A signing key is at least 32 random bytes that only the host holds. A host with standing consent keeps it in its secret store. A host that asks for every report may instead make one at each start and hold it in memory only: an older token then fails the signature check, and the user is asked again. The key never crosses into a binary or a request (threat T37).

### Destination {#destination}

`{id, via}`, named by the connector, never by the host or the request:

- `id`: what receives the report, `{kind}:{name}` in lower case: `github:{owner}/{repo}`. GitHub ignores case in both names.
- `via`: how it gets there. `browser`: the user posts it, under their own account. `direct`: the app sends it. Otherwise the relay, as `{scheme}://{host}{:port}{path}` with a lower-case host, without the scheme's default port. The path counts, because one host can serve several relays. A relay address has no query ([render.md](render.md#config)).

Two destinations are the same when both members are equal, byte for byte. Another relay is another destination, because its operator can read the report; so is `direct` after `browser`, because the user agreed to post the report themselves. The route on GitHub (issue, comment, private vulnerability report) isn't part of it: the category decides that.

The host copies the member from the **notice** (`destination_id`, [notice.md](notice.md#output)), not from a connector, so the token names what the user was shown. If the host then passes `submit()` another connector, the gate refuses. This catches a mix-up, a changed configuration and a standing consent that outlives a move. It doesn't stop a dishonest host, which holds the signing key. A renamed or transferred repository keeps its old name here until the host's configuration changes.

## Ledger: `icereport.ledger/1` {#ledger}

A local, append-only, hash-chained log of grants, uses and withdrawals. The host stores and reloads it (the core has no filesystem) and can export it as proof of consent (GDPR Art. 7(1)); it holds no field values and no identity.

```json
{
  "schema": "icereport.ledger/1",
  "entries": [
    { "seq": 1, "at": "2026-12-27T10:00:00.000Z", "event": "grant", "nonce": "0011…eeff", "scope": "report",
      "category": "crash", "classes": ["S0", "S1", "S2"],
      "destination": { "id": "github:example-org/example-app", "via": "direct" }, "expires_at": "2026-12-27T10:10:00.000Z",
      "prev": "sha256:0000…0000", "hash": "sha256:…" },
    { "seq": 2, "at": "2026-12-27T10:01:00.000Z", "event": "use", "nonce": "0011…eeff",
      "receipt_id": "01j9zq4v7e3k8m2n5p6r7s8t9v", "prev": "sha256:…", "hash": "sha256:…" },
    { "seq": 3, "at": "2026-12-28T09:00:00.000Z", "event": "withdraw", "nonce": "*", "prev": "sha256:…", "hash": "sha256:…" }
  ]
}
```

- `seq` counts from 1 with no gaps; `at` never goes backwards and is never after `now`.
- `prev` is the previous entry's `hash` (64 zeros for the first); `hash` is `sha256:` and the SHA-256 of the RFC 8785 form of the entry without `hash`. A broken chain is `LEDGER_CHAIN`. The chain shows accidental or partial edits; it is not a signature, because the ledger must stay verifiable by someone without the host's key. It therefore can't detect a truncated tail (a deleted last `use` or `withdraw` entry): the host's storage must be append-only or backed up (threat T31).
- `withdraw` names one grant's `nonce`, or `*` for every grant before it. Withdrawing takes one call, the same as granting (`withdrawal: as_easy_as_grant`).

## The gate {#gate}

Inputs: the draft, the token (or none), the ledger, the configured rule packs and the region, the signals the host read, the connector's capabilities (`private`, `self_hosted`, `country`) and [destination](#destination), the verification keys by `kid`, optionally the notice digest the host showed, `now` and a `receipt_id`.

The gate runs in three stages and stops after the first stage that reports an error. Errors are `{code, path}` with a JSON Pointer into the gate's input (`/token/…`, `/draft/…`, `/ledger/<i>/…`, `/rule_packs/<i>`, `/region`, `/signals/<i>`, `/connector_caps`), sorted by path then code, and never carry a value.

**1. Shape.** No token: `CONSENT_TOKEN_MISSING` at `/token`. A token member missing, malformed or unknown: `CONSENT_TOKEN_SHAPE` at that member (`/token` for a token that isn't an object). A draft that isn't `icereport.draft/1`: `CONSENT_DRAFT_SHAPE`. A ledger entry that is malformed, out of order or later than `now`: `LEDGER_SHAPE`; a broken chain: `LEDGER_CHAIN` (the first bad entry is reported; later entries can't be trusted). A rule pack the build doesn't ship or a pack set that can't be resolved (a missing or ambiguous `extends` base, no pack covering the region): `CONSENT_PACKS`; a malformed region: `CONSENT_REGION`; a malformed receipt id: `CONSENT_RECEIPT`; a `now` outside the years 0000–9999: `CONSENT_NOW` at `/now` (a ledger can't spell such a time, and an entry it couldn't reload would block every later submission).

**2. Signature.** An unknown `kid` or a wrong `sig`: `CONSENT_SIGNATURE` at `/token/sig`, alone. Nothing in a token is trusted before this check.

**3. Rules.** Every rule that fails is reported:

| Code | Path | Fails when |
| --- | --- | --- |
| `CONSENT_PROFILE` | `/token/profile` | The token's packs or region differ from the gate's resolution |
| `CONSENT_NOT_YET_VALID` | `/token/issued_at` | `now` is before `issued_at` |
| `CONSENT_EXPIRED` | `/token/expires_at` | `now` is at or after `expires_at` |
| `CONSENT_TTL` | `/token/expires_at` | The lifetime exceeds `max_token_ttl_seconds` (report scope) or `standing_max_days` (standing scope) |
| `CONSENT_SCOPE` | `/token/scope` | Standing scope where the rules allow no standing consent (`standing_max_days` absent), a granted class needs per-report consent, or the subject is a child |
| `CONSENT_CATEGORY` | `/token/category` | The token's category isn't the draft's |
| `CONSENT_DESTINATION` | `/token/destination` | The token's destination isn't the connector's |
| `CONSENT_DRAFT` | `/token/draft` | Report scope, and the digest isn't the draft's |
| `CONSENT_CLASS` | `/draft/fields/<i>` | A kept field's class isn't in the token's `classes` (the token is narrower than the draft) |
| `CONSENT_CLASS_BLOCKED` | `/draft/fields/<i>` | A kept field's class isn't allowed by the resolved rules, or the subject is a child and the field is S3 or S2 free text |
| `CONSENT_BASIS` | `/token/basis` | The basis isn't allowed for every granted class |
| `CONSENT_PREVIEW` | `/token/capture` | The rules require a preview and `capture.preview` is false |
| `CONSENT_NOTICE` | `/token/notice` | The host passed the notice digest it showed and the token's differs |
| `CONSENT_SEPARATE` | `/token/separate` | A separate consent the rules require for this submission is missing: `public_destination` for a connector that isn't private; `cross_border` when the rules flag cross-border sending and the connector's country isn't the region's (an unknown region or country counts as cross-border); `sensitive_data` when an S3 field is kept |
| `CONSENT_CHILD` | `/token/subject` | The subject is a child, the rules require parental consent, and there is none |
| `CONSENT_SIGNAL` | `/signals/<i>` | A signal with effect `block_all` is present, or one with `block_standing` or `require_per_report` and the token is standing |
| `CONSENT_CONNECTOR` | `/connector_caps` | The rules allow self-hosted connectors only and this one isn't; the category is private-only and the connector isn't private; or the rules require an in-country connector and its country isn't the region's |
| `CONSENT_FINDING` | `/draft/findings/<i>` | A finding is `blocking` (policy `strict`) |
| `CONSENT_NOT_RECORDED` | `/token/nonce` | The ledger has no `grant` for the token's nonce, or the grant recorded a different scope, category, classes, destination or expiry |
| `CONSENT_WITHDRAWN` | `/token/nonce` | The grant was withdrawn (by nonce, or by `*` after it) |
| `CONSENT_REPLAYED` | `/token/nonce` | Report scope, and the ledger already has a `use` of this nonce |

A token narrower than the draft is refused, not quietly applied: the user consented to one preview, so the host either asks for the wider class or prepares a draft without the field (finding MIN-006 warns at `prepare()`).

## Decision: `icereport.consent/1` {#decision}

On success the gate returns the decision, and `submit()` hands the connector the consented draft with it:

```json
{
  "schema": "icereport.consent/1",
  "receipt_id": "01j9zq4v7e3k8m2n5p6r7s8t9v",
  "nonce": "00112233445566778899aabbccddeeff",
  "scope": "report",
  "category": "crash",
  "classes": ["S0", "S1", "S2"],
  "destination": { "id": "github:example-org/example-app", "via": "direct" },
  "fields": ["app.version", "error.stacktrace"],
  "profile": { "packs": ["strategy-a@0.1.0"], "region": "DE" },
  "ledger_entry": { "seq": 2, "at": "…", "event": "use", "nonce": "…", "receipt_id": "…", "prev": "sha256:…", "hash": "sha256:…" }
}
```

`fields` lists the kept fields in draft order. `ledger_entry` is the `use` entry `submit()` appended. The receipt id is random and has no link to identity; connectors use it for `withdraw(receipt)` where the destination allows it (Phase 3).

## Conformance vectors

`consent` vectors (vectors.md) give `draft`, `token` (absent for no token), `ledger` (the entries array; absent for an empty ledger), `rule_packs`, `region` (absent for `unknown`) and `connector_caps` (absent for `{ "private": false, "self_hosted": false, "country": null }`), plus these optional members, added to the vector schema under the freeze's rule for optional inputs: `keys` (`kid` → hex key; absent for the suite key below), `signals` (signal names), `notice` (the digest the host showed), `destination` (the connector's; absent for `{ "id": "github:example-org/example-app", "via": "direct" }`). `fixed` gives `now` and `receipt_id`. Output on success: `{ "decision": … }`.

The suite's signing key is `kid` `suite-1`, the 32 bytes `00 01 02 … 1f`. It is public, so it exists only in conformance runners: the runner entry point (`conformance::decide_input`, behind the non-default `conformance` feature) has no built-in key, and reports a malformed runner input as `CONSENT_INPUT` instead of aborting.
