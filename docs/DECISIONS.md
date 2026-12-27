# Decision & action log

Settled decisions override the development plan (Repo Structure Standard §6). Entries are oldest first. Choices Claude made under the owner's standing delegation ("no approval questions", 16 Dec) are marked _by claude_ and stay open to the owner's veto. Open questions are at the end; notable work is in the action log, one section per phase.

## Settled decisions

- **2026-11-14** · decision · Default destination: GitHub Issues — _why:_ other connectors share the same interface
- **2026-11-14** · decision · Default consent strategy: Strategy A, the strictest common flow — _why:_ jurisdiction-adaptive and other strategies ship as opt-in profiles
- **2026-11-21** · decision · Project name: icereport. Replaces the working name "BRM". Crates `icereport-*`, config `icereport.toml`, schema `icereport.request/1`
- **2026-11-21** · decision · Core language: Rust — _why:_ one codebase for C ABI, WASM and UniFFI; memory-safe; no runtime
- **2026-11-21** · decision · License: MIT OR Apache-2.0 — _why:_ easiest to embed in any app, including closed-source
- **2026-11-21** · decision · Relay hosting: a self-host template (`icereport-relay`) — _why:_ each app owner deploys their own; no hosted service
- **2026-11-21** · decision · First consumers: Argosy Desktop and Icefin Player — _why:_ their bindings ship first in Phase 4, after the C ABI and WASM
- **2026-11-21** · decision · Default policy mode: `warn` — _why:_ findings are returned and the host decides; `strict` and `auto-trim` stay available
- **2026-11-21** · decision · NER and OCR plugins: after v1.0 — _why:_ launch relies on known-value matching, patterns and residual-risk findings
- **2026-11-21** · decision · Phase gates: stop at every gate — _why:_ push the phase, open a PR, wait for maintainer approval before the next
- **2026-11-21** · decision · Plan documents: local only (`planning/`, git-ignored) — _why:_ the public summary lives in the README, `docs/PLAN.md` and the progress page
- **2026-12-26** · decision · Phase 0 gate accepted by the owner ("Accept, schedule (a)", in the coordinating session; sitting queue row 77): spec and threat model reviewed, **`icereport.vector/1` frozen** (changes now need `icereport.vector/2`)
- **2026-12-26** · decision · Schedule (a): a **consumer-ready 0.x** for the IceSuite 2.0 apps (Phases 0–3, plus the C ABI and the IceBreaker and IceFin Player bindings from Phase 4), then **v1.0 after the external review** — _why:_ the plan's 23 weeks don't fit the suite's forecast; IceBreaker 2.0 waits for that 0.x, not for 1.0
- **2026-12-26** · decision · Repository `Stealthx3/icereport` created public and empty (owner's "Create all seven"); `main` pushed at e389a12; work now goes to the coordinating session as PRs — closes the 2026-11-21 open question on public vs private

## Log

### Pre-development (2026-11-21)

- **2026-11-21** · action · Development plan written and reviewed, then renamed to icereport
- **2026-11-21** · action · Repository scaffold created: README, CLAUDE.md, decision log, progress page, .gitignore, architecture image. License files and the Cargo workspace are Phase 0 tasks

### Phase 0 — Foundations (from 2026-12-24)

- **2026-12-24** · approval · "Proceed": the owner approved starting icereport (IceSuite Phase 3c), planned in November and never started
- **2026-12-24** · note · IceSuite context: the first consumers are IceFin Player and IceBreaker; the decision log's "Argosy Desktop" is IceBreaker's desktop client, and "Icefin Player" is IceFin Player. InputCaps 1.0 already ships an icereport attachment (`inputcaps-report-v1`). Readiness gates replace dates: the master plan's forecast (weeks 5–8, 1.0 around 15 Jan) is not a deadline, and icereport goes into the 2.0 apps only if it is ready
- **2026-12-25** · action · Local git repository created (`main`, root commit "chore: initial scaffold"), repo-local public identity, PII scan clean (one image checked by eye). No remote: creating `Stealthx3/icereport` is the owner's, parked in the suite's sitting queue (row 74) as public and empty — _by claude_, on the coordinating session's brief
- **2026-12-25** · decision · Renamed `docs/decision-log.md` to `docs/DECISIONS.md` and moved its tables to the standard's dated-entry format, with no content lost — _why:_ the Repo Structure Standard v1.1 and devkit's repo-check require that path; CLAUDE.md and the README now point to it — _by claude_, veto open
- **2026-12-25** · action · Standards vendored under `docs/standards/` (Repo Structure v1.1, PII Redaction v1.1, Token & Usage v1.3, Progress Bar v1.1, Post-Mortem v1.1, VM Lab v1.4); devkit 1.2.0 pinned in `.icesuite.json` — _by claude_, on the brief
- **2026-12-25** · decision · `docs/PROGRESS.md` stays as the hand-written public progress page CLAUDE.md asks for; the Progress Bar Standard's generated page (`docs/progress/index.html`, from `docs/PLAN.md`) sits beside it, and PROGRESS.md links it — _why:_ both are required (CLAUDE.md and the standard) and they don't conflict — _by claude_, veto open
- **2026-12-25** · decision · Spec documents are JSON (JSON Schema 2020-12), closed (unknown members are errors), with deterministic CBOR as an optional twin; outputs that must match across bindings use RFC 8785 canonical JSON and integers only — _why:_ byte-identical conformance needs one canonical form, and floats serialize differently across languages — _by claude_, veto open
- **2026-12-25** · decision · Request validation in two passes: document errors (REQ_TOO_LARGE, REQ_JSON, REQ_SCHEMA_ID, REQ_SHAPE) stop at the first and compare by code only; semantic errors are all reported with JSON Pointer paths, sorted — _why:_ JSON Schema validators locate errors differently, so only semantic paths can be byte-identical — _by claude_, veto open
- **2026-12-25** · decision · Custom field ids need three segments (`x.<app>.<name>`); free-text custom types need S2+ and binaries S3; custom fields can't be attachments — _why:_ two apps can't collide on `x.<name>`, and free text can't be declared S0 to dodge the scrubber — _by claude_, veto open
- **2026-12-25** · decision · Field catalog 1.0.0: 50 fields. S0/S1 values are type-validated and **dropped** (MIN-004), not redacted, when any detector hits; `time.occurred` is S1 (linkable to server logs); `media.playback`, `hw.gpu_driver`, `display.hdr`, `os.desktop` and `runtime.sandbox` added for IceFin Player and IceBreaker — _by claude_, veto open
- **2026-12-25** · decision · Fingerprint bits per S1 level and a per-category threshold for MIN-005; every profile's own baseline clears its threshold (checked by tools/check_spec.py) — _why:_ gives MIN-005 a concrete, testable rule; the additive estimate over-counts correlated fields, which errs toward warning — _by claude_, veto open
- **2026-12-25** · decision · `attach.inputcaps` accepts InputCaps 1.0's `inputcaps-report-v1` unchanged and scrubs it fully as JSON, keys included; this makes InputCaps' provisional attachment shape the agreed one — _why:_ no change needed on InputCaps' side; icereport re-scrubs whatever the producer redacted — _by claude_, veto open
- **2026-12-25** · decision · Category profiles 1.0.0 for eight categories (the plan's seven plus `security`, from the CRA row); `security` is private only; hosts can't extend profiles in 1.0 (open item) — _by claude_, veto open
- **2026-12-25** · decision · Rule packs are JSON files `rule-packs/<id>-<version>.json`, all `status: draft` until legal review; packs combine by taking the stricter value; unknown region → strictest. Strategy A 0.1.0 skeleton: per-report consent for every class, preview required, tokens live ≤ 1 h, children under 16 restricted, separate consent for cross-border and public destinations — _by claude_, veto open
- **2026-12-25** · decision · Conformance-vector format `icereport.vector/1`: one file per vector under `spec/vectors/<kind>/`, kinds validate/prepare/render/consent, fixed key/clock/nonce/receipt, JCS comparison of `{outcome, output|errors}`, canary search over every output; output schemas for prepare/render/consent arrive in Phases 1–3 without changing the format. Proposed for freezing at the Phase 0 gate — _by claude_, owner freezes it
- **2026-12-25** · decision · The core crates (spec, core, consent) have no third-party dependencies in Phase 0; `scripts/check-core-purity.sh` fails on std::fs/net/process/thread/env, async or unsafe in their sources and on any dependency outside `scripts/core-deps.allow`; `deny.toml` bans network and async crates workspace-wide for now — _why:_ CLAUDE.md engineering rules, P6, threat T72 — _by claude_, veto open
- **2026-12-25** · decision · Lab guest `lab-icereport-main` is a VM (VM Lab §2 rule 3: live console), debian13 base, 4 vCPU / 6 GB / 30 GB in VMDisks; LXC was close (plain userspace Rust) — _by claude_, veto open
- **2026-12-25** · action · Phase 0 built on `phase-0/foundations`: spec (request, catalog, profiles, rule packs, vectors), 28 validate vectors, threat model 0.1, Cargo workspace (8 placeholder crates), licences, CI workflow, lab guest, `scripts/gate.sh` — gate PASS in the guest; evidence in docs/PROGRESS.md
- **2026-12-26** · action · Synthetic canary from commit 14b36c3 allow-listed in `.pii-redaction.json` so full-history scans pass (no history rewrite); first CI run on `main` green (4 jobs)
- **2026-12-26** · approval · Phase 0 gate accepted with schedule (a); Phase 1 may start

### Phase 1 — Core and scrubber (from 2026-12-26)

- **2026-12-26** · decision · The core parses JSON with its own strict parser and writes RFC 8785 itself (`icereport-core::json`), with no dependency — _why:_ the spec needs duplicate-key refusal, document order for error paths, bounded nesting and byte-exact JCS, which general libraries don't give by default; it also keeps the core small (the 1.5 MB gate) and the dependency allow-list empty — _by claude_, veto open
- **2026-12-26** · decision · Pass 1 writes the request schema's rules out in Rust instead of embedding a JSON Schema validator; the vectors and `tools/check_spec.py` keep the two in step, and the fuzz targets (task 1.7) will compare them — _why:_ no validator crate is linear-time, dependency-free and small; the schema is closed and short — _by claude_, veto open
- **2026-12-26** · decision · Spec clarifications, without new behaviour for any existing vector: nesting deeper than 128 and a byte-order mark are `REQ_JSON`; a custom field's `max_bytes` param may not exceed its definition's cap (else 4096, or 262144 for binary) — _why:_ request.md left both open; bounded nesting bounds recursion (T40) — _by claude_, veto open
- **2026-12-26** · decision · Draft format `icereport.draft/1` (spec/draft.md): fields in request order with `kept`/`dropped`/`absent`, a ledger of placeholder positions in UTF-8 bytes of the scrubbed text (never originals), a summary by type, findings sorted by code then field, and the payload's RFC 8785 size — _by claude_, veto open
- **2026-12-26** · decision · Non-integer numbers inside `json` values travel as strings in their RFC 8785 (ECMAScript) form — _why:_ the frozen vector format allows only safe integers in outputs; a string keeps the value exactly — _by claude_, veto open
- **2026-12-26** · decision · Detectors are hand-written linear scanners, not a regex engine — _why:_ CLAUDE.md requires linear time; a regex crate costs most of the 1.5 MB core budget; each detector is small enough to read and test — _by claude_, veto open
- **2026-12-26** · decision · Core dependencies allowed: `unicode-normalization` (with `tinyvec`) for NFKC and `zeroize` for wiping raw values; SHA-256/HMAC is written in the core (FIPS 180-4 and RFC 4231 vectors pass) — _why:_ NFKC needs Unicode tables nobody should hand-copy; pseudonyms need only a keyed hash, and Phase 2 brings reviewed crypto for signing — _by claude_, veto open
- **2026-12-26** · decision · S1 fields asked for at a coarser granularity than their finest level are dropped as `unsupported` until generalization lands (1.4); binaries likewise until metadata stripping — _why:_ fail closed (P3); never send a finer value than the request promised — _by claude_, veto open
- **2026-12-26** · decision · Following the frozen vector format: a value for an unrequested field is ignored, never read, and wiped (not an error); known values have a seventh kind, `other` (type `IDENTIFIER`) — _by claude_, from spec/schema/vector-1.schema.json
- **2026-12-26** · approval · Coordinator merged #3 with one condition: the in-core SHA-256/HMAC is replaced by Phase 2's reviewed crypto crate, so there's one implementation (PLAN 2.6)
- **2026-12-26** · decision · Generalization (catalog.md#generalization): the host supplies the finest value and the core moves it down, recording `level` in the draft; coarser levels are string labels (bands, classes, cut timestamps); the host converts time zones to `UTC±HH:MM` and timestamps to UTC, because the core carries no time-zone database; model strings follow a `Vendor-Family-Model` word convention; an unreadable value is dropped (`type`) — _why:_ deterministic everywhere, never finer than requested — _by claude_, veto open
- **2026-12-26** · action · Scrubber stages 1–6 and the allowlist, `prepare()` and the draft built; 16 `prepare` vectors written by `tools/gen_prepare_vectors.py` from hand-written expectations (offsets computed, not taken from the Rust code) all pass, with the NFKC canary search; `scripts/gate.sh` PASS in the guest
- **2026-12-26** · action · Request validation built: `Request::parse` and `Request::from_value` (both passes, sorted errors, normalized form); all 28 `validate` vectors and the 5 example requests pass byte for byte; `scripts/gate.sh` PASS in the guest

## Open questions

- **2026-11-21** · open · Budget outside counsel to review Strategy A and the GDPR, US and COPPA rule packs? — needed before Phase 5
