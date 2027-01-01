# icereport progress

The public progress page. Each phase ends at a gate the maintainer must approve before the next one starts. Durations are planning estimates.

**Last updated:** 2027-01-01 · Roadmap with task checkboxes: [PLAN.md](PLAN.md) (the generated page is `docs/progress/index.html`)

| Phase | Scope | Estimate | Status | Gate result |
| --- | --- | --- | --- | --- |
| 0 · Foundations | Wire schema, field catalog, category profiles, threat model, rule-pack format, workspace and CI, licenses, dev lab guest | 2 weeks | Done | Accepted 2026-12-26; vector format frozen |
| 1 · Core and scrubber | `prepare()`/`Draft`, pull-only collectors, scrubber stages 1 to 6 plus the allowlist, redaction ledger, MIN-001 to MIN-008, corpus and canary harness, fuzzing | 6 weeks | Done | Accepted 2026-12-27 (see below) |
| 2 · Consent toolkit | ConsentToken, ledger, notice generator, signal readers, rule packs (Strategy A, GDPR, US states, COPPA, DPDP, PIPL), children and health modes | 4 weeks | Done | Accepted 2026-12-27 (see below) |
| 3 · GitHub connector and relay | Sans-I/O connector, relay / direct token / prefilled URL modes, issue rendering, dedupe, private security route, self-host relay template | 3 weeks | Built; the gate waits for its end-to-end run ([E2E.md](E2E.md)) | — |
| 4 · Bindings and packaging | C ABI and WASM, Argosy Desktop and Icefin Player bindings, then Kotlin, Swift, Python, .NET, Go, Flutter, React Native; platform matrix CI | 5 weeks | In progress (from 2026-12-31) | — |
| 5 · Hardening and v1.0 | External review, disclosure generators, docs and integration guides, SBOM, SLSA provenance, signed releases | 3 weeks | Not started | — |

## Gate checks

| Gate | Pass criteria |
| --- | --- |
| 0 | Spec and threat model reviewed; conformance-vector format frozen |
| 1 | Recall targets met on the corpus; zero canary leaks; nightly fuzzing running |
| 2 | Golden tests pass for every rule pack; `submit()` refuses missing, narrow, expired or replayed tokens |
| 3 | End-to-end report filed on a test repo through all three transport modes |
| 4 | Conformance suite byte-identical on every binding and platform |
| 5 | Zero known leaks; review findings closed; core under 1.5 MB per target |

## Phase 2 gate (2026-12-27)

**Decision: accepted by the owner on 2026-12-27** ("Accept, start Phase 3"; sitting queue row 81). All Phase 2 PRs merged; the full Fuzz run on `main` (52154914467) passed all four targets.

Pass criteria: golden tests pass for every rule pack; `submit()` refuses missing, narrow, expired or replayed tokens. The gate is the maintainer's; the evidence (each step a PR to the coordinating session: #8 crypto and #11 the fuzz build fix, both merged; #9 consent gate, #10 rule packs, #12 notices, #13 signals, #15 review fixes, and this PR):

| Check | Result |
| --- | --- |
| Golden tests for every rule pack | 60 `consent` vectors byte-identical, written by `tools/gen_consent_vectors.py` (an independent Python implementation of the signature, draft digest and ledger chain, expectations by hand, drafts from real `prepare` vectors). Per pack: Strategy A 45 vectors, `gdpr` 9, `us-states` 5, `pipl` 3, `coppa` 2, `dpdp` 2, `children-mode` 2, `health-mode` 2, each pack with at least one accepted and one refused case; plus an unknown-region vector over three packs and two vectors showing a restricted mode never resolves on its own (`pack-mode-alone-*`). Golden **notices** for all 8 packs and an unknown region (`crates/icereport-consent/tests/golden/`) |
| `submit()` refuses a missing token | Vector `consent-err-token-missing`; `tests/submit.rs` through the public API |
| … a narrow token | Vector `consent-err-narrow-class` (an S1 token, a draft with S2): refused with `CONSENT_CLASS`, not quietly applied; `tests/submit.rs` |
| … an expired token | Vectors `consent-err-expired`, `consent-err-ttl`, `consent-err-not-yet-valid`; `tests/submit.rs` |
| … a replayed token | Vectors `consent-err-replayed`, `consent-err-withdrawn`, `consent-err-not-recorded`; `tests/submit.rs`: `submit()` records the use in the ledger *before* the connector runs, so the second submission is refused inside `submit()` with no help from the host (a retry or a concurrent call on the same ledger alike) |
| Forged or edited tokens | `consent-err-signature-edited`, `-unknown-kid`, `-wrong-key`; a token is trusted only after its HMAC verifies |
| A refused draft never reaches a connector | `tests/submit.rs`: the counting connector is called once, for the one accepted submission; `Consented` can only come from the gate |
| Review hardening (#15) | The vector runner sits behind a non-default `conformance` feature, with no built-in key and errors instead of panics; a `now` outside the years 0000–9999 is refused before anything is written; notice placeholders are filled in one pass. Residual risk recorded in T31: the unkeyed ledger chain can't detect a truncated tail |
| Signals | Every signal has golden vectors (`signal-*`, `pack-*-gpc`) |
| Runner check | Changing an expected result makes the runner fail (checked once by hand) |
| Crypto | One SHA-2/HMAC implementation (RustCrypto `sha2`/`hmac`), every `prepare` vector unchanged (PLAN 2.6, the coordinator's condition on #3) |
| `scripts/gate.sh` in `lab-icereport-main` | PASS: spec checks and generators current, fmt, clippy `-D warnings`, tests, wasm build, fuzz targets build, core purity, cargo-deny, cargo-audit |
| PII scan (devkit 1.2.0) | Clean |

Nightly fuzzing (from Phase 1): the first run dispatched on `main` failed to *build* (a prebuilt musl `cargo-fuzz` defaulted to a target the toolchain lacked; no fuzzing ran). #11 fixed it (merged as cca0412); a 120-second run on its branch built and passed all four targets.

Scope notes: every rule pack is `draft` until the open question on outside counsel is answered. GPP strings aren't parsed yet (the host passes its decoded opt-out); platform signal reads are the bindings' (Phase 4).

## Phase 1 gate (2026-12-26)

**Decision: accepted by the owner on 2026-12-27** ("Accept, start Phase 2"; sitting queue row 80).

Pass criteria: recall targets met on the corpus; zero canary leaks; nightly fuzzing running. The gate is the maintainer's; the evidence (each step reviewed and merged by the coordinating session: #2, #3, #4, #5, #6 and this phase's last PR):

| Check | Result |
| --- | --- |
| Recall on the labeled corpus (4,000 samples, 25 locales; `crates/icereport-core/tests/corpus.rs`) | Known values 100 % (target 100 %); paths, emails, IPs, MACs, UUIDs, prefixed secrets, URL userinfo 100 % (≥ 99.9 %); cards, IBANs, checksummed national ids 100 % (≥ 99.9 %); phones and unprefixed secrets 100 % (≥ 99 %) |
| Canary leaks | 0 across the corpus, the evasion suite (22 cases), 40 `prepare` vectors and the fuzz canary oracle |
| Over-redaction | 4,000 PII-free log and trace lines 100 % byte-identical (target ≥ 97 %) |
| Injection property (proptest) | 512 cases per test run; 300,000 run once in the guest without a failure |
| Leaks found during the phase | 13, each a `prepare` vector tagged `regression` committed before its fix (#6; the PR's commit list shows the order) |
| Fuzzing | 4 cargo-fuzz targets with the canary oracle (`fuzz/`, `scripts/fuzz.sh`); 15 minutes each in `lab-icereport-main` on 26 Dec, no crash and no leak: `json_roundtrip` 34.5 M runs, `request_parse` 23.0 M, `prepare_input` 3.2 M, `scrub_canary` 0.40 M |
| Nightly fuzzing | `.github/workflows/fuzz.yml`, daily at 03:17 UTC and on demand, 15 min per target; it can first run once this PR is on `main` (scheduled workflows run from the default branch) |
| Conformance | 28 `validate` + 40 `prepare` vectors byte-identical; the request-level findings cross-checked by a second (Python) implementation |
| `scripts/gate.sh` in `lab-icereport-main` | PASS: spec checks and generators current, fmt, clippy `-D warnings`, tests, wasm build, fuzz targets build, core purity, cargo-deny, cargo-audit |
| PII scan (devkit 1.2.0) | Clean |

Scope notes: the pull-only platform collectors moved to Phase 4 task 4.2 (accepted by the coordinator, 26 Dec; 0.x scope unchanged). Known limits for the threat model's residual risks are in `docs/DECISIONS.md` (26 Dec).

## Phase 0 gate (2026-12-25)

**Result: accepted by the maintainer on 2026-12-26.** `icereport.vector/1` is frozen. Schedule: a consumer-ready 0.x for the IceSuite 2.0 apps, then v1.0 after the external review.

Pass criteria: spec and threat model reviewed by the maintainer; conformance-vector format frozen. Both are the maintainer's to give; the evidence:

| Check | Result |
| --- | --- |
| Wire schema `icereport.request/1` | [spec/request.md](../spec/request.md), schema, 5 example requests |
| Field catalog 1.0.0 | 50 fields, S0–S3 ([spec/catalog.md](../spec/catalog.md)) |
| Category profiles 1.0.0 | 8 categories; every baseline under its fingerprint threshold ([spec/profiles.md](../spec/profiles.md)) |
| Rule-pack format | Schema and a draft Strategy A pack ([spec/rule-packs.md](../spec/rule-packs.md)) |
| Conformance-vector format | [spec/vectors.md](../spec/vectors.md), proposed for freezing; 28 `validate` vectors |
| Threat model 0.1 | [threat-model.md](threat-model.md): 50 threats, 5 residual risks for the maintainer |
| `scripts/gate.sh` in `lab-icereport-main` | PASS: spec checks clean and generators current, fmt, clippy `-D warnings`, tests (5), wasm build of the core crates, core purity (negative control fails as it should), cargo-deny, cargo-audit (0 advisories) |
| PII scan (devkit 1.2.0) | Clean |
| Repo check (Repo Structure v1.1) | Compliant |
