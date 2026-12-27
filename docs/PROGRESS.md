# icereport progress

The public progress page. Each phase ends at a gate the maintainer must approve before the next one starts. Durations are planning estimates.

**Last updated:** 2026-12-26 · Roadmap with task checkboxes: [PLAN.md](PLAN.md) (the generated page is `docs/progress/index.html`)

| Phase | Scope | Estimate | Status | Gate result |
| --- | --- | --- | --- | --- |
| 0 · Foundations | Wire schema, field catalog, category profiles, threat model, rule-pack format, workspace and CI, licenses, dev lab guest | 2 weeks | Done | Accepted 2026-12-26; vector format frozen |
| 1 · Core and scrubber | `prepare()`/`Draft`, pull-only collectors, scrubber stages 1 to 6 plus the allowlist, redaction ledger, MIN-001 to MIN-008, corpus and canary harness, fuzzing | 6 weeks | In progress | — |
| 2 · Consent toolkit | ConsentToken, ledger, notice generator, signal readers, rule packs (Strategy A, GDPR, US states, COPPA, DPDP, PIPL), children and health modes | 4 weeks | Not started | — |
| 3 · GitHub connector and relay | Sans-I/O connector, relay / direct token / prefilled URL modes, issue rendering, dedupe, private security route, self-host relay template | 3 weeks | Not started | — |
| 4 · Bindings and packaging | C ABI and WASM, Argosy Desktop and Icefin Player bindings, then Kotlin, Swift, Python, .NET, Go, Flutter, React Native; platform matrix CI | 5 weeks | Not started | — |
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
