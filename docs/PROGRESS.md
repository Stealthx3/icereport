# icereport progress

The public progress page. Each phase ends at a gate the maintainer must approve before the next one starts. Durations are planning estimates.

**Last updated:** 2026-12-25 · Roadmap with task checkboxes: [PLAN.md](PLAN.md) (the generated page is `docs/progress/index.html`)

| Phase | Scope | Estimate | Status | Gate result |
| --- | --- | --- | --- | --- |
| 0 · Foundations | Wire schema, field catalog, category profiles, threat model, rule-pack format, workspace and CI, licenses, dev lab guest | 2 weeks | In progress (started 2026-12-24) | — |
| 1 · Core and scrubber | `prepare()`/`Draft`, pull-only collectors, scrubber stages 1 to 6 plus the allowlist, redaction ledger, MIN-001 to MIN-008, corpus and canary harness, fuzzing | 6 weeks | Not started | — |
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
