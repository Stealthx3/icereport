# icereport — Plan to v1.0

icereport is a portable bug-report library with a Rust core. The host app declares exactly which fields it wants; icereport collects only those, scrubs identifying information, returns minimization findings, and submits only with a consent token the host minted. GitHub Issues is the default destination.

This file is the public summary of the development plan (which stays local, in `planning/`) and the roadmap the progress page is drawn from: phase tasks are checkboxes, ticked in the same commit as the work. Settled decisions are in [`DECISIONS.md`](DECISIONS.md) and override this file.

## 1. Principles (enforced in code)

| # | Principle | Enforcement |
| --- | --- | --- |
| P1 | The host owns consent and UI | No UI in the core; `submit()` needs a host-minted `ConsentToken` |
| P2 | Collect only what is asked, only when asked | Collectors run only inside a `ReportRequest`, for the fields it lists |
| P3 | Scrub before anything leaves memory | Connectors take only `ScrubbedPayload`, which only the scrubber can construct |
| P4 | Warn about excess, never hide it | Minimization findings are always returned; the host's decision is recorded |
| P5 | Portable by construction | One core, a C ABI, WASM, a language-neutral wire schema, one conformance suite |
| P6 | Private by default | No telemetry or phone-home; network code lives only in connectors, never in the core |

## 2. Phases

Each phase runs on branch `phase-N/<slug>`, meets its exit tests in the lab, goes to the coordinating session for review (by branch and commit range until the GitHub repository exists, then by PR), and stops at its gate, which is the owner's. Every phase ends with a refinement pass (IceSuite rule, 24 Dec).

Quality bar at every gate: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo deny check`, `cargo audit`, `icesuite pii scan` clean.

### Phase 0 — Foundations

Goal: the spec is the contract. Write it, model the threats, freeze the conformance-vector format, and stand up the workspace, CI and lab.

- [x] **0.1** Adopt the standards: devkit 1.2.0 pin, repo layout, decision log, usage plan, journal, progress page, PII config; vendor the standards under `docs/standards/`
- [x] **0.2** Wire schema `icereport.request/1` (JSON Schema, with CBOR mapping rules) and example requests
- [x] **0.3** Field catalog: standard field ids with sensitivity classes S0–S3, value types, granularity ladders and custom-field rules (`x.<app>.*`); InputCaps' attachment as the first attachment field
- [x] **0.4** Category profiles: baselines for `crash`, `ui`, `performance`, `data-integrity`, `network`, `install`, `security`, `custom`
- [x] **0.5** Threat model (`docs/threat-model.md`): assets, trust boundaries, actors, threats per stage, mitigations mapped to phases and tests
- [x] **0.6** Rule-pack format (`icereport.rulepack/1`): schema and a skeleton Strategy A pack
- [x] **0.7** Conformance-vector format (`icereport.vector/1`): layout, canonical encoding, comparison rules; frozen at the gate
- [x] **0.8** Rust workspace with the README's crate layout, licences (MIT OR Apache-2.0), toolchain pin, `deny.toml`; the core crates have no network, UI, filesystem or async runtime, checked by a test
- [x] **0.9** CI config: fmt, clippy `-D warnings`, tests, cargo-deny, cargo-audit, schema and vector validation, PII scan
- [x] **0.10** Dev lab guest (VM Lab Standard v1.4, disks in `VMDisks`) with the Rust toolchain, cargo-fuzz, cbindgen and wasm tooling; the quality bar runs in it
- [x] **0.11** Gate: spec and threat model ready for the owner's review; vector format frozen; quality bar clean in the guest

Exit tests: `scripts/gate.sh` passes in the guest; every example request and vector validates against its schema; `icesuite pii scan` clean.

Evidence (25 Dec): `docs/PROGRESS.md` → Phase 0 gate. **Accepted by the owner on 26 Dec**; `icereport.vector/1` is frozen.

### Phase 1 — Core and scrubber

- [x] **1.1** `prepare()` and `Draft`; request validation against the catalog (26 Dec: 28 `validate` and 16 `prepare` vectors pass; draft format `icereport.draft/1` in spec/draft.md)
- [x] **1.2** Host-supplied values, through `prepare()`'s `values` (done 26 Dec). **Accepted by the coordinator on 26 Dec:** the pull-only platform collectors move to 4.2. The core has no OS access (P6), so a collector can only live in a binding: it fills the `source: platform` fields the host left empty, through the same `values`, and the core treats its output like the host's. 4.2 is inside the 0.x scope (§3), so the 0.x scope is unchanged
- [x] **1.3** Scrubber stages: normalize, parse, known values, paths, patterns, secrets; the allowlist pass (26 Dec; frame-aware stack-trace parsing and more national-id and phone formats grow with the corpus in 1.6)
- [x] **1.4** Replacement modes and the redaction ledger (26 Dec: pseudonymize, redact, the ledger, and generalization down every granularity ladder, catalog.md#generalization)
- [x] **1.5** Minimization findings MIN-001 to MIN-008; `warn`, `strict` and `auto-trim` (26 Dec, draft.md#findings and #policies; MIN-006 warns on every S3 field until Phase 2's token)
- [x] **1.6** Synthetic corpus, canary harness, property tests, evasion suite (26 Dec: `tests/corpus.rs`, 4,000 labeled samples in 25 locales, every recall class at 100 % with zero canary leaks, PII-free text 100 % unchanged, 22-case evasion suite, proptest injection; 13 regression vectors)
- [x] **1.7** cargo-fuzz targets with the canary oracle; nightly fuzzing (26 Dec: 4 targets in `fuzz/`, shared oracles, `scripts/fuzz.sh`, `.github/workflows/fuzz.yml`)
- [x] **1.8** Gate: recall targets met on the corpus; zero canary leaks; nightly fuzzing running (evidence 26 Dec: `docs/PROGRESS.md` → Phase 1 gate; accepted by the owner 27 Dec)

### Phase 2 — Consent toolkit

- [x] **2.1** `ConsentToken` (signed, nonce, expiry, class scope) and the `submit()` gate
- [x] **2.2** Consent ledger (append-only, exportable)
- [x] **2.3** Notice generator with localizable strings
- [x] **2.4** Rule packs: Strategy A, GDPR, US states, COPPA, DPDP, PIPL; children and health modes
- [x] **2.5** Signal readers (GPC, OS diagnostics toggles, managed policy)
- [x] **2.6** Replace the core's own SHA-256/HMAC (`icereport-core::sha256`, pseudonyms) with the reviewed crypto crate chosen for 2.1, so the project has one implementation; every `prepare` vector stays byte-identical (coordinator's condition, 26 Dec)
- [x] **2.7** Gate: golden tests for every rule pack; `submit()` refuses missing, narrow, expired or replayed tokens (evidence 27 Dec: `docs/PROGRESS.md` → Phase 2 gate; accepted by the owner 27 Dec)

### Phase 3 — GitHub connector and relay

- [x] **3.1** Sans-I/O connector interface and the GitHub connector
- [x] **3.2** Issue rendering: escaping, mention and ref neutralizing, link defanging, body cap, fingerprint
- [x] **3.3** Transport modes: relay, direct token, prefilled URL
- [x] **3.4** Private security route; dedupe
- [x] **3.5** Self-host relay template (`icereport-relay`)
- [ ] **3.6** Gate: end-to-end report filed on a test repo through all three transport modes (harness ready: `docs/E2E.md`; the test repository and variables are in place; needs the owner's App, token and secrets, sitting queue row 82)

### Phase 4 — Bindings and packaging

- [ ] **4.1** C ABI and header (cbindgen); WASM component and browser build
- [ ] **4.2** First consumers' bindings: IceBreaker (Argosy Desktop) and IceFin Player; languages confirmed at the start of the phase; each with its pull-only platform collectors for the `source: platform` fields (moved from 1.2). Design proposal: [`BINDINGS-DESIGN.md`](BINDINGS-DESIGN.md). C++ and Kotlin bindings and collectors: [`BINDINGS.md`](BINDINGS.md), with the checks still open on real hardware
- [ ] **4.3** Kotlin, Swift, Python, .NET, Go, Flutter, React Native
- [ ] **4.4** Platform matrix CI. Also: check the Windows (PDB path) and macOS files for build paths as on Linux, and replace the remapping in `scripts/build-release.sh` with Cargo's `trim-paths` once the pinned toolchain has it
- [ ] **4.5** Gate: conformance suite byte-identical on every binding and platform
- [ ] **4.6** Caps intake: icereport censors everything the Caps libraries return before it leaves the machine, whatever the library already redacted (owner's rule, 30 Dec). Allowlisted captures, per-report numbering of addresses, serials and library hashes, DisplayID serials cleared, Bluetooth names dropped, CEC names kept plain (owner's answer); requirements CAPS-1 to CAPS-6 in [`CAPS-INTAKE.md`](CAPS-INTAKE.md). In the 0.x scope, beside 4.2

### Phase 5 — Hardening and v1.0

- [ ] **5.1** External privacy and security review; findings closed
- [ ] **5.2** Disclosure generators (Apple privacy manifest, Play Data safety, record of processing)
- [ ] **5.3** Docs and integration guides
- [ ] **5.4** SBOM, SLSA provenance, signed releases
- [ ] **5.5** Gate (v1.0): zero known leaks; review findings closed; core under 1.5 MB per target

## 3. Schedule: the plan's estimates against the suite's forecast

The development plan estimates **23 weeks** for one developer (2 + 6 + 4 + 3 + 5 + 3). IceSuite's master plan (Chapter 6, Phase 3c) forecasts **weeks 5–8**, with 1.0 around **15 Jan 2027**: about 3½ weeks from the 24 Dec start. Both are forecasts; readiness gates decide. icereport goes into the 2.0 apps only if it is ready, and doesn't hold them up.

To land near the forecast, every estimate has to shrink by a factor of about six. Agent-paced work makes much of that realistic, but some of the plan's work can't compress, because it waits on people or on time. **Nothing below is cut; these are flags for the owner.**

| Phase | Plan | Needed for the forecast | What it costs, or what can't shrink |
| --- | --- | --- | --- |
| 0 Foundations | 2 wk | 2–3 days | Lean spec: the formats and the catalog, not every field's prose. Cost: low |
| 1 Core and scrubber | 6 wk | ~1 wk | The corpus (20+ locales) and the recall targets carry most of the risk. Nightly fuzzing must *run*, but a week of fuzzing finds less than six. Cost: less fuzzing time behind the 1.0 claim |
| 2 Consent toolkit | 4 wk | ~4 days | Six rule packs written without legal review. The open counsel question (before Phase 5) can't be answered by the forecast date. Cost: packs ship as unreviewed drafts |
| 3 GitHub connector and relay | 3 wk | ~3 days | The live end-to-end gate needs a test repository on GitHub, and a GitHub App for the relay mode (owner steps). Cost: the gate waits on those |
| 4 Bindings and packaging | 5 wk | ~1 wk | Only the C ABI, WASM and the two consumers' bindings fit. The other seven languages and the full platform matrix (Windows, macOS, iOS, Android, FreeBSD) don't. Cost: the "every binding" gate covers fewer bindings |
| 5 Hardening and v1.0 | 3 wk | — | An **external review** takes calendar time and a reviewer; it can't fit. SBOM, provenance and signing fit. Cost: no v1.0 by the plan's own gate before the review |

**What this means.** A release the 2.0 apps can use (Phases 0–3, plus the C ABI and the two consumers' bindings from Phase 4) is plausible near the forecast. **v1.0 as the plan defines it is not**, mainly because of the external review, the seven other bindings and the platform matrix. The owner's options: (a) a consumer-ready 0.x for the 2.0 apps, with v1.0 after the review; (b) move the review and the other bindings after 1.0 (a scope change, the owner's to make); (c) keep v1.0 as defined and accept a later date. Recommended: (a).

**Decided 26 Dec: (a).** The next release target is a consumer-ready **0.x** for the 2.0 apps: Phases 0–3, plus the C ABI and the IceBreaker and IceFin Player bindings from Phase 4. IceBreaker 2.0 waits for it. **v1.0** follows the external review, with the other bindings and the full platform matrix.

## 4. Lab

Development and testing run inside a libvirt/KVM guest per the VM Lab Standard v1.4 (`scripts/lab.sh`, `lab.env`, disks in the `VMDisks` pool). See [`LAB.md`](LAB.md).

## 5. What needs the owner

- Every phase gate
- Outside counsel for the rule packs (before Phase 5)

## Open items

- **Host-specific baselines** (Phase 1): may a host add its own profile baselines in `icereport.toml`? Recommended no: a host-written baseline silences the warning meant for the host. IceFin's playback reports then carry MIN-001 for `media.playback` under `crash`, justified by the purpose.
- **Caps report size** (for the libraries' consumer guides, through the coordinating session): hosts should ask InputCaps and DisplayCaps for reports of up to 1 MiB. icereport measures size after its rebuild, so the libraries' provenance doesn't count, and falls back to the summary itself.
- **Release check: Caps allowlists** (every release, 0.x included): `python3 -I tools/gen_caps_allowlists.py --check` must be clean, so no list is older than its library's schema. In CI it is only a warning, because a library's change must not turn icereport's pull requests red. InputCaps 1.2 may still change.
- **For 1.0: raw text a successful `prepare()` leaves in freed memory** (threat T17's residual; coordinator's ruling 2027-01-01, owner's veto open: not now). Refused inputs are clean; accepted ones aren't. Places found by reading the code, not yet matched to the buffers the search reports: the passes of `normalize()` (each decoding pass, and the buffers its result outgrows), the host's allowlist and its normalized copies, and the matched text a detector hit carries. What it takes: (1) extend `crates/icereport-ffi/tests/wipe.rs` to accepted inputs, one per field type and detector, and see it fail; (2) trace each buffer and wipe it, sizing the ones that grow once; (3) look at what the dependencies (regex, Unicode normalization, HMAC) copy, and record what can't be wiped; (4) measure the cost on a large log. No API or format change.
- **Phase 1 dependencies for the core**: a linear-time regex engine, Unicode normalization, HMAC/SHA-256 and zeroize are expected; each goes into `scripts/core-deps.allow` as a logged decision.
