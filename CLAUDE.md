# CLAUDE.md: icereport

Working rules for Claude Code in this repository. Read this file, `CLAUDE.local.md` (local only, git-ignored) and `docs/DECISIONS.md` at the start of every session.

## What icereport is

icereport is a portable bug-report library with a Rust core. Host apps declare exactly which fields to collect. icereport collects only those fields, scrubs identifying information, returns minimization findings, and submits only with a host-minted consent token. GitHub Issues is the default destination.

**Source of truth, in priority order:**

1. `docs/DECISIONS.md`: settled decisions. These override the plan.
2. `planning/development-plan.md`: the full development plan. It is local only and git-ignored; `CLAUDE.local.md` says where it lives.
3. This file.

If something isn't settled in these, **ask the maintainer**. Don't guess on architecture, public API, licensing, scope or data handling.

## Settled decisions (summary; details in the decision log)

- Name: **icereport** everywhere: crates `icereport-*`, config `icereport.toml`, schema `icereport.request/1`. Never use the old working name "BRM".
- Core: Rust. Interfaces: C ABI (cbindgen), WASM (WASI P2 + wasm-bindgen), UniFFI.
- License: MIT OR Apache-2.0.
- Relay: a self-host template (`icereport-relay`). No hosted service.
- Default policy mode: `warn`.
- NER and OCR plugins: after v1.0. Don't build them before then.
- First consumers: Argosy Desktop (IceBreaker's desktop client) and Icefin Player (IceFin Player). In Phase 4, after the C ABI and WASM, build their bindings first. At the start of Phase 4, inspect both projects to confirm their languages, and ask if you can't find them.

## IceSuite (since 24 Dec 2026)

icereport is one of IceSuite's foundational projects. The suite's rules (in the coordinating session's brief) add to this file: one session per repository; branch, commit, and send the coordinating session the branch and commit range until `Stealthx3/icereport` exists on GitHub; owner-only steps (repositories, tags, releases, undecided licences, gates) are parked in the suite's sitting queue; reversible choices go ahead and are logged in `docs/DECISIONS.md` with the owner's veto open. Standards that apply, vendored in `docs/standards/`: `REPO-STRUCTURE-STANDARD.md` (v1.1), `PII-REDACTION-STANDARD.md` (v1.1), `TOKEN-USAGE-OPTIMIZATION-STANDARD.md` (v1.3), `PROGRESS-BAR-STANDARD.md` (v1.1), `POST-MORTEM-STANDARD.md` (v1.1) and `VM-LAB-STANDARD.md` (v1.4); devkit is pinned in `.icesuite.json`. Plan and roadmap: `docs/PLAN.md`; usage: `docs/USAGE-PLAN.md`; journal: `docs/postmortem/JOURNAL.md`; lab: `docs/LAB.md`.

## Phase-gated workflow (mandatory)

Work through the roadmap one phase at a time: Phase 0 Foundations → 1 Core and scrubber → 2 Consent toolkit → 3 GitHub connector and relay → 4 Bindings and packaging → 5 Hardening and v1.0.

For each phase:

1. Work on branch `phase-N/<slug>` (for example `phase-0/foundations`), using Conventional Commits.
2. Log notable actions and reasoning in the action log section of `docs/DECISIONS.md`, under a heading per phase.
3. At the gate, run every gate check listed below and record the results in `docs/PROGRESS.md`.
4. Commit, push the phase branch, and open a PR to `main`.
5. **Stop.** Send a push notification if one is available, summarize the gate results, and wait for the maintainer's explicit approval. Never start the next phase, merge, or schedule further work without that approval.

Also stop and notify whenever a decision is needed mid-phase.

| Gate | Pass criteria |
| --- | --- |
| 0 | Spec and threat model reviewed by the maintainer; conformance-vector format frozen |
| 1 | Recall targets met on the corpus; zero canary leaks; nightly fuzzing running |
| 2 | Golden tests pass for every rule pack; `submit()` refuses missing, narrow, expired or replayed tokens |
| 3 | End-to-end report filed on a test repo through all three transport modes |
| 4 | Conformance suite byte-identical on every binding and platform |
| 5 (v1.0) | Zero known leaks; external review findings closed; core under 1.5 MB per target |

## Engineering rules

- **No network, UI, filesystem or async runtime in the core.** Connectors are sans-I/O and return HTTP request descriptions that the host executes.
- **Raw values never reach a connector.** Connectors accept only `ScrubbedPayload`, which only the scrubber can construct.
- Raw values are never logged, never `Clone`, and are zeroized after `prepare()`.
- `unsafe` is allowed only in `icereport-ffi`, with a safety comment and fuzz coverage on every block.
- Use a linear-time regex engine and size limits per field.
- Enforce `cargo fmt`, `clippy -D warnings`, `cargo-deny` and `cargo-audit` in CI from Phase 0.
- Every leak found becomes a permanent corpus case **before** it is fixed.

## Repository standards

- Use industry-standard git, branch, naming and folder conventions.
- Auxiliary docs live in `docs/`. Keep `docs/DECISIONS.md` (decisions plus the action log) and `docs/PROGRESS.md` (the public progress page, linked at the top of the README) current.
- The README keeps: goals, mockups or screenshots, the feature list, upstream credit ("original project, not a fork"), and the progress link at the top.
- **PII redaction standard:** never commit names, addresses, usernames, IP or network details, hostnames or machine details belonging to the maintainer or the test environment. That includes absolute local paths; keep those in `CLAUDE.local.md` only. Test corpora use synthetic data only. Once the scrubber works, run it over repo text in a pre-commit check.

## Build and test environment

- Development and testing run inside libvirt/KVM VMs and LXCs on the maintainer's machine, viewable in Virtual Machine Manager.
- In Phase 0, set up a Linux dev LXC (Rust toolchain, cargo-fuzz, cbindgen, wasm tooling). Add VMs for the Phase 4 platform matrix (Windows, Debian, Fedora, Alpine/musl, FreeBSD); Android and iOS run in emulators and simulators.
- Don't install toolchains on the host unless the maintainer approves.
