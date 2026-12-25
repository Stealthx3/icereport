# Usage Plan — icereport
_Standard: TOKEN-USAGE-OPTIMIZATION-STANDARD v1.3 · Created 2026-12-25 · Modelled on InputCaps' plan_
_Plan: Claude Max · weekly reset Wednesday ~21:00 Pacific · project share per the suite usage plan_

## Routing (A)
Project default effort (`.claude/settings.json` → `effortLevel`): medium
| Task type | Tier | Effort | Why |
|---|---|---|---|
| Wire schema, field catalog, threat model, conformance-vector format | opus | high | every binding and phase builds on them; expensive to reverse |
| Scrubber design, consent-token design | opus | high | the hard guarantees (P3, P1) |
| Gate review before each hand-over | opus | high | unanchored review of the phase diff |
| Executing planned phase work (core, connectors, bindings) | opus (this session) or sonnet | medium | executing agreed design with tests |
| Corpus generation, rule-pack data, golden files | sonnet | medium | mechanical once the format exists |
| Lab runs, gate runs, fuzz triage | haiku | low | run and report failures only |
| Dependency and licence audit | haiku | low | conclusion only |
| Refinement-pass review (read-only) | fable | — | the only use of Fable allowed (owner, 24 Dec) |

## Agents (B)
| Agent | Model | Effort | Tools | Used for |
|---|---|---|---|---|
| scout | haiku | low | Read, Grep, Glob | locate code, audit dependencies |
| runner | haiku | low | Bash | lab builds and tests through `scripts/lab.sh`, failures only |
| reviewer | opus | high | Read, Grep, Glob, Bash | gate review of a phase diff against the plan and principles |

Agents are added to `.claude/agents/` when a phase first needs them. Every brief carries the §4.1 usage block; agents spawn no agents of their own.

## Tools (C)
| Tool | Path | Scope | Replaces |
|---|---|---|---|
| gate | scripts/gate.sh | project | fmt, clippy, tests, cargo-deny, cargo-audit, schema and vector validation by hand |
| icesuite (devkit 1.2.0) | `.icesuite.json` pin | suite | lab, PII scan, repo check, progress page |
Candidates to watch: a corpus generator (Phase 1), a canary checker (Phase 1).

## Pacing (D)
One session per 5-hour window (§6.1); no back-to-back L sessions; high-effort work early in the week.
| Session | Covers | Size | Checkpoint |
|---|---|---|---|
| 1 | Repository, standards, Phase 0 | L | Phase 0 gate evidence to the coordinating session |
Checkpoint (a note in `docs/handoff/`, then stop) if the weekly limit passes 75% or the 5-hour window passes 80%.

## Context (E)
- Never read by default: `target/`, `Cargo.lock`, `docs/standards/` (vendored), `LICENSE-*`, `planning/*.pdf`.
- On-demand docs: `docs/PLAN.md` (the phase in hand), `docs/LAB.md`, `spec/README.md`, `planning/development-plan.md` (local).
- InputCaps is read-only, through its files or `git show`; never edited.
- CLAUDE.md line budget: 90

## Log
- 2026-12-25 — repository and standards at medium; wire schema and threat model at high (brief). No slides.
- 2026-12-25 — spec formats, catalog and threat model at high (planning/design per the brief); workspace, CI and lab at medium. No slides.
