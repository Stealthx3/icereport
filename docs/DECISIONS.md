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

## Open questions

- **2026-11-21** · open · Budget outside counsel to review Strategy A and the GDPR, US and COPPA rule packs? — needed before Phase 5
- **2026-11-21** · open · Should the GitHub repo be public from Phase 0, or private until v1.0? — the 24 Dec brief says public; parked for the owner with repository creation (sitting queue row 74)
