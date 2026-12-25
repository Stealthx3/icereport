# Decision and action log

Settled decisions override the development plan. Add new decisions at the top of the table with the date. The action log records notable work and its reasoning, one section per phase.

## Decisions

| Date | Decision | Choice | Notes |
| --- | --- | --- | --- |
| 2026-11-21 | Project name | icereport | Replaces the working name "BRM". Crates `icereport-*`, config `icereport.toml`, schema `icereport.request/1` |
| 2026-11-21 | Core language | Rust | One codebase for C ABI, WASM and UniFFI; memory-safe; no runtime |
| 2026-11-21 | License | MIT OR Apache-2.0 | Easiest to embed in any app, including closed-source |
| 2026-11-21 | Relay hosting | Self-host template (`icereport-relay`) | Each app owner deploys their own; no hosted service |
| 2026-11-21 | First consumers | Argosy Desktop, Icefin Player | Their bindings ship first in Phase 4, after the C ABI and WASM |
| 2026-11-21 | Default policy mode | `warn` | Findings are returned and the host decides; `strict` and `auto-trim` stay available |
| 2026-11-21 | NER and OCR plugins | After v1.0 | Launch relies on known-value matching, patterns and residual-risk findings |
| 2026-11-21 | Phase gates | Stop at every gate | Push the phase, open a PR, wait for maintainer approval before the next phase |
| 2026-11-21 | Plan documents | Local only (`planning/`, git-ignored) | The public summary lives in the README and the progress page |
| 2026-11-14 | Default consent strategy | Strategy A, the strictest common flow | Jurisdiction-adaptive and other strategies ship as opt-in profiles |
| 2026-11-14 | Default destination | GitHub Issues | Other connectors share the same interface |

## Open questions

| Raised | Question | Needed by |
| --- | --- | --- |
| 2026-11-21 | Budget outside counsel to review Strategy A and the GDPR, US and COPPA rule packs? | Before Phase 5 |
| 2026-11-21 | Should the GitHub repo be public from Phase 0, or private until v1.0? | Phase 0 (first push) |

## Action log

### Pre-development (2026-11-21)

- Development plan written and reviewed, then renamed to icereport.
- Repository scaffold created: README, CLAUDE.md, decision log, progress page, .gitignore, architecture image. License files and the Cargo workspace are Phase 0 tasks.
