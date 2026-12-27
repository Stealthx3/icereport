# Category profiles: `icereport.profiles/1`

Each report category has a baseline: the fields usually needed, and the coarsest granularity usually enough. Minimization findings are measured against it. Profiles version **1.0.0**: [catalog/profiles.json](catalog/profiles.json) (generated from `tools/gen_profiles.py`), schema [schema/profiles-1.schema.json](schema/profiles-1.schema.json).

A baseline is advice, not a limit. A request may ask for anything in the catalog; what it asks beyond the baseline produces findings, and the host decides (P4, policy `warn` by default).

## Profile members

| Member | Meaning |
| --- | --- |
| `category` | One of the request's categories; every category has exactly one profile |
| `visibility` | `any`, or `private_only`: connectors whose capabilities say `private: false` refuse the report |
| `max_bytes` | The budget the category usually needs |
| `fingerprint_max_bits` | The MIN-005 threshold for summed S1 fingerprint bits |
| `baseline[]` | Field id, plus the usual `granularity` and `lines` where they apply |

## How findings use the profile

| Finding | Raised when |
| --- | --- |
| MIN-001 | A requested field isn't in the category's baseline. The purpose is how a host justifies it; MIN-001 is still reported, so the user and the audit record see it |
| MIN-002 | A field is requested at a finer granularity than the baseline's level |
| MIN-003 | More lines than the baseline's `lines`, or a budget above the profile's `max_bytes`, or (after scrubbing) a payload over the request's budget |
| MIN-005 | The S1 fields' fingerprint bits, at their requested levels, sum above `fingerprint_max_bits` |

MIN-004 (residual risk), MIN-006 (consent class), MIN-007 (purpose) and MIN-008 (PII in the user's description) don't depend on the profile. The precise rules, their order and wire form, and what `auto-trim` changes are in [draft.md](draft.md#findings); `prepare` vectors pin them.

## The eight profiles (1.0.0)

| Category | Visibility | Budget | Fingerprint max | Baseline |
| --- | --- | --- | --- | --- |
| `crash` | any | 32 KiB | 12 bits (baseline 7) | app version, build, channel; error kind, code, message, stack trace; log tail 200 lines; OS family, major version, arch, sandbox; time to the hour |
| `ui` | any | 32 KiB | 16 (16) | app version, build, component; OS family, major version, desktop; display class, scale; UI language; user's description and steps; screenshot (S3: still needs S3 consent) |
| `performance` | any | 32 KiB | 20 (20) | app version, build, channel; OS family, major version, arch, sandbox; CPU vendor, RAM band, GPU family, GPU driver major version; uptime bucket; log tail 200; playback state; user's description |
| `data-integrity` | any | 32 KiB | 8 (2) | app version, build; error code, message; log tail 200; app state; steps; OS family |
| `network` | any | 16 KiB | 8 (5) | app version; error code; network error; link type; OS family, sandbox; log tail 100 |
| `install` | any | 16 KiB | 16 (16) | app version, channel; OS family, minor version, distro, arch, sandbox, library versions; error message; log tail 200 |
| `security` | **private only** | 32 KiB | 8 (5) | app version, build; OS family, major version; user's description and steps |
| `custom` | any | 16 KiB | 8 (2) | app version; OS family; user's description |

The `security` category is never posted to a public destination, whatever the request or the host's configuration says (development plan, EU Cyber Resilience Act row). Rule packs may make other categories private too (`restrictions.private_only_categories`).

## Host-specific baselines

Profiles 1.0.0 can't be extended by a host. IceFin Player's playback reports, for example, ask for `media.playback` under `crash` and get MIN-001, justified by the purpose. Whether hosts may add their own baselines in `icereport.toml` is an open question for Phase 1 (logged in `docs/PLAN.md`); the safe default is no, because a host-written baseline silences the warning meant for the host.
