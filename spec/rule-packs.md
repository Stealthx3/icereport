# Rule packs: `icereport.rulepack/1`

Rule packs are versioned data files, one per consent strategy or jurisdiction: which classes may be sent, on which lawful bases, with what consent, which signals to honour, what a notice must say, retention defaults and cross-border flags. They update without a code release, which matters while laws are moving. Schema: [schema/rulepack-1.schema.json](schema/rulepack-1.schema.json). Packs: [`../rule-packs/`](../rule-packs/), one file per version, named `<id>-<version>.json`.

**Every pack is `status: "draft"`** until the open question on outside counsel (decision log, before Phase 5) is answered and a review is recorded in its `sources`. The toolkit lowers the effort of compliance; it doesn't give legal certainty, and the docs say so.

## Members

| Member | Meaning |
| --- | --- |
| `id`, `version`, `title` | Pack id (`strategy-a`, `gdpr`, `us-states`, `coppa`, `dpdp`, `pipl`, …), semantic version, title |
| `strategy` | A–G, from the development plan's consent strategies |
| `regions` | `*`, ISO 3166-1 alpha-2 (`DE`) or ISO 3166-2 (`US-CA`) codes. The host supplies the region; icereport never infers it |
| `extends` | Another pack's id; members replace the base's member by member, and lists replace rather than merge, so a pack never loosens a rule by accident through a merge |
| `status` | `draft` or `reviewed` |
| `effective_from` | Date the pack's rules take effect |
| `classes.S0`–`S3` | `allowed`, lawful `bases`, and `consent`: `per_report`, `standing`, `notice_only` or `none` |
| `consent` | `granular_by_class`, `preview_required`, `max_token_ttl_seconds`, `standing_max_days`, `withdrawal` (always as easy as the grant), `separate_consent_for` (cross-border, sensitive data, public destination) |
| `age` | `child_under` (13–18), `child_mode: restricted` (S2 free text and all S3 off, no standing consent), `parental_consent` |
| `signals` | GPC, OS diagnostics off, managed policy off, GPP opt-out, each mapped to `block_all`, `block_standing` or `require_per_report` |
| `notice.required_elements` | What the generated notice must show; the generator refuses to produce a notice that lacks one |
| `retention` | Default and maximum days. A GitHub issue has no default: see [notice.md](notice.md#output) |
| `cross_border` | Whether sending abroad is flagged, and whether an in-country connector is required (PIPL) |
| `restrictions` | `private_only_categories`; `connectors: self_hosted_only` (health mode) |
| `sources` | Where each rule comes from, with the date it was checked |

## Resolution {#resolution}

The host configures a pack set and passes the user's region (`DE`, `US-CA`, or `unknown`). Resolution:

1. **Match.** A pack applies when its `regions` hold the region itself or its country (`US` for `US-CA`). A `*` pack is the **fallback**: it applies only when no such pack does, so a host that opts into jurisdiction packs (Strategy B) gets their rules where they exist and the fallback (Strategy A by default) everywhere else. A **restricted mode** (strategy G: COPPA, children mode, health mode) is the exception: it applies wherever its regions match, `*` included, and never displaces the fallback; its other members are neutral (allowed, every basis, `notice_only`, no preview requirement, the longest lifetimes) so they never loosen a jurisdiction pack. An **unknown region matches every pack in the set**, so it gets at least the strictest pack's rules (threat T33); an in-country connector requirement is the one rule left out, because it needs a known country.
2. **Extend.** For each match, `extends` names a base pack by id, which must be in the set exactly once; every member the pack doesn't have comes from the nearest pack up its chain that does (whole members, never merged). A missing, ambiguous or cyclic base fails resolution.
3. **Combine.** The matches combine member by member, taking the **stricter** value:

| Member | Stricter value |
| --- | --- |
| `classes.*.allowed` | allowed only if every match allows it and some basis is left |
| `classes.*.bases` | intersection |
| `classes.*.consent` | the strictest: `per_report` > `standing` > `notice_only` > `none` |
| `consent.granular_by_class`, `preview_required` | true if any match says true |
| `consent.max_token_ttl_seconds` | the shortest |
| `consent.standing_max_days` | the shortest; absent (no standing consent) if any match lacks it |
| `consent.separate_consent_for`, `notice.required_elements`, `restrictions.private_only_categories` | union |
| `age` | the highest `child_under`; parental consent if any match requires it |
| `signals` | per signal, the strongest effect: `block_all` > `require_per_report` > `block_standing` |
| `retention` | the shortest default and the shortest maximum |
| `cross_border`, `restrictions.connectors` | flagged, in-country or self-hosted-only if any match says so |

The result names the matched packs (`id@version`, sorted) and the region; a consent token records both, and the gate refuses a token minted under a different resolution ([consent.md](consent.md#gate)). No matching pack, or only restricted modes, fails resolution (`CONSENT_PACKS`). A region that only restricted modes cover (no jurisdiction pack and no fallback) is refused, never served the modes' neutral values. The `consent` vectors pin resolution.

## The packs

| Pack | Strategy | Regions | What it does |
| --- | --- | --- | --- |
| [`strategy-a`](../rule-packs/strategy-a-0.1.0.json) 0.1.0 | A | `*` (fallback, default) | Per-report consent for every class, granular, preview required, tokens ≤ 1 h, separate consent for cross-border and public destinations, children under 16 restricted with parental consent |
| [`gdpr`](../rule-packs/gdpr-0.1.0.json) 0.1.0 | B | EU, EEA, GB | Standing consent (≤ 365 days) for S0 and S1, legitimate interest for S0; per-report for S2 and S3; children under 16; GPC blocks standing consent |
| [`us-states`](../rule-packs/us-states-0.1.0.json) 0.1.0 | B | 19 states with comprehensive laws | S0 notice-only, S1 standing, S2 and S3 per-report; separate consent for sensitive data and public destinations; GPC and GPP opt-outs force per-report consent; no sale or share in the notice |
| [`coppa`](../rule-packs/coppa-0.1.0.json) 0.1.0 | G | US | Children under 13: restricted mode with parental consent |
| [`dpdp`](../rule-packs/dpdp-0.1.0.json) 0.1.0 | B | IN | Consent only; standing for S0 and S1; anyone under 18 is a child, with parental consent |
| [`pipl`](../rule-packs/pipl-0.1.0.json) 0.1.0 | B | CN | Per-report consent for every class, no standing consent; separate consent for cross-border sending, sensitive data and public destinations; children under 14 |
| [`children-mode`](../rule-packs/children-mode-0.1.0.json) 0.1.0 | G | `*` | For apps whose users are children: S3 off, S2 per-report, no standing consent, everyone under 18 restricted with parental consent |
| [`health-mode`](../rule-packs/health-mode-0.1.0.json) 0.1.0 | G | `*` | Self-hosted destinations only (the PHI detectors it also calls for are a scrubber feature, not a rule) |

Every pack is `draft`: these encode the development plan's regime matrix as icereport reads it, not legal advice, and each host still needs its own review. Each has golden tests (`pack-*` consent vectors).
