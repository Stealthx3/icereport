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
| `retention` | Default and maximum days |
| `cross_border` | Whether sending abroad is flagged, and whether an in-country connector is required (PIPL) |
| `restrictions` | `private_only_categories`; `connectors: self_hosted_only` (health mode) |
| `sources` | Where each rule comes from, with the date it was checked |

## Resolution {#resolution}

The host configures a pack set and passes the user's region (`DE`, `US-CA`, or `unknown`). Resolution:

1. **Match.** A pack applies when its `regions` hold `*`, the region's country (`US` for `US-CA`) or the region itself. An **unknown region matches every pack in the set**, so it gets at least the strictest pack's rules (threat T33); an in-country connector requirement is the one rule left out, because it needs a known country.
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

The result names the matched packs (`id@version`, sorted) and the region; a consent token records both, and the gate refuses a token minted under a different resolution ([consent.md](consent.md#gate)). No matching pack fails resolution. The `consent` vectors pin resolution.

## The packs

| Pack | Status | Phase |
| --- | --- | --- |
| [`strategy-a`](../rule-packs/strategy-a-0.1.0.json) 0.1.0: the strictest common flow, default, regions `*` | draft skeleton | Phase 0 (format check); content in Phase 2 |
| `gdpr`, `us-states`, `coppa`, `dpdp`, `pipl`, children and health modes | — | Phase 2 |

Strategy A 0.1.0: every class per-report consent, granular by class, preview required, tokens live at most an hour, separate consent for cross-border sending and public destinations, children under 16 in restricted mode with parental consent, GPC and an OS diagnostics opt-out force per-report consent, a managed-policy opt-out blocks reports, `security` private only.
