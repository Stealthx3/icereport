# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Repository standards: devkit 1.2.0 pin, vendored standards, plan, usage plan, journal and progress configuration.
- Spec: `icereport.request/1`, field catalog 1.0.0, category profiles 1.0.0, rule-pack and conformance-vector formats, 28 validate vectors.
- Threat model 0.1.
- Cargo workspace with eight placeholder crates, licences (MIT OR Apache-2.0), CI workflow, lab guest and `scripts/gate.sh`.
- Core: strict JSON and RFC 8785 output, the field catalog, `icereport.request/1` validation.
- Core: scrubber stages 1–6 with the allowlist, `prepare()` and the `icereport.draft/1` draft.
- Core: generalization down every granularity ladder; findings MIN-001 to MIN-008 and the `warn`, `strict` and `auto-trim` policies.
- Scrubber corpus (25 locales), evasion suite, injection property, 13 regression vectors; national ids for six countries, base64 decoding, homoglyph folding.
- Fuzzing: four cargo-fuzz targets with the canary oracle, nightly in CI.
- Consent: `icereport.token/1` tokens, the `icereport.ledger/1` consent ledger, rule-pack resolution, and the `submit()` gate with 34 `consent` vectors.
- Rule packs 0.1.0 (draft): GDPR, US states, COPPA, DPDP, PIPL, children mode and health mode, with 20 golden vectors.
- Notice generator (`icereport.notice/1`) with localizable string tables (English shipped) and golden notices per rule pack.
- Signal readers: platform values to GPC, OS diagnostics, managed policy and GPP signals, with golden vectors per signal.
- GitHub connector: sans-I/O `icereport.http/1` requests for relay, token and prefilled-URL modes, safe issue rendering, the private security route, and 16 `render` vectors.
- GitHub receipts (`icereport.receipt/1`), token-mode dedupe by fingerprint, and withdrawal requests.
- Self-host relay: sans-I/O relay logic (`icereport-relay`) and a server in `relay/` with a Dockerfile; re-scrubs, rate-limits, dedupes and posts with a GitHub App installation token.
- End-to-end harness for the Phase 3 gate (`e2e.yml`, `relay/examples/e2e.rs`, docs/E2E.md).
- C ABI: `icereport_draft_text`, the report as readable markdown for a file the user saves.
- C++17 binding (`include/icereport.hpp`) and a collector for the platform fields on Linux (`include/icereport_platform.hpp`), with tests every language binding shares ([BINDINGS.md](BINDINGS.md)).
- Kotlin binding over JNA and its platform collector (`bindings/kotlin`), under the same tests as the C++ one.

### Changed
- After an internal error (`API_INTERNAL`) a plan refuses every further call, so a report can't go out twice. What an app may do with each handle is in [C-ABI.md](C-ABI.md#after-api_internal).
- The released C library is under 1.5 MB (1,480,040 bytes on Linux x86-64, 1,623,264 before), comes without symbols and checks for overflowing numbers. CI enforces the limit.
- Links in `url` mode carry no labels: GitHub lets only people who may label issues use them.
- The released C library and relay server no longer hold paths of the machine that built them (`scripts/build-release.sh`); CI checks the finished files.
- **Breaking:** for GitHub the notice gives a number of days only when the host states `retention_days`, and otherwise says the report stays until the maintainers delete it. `retention_days` is refused for a public repository without a relay, and required where the rules have a maximum (`gdpr`). String tables need three new keys.
- **Breaking:** consent tokens and ledger grants name their destination (`{id, via}`), a required member copied from the notice's new `destination_id`; `submit()` refuses another (`CONSENT_DESTINATION`). Documents stored before this are refused: a token without `destination` with `CONSENT_TOKEN_SHAPE`, a ledger with a grant that lacks it with `LEDGER_SHAPE` (the whole file, so nothing can be submitted or withdrawn with it), and a receipt without `via` with `API_INPUT` at `/receipt`. String tables need the three new `destination.` keys, and Rust's `Connector` trait has a new required method. The notice shows the real repository and who carries the report. The relay server no longer follows redirects, and hosts must not either.
- **Breaking:** a `relay_url` with a query is refused (`RENDER_CONFIG`): the destination's name left the query out, so consent for `?tenant=a` would have passed for `?tenant=b`.
- Pseudonym HMAC now uses RustCrypto `sha2`/`hmac`; the core's own SHA-256 module is removed (output unchanged).
