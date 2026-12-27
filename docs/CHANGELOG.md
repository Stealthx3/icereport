# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Repository standards: devkit 1.2.0 pin, vendored standards, plan, usage plan, journal and progress configuration.
- Spec: `icereport.request/1`, field catalog 1.0.0, category profiles 1.0.0, rule-pack and conformance-vector formats, 28 validate vectors.
- Threat model 0.1.
- Cargo workspace with eight placeholder crates, licences (MIT OR Apache-2.0), CI workflow, lab guest and `scripts/gate.sh`.
- Core: strict JSON and RFC 8785 output, the field catalog, `icereport.request/1` validation.
- Core: scrubber stages 1–6 with the allowlist, `prepare()` and the `icereport.draft/1` draft; 16 `prepare` vectors.
