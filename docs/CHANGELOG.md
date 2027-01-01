# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - not published yet

The first version, for IceBreaker and IceFin on Linux. What it can't do yet: [release notes](release-notes/v0.1.0.md).

### Added
- **Requests.** An app lists the fields it wants, each with a purpose (`icereport.request/1`, field catalog 1.1.0). Findings tell it which ones it probably doesn't need; the policies are `warn`, `strict` and `auto-trim`.
- **Censoring** of every value: names the app knows, paths, addresses, phone and card numbers, national ids for six countries, secrets, also inside encoded text. Exact values such as a processor's name are cut down to the level the app asked for.
- **Reports of InputCaps and DisplayCaps** are rebuilt from a list of allowed members; serial numbers and addresses get numbers that start again in every report.
- **Consent.** No sendable request without a signed consent for exactly this report and destination, used once. A ledger records each consent, use and withdrawal. Rule packs (drafts) for a strict default, GDPR, US states, COPPA, DPDP, PIPL, children and health data.
- **The notice** before consent: what is sent, why, where to, who can read it, how long it stays. English; an app can pass other languages.
- **GitHub Issues** by browser link, with an app's own token, or through a self-hosted relay (`relay/`), with a private way for security problems.
- **A text file** of the censored report (`icereport_draft_text`).
- **C library** with ABI 1 ([C-ABI.md](C-ABI.md)), under 1.5 MB, and bindings with collectors for system details in C++17 and in Kotlin ([BINDINGS.md](BINDINGS.md)).
- **Release archive** for Linux x86_64. The same source gives the same file, and it holds no path of the machine that built it ([RELEASE.md](RELEASE.md)).
