# icereport

**Progress page:** [docs/PROGRESS.md](docs/PROGRESS.md) · **Current phase:** 0 (Foundations), not started

icereport is a lightweight, portable bug-report library that apps bundle. The host app asks for specific diagnostics. icereport collects only those, scrubs identifying information, warns the app about anything it probably doesn't need, and submits the report after the app has obtained the user's consent. By default, reports go to GitHub Issues.

## Goals

- **Collect only what is asked, only when asked.** No background collection, no global hooks, no auto-attach.
- **Scrub before anything leaves memory.** A layered, fail-closed scrubber, held to a zero-canary-leak release gate.
- **Warn about excess.** Minimization findings tell the host app when a report holds more than it likely needs.
- **Leave consent to the host, with tooling.** icereport never draws UI or decides consent. It provides consent tokens, a consent ledger, notice text and jurisdiction rule packs.
- **Run anywhere.** One Rust core, exposed through a C ABI and WebAssembly, with thin bindings per language. It bundles into any package format, and host apps only change their connector config.

## Planned features

- Request manifest with a field catalog and sensitivity classes S0 to S3
- Layered scrubber: known-value matching, path rules, pattern and secret detectors, an allowlist, and a redaction ledger
- Minimization findings MIN-001 to MIN-008, with `warn` (default), `strict` and `auto-trim` policy modes
- Consent toolkit: `ConsentToken`, consent ledger, notice generator, versioned jurisdiction rule packs, privacy-signal readers
- Disclosure generators: Apple privacy manifest fragments, Google Play Data safety answers, a record-of-processing entry
- Sans-I/O connectors (the core never opens a socket). GitHub Issues is the default, through a self-hosted relay, a direct token or a prefilled issue URL
- Bindings: C ABI, WASM, then the languages used by the first consumers (Argosy Desktop, Icefin Player), then Kotlin, Swift, Python, .NET, Go, Flutter and React Native
- After 1.0: NER and OCR scrubber plugins, a consent-manager bridge, GitLab, Jira, Linear and webhook connectors

## Architecture

![icereport data flow: raw values stop at the scrubber; only a consented draft reaches a connector](docs/img/architecture.png)

## Planned repository layout

```
crates/
  icereport-spec/        wire schema, field catalog, conformance vectors
  icereport-core/        pipeline, collectors, scrubber, minimization findings
  icereport-consent/     tokens, ledger, rule packs, notices, disclosure generators
  icereport-connectors/  GitHub (default) and others behind features
  icereport-ffi/         C ABI + header
  icereport-wasm/        WASM component and browser build
  icereport-uniffi/      Kotlin, Swift, Python bindings
  icereport-relay/       self-host relay template
rule-packs/              versioned jurisdiction rule packs
corpus/                  synthetic PII test corpus (never real data)
fuzz/                    cargo-fuzz targets
bindings/                per-language packaging
docs/                    decision log, progress page, guides
```

## Status

Pre-development. The repo is set up for development, and Phase 0 is next. See the [progress page](docs/PROGRESS.md) and the [decision log](docs/decision-log.md).

## Upstream

icereport is an original project, not a fork.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
