# icereport threat model

_Version 0.1 · 2026-12-25 · Phase 0 · for the owner's review at the Phase 0 gate_

icereport handles untrusted text that may hold personal data, ships inside other people's apps, and sends reports to places the public may read. This document lists what it protects, from whom, where the trust boundaries are, and how each threat is mitigated, with the phase that builds the mitigation and the test that proves it. It covers the core, the consent toolkit, the connectors, the bindings and the relay template. It is reviewed at every gate and whenever a boundary moves.

Method: data-flow diagram, then STRIDE per element for security and LINDDUN categories for privacy. Threat ids are stable; a retired threat keeps its id.

## 1. What icereport promises (the security properties)

| # | Property | Principle |
| --- | --- | --- |
| G1 | Nothing is read that the request doesn't list | P2 |
| G2 | No raw value reaches a connector, a log, an error message or the ledger | P3 |
| G3 | Nothing is submitted without a valid, unexpired, unreplayed consent token covering every class sent | P1 |
| G4 | The core opens no socket, file or thread of its own and draws no UI | P6 |
| G5 | Every finding is reported to the host; nothing excess is hidden | P4 |
| G6 | A `security` report never reaches a public destination | CRA row |
| G7 | Hostile input can't crash the host, hang it, or exhaust its memory | — |
| G8 | Same input, same output, on every binding (so a review of one is a review of all) | P5 |

## 2. Assets

| Asset | Where it lives | Sensitivity |
| --- | --- | --- |
| A1 Raw field values (logs, traces, descriptions, state) | Host memory → core, between collection and scrubbing | High: may hold anything |
| A2 Known values (username, email, hostname, account id…) | Host → core, in memory only during `prepare()` | High: direct identifiers |
| A3 Per-report pseudonym key | Core memory, one report | Medium: re-links pseudonyms within a report |
| A4 Scrubbed payload and draft | Core → host (preview) → connector | Pseudonymized personal data, not anonymous |
| A5 Redaction ledger | Draft, audit record | Low: types and offsets, never values |
| A6 Consent token signing key | Host secret store, or memory only | High: forges consent |
| A7 Consent ledger | Host storage (the host writes it; the core has no filesystem) | Medium: proof of consent, links reports to a device install |
| A8 GitHub App private key | Relay only | Critical: posts as the app to every installed repository |
| A9 Fine-grained token (direct mode) | Host secret store, internal tools only | High |
| A10 Published issues | Destination repository; public if the repository is | The end state of A4 |
| A11 icereport's own code and releases | Repository, registries, the host's dependency tree | Supply chain |
| A12 Receipt ids | Host, destination | Low: random, unlinkable to identity |

## 3. Actors

| Actor | Trust | Wants |
| --- | --- | --- |
| End user | Trusted for their own data | A fixed bug, without exposing more than they agreed to |
| Host app developer | Trusted to integrate; **not** trusted to get privacy right by default | Useful reports; may over-collect through haste, not malice |
| Hostile content author | Untrusted. Controls strings that reach logs (file names, chat messages, media titles, server responses, metadata) | Inject markup, ping or phish maintainers, crash or hang the host, make the scrubber leak, smuggle data out |
| Public reader of issues | Untrusted | Identify or profile reporters from public reports |
| Destination maintainer | Trusted with reports, not with more than consented | — |
| Relay abuser | Untrusted, network-reachable | Spam the repository, exhaust quotas, reach the App key |
| Network attacker | Untrusted | Read or alter reports in transit |
| Local malware on the user's device | Out of scope as an adversary (it can read the host's memory anyway); in scope as a reason to keep secrets out of binaries |
| Compromised dependency or build | Untrusted | Exfiltrate data from every host app that embeds icereport |

## 4. Data flow and trust boundaries

```
 Host app (trusted code, untrusted strings)            │ B1 FFI / WASM / binding boundary
 ───────────────────────────────────────────────────── ┼───────────────────────────────────────────
  request (JSON) ──────────────────────────────────────► 1 validate (catalog, limits)
  values (by field) + known values (memory only) ──────► 2 collect: accept only listed fields
                                                       │ 3 scrub (normalize, parse, known values,
                                                       │   paths, patterns, secrets, allowlist)
                                                       │   ── raw values end here (zeroized) ──
  ◄──────────────────────────── draft (payload, ledger, findings) 4 minimization findings
  preview to the user; host mints ConsentToken         │
  token ───────────────────────────────────────────────► 5 consent gate (signature, nonce, expiry,
                                                       │   classes, rule packs)
  ◄──────────────────────────── HTTP request description 6 connector render (sans-I/O)
 ───────────────────────────────────────────────────── ┼───────────────────────────────────────────
  host HTTP stack (TLS, proxy, sandbox) ── B2 network ──► relay (B3) ──► GitHub (B4) ──► public (B5)
                                         └─ direct token / prefilled URL ──► GitHub (B4)
```

| Boundary | Between | What crosses |
| --- | --- | --- |
| B1 | Host and core (C ABI, WASM, bindings) | Requests, values, known values, tokens in; drafts and HTTP descriptions out |
| B2 | Host and network | The rendered request, over the host's TLS |
| B3 | Network and relay | Reports from any install, unauthenticated by default |
| B4 | Relay or host and GitHub | Issue creation with an installation token or a fine-grained token |
| B5 | Destination and the public | Everything in a public repository's issues |

Inside the core there is one more line that matters more than any of these: **stage 3**. Before it, values are raw; after it, only `ScrubbedPayload` exists, a type only the scrubber can construct.

## 5. Threats and mitigations

Status: **D** designed in the spec (Phase 0), **P*n*** built and tested in phase *n*.

### 5.1 Collection (G1)

| Id | Threat | Mitigation | Phase | Proof |
| --- | --- | --- | --- | --- |
| T01 | A host collects more than it asks for (background reads, global hooks) | The core has no filesystem or OS access; collectors run only inside `prepare()` for listed fields; values for unlisted fields are ignored, never read | D, P1 | A test that the core crates link no `std::fs`, `std::net`, `std::process`, thread spawning or async runtime; a `prepare` vector with extra values |
| T02 | A typo or an unknown field id silently widens or narrows collection | Closed schemas; unknown ids are errors, never ignored; custom ids need a declared class and type | D | `validate` vectors `err-shape-unknown-member`, `err-unknown-field`, `err-custom-undeclared` |
| T03 | Free text is declared S0 or S1 to avoid scrubbing | Free-text types must be S2+ (schema and REQ_CUSTOM_CLASS); S0/S1 types are narrow patterns, and any detector hit **drops** the value | D, P1 | `err-custom-class-text`; `prepare` vectors with names inside tokens |
| T04 | Over-collection by a well-meaning host | Minimization findings against category baselines (MIN-001…005); `warn` returns them every time and the host's decision is recorded | D, P1 | `prepare` vectors per finding |
| T05 | Device fingerprinting from many coarse S1 fields | Fingerprint-bit sum per profile (MIN-005); coarse defaults; ladders generalize | D, P1 | `check_spec.py` keeps every baseline under its threshold; `prepare` vectors |

### 5.2 Scrubbing and disclosure (G2)

| Id | Threat | Mitigation | Phase | Proof |
| --- | --- | --- | --- | --- |
| T10 | A known identifier (username, email, hostname) survives in a log or trace | Known-value matching, case-insensitive and across separator variants; paths rules for every OS; 100 % recall target | P1 | Labelled corpus; canary harness (zero canary leaks is the Phase 1 gate) |
| T11 | Evasion: homoglyphs, zero-width characters, escapes, percent- or base64-encoding, values split across lines | Normalize first (NFKC, decode escapes, strip zero-width); evasion suite; property tests that inject identifiers at random positions and forms | P1 | Evasion corpus; proptest |
| T12 | Pattern-shaped PII (emails, IPs, MACs, phone numbers, cards, IBANs, national ids, GPS, URL userinfo and query strings) | Pattern detectors with checksums where they exist | P1 | Recall and precision targets per detector type |
| T13 | Secrets in logs (tokens, keys, JWTs, private-key blocks) | Prefix detectors, private-key blocks, entropy check on long tokens; redact (never pseudonymize) | P1 | Secret corpus |
| T14 | Names and addresses in free text that no detector recognizes | Accepted residual risk until the NER plugin (after 1.0): MIN-004 on every free-text field; MIN-008 on the user's description; the preview is mandatory under Strategy A | D | Documented; findings vectors |
| T15 | Parse failure passes a value through raw | Fail closed: a value that can't be parsed or scrubbed with confidence is dropped with a finding | D, P1 | Malformed-input vectors; fuzzing with the canary oracle |
| T16 | Raw values leak through the side doors: debug logs, panic messages, error strings, `Debug` output, the ledger | Raw types aren't `Clone`, `Debug` or `Display`; no logging of raw values; errors carry codes and paths only; a panic inside the C library prints its source file and line, not its message; the ledger stores type, offset, detector and confidence, never the value | D, P1 | Canary search covers errors, ledger and logs (vectors.md step 6); `validate` vector `err-unknown-field` with a canary |
| T17 | Raw values or known values linger in memory (core dumps, swap, later reads) | `zeroize` on raw buffers and known values after `prepare()`; per-report key discarded after the report; what was read of a malformed or refused input is wiped before the error returns | P1 | Unit tests on drop; `crates/icereport-ffi/tests/wipe.rs` searches every freed buffer after a refused input; review. **Residual:** an accepted input's working copies (normalized and decoded text) aren't all wiped yet: the same search finds freed buffers with raw text after a successful `prepare()` |
| T18 | Pseudonyms link reports to each other or to a person | Pseudonyms are HMAC with a per-report key, so `<EMAIL#1>` is stable within one report only; the key is never sent | D, P1 | `prepare` vectors with two reports, same input, different keys |
| T19 | Scrubbed output is treated as anonymous and kept or shared too freely | The spec and the docs call it pseudonymized personal data; notice text and retention defaults come from rule packs | D, P2 | Notice golden tests |
| T20 | Attachments from other libraries carry PII the producer didn't redact (Caps libraries leave censoring to the app: names, paths, serials, Bluetooth addresses, Windows instance and container ids, unsalted hashes that link reports) | Every attachment format is rebuilt from an explicit allowlist (spec/caps.md), generated from the library's schema: unknown members never pass, at any depth, and are counted in the draft; identifiers and library hashes are re-keyed per report; a device's name is kept only when it is known not to be Bluetooth; then the full JSON scrub (keys too). A format without an allowlist, or an unknown schema major version, is dropped | D, P1 | `crates/icereport-core/tests/caps.rs` (synthetic InputCaps 1.1/1.2 and DisplayCaps 1.2 reports with canaries in every identifying place); counts-only run on real output in the lab guest (not run yet) |
| T21 | Screenshot metadata (EXIF GPS, device, user) or visible content leaks | Metadata stripped; S3 only with S3 consent and a preview; host-side region masking; OCR masking after 1.0 | D, P1/P2 | Fixtures with EXIF canaries |
| T22 | Over-redaction makes reports useless, so developers turn the scrubber off | Allowlist pass; ≥ 97 % byte-identical on PII-free traces and logs | P1 | Over-redaction corpus |

### 5.3 Consent (G3)

| Id | Threat | Mitigation | Phase | Proof |
| --- | --- | --- | --- | --- |
| T30 | `submit()` without consent, or with consent forged or edited | `submit()` requires a token signed with a host-held key; signature checked over every member | P2 | `consent` vectors `consent-err-token-missing`, `consent-err-signature-*` |
| T31 | Replay of an old token for a new report | Per-report nonce bound into the token; expiry; ledger check on submit, and `submit()` records the use before the connector runs, so a retry or a concurrent call on the same ledger is refused inside `submit()`. **Residual:** the ledger's hash chain isn't keyed, so it can't detect a truncated tail (a deleted last `use` or `withdraw` entry); the host's storage must be append-only or backed up | P2 | `consent` vectors `consent-err-replayed`, `consent-err-expired`, `consent-err-withdrawn` |
| T32 | A token for narrower classes is used for wider fields | Token names its classes; `submit()` refuses a draft with a wider kept field (`CONSENT_CLASS`), flagged earlier for S3 (MIN-006); report tokens bind the draft digest | D, P2 | `consent` vectors `consent-err-narrow-class`, `consent-err-draft-mismatch` |
| T33 | Wrong or missing region yields looser rules | The host supplies the region; unknown resolves to the strictest pack; packs combine by taking the stricter value | D, P2 | Golden tests per pack; unknown-region vectors |
| T34 | Dark patterns: consent bundled, withdrawal harder than grant | Granular by class; `withdrawal: as_easy_as_grant` in every pack; notice must list withdrawal | D, P2 | Notice golden tests; host guide |
| T35 | Children's data under adult rules | Children mode from rule packs (S2 free text and S3 off, parental-consent hook, no standing consent) | D, P2 | Golden tests |
| T36 | A privacy signal (GPC, OS diagnostics off, managed policy) is ignored | Signals mapped to effects in rule packs; signal readers in bindings | D, P2 | Golden tests per signal |
| T37 | The token signing key ships in the binary | Host-held key, from its secret store or made at each start and held in memory; docs and a build lint warn. The host passes the key in across B1 (`icereport_keys_add`); it is wiped when the handle is freed, and no call returns it | P2 | Lint test |
| T38 | Consent for one destination is used for another: a second connector, a changed configuration, a standing consent after a move, or another relay, whose operator can read the report | The connector names its destination (repository, and browser, app or relay); the notice shows it whatever name the host gives; the token and the ledger's grant record it from the notice; the gate refuses another (`CONSENT_DESTINATION`). A relay address has no query, and hosts don't follow redirects. **Residual:** a host that holds the key can still sign a destination the user wasn't shown | P4 | `consent` vectors `consent-err-destination-*`; `render-config-url-query`; `crates/icereport-ffi/tests/c_abi.rs`; `relay/src/http.rs`; notice golden tests |

### 5.4 Rendering and destinations (G6, and the issue as an attack surface)

| Id | Threat | Mitigation | Phase | Proof |
| --- | --- | --- | --- | --- |
| T40 | A crafted log line injects markdown, HTML, `@mentions`, `#refs` or phishing links into an issue | Escape everything in `render()`; neutralize mentions and refs; defang links; content inside fenced blocks with a fence longer than any backtick run in the content | P3 | `render` vector `render-hostile` |
| T41 | Body over GitHub's 65,536-character limit truncates mid-escape, breaking out of a block | `render()` enforces the cap before escaping completes and truncates at a safe boundary with a marker | P3 | `render` vector `render-body-limit` |
| T42 | A security report is posted publicly | `security` profile is `private_only`; connectors declare `private`; a private-only report refuses a public connector, whatever the config | D, P3 | `render` and `consent` vectors with a public connector |
| T43 | A public repository exposes reports the user thought were private | Connector capability `private: false` flows into the notice ("publicly visible") and Strategy A asks separate consent for public destinations | D, P2, P3 | Notice golden tests |
| T44 | A request or a config redirects reports to an attacker's destination | The destination comes only from the host's configuration, never from the request or from values | D | Schema has no destination member |
| T45 | Prefilled-URL mode puts the report in browser history, logs and referrers | URL kept short; overflow to the clipboard; the notice says the user sends it; the app says before the button that the browser keeps the address, text included, in its history and may sync it; a `security` report never goes into an address; Strategy E only | P3 | `render` vectors |
| T47 | A withdrawn report stays readable in GitHub's edit history | Withdrawal retitles and blanks the report and never closes an issue, so a duplicate commented onto it is never buried; the limit is documented in spec/render.md#withdraw and the notice; the maintainer deletes the issue or its history | P3 | `tests/github_flow.rs` |
| T46 | Dedupe fingerprint leaks content | Fingerprint is a hash of the normalized stack signature after scrubbing | P3 | Vectors |
| T48 | Dedupe hijack: an attacker plants an issue carrying a predicted fingerprint, collects later reports as comments (and their notifications), then closes it to bury them | The dedupe search only matches issues the transport's own identity opened (`author:@me` with a token, the App's bot on the relay); a withdrawn issue with comments stays open; dedupe runs only inside a plan from `submit()`, so a comment uses up the token like an issue. A search answered with a redirect isn't followed and counts as no match, like any failed search: the report becomes a new issue, and the search itself carried only the repository and the fingerprint | P3 | `tests/github_flow.rs` |

### 5.5 Credentials and the relay

| Id | Threat | Mitigation | Phase | Proof |
| --- | --- | --- | --- | --- |
| T50 | A token compiled into a public binary | Relay mode for public apps; direct tokens for internal tools only; a request description names a host secret and never holds one; docs and a build lint flag a token in config (the lint ships with the bindings, Phase 4) | P3, P4 | `render` vectors (`secret` names only); lint test in Phase 4 |
| T49 | A client makes the relay post its own markdown as the App: mentions, image beacons, links, hidden comments (mention spam can get the App suspended) | The relay takes a draft, never markdown, and renders it itself with the connector's renderer and its own app name and labels; values stay inside fences; unknown members are refused | P3 | `crates/icereport-relay/tests/relay.rs` |
| T51 | Relay abuse: spam, quota exhaustion, slow clients | Per-client (salted hash of the address, IPv6 by /64, `X-Forwarded-For` only from trusted proxies) and global hourly limits that count refused requests too, a repository allowlist, the re-scrub, dedupe by fingerprint; per-read and whole-request deadlines and a bounded worker pool; App Attest / Play Integrity and a proof-of-work fallback come later | P3 | `crates/icereport-relay/tests/relay.rs` |
| T52 | Relay compromise exposes the GitHub App key | The relay is a small stateless self-hosted template; key from the platform's secret store; least-privilege App (issues only), installation tokens scoped to one repository and `issues: write`; the key's PEM and DER copies are wiped once parsed; the relay keeps nothing but rate-limit counters and short-lived tokens | P3 | Template review; docs |
| T53 | The relay is a privacy weak point (logs request bodies) | No body logging by default; the relay re-runs the same WASM scrubber as defence in depth | P3 | Relay tests with canaries |
| T54 | Interception in transit | The host's TLS stack and pinning apply (sans-I/O); the core never downgrades | D | Design |

### 5.6 Robustness of the module (G7)

| Id | Threat | Mitigation | Phase | Proof |
| --- | --- | --- | --- | --- |
| T60 | ReDoS from hostile input | Linear-time regex engine only; schema patterns avoid look-around so linear engines accept them | D, P1 | Engine choice; fuzzing |
| T61 | Memory exhaustion from huge inputs | Hard limits: 64 KiB request, per-field `max_bytes`, line caps before scrubbing, JSON depth ≤ 32, 64 fields, payload budget | D, P1 | `err-too-large`; size vectors; fuzzing |
| T62 | Parser crash (panic) takes down the host | No panics across B1 (caught and turned into error codes in the FFI); fuzzing of every parser with the canary oracle | P1, P4 | cargo-fuzz nightly; FFI tests |
| T63 | Memory-safety bugs at the FFI boundary | `unsafe` only in `icereport-ffi`, each block with a safety comment and fuzz coverage; ownership rules documented per function | P4 | `crates/icereport-ffi/tests/c_abi.rs`; the fuzz target `c_abi` runs every entry point under AddressSanitizer; Miri not run |
| T64 | Duplicate JSON keys or non-canonical input make bindings disagree | Duplicate keys rejected; canonical output (JCS); integer-only outputs | D | `err-json-duplicate-key`; conformance suite |

### 5.7 Supply chain (A11)

| Id | Threat | Mitigation | Phase | Proof |
| --- | --- | --- | --- | --- |
| T70 | A compromised or vulnerable dependency | Minimal dependencies; `cargo-deny` (licences, bans, sources) and `cargo-audit` in CI from Phase 0; lockfile committed | D, P0 | CI |
| T71 | A tampered release | Reproducible builds, SLSA provenance, Sigstore signatures, CycloneDX SBOM per artifact | P5 | Release checks |
| T72 | Network code sneaks into the core through a dependency | A test that the core's dependency tree has no networking, filesystem or async crates; `deny.toml` bans them for the core crates | P0 | CI |
| T73 | PII from the maintainer or the lab ends up in the repository | PII Redaction Standard v1.1: pre-commit and commit-msg hooks, synthetic corpora only, scrubber run over repo text once it works | P0 | Hooks; `icesuite pii scan` before every push |

## 6. Privacy threats (LINDDUN view)

| Category | Where it applies | Covered by |
| --- | --- | --- |
| Linkability | Pseudonyms across reports; consent ledger; receipt ids; time stamps | T18; ledger stays on the host; receipts random; `time.occurred` coarse by default and S1 |
| Identifiability | Known values, patterns, fingerprinting | T10–T14, T05 |
| Non-repudiation (for the user) | The ledger proves a person consented | The ledger proves consent per install, without identity; receipts aren't linked to identity |
| Detectability | Whether someone filed a report at all | Public repositories make it visible; notice says so (T43) |
| Disclosure | Everything in §5.2 | T10–T22 |
| Unawareness | The user doesn't know what goes where | Notice generator with required elements; preview; purposes per field (MIN-007) |
| Non-compliance | Rules differ by jurisdiction and change | Versioned rule packs, strictest by default, legal review before 1.0 (open question) |

## 7. Out of scope

- An attacker who controls the host app: they can read anything the app can, with or without icereport.
- Malware on the user's device.
- The destination's own security (GitHub's access control, a self-hosted connector's server).
- Legal certainty. The toolkit lowers the effort of compliance; each host still needs its own review.
- NER- and OCR-level scrubbing before 1.0 (residual risk T14, stated in every notice through MIN-004).

## 8. Residual risks for the owner's attention

| Risk | Why it remains | Recommendation |
| --- | --- | --- |
| R1 Names and street addresses in free text | No NER until after 1.0 | Keep the preview mandatory in Strategy A; MIN-004 and MIN-008 always on |
| R2 Rule packs unreviewed | Counsel question open | Ship packs as `draft`; say so in the notice docs |
| R3 Public repositories | A public issue is public forever, even after `withdraw()` (caches, forks, notifications) | Recommend relay to a private repository for consumer apps; separate consent for public destinations (Strategy A does this) |
| R4 Short schedule | Fuzzing time behind the 1.0 claim is shorter than planned (see `docs/PLAN.md` §3) | Keep nightly fuzzing running after 1.0; regression rule unchanged |
| R5 Host-written purposes | A host can write a convincing purpose for anything | Findings still fire; purposes appear verbatim in the notice and the audit record |

## 9. Review log

| Date | Version | Change |
| --- | --- | --- |
| 2026-12-25 | 0.1 | First version, Phase 0 |
