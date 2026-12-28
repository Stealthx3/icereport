# Rendering and connectors: `icereport.http/1`

A connector turns a consented draft into a description of the HTTP request that sends it, and the host executes that request (P6: no network in the core). The core never holds a credential; a description names the host secret to use. The destination comes only from the host's connector configuration, never from the request or from values (threat T44). `render` vectors pin everything below.

The only way from a draft to a sendable request is `submit()` (spec/consent.md#gate), which hands the connector a `Consented` draft after the token checks pass and the `use` is recorded. The vector runner that renders a draft without the gate is built only with the non-default `conformance` feature, which hosts never enable.

## Request descriptions {#http}

```json
{
  "schema": "icereport.http/1",
  "method": "POST",
  "url": "https://api.github.com/repos/example-org/example-app/issues",
  "headers": [["accept", "application/vnd.github+json"], ["content-type", "application/json"], ["user-agent", "icereport"], ["x-github-api-version", "2022-11-28"]],
  "body": "{\"body\":\"…\",\"labels\":[\"icereport\",\"category:crash\"],\"title\":\"Example App: crash report (2.0.1)\"}",
  "secret": "github_token"
}
```

- `method`: `GET`, `POST`, `DELETE`, or `OPEN` (open `url` in the user's browser; the user sends it).
- `headers`: sorted by name, lower case; never `authorization`.
- `body`: the exact bytes to send, when there is a body (JSON bodies in RFC 8785 form).
- `secret`: the name of the host secret to send as `Authorization: Bearer <secret>`.
- `clipboard`: text the host puts on the clipboard (prefilled-URL overflow, advisory text).

A `render` vector's output is `{ "http": <description> }`.

## GitHub {#github}

### Configuration {#config}

| Member | Meaning |
| --- | --- |
| `owner`, `repo` | The repository (GitHub's name rules) |
| `mode` | `relay`, `token` or `url` |
| `relay_url` | Relay mode only: the relay's `https://` endpoint |
| `private` | The repository is private (default false). A public repository's capability `private: false` flows into the notice (T43) |
| `private_vulnerability_reporting` | The repository accepts private vulnerability reports (default false) |
| `labels` | Up to 10 extra labels |
| `app` | The app's name for the issue title (default `App`) |

Unknown or malformed members: `RENDER_CONFIG` at `/connector/config/<member>`. An unknown connector id: `RENDER_CONNECTOR` at `/connector/id`. A draft that isn't `icereport.draft/1`: `RENDER_DRAFT_SHAPE` at `/draft`.

Capabilities: `private` is true for a private repository, and for `security` reports when private vulnerability reporting is on; `country` is `US`.

### Transport modes {#modes}

| Mode | Issue | `security` with private vulnerability reporting |
| --- | --- | --- |
| `token` | `POST https://api.github.com/repos/{owner}/{repo}/issues`, body `{title, body, labels}`, `secret: github_token` (a fine-grained token with Issues: write on this one repository, from the host's secret store, never compiled into a public binary) | `POST …/security-advisories/reports`, body `{summary, description}` |
| `relay` | `POST {relay_url}`, body `icereport.relay/1`: `{schema, repo, route: "issue", category, title, body, labels, fingerprint?}`; no secret: the relay holds a GitHub App key and posts with an installation token | the same with `route: "private_vulnerability_report"` |
| `url` | `OPEN https://github.com/{owner}/{repo}/issues/new?title=…&labels=…&body=…`, at most 8,000 characters; a body that doesn't fit is cut at a safe boundary with a note, and the whole body goes to `clipboard` (T45) | `OPEN …/security/advisories/new`, title and body in `clipboard` |

A `security` report to a public repository without private vulnerability reporting is refused: `RENDER_PRIVATE_ONLY` at `/connector/config` (T42). The consent gate refuses it earlier through the capabilities.

### Issue {#body}

- **Title**: `{app}: {category} report`, plus ` ({app.version})` when that field is kept and is a plain version string. No report text goes into the title.
- **Labels**: `icereport`, `category:{category}`, then the configured labels.
- **Body**: a hidden fingerprint marker, a one-line header, the redaction summary, then one collapsible `<details>` section per kept field, in draft order. Every value sits in a fenced code block (`text`, or `json` in RFC 8785 form) whose fence is longer than any backtick run in the value, so nothing in it renders: no markup, HTML, `@mentions`, `#refs` or links (T40). Section titles are catalog titles (escaped) and field ids (only `[a-z0-9._]`, which the renderer checks).
- **Limit**: at most 65,536 UTF-16 code units. Sections are added whole while they fit; the first that doesn't is cut inside its content (marked `[truncated]`, before the closing fence), and the rest are left out with a note (T41).

### Fingerprint {#fingerprint}

The first 16 hex digits of SHA-256 over `icereport.fingerprint/1\n{category}\n{signature}`. The signature is the scrubbed `error.stacktrace`'s first 12 non-empty lines, each trimmed, with digit runs replaced by `0` and whitespace runs by one space; without a stack trace, the kept `error.kind`, `error.code` and the first line of `error.message`, normalized the same way, one per line. No signature, no fingerprint. Built from scrubbed values only, it says nothing a report wouldn't (T46); the relay uses it to find an open duplicate.
