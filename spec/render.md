# Rendering and connectors: `icereport.http/1`

A connector turns a consented draft into a description of the HTTP request that sends it, and the host executes that request (P6: no network in the core). The core never holds a credential; a description names the host secret to use. The destination comes only from the host's connector configuration, never from the request or from values (threat T44). `render` vectors pin everything below.

The only way from a draft to a sendable request is `submit()` (spec/consent.md#gate), which hands the connector a `Consented` draft after the token checks pass and the `use` is recorded. The vector runner that renders a draft without the gate is built only with the non-default `conformance` feature, which hosts never enable. The relay server renders received drafts through `relay_server_internal::render_parts`, built only with the `relay-server-internal` feature that `icereport-relay` alone turns on; it returns rendered parts, not requests, and a host must never enable it.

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
- **Redirects:** the host must not follow one. It would send the report, and with `307` or `308` its body, to an address the user never agreed to, perhaps with the secret. A redirect is a response like any other: `respond` refuses its status. So a renamed or transferred repository needs a new configuration, and with it new consent.
- `clipboard`: text the host puts on the clipboard (prefilled-URL overflow, advisory text).

A `render` vector's output is `{ "http": <description> }`.

## GitHub {#github}

### Configuration {#config}

| Member | Meaning |
| --- | --- |
| `owner`, `repo` | The repository (GitHub's name rules) |
| `mode` | `relay`, `token` or `url` |
| `relay_url` | Relay mode only: the relay's `https://` endpoint, or plain `http://` to the loopback host only (`localhost`, `127.0.0.1` or `[::1]`, any port) for development. The host is parsed, not prefix-matched, and userinfo (anything before an `@` in the authority) is refused, so `http://localhost:1` followed by `@evil.example/` is an error. So is a query: two queries on one address would count as one [destination](consent.md#destination). A relay that wants a key takes it in a header, which the host adds when it executes the request; don't put one in the path, which the notice shows and the token, the ledger and the receipt store |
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
| `relay` | `POST {relay_url}`, body `icereport.relay/1`: `{schema, repo, draft: {schema, category, fields: [{id, status: "kept", value, omitted?}], summary}}`, the kept values, their left-out counts and the redaction summary only. The relay renders the issue itself with this renderer and its own app name and labels, so no markdown, title or labels leave the app (T49). No secret: the relay holds a GitHub App key and posts with an installation token. `app` and `labels` in the app's config don't apply | the same; the relay picks the route from its own repository settings |
| `url` | `OPEN https://github.com/{owner}/{repo}/issues/new?title=…&body=…`, without labels, at most 8,000 characters; a body that doesn't fit is cut at a safe boundary with a note, and the whole body goes to `clipboard` (T45) | `OPEN …/security/advisories/new`, title and body in `clipboard` |

A `security` report to a public repository without private vulnerability reporting is refused: `RENDER_PRIVATE_ONLY` at `/connector/config` (T42). The consent gate refuses it earlier through the capabilities.

### Issue {#body}

- **Title**: `{app}: {category} report`, plus ` ({app.version})` when that field is kept and is a plain version string. No report text goes into the title.
- **Labels**: `icereport`, `category:{category}`, then the configured labels. Never in `url` mode: GitHub lets only people who may label issues use labels in a link and answers others with an error page, and the reporter usually isn't one of them.
- **Body**: a hidden fingerprint marker, a one-line header, the redaction summary, then one collapsible `<details>` section per kept field, in draft order. Every value sits in a fenced code block (`text`, or `json` in RFC 8785 form) whose fence is longer than any backtick run in the value, so nothing in it renders: no markup, HTML, `@mentions`, `#refs` or links (T40). An attachment whose draft field has an `omitted` count starts with `_Details left out: at least {n}._`, above the block ([caps.md](caps.md#omitted)). Section titles are catalog titles (escaped) and field ids (only `[a-z0-9._]`, which the renderer checks).
- **Limit**: at most 65,536 UTF-16 code units. Sections are added whole while they fit; the first that doesn't is cut inside its content (marked `[truncated]`, before the closing fence), and the rest are left out with a note (T41).

### Text for a saved file {#text}

`draft_text` (C: `icereport_draft_text`) gives the same body for a file the user saves, and never cuts it. It takes a draft, names no destination and is no request, so it needs no consent token: nothing leaves the computer until the user passes the file on. An app says so beside the button, and offers this way for `security` reports too.

### Fingerprint {#fingerprint}

The first 16 hex digits of SHA-256 over `icereport.fingerprint/1\n{category}\n{signature}`. The signature is the scrubbed `error.stacktrace`'s first 12 non-empty lines, each trimmed, with digit runs replaced by `0` and whitespace runs by one space; without a stack trace, the kept `error.kind`, `error.code` and the first line of `error.message`, normalized the same way, one per line. No signature, no fingerprint. Built from scrubbed values only, it says nothing a report wouldn't (T46). Token mode and the relay use it to find an open duplicate that their own identity opened (T48).

## After the first request {#responses}

Each step is still a request description or a parsed response; the host runs the requests.

### Receipts: `icereport.receipt/1`

`{schema, receipt_id, destination, via, route, number?, ghsa?, url?, withdraw_token?}`. `route` is `issue`, `comment`, `private_vulnerability_report` or `url`. The receipt id is the consent decision's random id; nothing in a receipt names the user. `destination` and `via` are the `id` and `via` of the connector's [destination](consent.md#destination): `browser` in `url` mode, `direct` in `token` mode, else the relay. The connector reads it from the response to the sending request: an issue's `number` and `html_url` (201), a comment's `id`, a private report's `ghsa_id`, or the relay's `icereport.relay-response/1` (`route`, `number`, `ghsa`, `withdraw_token`). A prefilled URL has no response, so its receipt has no number. A failed or malformed response is an error carrying the status code at most, never the response body.

### Plan {#plan}

`submit()` records the token's `use`, then the connector returns a plan, the only way to a sendable request:

- **Send:** one request and the route to read its receipt with. Relay mode, prefilled URLs, private vulnerability reports and drafts without a fingerprint.
- **Dedupe:** token mode with a fingerprint. The host executes the search, hands its response back, and gets exactly one request: a comment on the match or a new issue. The plan is consumed by that step and can't be cloned or built from a draft, so a comment uses up the token just as an issue does, and no comment is posted without consent.

### Dedupe (token mode) {#dedupe}

1. `GET https://api.github.com/search/issues?q=repo:{owner}/{repo} is:issue is:open in:body author:@me "icereport:fingerprint={fp}"&per_page=1`. `author:@me` matches only issues the token's own identity opened, so an issue someone else plants with a predicted fingerprint never collects reports (threat T48).
2. Read the first match's number, if any. A failed or malformed search counts as no match, so a report is never lost to dedupe.
3. A match: `POST …/issues/{n}/comments` with the rendered body under a `<!-- icereport:duplicate -->` line. No match: the ordinary issue request.

Relay mode dedupes on the relay, filtered to issues the App opened; a prefilled URL can't.

### Withdraw {#withdraw}

| Route | Request |
| --- | --- |
| `issue` (token) | `PATCH …/issues/{n}`: title `[withdrawn]` and a fixed notice as the body. The issue is never closed: a duplicate report may be commented onto it at any moment, even between a check and a close, and closing would bury it. The fingerprint marker goes with the body, so no later report is deduped onto it; maintainers close it |
| `comment` (token) | `PATCH …/issues/comments/{id}` with the notice as the body |
| `issue`, `comment` (relay) | `POST {relay_url}` with `{schema: "icereport.relay/1", action: "withdraw", repo, route, number, withdraw_token}`; the relay checks the token it issued and applies the same rules |
| `private_vulnerability_report`, `url` | None: only maintainers can close a private report, and the user filed a prefilled URL themselves |

A receipt for another destination (compared without case), or with another `via`, is never withdrawn: a withdraw token goes only to the relay that issued it. A host that moved to another relay, or away from one, withdraws its earlier reports with a connector configured for the old one. **Limit:** GitHub keeps an issue's edit history, so replaced text stays visible to people who can see the history until a maintainer deletes the issue or the history. The notice and the data-subject guide say so.
