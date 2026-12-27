# Relay: `icereport.relay/1`

The relay lets a shipped app send reports to GitHub without holding a credential (P5): the app owner self-hosts it from [`relay/`](../relay/README.md) with a GitHub App key. Its logic is the sans-I/O `icereport-relay` crate; the server only runs the requests it describes.

## Request

`POST /v1/report` with the JSON the GitHub connector renders in relay mode ([render.md](render.md#modes)):

`{ schema: "icereport.relay/1", repo, route: "issue" | "private_vulnerability_report", category, title, body, labels, fingerprint? }`

or a withdrawal: `{ schema, action: "withdraw", repo, route: "issue" | "comment", number, withdraw_token }`.

Unknown members are refused. The body is at most 200,000 bytes.

## Checks, in order

1. **Shape** (400 `RELAY_SHAPE`): title 1–256 characters, body within GitHub's 65,536-character limit, at most 12 labels of 1–50 characters, fingerprint 16 hex digits.
2. **Repository** (403 `RELAY_REPO`): only repositories in the relay's own config (threat T44).
3. **Route** (403 `RELAY_ROUTE`): `private_vulnerability_report` only for `security` on a repository that accepts them; a `security` issue only on a private repository (T42).
4. **Re-scrub** (422 `RELAY_SCRUB`): the title, body and labels go through the core's detectors again, line by line, skipping icereport's own marker lines. Any hit refuses the report: the app should have scrubbed it, so a hit means a broken or hostile client.
5. **Rate** (429 `RELAY_RATE`): per client per hour and globally. The client key is a salted hash of the address; the salt is random and replaced daily.
6. **Withdraw token** (401 `RELAY_WITHDRAW_TOKEN`): HMAC-SHA-256 under the relay's withdraw key over `icereport.withdraw/1\n{repo}\n{route}\n{number}`, checked in constant time.

## Steps

- **Issue with a fingerprint:** search open issues for the fingerprint; on a match, comment on it ([render.md](render.md#dedupe)); otherwise create the issue.
- **Issue without one / private report:** create it.
- **Withdraw:** the connector's withdraw request ([render.md](render.md#withdraw)).

Each request carries an installation token the server mints from the App key (an RS256 JWT, cached under an hour).

## Response

Success: `{ schema: "icereport.relay-response/1", route, number?, ghsa?, html_url?, withdraw_token? }` (201), or `{ schema, route, number, withdrawn: true }` (200) for a withdrawal. Failure: `{ schema: "icereport.relay-error/1", code }`: the codes above, 502 `RELAY_UPSTREAM`, 503 `RELAY_UPSTREAM_BUSY` (GitHub rate-limited the relay). No error carries a report or an address.
