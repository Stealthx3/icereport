# Relay: `icereport.relay/1`

The relay lets a shipped app send reports to GitHub without holding a credential (P5): the app owner self-hosts it from [`relay/`](../relay/README.md) with a GitHub App key. Its logic is the sans-I/O `icereport-relay` crate; the server only runs the requests it describes.

## Request {#request}

`POST /v1/report` with the JSON the GitHub connector sends in relay mode ([render.md](render.md#modes)):

`{ schema: "icereport.relay/1", repo, draft: { schema: "icereport.draft/1", category, fields: [{ id, status: "kept", value, omitted? }], summary } }`

or a withdrawal: `{ schema, action: "withdraw", repo, route: "issue" | "comment", number, withdraw_token }`.

Unknown members are refused, on the request, the draft and each field. So update the relay before the app: one built before `omitted` existed answers 400 to a report that carries it. A client sends values, never markdown, a title, labels or a route: the relay renders the report itself (threat T49), so it never posts what a client wrote as the App. The body is at most 200,000 bytes.

## Checks, in order

1. **Rate** (429 `RELAY_RATE`): per client per hour, counted for every request, refused ones included, so a client can't make the relay run its checks for free; and globally, counted only for requests that pass every check, so refused traffic from many addresses can't use up the global allowance. The client key is a salted hash of the client's address (IPv4) or of its /64 (IPv6); the salt is random and replaced daily. The address is the peer's, unless the peer is one of the configured `trusted_proxies`: then it is the `proxy_hops`-th `X-Forwarded-For` entry from the right (default 1, so exactly one hop is removed; 2 for a CDN in front of the proxy). Hops are only ever taken from the right; a header with fewer entries falls back to the peer.
2. **Size** (413 `RELAY_TOO_LARGE`).
3. **Shape** (400 `RELAY_SHAPE`): the members above and nothing else; the draft must render (category `[a-z0-9-]+`, field ids, a summary).
4. **Repository** (403 `RELAY_REPO`): only repositories in the relay's own config (threat T44).
5. **Category** (400 `RELAY_CATEGORY`): every category becomes a `category:{name}` label, so only the categories in the relay's `categories` list are taken (default: those with a standard profile: crash, ui, performance, data-integrity, network, install, security, custom). A client can't create labels.
6. **Render.** The relay renders the draft with the GitHub connector's renderer and its own settings for that repository: app name, labels, whether it is private and whether it accepts private vulnerability reports. Values land inside fences longer than any backtick run they hold, so mentions, links, images and HTML in a value don't render (T40). **Route** (403 `RELAY_ROUTE`): a `security` report goes to private vulnerability reporting where the repository accepts it, to an issue on a private repository, and is refused otherwise (T42).
7. **Re-scrub** (422 `RELAY_SCRUB`): the rendered title and body go through the core's detectors again, line by line. The one line left out is the renderer's own first line when it is exactly `<!-- icereport:fingerprint=` plus 16 lowercase hex digits plus ` -->`; any other line carrying `icereport:fingerprint` or `icereport:duplicate` is refused, so a value can't plant a marker. Any hit refuses the report: the app should have scrubbed it, so a hit means a broken or hostile client.
8. **Withdraw token** (401 `RELAY_WITHDRAW_TOKEN`): HMAC-SHA-256 under the relay's withdraw key over `icereport.withdraw/1\n{repo}\n{route}\n{number}`, checked in constant time.

## Steps

- **Issue with a fingerprint:** search open issues the App opened (`author:app/{app_slug}`, the slug from the config or from `GET /app` at startup) for the fingerprint, and check that the match's author is `{app_slug}[bot]`; on a match, comment on it ([render.md](render.md#dedupe)); otherwise, or if the search fails, create the issue (T48).
- **Issue without one / private report:** create it.
- **Withdraw:** the connector's withdraw rules ([render.md](render.md#withdraw)): a comment's body is replaced; an issue is retitled and blanked and never closed.

Each request carries an installation token the server mints from the App key (an RS256 JWT), scoped to the one repository and to `issues: write` (plus `repository_advisories: write` for a private report), cached under an hour and dropped on a 401.

## Server

The server in `relay/` reads each connection with a 5-second deadline per read or write and 15 seconds for the whole request, in a fixed pool of workers (`workers`, default 8) behind a bounded queue: when the queue is full a new connection gets 503 `RELAY_BUSY`. A slow client gets 408 `RELAY_TIMEOUT` and holds one worker for 15 seconds at most. Only `Content-Length` bodies are accepted (411 otherwise). Each client bucket may hold `max_connections_per_client` connections at once (default 4; 503 `RELAY_BUSY` beyond that): a direct client is counted by its address when it connects, a client behind a trusted proxy once its head is read and before its body is. The relay checks its settings at startup (each repository's name, app name and labels, the categories, the App slug) and refuses to start on a bad one. TLS to GitHub uses rustls on ring, the same library that signs the JWT, so the image carries one crypto stack.

## Response

Success: `{ schema: "icereport.relay-response/1", route, number?, ghsa?, html_url?, withdraw_token? }` (201), or `{ schema, route, number, withdrawn: true }` (200) for a withdrawal. Failure: `{ schema: "icereport.relay-error/1", code }`: the codes above, 408 `RELAY_TIMEOUT`, 503 `RELAY_BUSY`, 502 `RELAY_UPSTREAM`, 503 `RELAY_UPSTREAM_BUSY` (GitHub rate-limited the relay). No error carries a report or an address.
