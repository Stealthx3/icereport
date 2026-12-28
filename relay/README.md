# icereport relay

A small, stateless server that lets a shipped app file GitHub issues without carrying a credential. The app's connector sends the relay the report's scrubbed values (`icereport.relay/1`), never markdown; the relay rate-limits, renders the issue itself with its own app name and labels, re-runs the scrubber over it, finds an open duplicate its own App filed, and posts with a GitHub App installation token. Each app owner runs their own. The protocol is in [`spec/relay.md`](../spec/relay.md).

## Set up

1. Create a GitHub App with **Issues: read and write** (and **Repository security advisories: read and write** if you take private vulnerability reports), no webhook. Install it only on the repositories the relay posts to.
2. Generate the App's private key and keep it in your secret store. It must never go into an app or a repository.
3. Write a config file (no secrets in it):

```json
{
  "listen": "0.0.0.0:8080",
  "app_id": 123456,
  "app_slug": "example-relay",
  "workers": 8,
  "trusted_proxies": ["127.0.0.1", "::1"],
  "proxy_hops": 1,
  "max_connections_per_client": 4,
  "categories": ["crash", "ui", "performance", "network"],
  "repos": [
    { "full_name": "example-org/example-app", "installation_id": 7654321, "private": false, "private_vulnerability_reporting": true,
      "app": "Example App", "labels": ["from-relay"] }
  ],
  "limits": { "per_client": 10, "global": 500 }
}
```

4. Run it with the secrets in the environment:

| Variable | What |
| --- | --- |
| `ICEREPORT_RELAY_CONFIG` | Path to the config file |
| `ICEREPORT_RELAY_APP_KEY_FILE` | Path to the App's private key (PEM, PKCS#1 or PKCS#8), mounted at runtime and never baked into the image; the relay wipes its copy once parsed and never logs it |
| `ICEREPORT_RELAY_WITHDRAW_KEY` | 64 hex digits; signs the tokens apps use to withdraw a report. Keep it stable, or old reports can't be withdrawn |

```bash
docker build -f relay/Dockerfile -t icereport-relay .
```

`app_slug` is the GitHub App's slug (from its URL); leave it out and the relay asks GitHub at startup. Dedupe only matches issues that App opened. `app` and `labels` are what the relay puts in titles and labels; the app can't choose them.

Put it behind your TLS reverse proxy: the server speaks plain HTTP and expects the proxy to terminate TLS. List the proxy's address in `trusted_proxies` so rate limits key on the client the proxy saw; from any other peer the header is ignored. Without it, every user shares the proxy's bucket. The relay removes exactly `proxy_hops` hops (default 1) from the right of `X-Forwarded-For`: set 2 when a CDN sits in front of your proxy, and never more than the proxies you run. Use a proxy that buffers the whole request before passing it on, so slow clients wait at the proxy rather than holding a relay worker: nginx does by default (`proxy_request_buffering on`).

`categories` lists the report categories the relay takes; each becomes a `category:` label, so anything else is refused (default: the standard categories). `max_connections_per_client` caps one client's concurrent connections (default 4). The relay checks its config at startup and won't start with a bad repository name, app name, label or category. Point the app's connector at `https://<your relay>/v1/report`.

## What it does and doesn't do

- Posts only to the repositories in its config; the app can't redirect it.
- Never posts markdown a client wrote: it renders reports itself, with values inside fences where mentions, links and images don't render.
- Refuses a report whose rendered text still trips a detector or carries a planted icereport marker (422), a `security` report to a public issue, and anything malformed.
- Rate-limits per client (a salted hash of the address, or of the /64 for IPv6; salt replaced daily; addresses are never stored or logged) and globally, counting refused requests too.
- Reads each request under a 5-second per-read and 15-second total deadline in a fixed worker pool, so a slow client can't stall it; when every worker is busy and the queue is full it answers 503.
- Asks GitHub for installation tokens scoped to one repository and `issues: write` (plus `repository_advisories: write` for private reports).
- Logs status and error codes, never a report.
- Has no database: dedupe uses GitHub's search, and withdraw tokens are HMACs it can check without storing them.
- Doesn't yet check App Attest or Play Integrity; that's on the roadmap.
