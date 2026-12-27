# icereport relay

A small, stateless server that lets a shipped app file GitHub issues without carrying a credential. The app's connector sends the rendered report to the relay (`icereport.relay/1`); the relay checks it, re-runs the scrubber over it, rate-limits, finds an open duplicate by fingerprint, and posts with a GitHub App installation token. Each app owner runs their own. The protocol is in [`spec/relay.md`](../spec/relay.md).

## Set up

1. Create a GitHub App with **Issues: read and write** (and **Repository security advisories: read and write** if you take private vulnerability reports), no webhook. Install it only on the repositories the relay posts to.
2. Generate the App's private key and keep it in your secret store. It must never go into an app or a repository.
3. Write a config file (no secrets in it):

```json
{
  "listen": "0.0.0.0:8080",
  "app_id": 123456,
  "repos": [
    { "full_name": "example-org/example-app", "installation_id": 7654321, "private": false, "private_vulnerability_reporting": true }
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

Put it behind your TLS reverse proxy: the server speaks plain HTTP and expects the proxy to terminate TLS. Point the app's connector at `https://<your relay>/v1/report`.

## What it does and doesn't do

- Posts only to the repositories in its config; the app can't redirect it.
- Refuses a report whose title, body or labels still trip a detector (422), a `security` report to a public issue, and anything malformed.
- Rate-limits per client (a salted hash of the address, salt replaced daily; addresses are never stored or logged) and globally.
- Logs status and error codes, never a report.
- Has no database: dedupe uses GitHub's search, and withdraw tokens are HMACs it can check without storing them.
- Doesn't yet check App Attest or Play Integrity; that's on the roadmap.
