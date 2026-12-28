# End-to-end test (Phase 3 gate)

The Phase 3 gate is a report filed on a test repository through all three transport modes. `.github/workflows/e2e.yml` runs it by hand (Actions → "End-to-end (GitHub)" → Run workflow). It takes a real `prepare()` draft of synthetic values through consent and `submit()` (`relay/examples/e2e.rs`) and sends it in each mode. Credentials live only in repository secrets; this repository's code and sessions never see them. The job runs only from `main`, so no secret ever reaches code from a pull request, and it files synthetic reports only.

## Owner setup (once)

1. **Test repository**: `Stealthx3/icereport-e2e` (created 27 Dec, public, with Issues and Private vulnerability reporting on).
2. **Repository variables** on `Stealthx3/icereport`: `ICEREPORT_E2E_REPO` (`owner/name`) and `ICEREPORT_E2E_PRIVATE` (`true` or `false`). Set on 27 Dec: `Stealthx3/icereport-e2e`, `false`.
3. **Token mode:** a fine-grained personal access token limited to the test repository with Issues: read and write, as secret `ICEREPORT_E2E_TOKEN`.
4. **Relay mode:** a GitHub App with Issues: read and write (and Repository security advisories: read and write), installed only on the test repository. Secrets: `ICEREPORT_E2E_APP_ID`, `ICEREPORT_E2E_APP_KEY` (the PEM private key) and `ICEREPORT_E2E_INSTALLATION_ID`. The relay reads the App's slug from GitHub at startup, so no variable is needed for it.

## What each mode proves

| Mode | What happens | Evidence |
| --- | --- | --- |
| `token` | The example runs the plan `submit()` returns: a search of the token's own open issues for the fingerprint, then one issue (or, on a repeat run, one comment on the earlier issue) | The issue address and route in the job summary |
| `relay` | The workflow starts the relay on the runner's loopback; the example posts to it; the app sends only the draft's kept values; the relay renders the issue itself, re-scrubs it, searches its own App's open issues for a duplicate and posts with an installation token scoped to the test repository | The issue number in the job summary; the relay log (codes only) |
| `url` | The example builds the prefilled `issues/new` link; CI checks every such link against GitHub's documented `issues/new` parameters (`tests/github_flow.rs`) | At the gate the owner opens one generated link from the job summary, signed in, and submits it: the one manual step |
