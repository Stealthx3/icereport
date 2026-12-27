# End-to-end test (Phase 3 gate)

The Phase 3 gate is a report filed on a test repository through all three transport modes. `.github/workflows/e2e.yml` runs it by hand (Actions → "End-to-end (GitHub)" → Run workflow). It takes a real `prepare()` draft of synthetic values through consent and `submit()` (`relay/examples/e2e.rs`) and sends it in each mode. Credentials live only in repository secrets; this repository's code and sessions never see them.

## Owner setup (once)

1. **Test repository**, for example `Stealthx3/icereport-e2e`, with Issues on, and Private vulnerability reporting on if `security` should be tested too. A public one also exercises the "publicly visible" path.
2. **Repository variables** on `Stealthx3/icereport`: `ICEREPORT_E2E_REPO` (`owner/name`) and `ICEREPORT_E2E_PRIVATE` (`true` or `false`).
3. **Token mode:** a fine-grained personal access token limited to the test repository with Issues: read and write, as secret `ICEREPORT_E2E_TOKEN`.
4. **Relay mode:** a GitHub App with Issues: read and write (and Repository security advisories: read and write), installed only on the test repository. Secrets: `ICEREPORT_E2E_APP_ID`, `ICEREPORT_E2E_APP_KEY` (the PEM private key) and `ICEREPORT_E2E_INSTALLATION_ID`.

## What each mode proves

| Mode | What happens | Evidence |
| --- | --- | --- |
| `token` | The example posts the issue with the token | The issue address in the job summary |
| `relay` | The workflow starts the relay on the runner's loopback; the example posts to it; the relay re-scrubs, searches for a duplicate and posts with an installation token | The issue number in the job summary; the relay log (codes only) |
| `url` | The example builds the prefilled `issues/new` link | A person opens the link from the job summary while signed in and submits it: the gate's one manual step |
