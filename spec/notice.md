# Notice: `icereport.notice/1`

The notice tells the user, in plain language and before they consent, what a report will contain, why, where it goes, who can read it, how long it is kept and how to change their mind. icereport writes the text; the host draws it, and records the notice's digest in the consent token (`notice`, [consent.md](consent.md#token)) so the gate can check the user saw the notice the host claims (`CONSENT_NOTICE`).

## Inputs

- The validated request (fields, purposes, custom field descriptions).
- The resolved rules ([rule-packs.md](rule-packs.md#resolution)): which elements are required, the retention limits.
- What the host says about itself: the app's name, the destination's name, the connector's capabilities (`private`, `self_hosted`, `country`) and its [destination](consent.md#destination) (none of them taken from the request), the controller and a contact, optionally the recipients and a retention in days, and the lawful basis it relies on.
- A string table (`icereport.strings/1`, [strings/en.json](strings/en.json)).

## Output

```json
{
  "schema": "icereport.notice/1",
  "locale": "en",
  "summary": "Example App will send a crash report to the Example App issue tracker. Check what it contains before you send it.",
  "profile": { "packs": ["strategy-a@0.1.0"], "region": "DE" },
  "destination_id": { "id": "github:example-org/example-app", "via": "direct" },
  "sections": [
    { "element": "public_visibility", "title": "Who can read it", "text": ["Anyone on the internet can read this report."], "prominent": true },
    { "element": "fields", "title": "What will be sent", "text": ["App version (about the app): match the build"], "prominent": false }
  ]
}
```

- **Layered.** `summary` is the first layer; `sections` are the second, one per element.
- **Elements.** Exactly the resolved rules' `notice.required_elements`, in the order of the rule-pack schema's element list, plus `destination` always and `public_visibility` whenever the destination isn't private. A public destination's section comes **first** and is `prominent` (threat T43).
- **Destination.** The name the host gives it, then a line from the connector with the real address (`github.com/{owner}/{repo}` for `github:`) and who carries the report: the user in their browser, the app, or the relay, by its host, port and path (left out when it is only `/`). So a friendly name can't hide where a report goes, and two relays on one host don't read the same.
- **`destination_id`.** The same destination for the token: the host copies it into the token's `destination`. It is part of the document, so the digest covers it.
- **Fields.** One line per requested field: its catalog title (a custom field's description), its class in plain words, and the host's purpose where given.
- **Retention.** A number of days ("kept for up to N days") is a promise, so the host states one only where somebody really deletes reports by then. GitHub keeps an issue until someone deletes it. So for `github:` without `retention_days` the notice says that the report stays until the maintainers delete it, for a public issue the user files in the browser also that they can edit or close it but not delete it, and then where to ask for deletion. For any other destination the rules' default applies.
- **Digest.** `sha256:` and the hex SHA-256 of the notice's RFC 8785 form.

The generator **refuses** to produce a notice it can't complete: `NOTICE_ELEMENT` at `/controller_contact` (no controller or contact), `/destination` (no destination name) or `/lawful_basis` (not one of the four bases), and `NOTICE_RETENTION` at `/retention_days` when the retention is below one day or above the rules' maximum, when `retention_days` is given for a public GitHub repository that isn't reached through a relay, and when it is missing for `github:` although the rules have a maximum: "until someone deletes it" doesn't meet one. So a pack with a maximum (`gdpr`) needs a relay or a private repository whose operator deletes reports in time.

## String tables

`icereport.strings/1`: `{ "schema", "locale", "strings": { key: text } }`. Texts use `{name}` placeholders, filled in one pass: a substituted value is never scanned again, so a host-supplied value containing `{contact}` appears as written. A table must define every key the English table defines, and each translation must use exactly the placeholders its English text uses; otherwise it is refused with `NOTICE_STRINGS` at `/strings/<key>`. Hosts ship their own translations; English ships with icereport.

## Tests

Golden notices, one per shipped rule pack and one for an unknown region, are compared byte for byte (`crates/icereport-consent/tests/golden/`). Each also checks that every required element is present.
