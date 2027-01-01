#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Writes spec/vectors/consent/*.json (spec/consent.md).

An independent implementation of the token signature, the draft digest and the ledger hash chain,
from the spec text, so the Rust gate is checked against a second one. The expected errors are
written by hand for each vector. The drafts are real `prepare` outputs taken from
spec/vectors/prepare/, some with their category changed.

Run with: python3 -I tools/gen_consent_vectors.py
"""

import base64
import copy
import hashlib
import hmac
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "spec" / "vectors" / "consent"
PREP = ROOT / "spec" / "vectors" / "prepare"

SUITE_KID = "suite-1"
SUITE_KEY = bytes(range(32))
NOW = "2026-12-27T10:05:00.000Z"
RECEIPT = "01j9zq4v7e3k8m2n5p6r7s8t9v"
NONCE = "00112233445566778899aabbccddeeff"
GENESIS = "sha256:" + "0" * 64
PACKS = ["strategy-a@0.1.0"]
NOTICE = "sha256:" + hashlib.sha256(b"icereport suite notice v1").hexdigest()
DEST = {"id": "github:example-org/example-app", "via": "direct"}
PRIVATE_DE = {"private": True, "self_hosted": False, "country": "DE"}


def jcs(v):
    # RFC 8785 for documents of strings, booleans, safe integers and ASCII keys.
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha(v):
    return "sha256:" + hashlib.sha256(jcs(v).encode()).hexdigest()


def draft(name, **changes):
    d = json.loads((PREP / f"{name}.json").read_text())["expect"]["output"]["draft"]
    d.update(changes)
    return d


def sign(tok, key=SUITE_KEY):
    body = {k: v for k, v in tok.items() if k != "sig"}
    mac = hmac.new(key, jcs(body).encode(), hashlib.sha256).digest()
    out = dict(tok)
    out["sig"] = "hmac-sha256:" + base64.urlsafe_b64encode(mac).rstrip(b"=").decode()
    return out


def token(d, **changes):
    t = {
        "schema": "icereport.token/1",
        "kid": SUITE_KID,
        "nonce": NONCE,
        "issued_at": "2026-12-27T10:00:00.000Z",
        "expires_at": "2026-12-27T10:10:00.000Z",
        "scope": "report",
        "draft": sha(d),
        "category": d["category"],
        "classes": sorted({f["class"] for f in d["fields"] if f["status"] == "kept"}),
        "destination": DEST,
        "basis": "consent",
        "capture": {"method": "user_action", "preview": True},
        "notice": NOTICE,
        "profile": {"packs": PACKS, "region": "DE"},
        "separate": [],
        "subject": {"child": False, "parental_consent": False},
    }
    t.update(changes)
    if t["scope"] == "standing":
        t.pop("draft", None)
    return sign(t)


def chain(events):
    """Builds ledger entries with seq, prev and hash from (at, event dict) pairs."""
    out, prev = [], GENESIS
    for i, (at, ev) in enumerate(events, 1):
        e = {"seq": i, "at": at, **ev, "prev": prev}
        e["hash"] = sha(e)
        prev = e["hash"]
        out.append(e)
    return out


def grant(t, at="2026-12-27T10:00:00.000Z"):
    return (at, {"event": "grant", "nonce": t["nonce"], "scope": t["scope"], "category": t["category"],
                 "classes": t["classes"], "destination": t["destination"], "expires_at": t["expires_at"]})


def use(t, at, receipt="0000000000000000000000000a"):
    return (at, {"event": "use", "nonce": t["nonce"], "receipt_id": receipt})


def withdraw(nonce, at):
    return (at, {"event": "withdraw", "nonce": nonce})


VECTORS = []


def vec(id_, description, inp, errors=None, spec=None, tags=None):
    VECTORS.append((id_, description, inp, errors, spec, tags))


def decision(inp):
    t, d = inp["token"], inp["draft"]
    entries = inp.get("ledger", [])
    prev = entries[-1]["hash"] if entries else GENESIS
    entry = {"seq": len(entries) + 1, "at": NOW, "nonce": t["nonce"], "event": "use", "receipt_id": RECEIPT,
             "prev": prev}
    entry["hash"] = sha(entry)
    return {
        "schema": "icereport.consent/1",
        "receipt_id": RECEIPT,
        "nonce": t["nonce"],
        "scope": t["scope"],
        "category": t["category"],
        "classes": t["classes"],
        "destination": inp["destination"],
        "fields": [f["id"] for f in d["fields"] if f["status"] == "kept"],
        "profile": t["profile"],
        "ledger_entry": entry,
    }


def base(d=None, **tok):
    d = d or draft("prep-policy-auto-trim")
    t = token(d, **tok)
    return {"draft": d, "token": t, "ledger": chain([grant(t)]), "rule_packs": PACKS, "region": "DE",
            "connector_caps": PRIVATE_DE, "destination": DEST}


# ---- accepted ---------------------------------------------------------------------------------

vec("consent-ok-report", "A report token covering the draft's S1 and S2 fields, granted in the ledger, sent to a "
    "private connector in the user's country: accepted, with the use entry to append.",
    base(), spec=["consent.md#gate", "consent.md#decision"])

i = base()
i["connector_caps"] = {"private": False, "self_hosted": False, "country": "US"}
i["token"] = token(i["draft"], separate=["cross_border", "public_destination"])
i["ledger"] = chain([grant(i["token"])])
vec("consent-ok-public-abroad", "A public connector abroad needs Strategy A's separate consents for public "
    "destinations and cross-border sending; the token has both, so it is accepted.", i,
    spec=["consent.md#gate", "rule-packs.md#the-packs"])

d = draft("prep-generalize-time")
i = base(d, profile={"packs": PACKS, "region": "unknown"}, separate=["cross_border"])
del i["region"]
vec("consent-ok-unknown-region", "With no region the strictest resolution applies; the connector's country can't "
    "match an unknown region, so cross-border consent is required and given.", i,
    spec=["consent.md#gate", "rule-packs.md#resolution"])

i = base()
i["ledger"] = chain([withdraw("*", "2026-12-27T09:00:00.000Z"), grant(i["token"])])
vec("consent-ok-after-earlier-withdrawal", "A withdrawal of every grant before this one doesn't touch a grant made "
    "after it.", i, spec=["consent.md#ledger"])

# ---- shape and signature ----------------------------------------------------------------------

i = base()
del i["token"]
vec("consent-err-token-missing", "submit() without a token is refused.", i,
    [("CONSENT_TOKEN_MISSING", "/token")], tags=["gate-2"])

i = base()
t = dict(i["token"])
t["nonce"] = "not-hex"
t["purpose"] = "extra member"
i["token"] = t
vec("consent-err-token-shape", "A malformed nonce and an unknown member are shape errors; the signature isn't "
    "checked until the shape is right.", i,
    [("CONSENT_TOKEN_SHAPE", "/token/nonce"), ("CONSENT_TOKEN_SHAPE", "/token/purpose")])

i = base()
t = dict(i["token"])
t["classes"] = ["S0", "S1", "S2", "S3"]
i["token"] = t
vec("consent-err-signature-edited", "A token edited after signing (classes widened) fails the signature check, "
    "and nothing else is reported.", i, [("CONSENT_SIGNATURE", "/token/sig")])

i = base()
i["token"] = token(i["draft"], kid="other-key")
vec("consent-err-signature-unknown-kid", "A token signed under a key id the host doesn't hold is refused.", i,
    [("CONSENT_SIGNATURE", "/token/sig")])

i = base()
i["keys"] = {SUITE_KID: "ff" * 32}
vec("consent-err-signature-wrong-key", "The same key id with a different key: the signature doesn't verify.", i,
    [("CONSENT_SIGNATURE", "/token/sig")])

i = base()
i["ledger"][0]["classes"] = ["S0", "S1", "S2", "S3"]
vec("consent-err-ledger-chain", "A ledger entry edited after the fact breaks the hash chain.", i,
    [("LEDGER_CHAIN", "/ledger/0/hash")], spec=["consent.md#ledger"])

i = base()
i["rule_packs"] = ["strategy-a@0.1.0", "strategy-z@9.9.9"]
vec("consent-err-pack-unknown", "A rule pack this build doesn't ship is refused by name.", i,
    [("CONSENT_PACKS", "/rule_packs/1")], spec=["consent.md#gate", "rule-packs.md#resolution"])

i = base()
i["draft"] = {"schema": "icereport.draft/0"}
vec("consent-err-draft-shape", "The gate takes only an icereport.draft/1 draft.", i,
    [("CONSENT_DRAFT_SHAPE", "/draft")])

# ---- rules ------------------------------------------------------------------------------------

i = base(issued_at="2026-12-27T09:50:00.000Z", expires_at="2026-12-27T10:00:00.000Z")
i["ledger"] = chain([grant(i["token"], "2026-12-27T09:50:00.000Z")])
vec("consent-err-expired", "A token past its expiry is refused.", i,
    [("CONSENT_EXPIRED", "/token/expires_at")], tags=["gate-2"])

i = base(issued_at="2026-12-27T10:06:00.000Z", expires_at="2026-12-27T10:16:00.000Z")
vec("consent-err-not-yet-valid", "A token issued after now (a clock mismatch) is refused.", i,
    [("CONSENT_NOT_YET_VALID", "/token/issued_at")])

i = base(expires_at="2026-12-27T12:00:00.000Z")
vec("consent-err-ttl", "Strategy A tokens live at most an hour; a two-hour token is refused.", i,
    [("CONSENT_TTL", "/token/expires_at")])

i = base(classes=["S1"])
vec("consent-err-narrow-class", "A token granting S1 only can't send the draft's S2 log: refused, naming the field, "
    "rather than quietly dropping it.", i, [("CONSENT_CLASS", "/draft/fields/1")], tags=["gate-2"])

i = base()
i["ledger"] = chain([grant(i["token"]), use(i["token"], "2026-12-27T10:01:00.000Z")])
vec("consent-err-replayed", "A report token already used once is refused the second time.", i,
    [("CONSENT_REPLAYED", "/token/nonce")], tags=["gate-2"])

i = base()
del i["ledger"]
vec("consent-err-not-recorded", "A token with no grant in the ledger is refused.", i,
    [("CONSENT_NOT_RECORDED", "/token/nonce")])

i = base()
i["ledger"] = chain([grant(token(i["draft"], classes=["S1"]))])
vec("consent-err-grant-differs", "The ledger's grant for this nonce recorded narrower classes than the token "
    "claims.", i, [("CONSENT_NOT_RECORDED", "/token/nonce")])

i = base()
i["ledger"] = chain([grant(i["token"]), withdraw(NONCE, "2026-12-27T10:02:00.000Z")])
vec("consent-err-withdrawn", "Consent withdrawn after the grant: refused.", i,
    [("CONSENT_WITHDRAWN", "/token/nonce")])

other = draft("prep-email-pseudonym")
i = base(draft=sha(other))
vec("consent-err-draft-mismatch", "A report token for a different draft (the preview changed) is refused.", i,
    [("CONSENT_DRAFT", "/token/draft")])

i = base(category="ui")
i["ledger"] = chain([grant(i["token"])])
vec("consent-err-category", "A token for another category is refused.", i,
    [("CONSENT_CATEGORY", "/token/category")])

i = base(scope="standing", expires_at="2026-12-28T10:00:00.000Z")
i["ledger"] = chain([grant(i["token"])])
vec("consent-err-standing-strategy-a", "Strategy A allows no standing consent.", i,
    [("CONSENT_SCOPE", "/token/scope")])

i = base(capture={"method": "user_action", "preview": False})
vec("consent-err-preview", "Strategy A requires the scrubbed preview.", i, [("CONSENT_PREVIEW", "/token/capture")])

i = base(basis="legitimate_interest")
vec("consent-err-basis", "Strategy A sends on consent only.", i, [("CONSENT_BASIS", "/token/basis")])

i = base()
i["notice"] = "sha256:" + hashlib.sha256(b"a different notice").hexdigest()
vec("consent-err-notice", "The host says it showed a different notice than the token records.", i,
    [("CONSENT_NOTICE", "/token/notice")])

i = base(profile={"packs": PACKS, "region": "US-CA"})
vec("consent-err-profile", "A token minted for another region is refused, even when the same packs apply.", i,
    [("CONSENT_PROFILE", "/token/profile")])

i = base()
i["connector_caps"] = {"private": False, "self_hosted": False, "country": "DE"}
vec("consent-err-separate-public", "A public destination needs its own consent under Strategy A.", i,
    [("CONSENT_SEPARATE", "/token/separate")])

i = base()
i["signals"] = ["gpc", "managed_policy_off"]
vec("consent-err-signal-managed-policy", "A managed-device policy that turns reporting off blocks every report; "
    "GPC only forces per-report consent, which this token already is.", i,
    [("CONSENT_SIGNAL", "/signals/1")])

i = base(subject={"child": True, "parental_consent": False})
vec("consent-err-child", "Children mode: the S2 log (free text) is blocked and a parent must consent.", i,
    [("CONSENT_CHILD", "/token/subject"), ("CONSENT_CLASS_BLOCKED", "/draft/fields/1")])

d = draft("prep-generalize-time")
i = base(d, subject={"child": True, "parental_consent": True}, capture={"method": "parental", "preview": True})
vec("consent-ok-child-parental", "Children mode with parental consent and no free text: accepted.", i)

d = draft("prep-generalize-time", category="security")
i = base(d)
i["connector_caps"] = {"private": False, "self_hosted": False, "country": "DE"}
i["token"] = token(d, separate=["public_destination"])
i["ledger"] = chain([grant(i["token"])])
vec("consent-err-security-public", "Security reports go to private destinations only, whatever the token says.", i,
    [("CONSENT_CONNECTOR", "/connector_caps")])

d = draft("prep-policy-strict")
i = base(d)
vec("consent-err-blocking-finding", "Under the strict policy a blocking finding stops submit() until the host "
    "resolves it.", i, [("CONSENT_FINDING", "/draft/findings/0")])

i = base(classes=["S1"], expires_at="2026-12-27T10:04:00.000Z")
i["ledger"] = chain([grant(i["token"]), use(i["token"], "2026-12-27T10:01:00.000Z")])
vec("consent-err-many", "Every failing rule is reported, sorted by path then code.", i,
    [("CONSENT_CLASS", "/draft/fields/1"), ("CONSENT_EXPIRED", "/token/expires_at"),
     ("CONSENT_REPLAYED", "/token/nonce")])


# ---- destination ------------------------------------------------------------------------------

RELAY = {"id": DEST["id"], "via": "https://relay.example.com/v1/report"}
TO = ["consent.md#destination", "consent.md#gate"]
ELSEWHERE = [("CONSENT_DESTINATION", "/token/destination")]


def moved(agreed, sends, d=None, **tok):
    """Consent for `agreed`, and a connector that sends to `sends`."""
    i = base(d, destination=agreed, **tok)
    i["destination"] = sends
    return i


vec("consent-ok-relay", "The user agreed to send through this relay: accepted, and the decision names it.",
    moved(RELAY, RELAY), spec=TO)
vec("consent-err-destination-repository", "Consent for one repository doesn't cover another of the same kind.",
    moved(DEST, {**DEST, "id": "github:example-org/another-app"}), ELSEWHERE, spec=TO)
vec("consent-err-destination-relay", "The same repository through another relay: its operator can read the report, "
    "and the user never agreed to that one.",
    moved(RELAY, {**RELAY, "via": "https://relay-b.example.com/v1/report"}), ELSEWHERE, spec=TO)
vec("consent-err-destination-relay-path", "One host can serve several relays, so the path counts.",
    moved(RELAY, {**RELAY, "via": "https://relay.example.com/other/report"}), ELSEWHERE, spec=TO)
vec("consent-err-destination-direct", "The user agreed to post the report themselves in the browser; the app may not "
    "send it.", moved({**DEST, "via": "browser"}, DEST), ELSEWHERE, spec=TO)
i = moved(DEST, {**DEST, "id": "github:example-org/another-app"}, draft("prep-generalize-time"), scope="standing",
          expires_at="2027-01-26T10:00:00.000Z", profile={"packs": ["gdpr@0.1.0"], "region": "DE"})
i["rule_packs"] = ["gdpr@0.1.0"]
vec("consent-err-destination-standing", "Standing consent doesn't outlive a move to another repository.", i,
    ELSEWHERE, spec=TO)
i = base()
i["ledger"] = chain([grant(token(i["draft"], destination=RELAY))])
vec("consent-err-grant-destination", "The ledger's grant for this nonce recorded another destination than the token "
    "claims.", i, [("CONSENT_NOT_RECORDED", "/token/nonce")], spec=TO)
i = base()
i["token"] = {k: v for k, v in i["token"].items() if k != "destination"}
vec("consent-err-destination-missing", "A token that names no destination is malformed.", i,
    [("CONSENT_TOKEN_SHAPE", "/token/destination")], spec=TO)
i = base()
i["token"] = token(i["draft"], destination={"id": "github:Example-Org/Example-App", "via": "direct"})
vec("consent-err-destination-case", "An id is in lower case, as the connector gives it, so that equal destinations "
    "are equal bytes.", i, [("CONSENT_TOKEN_SHAPE", "/token/destination")], spec=TO)
i = base()
i["ledger"] = chain([(at, {k: v for k, v in e.items() if k != "destination"}) for at, e in [grant(i["token"])]])
vec("consent-err-ledger-destination", "A grant that doesn't say where the user agreed to send is malformed.", i,
    [("LEDGER_SHAPE", "/ledger/0/destination")], spec=["consent.md#ledger"])


# ---- golden tests per rule pack (rule-packs.md) -------------------------------------------------

def pbase(configured, applied, region, d, caps, **tok):
    """A vector for a pack set: `configured` is what the host passes, `applied` what resolves."""
    tok.setdefault("profile", {"packs": sorted(applied), "region": region})
    t = token(d, **tok)
    return {"draft": d, "token": t, "ledger": chain([grant(t)]), "rule_packs": configured, "region": region,
            "connector_caps": caps, "destination": DEST}


TIME = draft("prep-generalize-time")      # crash: S1, S1, S0
LOG = draft("prep-policy-auto-trim")      # crash: S1, S2 (log)
S0ONLY = draft("prep-validated-dropped")  # crash: S0
STANDING = {"scope": "standing", "expires_at": "2027-01-26T10:00:00.000Z"}
G, USS, A = ["gdpr@0.1.0"], "us-states@0.1.0", "strategy-a@0.1.0"
PRIV = lambda country: {"private": True, "self_hosted": False, "country": country}
PS = ["rule-packs.md#resolution", "consent.md#gate"]

vec("pack-gdpr-standing", "GDPR allows standing consent for S0 and S1, up to 365 days.",
    pbase(G, G, "DE", TIME, PRIV("DE"), **STANDING), spec=PS, tags=["pack-gdpr"])
vec("pack-gdpr-standing-s2", "GDPR needs per-report consent for S2, so a standing token covering a log is refused.",
    pbase(G, G, "DE", LOG, PRIV("DE"), **STANDING), [("CONSENT_SCOPE", "/token/scope")], spec=PS, tags=["pack-gdpr"])
i = pbase(G, G, "DE", TIME, PRIV("DE"), **STANDING)
i["signals"] = ["gpc"]
vec("pack-gdpr-gpc", "The GDPR pack maps GPC to no standing consent.", i, [("CONSENT_SIGNAL", "/signals/0")],
    spec=PS, tags=["pack-gdpr", "signal-gpc"])
vec("pack-gdpr-child", "Under 16 in the GDPR pack: a parent must consent.",
    pbase(G, G, "DE", TIME, PRIV("DE"), subject={"child": True, "parental_consent": False}),
    [("CONSENT_CHILD", "/token/subject")], spec=PS, tags=["pack-gdpr"])
vec("pack-gdpr-legitimate-interest", "GDPR allows legitimate interest for S0 (not about the user).",
    pbase(G, G, "DE", S0ONLY, PRIV("DE"), basis="legitimate_interest"), spec=PS, tags=["pack-gdpr"])

vec("pack-us-states-standing", "California: S0 needs a notice only and S1 allows standing consent; the state pack "
    "replaces the Strategy A fallback.",
    pbase([A, USS], [USS], "US-CA", TIME, PRIV("US"), **STANDING), spec=PS, tags=["pack-us-states"])
i = pbase([A, USS], [USS], "US-CA", TIME, PRIV("US"), **STANDING)
i["signals"] = ["gpc"]
vec("pack-us-states-gpc", "GPC in a US state forces per-report consent, so a standing token is refused.", i,
    [("CONSENT_SIGNAL", "/signals/0")], spec=PS, tags=["pack-us-states", "signal-gpc"])
vec("pack-us-states-fallback", "A state without a comprehensive law falls back to Strategy A, which allows no "
    "standing consent.", pbase([A, USS], [A], "US-NY", TIME, PRIV("US"), **STANDING),
    [("CONSENT_SCOPE", "/token/scope")], spec=PS, tags=["pack-us-states"])

C = "coppa@0.1.0"
vec("pack-coppa-child", "COPPA (a restricted mode for the US) applies with the Strategy A fallback: a child needs "
    "parental consent.", pbase([A, C], [A, C], "US-NY", TIME, PRIV("US"), subject={"child": True, "parental_consent": False}),
    [("CONSENT_CHILD", "/token/subject")], spec=PS, tags=["pack-coppa"])
vec("pack-coppa-parental", "With parental consent and no free text, a child's report is accepted.",
    pbase([A, C], [A, C], "US-NY", TIME, PRIV("US"), subject={"child": True, "parental_consent": True},
          capture={"method": "parental", "preview": True}), spec=PS, tags=["pack-coppa"])

D = ["dpdp@0.1.0"]
vec("pack-dpdp-child", "DPDP: anyone under 18 is a child and needs a parent's consent.",
    pbase(D, D, "IN", TIME, PRIV("IN"), subject={"child": True, "parental_consent": False}),
    [("CONSENT_CHILD", "/token/subject")], spec=PS, tags=["pack-dpdp"])
vec("pack-dpdp-standing", "DPDP allows standing consent for S0 and S1.",
    pbase(D, D, "IN", TIME, PRIV("IN"), **STANDING), spec=PS, tags=["pack-dpdp"])

P = ["pipl@0.1.0"]
vec("pack-pipl-in-country", "PIPL: a private destination in China needs no cross-border consent.",
    pbase(P, P, "CN", LOG, PRIV("CN")), spec=PS, tags=["pack-pipl"])
vec("pack-pipl-abroad", "PIPL: sending abroad needs separate consent.",
    pbase(P, P, "CN", LOG, PRIV("US")), [("CONSENT_SEPARATE", "/token/separate")], spec=PS, tags=["pack-pipl"])
vec("pack-pipl-standing", "PIPL allows no standing consent.",
    pbase(P, P, "CN", LOG, PRIV("CN"), **STANDING), [("CONSENT_SCOPE", "/token/scope")], spec=PS, tags=["pack-pipl"])

K = "children-mode@0.1.0"
vec("pack-children-mode", "Children mode: a child's S2 log (free text) is off even with parental consent.",
    pbase([A, K], [A, K], "DE", LOG, PRIV("DE"), subject={"child": True, "parental_consent": True},
          capture={"method": "parental", "preview": True}),
    [("CONSENT_CLASS_BLOCKED", "/draft/fields/1")], spec=PS, tags=["pack-children-mode"])
vec("pack-children-mode-adult", "Children mode leaves an adult's S2 log alone.",
    pbase([A, K], [A, K], "DE", LOG, PRIV("DE")), spec=PS, tags=["pack-children-mode"])

H = "health-mode@0.1.0"
vec("pack-health-mode", "Health mode: only a self-hosted destination.",
    pbase([A, H], [A, H], "DE", LOG, PRIV("DE")), [("CONSENT_CONNECTOR", "/connector_caps")], spec=PS,
    tags=["pack-health-mode"])
vec("pack-health-mode-self-hosted", "Health mode with a self-hosted destination: accepted.",
    pbase([A, H], [A, H], "DE", LOG, {"private": True, "self_hosted": True, "country": "DE"}), spec=PS,
    tags=["pack-health-mode"])

i = pbase(G + [USS, A], G + [USS, A], "unknown", TIME, PRIV("DE"), **STANDING)
del i["region"]
vec("pack-unknown-region", "An unknown region takes every pack in the set: Strategy A's no-standing rule and the "
    "cross-border consent both apply.", i,
    [("CONSENT_SCOPE", "/token/scope"), ("CONSENT_SEPARATE", "/token/separate")], spec=PS, tags=["region-unknown"])

i = pbase(G, G, "DE", TIME, PRIV("DE"), **STANDING)
i["signals"] = ["os_diagnostics_off"]
vec("signal-os-diagnostics-off", "The OS diagnostics switch is off: the GDPR pack then needs per-report consent, so a "
    "standing token is refused.", i, [("CONSENT_SIGNAL", "/signals/0")], spec=["signals.md", "consent.md#gate"],
    tags=["signal-os-diagnostics-off"])
i = pbase(G, G, "DE", TIME, PRIV("DE"))
i["signals"] = ["os_diagnostics_off"]
vec("signal-os-diagnostics-off-report", "With the OS diagnostics switch off, a per-report token is still accepted.",
    i, spec=["signals.md", "consent.md#gate"], tags=["signal-os-diagnostics-off"])
i = pbase([A, USS], [USS], "US-CA", TIME, PRIV("US"), **STANDING)
i["signals"] = ["gpp_opt_out"]
vec("signal-gpp-opt-out", "A GPP opt-out in a US state forces per-report consent.", i,
    [("CONSENT_SIGNAL", "/signals/0")], spec=["signals.md", "consent.md#gate"], tags=["signal-gpp-opt-out"])
i = pbase(G, G, "DE", TIME, PRIV("DE"))
i["signals"] = ["managed_policy_off"]
vec("signal-managed-policy-off", "A managed policy that turns reporting off blocks even a per-report token.", i,
    [("CONSENT_SIGNAL", "/signals/0")], spec=["signals.md", "consent.md#gate"], tags=["signal-managed-policy-off"])
vec("pack-mode-alone-by-name", "COPPA matches US-NY by name, but neither pack the host configured covers New York: a "
    "restricted mode never resolves on its own.",
    pbase([USS, C], [C], "US-NY", TIME, PRIV("US")), [("CONSENT_PACKS", "/rule_packs")], spec=PS,
    tags=["pack-coppa", "region-uncovered"])
vec("pack-mode-alone-wildcard", "Health mode applies everywhere, but no non-mode pack covers Japan: refused, never "
    "served the mode's neutral values.",
    pbase(G + [H], [H], "JP", TIME, PRIV("JP")), [("CONSENT_PACKS", "/rule_packs")], spec=PS,
    tags=["pack-health-mode", "region-uncovered"])


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.json"):
        old.unlink()
    for id_, description, inp, errors, spec, tags in VECTORS:
        if errors is None:
            expect = {"outcome": "ok", "output": {"decision": decision(inp)}}
        else:
            errs = sorted(({"code": c, "path": p} for c, p in errors), key=lambda e: (e["path"], e["code"]))
            expect = {"outcome": "error", "errors": errs}
        v = {
            "schema": "icereport.vector/1",
            "id": id_,
            "kind": "consent",
            "description": description,
            "spec": spec or ["consent.md#gate"],
            "requires": {"catalog": "1.0.0", "rule_packs": inp["rule_packs"]},
            "fixed": {"now": NOW, "receipt_id": RECEIPT},
            "input": copy.deepcopy(inp),
            "expect": expect,
        }
        if tags:
            v["tags"] = tags
        (OUT / f"{id_}.json").write_text(json.dumps(v, indent=2, ensure_ascii=False) + "\n")
    print(f"consent vectors: {len(VECTORS)}")


if __name__ == "__main__":
    main()
