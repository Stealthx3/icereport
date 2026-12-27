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
                 "classes": t["classes"], "expires_at": t["expires_at"]})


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
        "fields": [f["id"] for f in d["fields"] if f["status"] == "kept"],
        "profile": t["profile"],
        "ledger_entry": entry,
    }


def base(d=None, **tok):
    d = d or draft("prep-policy-auto-trim")
    t = token(d, **tok)
    return {"draft": d, "token": t, "ledger": chain([grant(t)]), "rule_packs": PACKS, "region": "DE",
            "connector_caps": PRIVATE_DE}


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
            "requires": {"catalog": "1.0.0", "rule_packs": PACKS},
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
