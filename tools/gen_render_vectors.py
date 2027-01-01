#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Writes spec/vectors/render/*.json (spec/render.md).

An independent implementation of the GitHub renderer from the spec text (escaping, fences, the
body limit and cut, the fingerprint, the three transport modes), so the Rust connector is checked
against a second one. Drafts are hand-written `icereport.draft/1` documents with hostile values.

Run with: python3 -I tools/gen_render_vectors.py
"""

import copy
import hashlib
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "spec" / "vectors" / "render"
CATALOG = {f["id"]: f for f in json.loads((ROOT / "spec" / "catalog" / "fields.json").read_text())["fields"]}

BODY_LIMIT = 65536
URL_LIMIT = 8000


def jcs(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def u16(s):
    return len(s.encode("utf-16-le")) // 2


def fence_for(content):
    longest = run = 0
    for c in content:
        run = run + 1 if c == "`" else 0
        longest = max(longest, run)
    return "`" * max(longest + 1, 3)


def inline_safe(s):
    out = []
    for c in s:
        if c == "&": out.append("&amp;")
        elif c == "<": out.append("&lt;")
        elif c == ">": out.append("&gt;")
        elif c == '"': out.append("&quot;")
        elif c == "@": out.append("@&#8203;")
        elif c == "#": out.append("#&#8203;")
        elif c in "\\`*_[]()~|!": out.append("\\" + c)
        elif c in "\r\n\t": out.append(" ")
        elif ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f: pass
        else: out.append(c)
    return "".join(out).replace("://", ":&#8203;//")


def section(s, content, truncated):
    fence = fence_for(s["content"])
    body = content + ("\n[truncated]" if truncated else "")
    note = f"_Details left out: at least {s['omitted']}._\n\n" if s["omitted"] else ""
    return (f"\n<details><summary>{inline_safe(s['title'])} (<code>{s['id']}</code>)</summary>\n\n{note}"
            f"{fence}{s['lang']}\n{body}\n{fence}\n\n</details>\n")


def body(header, sections, fits, note):
    out = header
    for i, s in enumerate(sections):
        whole = section(s, s["content"], False)
        if fits(out + whole):
            out += whole
            continue
        tail = note(len(sections) - i)
        lo, hi = 0, len(s["content"])
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if fits(out + section(s, s["content"][:mid], True) + tail):
                lo = mid
            else:
                hi = mid - 1
        if lo > 0:
            out += section(s, s["content"][:lo], True)
        return out + tail, True
    return out, False


def pct(s):
    return "".join(chr(b) if (chr(b).isascii() and (chr(b).isalnum() or chr(b) in "-._~")) else f"%{b:02X}"
                   for b in s.encode())


def norm_line(line):
    out, in_d, in_s = [], False, False
    for c in line.strip():
        if c.isdigit() and c.isascii():
            if not in_d: out.append("0")
            in_d, in_s = True, False
        elif c.isspace():
            if not in_s: out.append(" ")
            in_s, in_d = True, False
        else:
            out.append(c); in_d = in_s = False
    return "".join(out)


def fingerprint(category, kept):
    get = lambda k: kept.get(k) if isinstance(kept.get(k), str) else None
    if get("error.stacktrace") is not None:
        lines = [norm_line(l) for l in get("error.stacktrace").split("\n")]
        sig = "\n".join([l for l in lines if l][:12])
    else:
        parts = [p for p in [get("error.kind"), get("error.code"),
                             norm_line(get("error.message").split("\n")[0]) if get("error.message") is not None else None]
                 if p is not None]
        if not parts:
            return None
        sig = "\n".join(parts)
    return hashlib.sha256(f"icereport.fingerprint/1\n{category}\n{sig}".encode()).hexdigest()[:16]


def render(draft, cfg):
    cat = draft["category"]
    kept = {f["id"]: f["value"] for f in draft["fields"] if f["status"] == "kept"}
    order = [f["id"] for f in draft["fields"] if f["status"] == "kept"]
    omitted = {f["id"]: f["omitted"] for f in draft["fields"] if "omitted" in f}
    pvr = cfg.get("private_vulnerability_reporting", False)
    private = cfg.get("private", False)
    advisory = cat == "security" and pvr
    if cat == "security" and not advisory and not private:
        return None, [("RENDER_PRIVATE_ONLY", "/connector/config")]
    title = f"{cfg.get('app', 'App')}: {cat.replace('-', ' ')} report"
    v = kept.get("app.version")
    if isinstance(v, str) and 1 <= len(v) <= 40 and all(c.isascii() and (c.isalnum() or c in ".-+_") for c in v):
        title += f" ({v})"
    fp = fingerprint(cat, kept)
    h = f"<!-- icereport:fingerprint={fp} -->\n" if fp else ""
    h += f"**{cat.replace('-', ' ')} report**, filed with icereport · {len(order)} field(s)\n"
    h += ("\nNothing was redacted.\n" if not draft["summary"] else
          "\nRedacted before sending: " + ", ".join(f"{s['type']} ×{s['count']}" for s in draft["summary"]) + ".\n")
    secs = [{"title": CATALOG[i]["title"] if i in CATALOG else i, "id": i,
             "omitted": omitted.get(i, 0), "lang": "text" if isinstance(kept[i], str) else "json",
             "content": kept[i] if isinstance(kept[i], str) else jcs(kept[i])} for i in order]
    full, _ = body(h, secs, lambda b: u16(b) <= BODY_LIMIT,
                   lambda n: f"\n_{n} field(s) cut or left out: the report reached GitHub's body limit._\n")
    labels = ["icereport", f"category:{cat}"] + [l for l in cfg.get("labels", []) if l not in ("icereport", f"category:{cat}")]
    o, r = cfg["owner"], cfg["repo"]
    jh = [["accept", "application/vnd.github+json"], ["content-type", "application/json"],
          ["user-agent", "icereport"], ["x-github-api-version", "2022-11-28"]]
    mode = cfg["mode"]
    if mode == "token":
        if advisory:
            url, b = f"https://api.github.com/repos/{o}/{r}/security-advisories/reports", jcs({"summary": title, "description": full})
        else:
            url, b = f"https://api.github.com/repos/{o}/{r}/issues", jcs({"title": title, "body": full, "labels": labels})
        return {"schema": "icereport.http/1", "method": "POST", "url": url, "headers": jh, "body": b, "secret": "github_token"}, None
    if mode == "relay":
        # The relay renders the report itself; the app sends only kept values and the summary.
        m = {"schema": "icereport.relay/1", "repo": f"{o}/{r}",
             "draft": {"schema": "icereport.draft/1", "category": cat,
                       "fields": [{"id": i, "status": "kept", "value": kept[i]} | ({"omitted": omitted[i]} if i in omitted else {})
                                  for i in order],
                       "summary": draft["summary"]}}
        return {"schema": "icereport.http/1", "method": "POST", "url": cfg["relay_url"],
                "headers": [["accept", "application/json"], ["content-type", "application/json"], ["user-agent", "icereport"]],
                "body": jcs(m)}, None
    if advisory:
        return {"schema": "icereport.http/1", "method": "OPEN", "url": f"https://github.com/{o}/{r}/security/advisories/new",
                "headers": [], "clipboard": f"{title}\n\n{full}"}, None
    base = f"https://github.com/{o}/{r}/issues/new?title={pct(title)}&body="
    short, cut = body(h, secs, lambda b: len(base) + len(pct(b)) <= URL_LIMIT,
                      lambda n: "\n_The rest of the report is on your clipboard: paste it here before you submit._\n")
    d = {"schema": "icereport.http/1", "method": "OPEN", "url": base + pct(short), "headers": []}
    if cut:
        d["clipboard"] = full
    return d, None


def draft(category, fields, summary=(), policy="warn"):
    fs = []
    for f in fields:
        fid, status = f[0], f[1]
        e = {"id": fid, "class": CATALOG[fid]["class"] if fid in CATALOG else "S2", "status": status}
        if status == "kept":
            e["value"] = f[2]
            if len(f) > 3:
                e["omitted"] = f[3]
        elif status == "dropped":
            e["reason"] = f[2]
        fs.append(e)
    payload = jcs({e["id"]: e["value"] for e in fs if e["status"] == "kept"})
    return {"schema": "icereport.draft/1", "category": category, "policy": policy,
            "budget": {"max_bytes": 65536, "payload_bytes": len(payload.encode())}, "fields": fs, "ledger": [],
            "summary": [{"type": t, "count": n} for t, n in summary], "findings": [], "trimmed": []}


STACK = ("Traceback (most recent call last):\n  File \"app/main.py\", line 42, in run\n    load(/home/<USERNAME#1>/notes.txt)\n"
         "  File \"app/io.py\", line 7, in load\nOSError: [Errno 2] No such file: /home/<USERNAME#1>/notes.txt")
HOSTILE = ("@octocat please look #12 and GH-3\n<img src=x onerror=alert(1)>\n[click](https://evil.example/x)\n"
           "```\n**closed the fence?** ```` five: `````\nhttp://evil.example ~~strike~~ | table |")
CRASH = draft("crash", [("app.version", "kept", "2.0.1"), ("os.family", "absent"),
                        ("error.stacktrace", "kept", STACK), ("user.description", "kept", "Saving to /home/<USERNAME#1>/notes.txt failed for <EMAIL#1>")],
              [("EMAIL", 1), ("USERNAME", 1)])
CFG = {"owner": "example-org", "repo": "example-app", "app": "Example App"}
VECTORS = []


def vec(id_, description, d, cfg, errors=None, spec=None, tags=None):
    VECTORS.append((id_, description, {"draft": d, "connector": {"id": "github", "config": cfg}}, errors, spec, tags))


vec("render-token-issue", "Token mode: a crash report becomes POST /issues with a title, labels and a body of "
    "collapsible fenced sections, and asks the host for its github_token secret.", CRASH, {**CFG, "mode": "token"},
    spec=["render.md#modes", "render.md#body"])
vec("render-relay-issue", "Relay mode: the app sends the relay only the kept values and the redaction summary as "
    "icereport.relay/1; the relay renders the issue with its own settings, so no markdown, title or labels leave "
    "the app. No secret, since the relay holds the GitHub App key.", CRASH,
    {**CFG, "mode": "relay", "relay_url": "https://relay.example.com/v1/report"},
    spec=["render.md#modes", "relay.md#request"], tags=["t49"])
vec("render-url-issue", "Prefilled-URL mode: a short report fits the URL whole, so nothing goes to the clipboard. "
    "The link carries no labels, not even configured ones: GitHub lets only people who may label issues use them.",
    CRASH, {**CFG, "mode": "url", "labels": ["needs triage"]}, spec=["render.md#modes"], tags=["t45"])
vec("render-hostile", "Mentions, refs, HTML, links and backtick runs in a value stay inside a fence longer than "
    "any run, so none of them renders.", draft("crash", [("log.tail", "kept", HOSTILE), ("app.state", "kept", {"a": "@team", "n": 3})]),
    {**CFG, "mode": "token", "labels": ["needs triage"]}, spec=["render.md#body"], tags=["t40"])
big = "line of log output 0123456789\n" * 3000
vec("render-body-limit", "A body over 65,536 characters is cut inside a value, before its closing fence, and the "
    "fields after it are left out with a note.", draft("crash", [("log.tail", "kept", big), ("log.excerpt", "kept", "after"),
                                                                  ("user.steps", "kept", "x" * 10)]),
    {**CFG, "mode": "token"}, spec=["render.md#body"], tags=["t41"])
vec("render-url-overflow", "A report too long for a URL is cut at a safe boundary with a note, and the whole body "
    "goes to the clipboard.", draft("crash", [("log.tail", "kept", "event " * 2000)]), {**CFG, "mode": "url"},
    spec=["render.md#modes"], tags=["t45"])
sec = draft("security", [("app.version", "kept", "2.0.1"), ("user.description", "kept", "Token check can be skipped")])
vec("render-security-advisory-token", "A security report with private vulnerability reporting on goes to the "
    "private advisory endpoint, not an issue.", sec, {**CFG, "mode": "token", "private_vulnerability_reporting": True},
    spec=["render.md#modes"], tags=["t42"])
vec("render-security-advisory-relay", "Relay mode routes a security report to private vulnerability reporting.", sec,
    {**CFG, "mode": "relay", "relay_url": "https://relay.example.com/v1/report", "private_vulnerability_reporting": True},
    spec=["render.md#modes"], tags=["t42"])
vec("render-security-advisory-url", "Prefilled-URL mode opens the private advisory form and puts the report on the "
    "clipboard; no report text goes into a URL.", sec, {**CFG, "mode": "url", "private_vulnerability_reporting": True},
    spec=["render.md#modes"], tags=["t42", "t45"])
vec("render-security-public-refused", "A security report to a public repository without private vulnerability "
    "reporting is refused.", sec, {**CFG, "mode": "token"}, [("RENDER_PRIVATE_ONLY", "/connector/config")],
    spec=["render.md#modes"], tags=["t42"])
vec("render-security-private-repo", "A private repository may take a security report as an ordinary issue.", sec,
    {**CFG, "mode": "token", "private": True}, spec=["render.md#modes"], tags=["t42"])
moved = STACK.replace("line 42", "line 57").replace("line 7,", "line 9,").replace("Errno 2", "Errno 13")
CAPS = draft("ui", [("attach.inputcaps", "kept", {"format": "inputcaps-report-v1", "schema_version": "1.2.0"}, 3),
                    ("user.description", "kept", "The pad does nothing")])
vec("render-attachment-omitted", "An attachment some details were left out of says at least how many, above its value; "
    "a field with nothing left out says nothing.", CAPS, {**CFG, "mode": "token"}, spec=["render.md#body", "caps.md#omitted"])
vec("render-attachment-omitted-relay", "Relay mode sends the count of left-out details with the field, so the relay "
    "can print it.", CAPS, {**CFG, "mode": "relay", "relay_url": "https://relay.example.com/v1/report"},
    spec=["render.md#modes", "relay.md#request"])
vec("render-fingerprint-stable", "The same fault at other line numbers gets the same fingerprint as "
    "render-token-issue's report.", draft("crash", [("error.stacktrace", "kept", moved)]),
    {**CFG, "mode": "token"}, spec=["render.md#fingerprint"], tags=["t46"])
vec("render-fingerprint-error-fields", "Without a stack trace the fingerprint comes from the error kind, code and "
    "first message line.", draft("crash", [("error.kind", "kept", "panic"), ("error.code", "kept", "E1042"),
                                          ("error.message", "kept", "index 7 out of range\nsecond line")]),
    {**CFG, "mode": "token"}, spec=["render.md#fingerprint"], tags=["t46"])
vec("render-no-fingerprint", "A report with no error fields has no fingerprint and no marker.",
    draft("ui", [("user.description", "kept", "The button is grey")]), {**CFG, "mode": "token"},
    spec=["render.md#fingerprint"])
vec("render-config-errors", "Bad configuration members are named; the destination never comes from the draft.",
    CRASH, {"owner": "-bad", "repo": "..", "mode": "relay", "relay_url": "http://relay.example.com", "labels": ["@x"], "extra": 1},
    [("RENDER_CONFIG", "/connector/config/extra"), ("RENDER_CONFIG", "/connector/config/labels"),
     ("RENDER_CONFIG", "/connector/config/owner"), ("RENDER_CONFIG", "/connector/config/relay_url"),
     ("RENDER_CONFIG", "/connector/config/repo")], spec=["render.md#config"], tags=["t44"])
vec("render-config-url-query", "A relay address with a query is refused: two queries would count as one destination, "
    "so consent for one would pass for the other.",
    CRASH, {**CFG, "mode": "relay", "relay_url": "https://relay.example.com/v1/report?tenant=a"},
    [("RENDER_CONFIG", "/connector/config/relay_url")], spec=["render.md#config", "consent.md#destination"], tags=["t38"])
vec("render-draft-shape", "Only an icereport.draft/1 draft renders.", {"schema": "icereport.draft/0"},
    {**CFG, "mode": "token"}, [("RENDER_DRAFT_SHAPE", "/draft")], spec=["render.md#config"])


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for old in OUT.glob("*.json"):
        old.unlink()
    for id_, description, inp, errors, spec, tags in VECTORS:
        if errors is None:
            out, errs = render(inp["draft"], inp["connector"]["config"])
            assert errs is None, id_
            expect = {"outcome": "ok", "output": {"http": out}}
        else:
            expect = {"outcome": "error", "errors": sorted(({"code": c, "path": p} for c, p in errors),
                                                          key=lambda e: (e["path"], e["code"]))}
        v = {"schema": "icereport.vector/1", "id": id_, "kind": "render", "description": description,
             "spec": spec or ["render.md"], "requires": {"catalog": "1.0.0"}, "input": copy.deepcopy(inp), "expect": expect}
        if tags:
            v["tags"] = tags
        (OUT / f"{id_}.json").write_text(json.dumps(v, indent=2, ensure_ascii=False) + "\n")
    print(f"render vectors: {len(VECTORS)}")


if __name__ == "__main__":
    main()
