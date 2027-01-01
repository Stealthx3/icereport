#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""The same tests for every language binding.

    conformance.py HEADER-OR-SOURCE RUNNER [ARGUMENT…]

RUNNER drives one binding, as runner.cpp does for icereport.hpp: the calls come in on its standard
input and the answers go out. The first argument is the binding's own source, which must name every
function of icereport.h.
"""
import json
import pathlib
import platform
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
KEY = "07" * 32
REQUEST = {"schema": "icereport.request/1", "category": "crash",
           "fields": [{"id": "user.description", "purpose": "what the user saw"}]}
PROFILE = {"rule_packs": ["strategy-a@0.1.0"], "region": "DE"}
GITHUB = {"owner": "example-org", "repo": "example-app", "app": "Example"}


class Refused(Exception):
    def __init__(self, text):
        super().__init__(text)
        self.text = text


class Runner:
    def __init__(self, command):
        self.p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def __call__(self, name, *args):
        out = [f"{name} {len(args)}\n".encode()]
        for a in args:
            if a is None:
                out.append(b"-1\n")
                continue
            b = (a if isinstance(a, str) else doc(a)).encode()
            out += [f"{len(b)}\n".encode(), b]
        self.p.stdin.write(b"".join(out))
        self.p.stdin.flush()
        head = self.p.stdout.readline().decode().split()
        assert len(head) == 2, f"{name}: the runner stopped"
        text = self.p.stdout.read(int(head[1])).decode()
        if head[0] != "ok":
            raise Refused(text)
        return text

    def refused(self, name, *args):
        try:
            got = self(name, *args)
        except Refused as e:
            return e.text
        raise AssertionError(f"{name} wasn't refused: {got[:200]}")


def doc(v):
    return json.dumps(v, ensure_ascii=False, separators=(",", ":"))


def canonical(v):
    """RFC 8785 for what the vectors expect: sorted members, no number with a fraction."""
    def ordered(x):
        if isinstance(x, dict):
            return {k: ordered(x[k]) for k in sorted(x, key=lambda k: k.encode("utf-16-be"))}
        assert not isinstance(x, float), x
        return [ordered(i) for i in x] if isinstance(x, list) else x
    return doc(ordered(v))


def vectors(kind):
    files = sorted((ROOT / "spec/vectors" / kind).glob("*.json"))
    assert files, kind
    return [json.loads(f.read_text()) for f in files]


def outcome(call):
    try:
        return True, call()
    except Refused as e:
        return False, e.text


def expected(v):
    e = v["expect"]
    if "output" in e:
        return True, canonical(next(iter(e["output"].values())))
    return False, canonical({"errors": e["errors"]})


def error(code, path):
    return f'{{"errors":[{{"code":"{code}","path":"/{path}"}}]}}'


def test_every_function(run, source):
    header = re.sub(r"//.*", "", (ROOT / "include/icereport.h").read_text())
    names = set(re.findall(r"\bicereport_([a-z_0-9]+)\(", header))
    text = pathlib.Path(source).read_text()
    bound = set(re.findall(r"\bX\(([a-z_0-9]+)\)", text)) or set(
        re.findall(r"\bfun icereport_([a-z_0-9]+)\(", text))
    assert bound == names, f"only in one of them: {sorted(bound ^ names)}"
    return len(names)


def test_validate_vectors(run, _):
    n = 0
    for v in vectors("validate"):
        text = v["input"].get("request_text")
        text = doc(v["input"]["request"]) if text is None else text
        if "\0" in text:
            assert run.refused("validate", text) == error("BINDING_NUL", "request")
            continue
        got = outcome(lambda: run("validate", text))
        assert got == expected(v), f"{v['id']}: {got}"
        n += 1
    return n


def test_prepare_vectors(run, _):
    for v in vectors("prepare"):
        def call():
            run("prepare", v["input"], v["fixed"]["report_key"])
            return run("draft_json")
        got = outcome(call)
        assert got == expected(v), f"{v['id']}: {got}"
    return len(vectors("prepare"))


class Host:
    """What an app does around one report."""

    def __init__(self, run, mode="token"):
        self.run = run
        run("prepare", {"request": REQUEST,
                        "values": {"user.description": "Mail to dana.lee@example.com failed ☃"}}, KEY)
        run("connector", "github", {**GITHUB, "mode": mode})
        run("keys")
        run("keys_add", "host-1", KEY)
        run("ledger", None)
        self.notice = json.loads(run("notice", {
            "request": REQUEST, **PROFILE, "app": "Example", "destination": "GitHub",
            "controller": "Example Org", "contact": "privacy@example.com", "basis": "consent"}))

    def grant(self, classes=("S2",)):
        return self.run("grant", {
            "schema": "icereport.token/1", "kid": "host-1",
            "nonce": "00112233445566778899aabbccddeeff",
            "issued_at": "2026-12-27T10:00:00.000Z", "expires_at": "2026-12-27T10:10:00.000Z",
            "scope": "report", "draft": self.run("draft_digest"), "category": "crash",
            "classes": list(classes), "destination": self.notice["notice"]["destination_id"],
            "basis": "consent", "capture": {"method": "user_action", "preview": True},
            "notice": self.notice["digest"],
            "profile": {"packs": PROFILE["rule_packs"], "region": "DE"},
            "separate": ["cross_border", "public_destination"],
            "subject": {"child": False, "parental_consent": False}})

    def context(self):
        return {**PROFILE, "signals": [], "now": "2026-12-27T10:01:00.000Z",
                "receipt_id": "01j9zq4v7e3k8m2n5p6r7s8t9v", "notice": self.notice["digest"]}


def test_from_consent_to_receipt(run, _):
    host = Host(run)
    run("submit", host.grant(), host.context())
    assert json.loads(run("decision"))["fields"] == ["user.description"]
    step = run("step")
    request = json.loads(step)["request"]
    assert request["method"] == "POST" and "dana.lee" not in step
    text = run("draft_text")
    assert "<EMAIL#1>" in text and "☃" in text and "dana.lee" not in text
    assert json.loads(request["body"])["body"] == text
    for status in (502, 307, 0):
        assert run.refused("respond", str(status), None) == (
            '{"errors":[{"code":"RESPONSE_STATUS","path":""}]}')
    assert run("step") == step
    sent = json.loads(run("respond", "201", {
        "number": 42, "html_url": "https://github.com/example-org/example-app/issues/42"}))
    assert sent["receipt"]["number"] == 42, sent
    withdraw = json.loads(run("withdraw", sent["receipt"]))["request"]
    assert withdraw["method"] == "PATCH" and withdraw["url"].endswith("/issues/42")
    # The stored ledger still knows the token after a restart.
    stored = run("ledger_json")
    assert '"event":"use"' in stored
    run("ledger", stored)
    assert run("ledger_json") == stored


def test_in_the_browser(run, _):
    host = Host(run, "url")
    run("submit", host.grant(), host.context())
    request = json.loads(run("step"))["request"]
    assert request["method"] == "OPEN" and "dana.lee" not in request["url"]
    assert request["url"].startswith("https://github.com/example-org/example-app/issues/new?")


def test_refusals(run, _):
    host = Host(run)
    context = host.context()
    assert "CONSENT_TOKEN_MISSING" in run.refused("submit", None, context)
    assert "CONSENT_CLASS" in run.refused("submit", host.grant(["S0"]), context)
    host = Host(run)
    token = host.grant()
    edited = token.replace("10:10:00", "10:11:00")
    assert "CONSENT_SIGNATURE" in run.refused("submit", edited, context)
    another = {**context, "notice": "sha256:" + "0" * 64}
    assert "CONSENT_NOTICE" in run.refused("submit", token, another)
    host = Host(run)
    token = host.grant()
    run("submit", token, context)
    assert "CONSENT_REPLAYED" in run.refused("submit", token, context)
    host = Host(run)
    token = host.grant()
    run("ledger_withdraw", "*", "2026-12-27T10:00:30.000Z")
    assert "CONSENT_WITHDRAWN" in run.refused("submit", token, context)
    host = Host(run)
    token = host.grant()
    run("connector", "github", {**GITHUB, "mode": "url"})
    assert run.refused("submit", token, context) == error("CONSENT_DESTINATION", "token/destination")


def test_other_calls_and_errors(run, _):
    Host(run)
    assert json.loads(run("caps", "crash"))["private"] is False
    assert run("draft_notes", None) == "{}"
    assert json.loads(run("signals", {})) == []
    for call, args, path in [
        ("signals", ["[1,]"], "switches"), ("prepare", ["[1,]", KEY], "input"),
        ("connector", ["github", "[1,]"], "config"), ("ledger", ["[1,]"], "ledger"),
        ("notice", ["[1,]"], "input"), ("withdraw", ["[1,]"], "receipt"),
        ("grant", ["[1,]"], "claims")]:
        got = run.refused(call, *args)
        assert got == f'{{"errors":[{{"code":"API_JSON","offset":3,"path":"/{path}"}}]}}', got
    zeros = "00" * 32
    assert run.refused("prepare", "{}", zeros) == error("API_INPUT", "report_key")
    assert run.refused("keys_add", "host-1", zeros) == error("API_INPUT", "key")


def test_a_nul_is_refused(run, _):
    """C would end the text there, and the library would judge another document than the app's."""
    host = Host(run)
    context = doc(host.context())
    token = host.grant()
    for call, args, path in [
        ("validate", ["{}\0x"], "request"), ("signals", ["{}\0"], "switches"),
        ("prepare", ["{}\0", KEY], "input"), ("draft_notes", ["\0"], "strings"),
        ("connector", ["github\0", "{}"], "id"), ("connector", ["github", "{}\0"], "config"),
        ("caps", ["crash\0"], "category"), ("notice", ["{}\0"], "input"),
        ("withdraw", ["{}\0"], "receipt"), ("keys_add", ["host-1\0", KEY], "kid"),
        ("ledger", ["\0"], "ledger"), ("ledger_withdraw", ["*\0", "x"], "nonce"),
        ("ledger_withdraw", ["*", "x\0"], "now"), ("grant", ["{}\0"], "claims"),
        ("submit", [token + "\0", context], "token"), ("submit", [token, context + "\0"], "context")]:
        assert run.refused(call, *args) == error("BINDING_NUL", path), (call, path)
    run("submit", token, context)
    assert run.refused("respond", "201", "{}\0") == error("BINDING_NUL", "body")


def test_another_library_is_refused(run, _):
    assert run.refused("load_another_abi") == error("BINDING_ABI", "icereport_abi_version")
    for name in ("icereport_abi_version", "icereport_submit"):
        assert run.refused("load_without", name) == error("BINDING_MISSING", name)


def test_an_internal_error_is_told_apart(run, _):
    assert run("is_internal") == "yes"


# What the collector may open for each field. `*` is one name.
FLATPAK = ["/.flatpak-info"]
HOST = [*FLATPAK, "/run/host/os-release", "/etc/os-release"]
DRM = ["/sys/class/drm", "/sys/class/drm/*/device/vendor"]
OPENS = {
    "os.family": [], "os.arch": [], "os.distro": HOST, "os.version": HOST,
    "os.desktop": ["$GAMESCOPE_WAYLAND_DISPLAY", "$XDG_CURRENT_DESKTOP"],
    "runtime.sandbox": [*FLATPAK, "$SNAP", "$APPIMAGE"],
    "device.form_factor": ["/sys/class/dmi/id/chassis_type"],
    "device.model": ["/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/product_name"],
    "hw.cpu": ["/proc/cpuinfo"], "hw.cpu_cores": ["/proc/cpuinfo"], "hw.ram": ["/proc/meminfo"],
    "hw.gpu": DRM, "hw.gpu_driver": [*DRM, "/proc/driver/nvidia/version"],
    "locale.timezone": ["time zone"],
}


def test_collector(run, _):
    """Each pretend computer, all fields at once and each alone, which may open only its own files."""
    arch = {"x86_64": "x86_64", "aarch64": "aarch64"}[platform.machine()]
    data = json.loads((HERE / "collect.json").read_text())
    for case in data["cases"]:
        with tempfile.TemporaryDirectory() as root:
            for path, text in case["files"].items():
                f = pathlib.Path(root + path)
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(text)
            env = "\n".join(f"{k}={v}" for k, v in case["env"].items())
            offset = None if case["offset"] is None else str(case["offset"])

            def collect(fields):
                values, *opened = run("collect", root, "\n".join(fields), env, offset).split("\n")
                return json.loads(values), opened
            want = {**case["expect"], "os.arch": arch}
            # Fields of other sources are the app's, and an unknown one isn't the collector's to judge.
            got, _opened = collect([*OPENS, "display.resolution", "x.example.field"])
            assert got == want, f"{case['id']}: {got}"
            assert collect([]) == ({}, []), case["id"]
            for field, allowed in OPENS.items():
                got, opened = collect([field])
                assert got == {k: v for k, v in want.items() if k == field}, (case["id"], field, got)
                patterns = [re.escape(p).replace(r"\*", "[^/]+") for p in allowed]
                for path in opened:
                    assert any(re.fullmatch(p, path) for p in patterns), (case["id"], field, path)
    for name, want in data["gpu_models"]:
        got = run("gpu_model", name)
        assert got == want, (name, got)
    return len(data["cases"])


def test_collected_values_pass_the_core(run, _):
    """icereport keeps what the collector gives, at the finest level: nothing is dropped as `type`."""
    data = json.loads((HERE / "collect.json").read_text())
    finest = {f["id"]: f["granularity"]["levels"][-1]["id"]
              for f in json.loads((ROOT / "spec/catalog/fields.json").read_text())["fields"]
              if "granularity" in f}
    finest["locale.timezone"] = "offset"
    here = json.loads(run("collect_here", "\n".join(OPENS)))  # this computer, never printed
    computers = [(c["id"], c["expect"]) for c in data["cases"]] + [("this computer", here)]
    computers += [("gpu", {"hw.gpu": m}) for _, m in data["gpu_models"] if m]
    for name, values in computers:
        fields = [{"id": k, "purpose": "which computers have the problem",
                   **({"params": {"granularity": finest[k]}} if k in finest else {})} for k in values]
        run("prepare", {"request": {"schema": "icereport.request/1", "category": "performance",
                                    "fields": fields}, "values": values}, KEY)
        draft = json.loads(run("draft_json"))
        bad = [f["id"] for f in draft["fields"] if f["status"] != "kept"]
        assert not bad, f"{name}: {bad}"


def test_a_name_in_the_computers_model(run, _):
    """People write their own name there. The preview shows the model, and a name the app knows
    (user, computer) drops it."""
    request = {"schema": "icereport.request/1", "category": "performance", "fields": [
        {"id": "device.model", "purpose": "which computers have the problem",
         "params": {"granularity": "model"}}]}
    values = {"device.model": "ExampleCo-Danas-Vista-X100"}
    run("prepare", {"request": request, "values": values}, KEY)
    assert "ExampleCo-Danas-Vista-X100" in run("draft_json")
    known = [{"kind": "username", "value": "danas"}]
    run("prepare", {"request": request, "values": values, "known_values": known}, KEY)
    draft = run("draft_json")
    assert json.loads(draft)["fields"][0]["status"] == "dropped" and "Danas" not in draft, draft


def test_the_languages_own_rules(run, _):
    assert run("own") == "ok"


def main():
    source, *command = sys.argv[1:]
    run = Runner(command)
    for name, test in [(n, t) for n, t in globals().items() if n.startswith("test_")]:
        n = test(run, source)
        print(f"ok {name[5:].replace('_', ' ')}{f' ({n})' if n else ''}", flush=True)
    run.p.stdin.close()
    # Not zero: the runner found a leak or wrong memory use at its end.
    status = run.p.wait(60)
    assert status == 0, f"the runner ended with {status}"


if __name__ == "__main__":
    main()
