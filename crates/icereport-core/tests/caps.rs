// SPDX-License-Identifier: MIT OR Apache-2.0
//! Caps intake (spec/caps.md, PLAN 4.6): synthetic InputCaps and DisplayCaps reports go through
//! `prepare()` with zero canary leaks, the technical facts survive, one device seen twice in a
//! report keeps one pseudonym, and every pseudonym is in the ledger.
//!
//! The corpus is `tests/caps/*.json`, written by `tools/gen_caps_corpus.py`. A counts-only check
//! of real library output runs only where `ICEREPORT_CAPS_REAL` names a directory of reports
//! (inside the lab guest); its reports are never committed.

use icereport_core::json::{self, Value};
use icereport_core::{Catalog, ReportKey, prepare_input};
use std::path::{Path, PathBuf};

fn case_files() -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/caps");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("tests/caps")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no caps cases");
    files
}

fn load(path: &Path) -> Value {
    json::parse(&std::fs::read_to_string(path).expect("read")).expect("json")
}

/// A deep copy (`Value` isn't `Clone`): through canonical JSON.
fn copy(v: &Value) -> Value {
    json::parse(&json::to_canonical(v).expect("canonical")).expect("json")
}

fn s(v: &str) -> Value {
    Value::string(v)
}

fn obj(m: Vec<(&str, Value)>) -> Value {
    Value::Object(m.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

/// Prepares `report` as the only value of `field`; returns the draft as JSON.
fn prepare_report(field: &str, report: Value) -> Value {
    prepare_with(field, report, 60_000, 9)
}

fn prepare_with(field: &str, report: Value, max_bytes: i64, key: u8) -> Value {
    prepare_all(vec![(field, report)], max_bytes, 65_536, "warn", key)
}

/// Prepares several attachments in one report.
fn prepare_all(
    values: Vec<(&str, Value)>,
    max_bytes: i64,
    budget: i64,
    policy: &str,
    key: u8,
) -> Value {
    let fields = values
        .iter()
        .map(|(field, _)| {
            obj(vec![
                ("id", s(field)),
                (
                    "purpose",
                    s("which devices are connected and how the app sees them"),
                ),
                (
                    "params",
                    obj(vec![("max_bytes", Value::integer(max_bytes))]),
                ),
            ])
        })
        .collect();
    let request = obj(vec![
        ("schema", s("icereport.request/1")),
        ("category", s("ui")),
        ("fields", Value::Array(fields)),
        ("budget", obj(vec![("max_bytes", Value::integer(budget))])),
        ("policy", s(policy)),
    ]);
    let input = obj(vec![("request", request), ("values", obj(values))]);
    let catalog = Catalog::standard().expect("catalog");
    let draft = prepare_input(input, &ReportKey::new([key; 32]), &catalog).expect("prepare");
    draft.to_json()
}

fn kept_value<'a>(draft: &'a Value, field: &str) -> &'a Value {
    let f = draft
        .get("fields")
        .and_then(Value::as_array)
        .and_then(|fs| {
            fs.iter()
                .find(|f| f.get("id").and_then(Value::as_str) == Some(field))
        })
        .unwrap_or_else(|| {
            panic!(
                "{field} not in draft: {}",
                json::to_canonical(draft).expect("canonical")
            )
        });
    assert_eq!(
        f.get("status").and_then(Value::as_str),
        Some("kept"),
        "{field} not kept: {}",
        json::to_canonical(f).expect("canonical")
    );
    f.get("value").expect("value")
}

fn resolve<'a>(v: &'a Value, pointer: &str) -> Option<&'a Value> {
    let mut cur = v;
    for tok in pointer.split('/').skip(1) {
        let tok = tok.replace("~1", "/").replace("~0", "~");
        cur = match cur {
            Value::Array(items) => items.get(tok.parse::<usize>().ok()?)?,
            _ => cur.get(&tok)?,
        };
    }
    Some(cur)
}

fn strings(v: &Value, path: &str, out: &mut Vec<(String, String)>) {
    match v {
        Value::String(s) => out.push((path.to_owned(), s.clone())),
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                strings(item, &format!("{path}/{i}"), out);
            }
        }
        Value::Object(members) => {
            for (k, val) in members {
                out.push((format!("{path}/{k}#key"), k.clone()));
                strings(val, &format!("{path}/{k}"), out);
            }
        }
        _ => {}
    }
}

fn is_placeholder(s: &str) -> bool {
    s.starts_with('<') && s.ends_with('>') && s.contains('#')
}

/// The longest run of hex digits in `s`.
fn hex_run(s: &str) -> usize {
    let (mut best, mut run) = (0, 0);
    for c in s.chars() {
        run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
        best = best.max(run);
    }
    best
}

/// Leak heuristics that hold for every rebuilt report: no paths, no MAC-shaped text, no long hex
/// runs (serials, hashes, raw EDID). Returns `(path, rule)` for each hit, never the value.
fn heuristics(value: &Value) -> Vec<(String, &'static str)> {
    let mut all = Vec::new();
    strings(value, "", &mut all);
    let mut hits = Vec::new();
    for (path, text) in all {
        let lower = text.to_lowercase();
        if ["/dev/", "/sys/", "/home/", "/run/", "\\\\?\\", "c:\\"]
            .iter()
            .any(|p| lower.contains(p))
        {
            hits.push((path.clone(), "path"));
        }
        if hex_run(&text) >= 12 {
            hits.push((path.clone(), "hex run"));
        }
        if lower.contains("sha256:") {
            hits.push((path.clone(), "library hash"));
        }
        let mac = text
            .split(|c: char| !(c.is_ascii_hexdigit() || c == ':' || c == '-'))
            .any(|w| {
                let parts: Vec<&str> = w.split([':', '-']).collect();
                parts.len() == 6 && parts.iter().all(|p| p.len() == 2)
            });
        if mac {
            hits.push((path, "MAC"));
        }
    }
    hits
}

#[test]
fn synthetic_caps_reports_leak_nothing() {
    let mut failures = Vec::new();
    for path in case_files() {
        let case = load(&path);
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let field = case.get("field").and_then(Value::as_str).expect("field");
        let draft = prepare_report(field, copy(case.get("report").expect("report")));
        let text = json::to_canonical(&draft)
            .expect("canonical")
            .to_lowercase();
        let value = kept_value(&draft, field);

        for c in case
            .get("canaries")
            .and_then(Value::as_array)
            .expect("canaries")
        {
            let c = c.as_str().expect("canary");
            if text.contains(&c.to_lowercase()) {
                failures.push(format!("{name}: canary {c:?} survived"));
            }
        }
        let kept = json::to_canonical(value).expect("canonical");
        for sv in case
            .get("survivors")
            .and_then(Value::as_array)
            .expect("survivors")
        {
            let sv = sv.as_str().expect("survivor");
            if !kept.contains(sv) {
                failures.push(format!("{name}: {sv:?} should survive"));
            }
        }
        for pair in case.get("joins").and_then(Value::as_array).expect("joins") {
            let pair = pair.as_array().expect("a pair");
            let a = resolve(value, pair[0].as_str().expect("pointer"));
            let b = resolve(value, pair[1].as_str().expect("pointer"));
            match (a.and_then(Value::as_str), b.and_then(Value::as_str)) {
                (Some(x), Some(y)) if x == y && is_placeholder(x) => {}
                (x, y) => failures.push(format!(
                    "{name}: join {:?} / {:?} gave {x:?} and {y:?}",
                    pair[0].as_str(),
                    pair[1].as_str()
                )),
            }
        }
        if let Some(numbers) = case.get("numbers").and_then(Value::as_object) {
            for (ptr, want) in numbers {
                let got = resolve(value, ptr).and_then(Value::as_safe_integer);
                if got != want.as_safe_integer() {
                    failures.push(format!("{name}: {ptr} is {got:?}, want {want:?}"));
                }
            }
        }
        if let Some(want) = case.get("omitted").and_then(Value::as_safe_integer) {
            let got = omitted(&draft, field);
            if got != want {
                failures.push(format!("{name}: {got} left out, want {want}"));
            }
        }
        for (p, rule) in heuristics(value) {
            failures.push(format!("{name}: {rule} at {p}"));
        }

        // Every placeholder is in the ledger, and every caps ledger entry points at one.
        let ledger = draft
            .get("ledger")
            .and_then(Value::as_array)
            .expect("ledger");
        let mut all = Vec::new();
        strings(value, "", &mut all);
        for (p, st) in &all {
            if is_placeholder(st)
                && !p.ends_with("#key")
                && !ledger
                    .iter()
                    .any(|e| e.get("path").and_then(Value::as_str) == Some(p))
            {
                failures.push(format!("{name}: placeholder at {p} has no ledger entry"));
            }
        }
        let mut caps_entries = 0;
        for e in ledger {
            if e.get("detector").and_then(Value::as_str) != Some("caps.id") {
                continue;
            }
            caps_entries += 1;
            let p = e.get("path").and_then(Value::as_str).expect("path");
            if !resolve(value, p)
                .and_then(Value::as_str)
                .is_some_and(is_placeholder)
            {
                failures.push(format!("{name}: ledger path {p} is not a placeholder"));
            }
        }
        if caps_entries == 0 {
            failures.push(format!("{name}: no identifier was re-keyed"));
        }
    }
    assert!(failures.is_empty(), "caps intake:\n{}", failures.join("\n"));
}

fn case(name: &str) -> Value {
    let path = case_files()
        .into_iter()
        .find(|p| p.ends_with(name))
        .expect("case");
    load(&path)
}

fn omitted(draft: &Value, field: &str) -> i64 {
    draft
        .get("fields")
        .and_then(Value::as_array)
        .and_then(|fs| {
            fs.iter()
                .find(|f| f.get("id").and_then(Value::as_str) == Some(field))
        })
        .and_then(|f| f.get("omitted"))
        .and_then(Value::as_safe_integer)
        .unwrap_or(0)
}

/// Plants members no schema has into every object, at every depth: a string, a number array and
/// a nested object, each under a telling key.
fn plant(v: &mut Value) {
    match v {
        Value::Array(items) => items.iter_mut().for_each(plant),
        Value::Object(members) => {
            members.iter_mut().for_each(|(_, m)| plant(m));
            let bytes = || Value::Array(vec![Value::integer(8_675_309), Value::integer(67)]);
            members.push(("zz_planted_host".to_owned(), s("planted-host")));
            members.push(("zz_planted_edid".to_owned(), bytes()));
            members.push((
                "zz_planted_section".to_owned(),
                obj(vec![("planted_key", obj(vec![("deeper", bytes())]))]),
            ));
        }
        _ => {}
    }
}

/// The allowlists hold at every depth: with unknown members planted in every object of every
/// case, exactly the same value is kept, and the draft says more was left out.
#[test]
fn unknown_members_never_pass_at_any_depth() {
    for path in case_files() {
        let case = load(&path);
        let name = path.display();
        let field = case.get("field").and_then(Value::as_str).expect("field");
        let clean = prepare_report(field, copy(case.get("report").expect("report")));
        let mut report = copy(case.get("report").expect("report"));
        plant(&mut report);
        let planted = prepare_report(field, report);
        assert_eq!(
            json::to_canonical(kept_value(&planted, field)),
            json::to_canonical(kept_value(&clean, field)),
            "{name}"
        );
        let text = json::to_canonical(&planted).expect("canonical");
        assert!(
            !text.contains("planted") && !text.contains("8675309"),
            "{name}"
        );
        assert!(omitted(&planted, field) > omitted(&clean, field), "{name}");
    }
}

/// The draft counts what was left out, member by member, and nothing else about it. What the
/// summary repeats from the snapshot counts once.
#[test]
fn the_draft_counts_left_out_members() {
    for (base, planted) in [
        ("inputcaps-linux.json", "inputcaps-planted.json"),
        ("displaycaps.json", "displaycaps-planted.json"),
    ] {
        let (base, planted) = (case(base), case(planted));
        let field = base.get("field").and_then(Value::as_str).expect("field");
        let count = |c: &Value| {
            omitted(
                &prepare_report(field, copy(c.get("report").expect("report"))),
                field,
            )
        };
        let n = planted.get("planted").and_then(Value::as_safe_integer);
        assert_eq!(Some(count(&planted) - count(&base)), n, "{field}");
    }
}

/// Placeholders are positional: the same report under two pseudonym keys gives the same draft,
/// so no placeholder carries material from the key or the device.
#[test]
fn placeholders_do_not_depend_on_the_key() {
    let case = case("inputcaps-linux.json");
    let run = |key| {
        let report = copy(case.get("report").expect("report"));
        json::to_canonical(&prepare_with("attach.inputcaps", report, 60_000, key))
    };
    assert_eq!(run(1), run(2));
}

fn dropped_reason(draft: &Value) -> Option<&str> {
    let f = &draft.get("fields")?.as_array()?[0];
    assert!(f.get("value").is_none());
    f.get("reason")?.as_str()
}

#[test]
fn an_unknown_schema_major_drops_the_field() {
    for (report, want) in [
        (
            r#"{"format":"inputcaps-report-v1","schema_version":"2.0.0"}"#,
            "unsupported",
        ),
        (
            r#"{"format":"inputcaps-report-v1","schema_version":"10.0.0"}"#,
            "unsupported",
        ),
        (r#"{"format":"inputcaps-report-v1"}"#, "unsupported"),
        (
            r#"{"format":"inputcaps-report-v1","schema_version":"1.2.0","snapshot":{"schema_version":"2.0.0"}}"#,
            "unsupported",
        ),
        (
            r#"{"format":"inputcaps-report-v2","schema_version":"1.2.0"}"#,
            "format",
        ),
    ] {
        let draft = prepare_report("attach.inputcaps", json::parse(report).expect("json"));
        assert_eq!(dropped_reason(&draft), Some(want), "{report}");
        let text = json::to_canonical(&draft).expect("canonical");
        assert!(
            text.contains("MIN-004"),
            "the drop raises a finding: {text}"
        );
    }
}

#[test]
fn a_member_that_does_not_fit_is_left_out_and_counted() {
    let report = json::parse(
        r#"{"format":"displaycaps-report-v1","schema_version":"1.2.0","generation":"three","summary":[1,2,3]}"#,
    )
    .expect("json");
    let draft = prepare_report("attach.displaycaps", report);
    assert_eq!(
        json::to_canonical(kept_value(&draft, "attach.displaycaps")).expect("canonical"),
        r#"{"format":"displaycaps-report-v1","schema_version":"1.2.0"}"#
    );
    assert_eq!(omitted(&draft, "attach.displaycaps"), 2);
}

/// Size is measured on what is kept: provenance can't push a report over. A report still over
/// keeps its summary, with no ledger entry left pointing into the snapshot.
#[test]
fn size_applies_after_the_rebuild_and_falls_back_to_the_summary() {
    let field = "attach.displaycaps";
    let case = case("displaycaps.json");
    let report = || copy(case.get("report").expect("report"));
    let raw = json::to_canonical(&report()).expect("canonical").len();
    let full = prepare_report(field, report());
    let kept = json::to_canonical(kept_value(&full, field))
        .expect("canonical")
        .len();
    assert!(kept < raw);
    let at_size = prepare_with(field, report(), i64::try_from(kept).expect("size"), 9);
    assert_eq!(kept_value(&at_size, field), kept_value(&full, field));

    let cut = prepare_with(field, report(), i64::try_from(kept - 1).expect("size"), 9);
    let value = kept_value(&cut, field);
    assert_eq!(value.get("snapshot"), Some(&Value::Null));
    assert_eq!(value.get("truncated"), Some(&Value::Bool(true)));
    assert_eq!(omitted(&cut, field), omitted(&full, field));
    let ledger = cut.get("ledger").and_then(Value::as_array).expect("ledger");
    assert!(!ledger.is_empty());
    for e in ledger {
        let p = e.get("path").and_then(Value::as_str).expect("path");
        assert!(
            resolve(value, p)
                .and_then(Value::as_str)
                .is_some_and(is_placeholder)
        );
    }
}

/// A summary marked by nobody still says it was cut.
#[test]
fn a_summary_without_a_truncated_member_gets_one() {
    let field = "attach.displaycaps";
    let case = case("displaycaps.json");
    let mut report = copy(case.get("report").expect("report"));
    let Value::Object(members) = &mut report else {
        panic!("a report is an object");
    };
    members.retain(|(k, _)| k != "truncated");
    let draft = prepare_with(field, report, 4_000, 9);
    let value = kept_value(&draft, field);
    assert_eq!(value.get("snapshot"), Some(&Value::Null));
    assert_eq!(value.get("truncated"), Some(&Value::Bool(true)));
}

/// Over the budget, `auto-trim` gives up snapshots before it drops an attachment.
#[test]
fn auto_trim_keeps_the_summary_before_it_drops_the_field() {
    let field = "attach.displaycaps";
    let case = case("displaycaps.json");
    let report = || copy(case.get("report").expect("report"));
    let run = |budget| prepare_all(vec![(field, report())], 60_000, budget, "auto-trim", 9);
    let size = |d: &Value| {
        d.get("budget")
            .and_then(|b| b.get("payload_bytes"))
            .and_then(Value::as_safe_integer)
            .expect("payload_bytes")
    };
    let actions = |d: &Value| -> Vec<String> {
        d.get("trimmed")
            .and_then(Value::as_array)
            .expect("trimmed")
            .iter()
            .filter_map(|t| t.get("action").and_then(Value::as_str))
            .filter(|a| matches!(*a, "summary" | "drop"))
            .map(str::to_owned)
            .collect()
    };
    let full = run(32_768);
    assert!(actions(&full).is_empty());
    let cut = run(size(&full) - 1);
    assert_eq!(actions(&cut), ["summary"]);
    let value = kept_value(&cut, field);
    assert_eq!(value.get("snapshot"), Some(&Value::Null));
    assert_eq!(value.get("truncated"), Some(&Value::Bool(true)));
    for e in cut.get("ledger").and_then(Value::as_array).expect("ledger") {
        let p = e.get("path").and_then(Value::as_str).expect("path");
        assert!(!p.starts_with("/snapshot"), "{p}");
    }
    // The smallest budget a request can have; the summary alone is over it.
    assert!(size(&cut) > 1_024);
    let gone = run(1_024);
    assert_eq!(actions(&gone), ["summary", "drop"]);
    assert_eq!(dropped_reason(&gone), Some("trimmed"));
}

/// A capture's own numbers (`container1`) mean something only inside its report, so two reports
/// in one draft don't join on them; a live id joins across both. InputCaps 1.1 hashes those
/// numbers, so no identifier of a report marked as replayed joins outside it.
#[test]
fn numbers_from_replayed_captures_stay_inside_their_report() {
    let ids = |id: &str, source: &str| {
        let report = |format: &str, list: &str, class: &str| {
            let item = format!(
                r#"{{"class":{class},"correlation":[{{"id":{{"kind":"pnp_container","id":{{"kind":"serial","redacted":"{id}"}}}},"confidence":"measured"}}]}}"#
            );
            json::parse(&format!(
                r#"{{"format":"{format}","schema_version":"1.2.0","snapshot":{{"schema_version":"1.2.0","source":{source},"{list}":[{item},{item}]}}}}"#
            ))
            .expect("json")
        };
        let gamepad = r#"{"state":"known","value":"gamepad","confidence":"measured"}"#;
        let input = report("inputcaps-report-v1", "devices", gamepad);
        let display = report("displaycaps-report-v1", "endpoints", r#""external""#);
        let values = vec![("attach.inputcaps", input), ("attach.displaycaps", display)];
        let draft = prepare_all(values, 60_000, 65_536, "warn", 9);
        ["attach.inputcaps", "attach.displaycaps"].map(|field| {
            let list = if field == "attach.inputcaps" {
                "devices"
            } else {
                "endpoints"
            };
            let [first, second] = [0, 1].map(|i| {
                let at = format!("/snapshot/{list}/{i}/correlation/0/id/id");
                let id = resolve(kept_value(&draft, field), &at).and_then(Value::as_str);
                id.expect("a placeholder").to_owned()
            });
            assert_eq!(first, second, "one id inside one report");
            assert!(is_placeholder(&first));
            first
        })
    };
    const LIVE: &str = r#"{"kind":"live"}"#;
    const REPLAYED: &str = r#"{"kind":"fixture","name":"canary"}"#;
    const HASH: &str = "sha256:0badc0de0badc0de";
    for (id, source) in [
        ("container1", "null"),
        ("redacted-serial-1", "null"),
        (HASH, REPLAYED),
    ] {
        let [a, b] = ids(id, source);
        assert_ne!(a, b, "{id} {source}");
    }
    for source in ["null", LIVE] {
        let [a, b] = ids(HASH, source);
        assert_eq!(a, b, "{source}");
    }
}

/// The summary refuses a `platform` device's name, because it has no bus type to judge it by. When
/// the snapshot keeps the same device's name, nothing was left out.
#[test]
fn a_name_the_snapshot_keeps_is_not_counted_for_the_summary() {
    let known = |v: &str| format!(r#"{{"state":"known","value":{v},"confidence":"measured"}}"#);
    let device = |n: usize, bus: &str| {
        let head = format!(
            r#""id":"input:platform-{n}","origin":"physical","transport":{}"#,
            known(r#""platform""#)
        );
        let name = format!(r#""name":{}"#, known(r#"{"plain":"Example Keys"}"#));
        (
            format!("{{{head},{name}}}"),
            format!(
                r#"{{{head},"identity":{{"bustype":{},{name}}}}}"#,
                known(bus)
            ),
        )
    };
    let count = |buses: &[&str]| {
        let (summary, snapshot): (Vec<_>, Vec<_>) =
            buses.iter().enumerate().map(|(n, b)| device(n, b)).unzip();
        let text = format!(
            r#"{{"format":"inputcaps-report-v1","schema_version":"1.1.0","summary":{{"devices":[{}]}},"snapshot":{{"schema_version":"1.1.0","devices":[{}]}}}}"#,
            summary.join(","),
            snapshot.join(",")
        );
        let draft = prepare_report("attach.inputcaps", json::parse(&text).expect("json"));
        let kept = json::to_canonical(kept_value(&draft, "attach.inputcaps")).expect("canonical");
        (
            omitted(&draft, "attach.inputcaps"),
            kept.matches("Example Keys").count(),
        )
    };
    // BUS_I8042 (17) is known not to be Bluetooth; 5 is Bluetooth, so both copies go: one detail.
    assert_eq!(count(&["17"]), (0, 1));
    assert_eq!(count(&["17", "17"]), (0, 2));
    assert_eq!(count(&["5"]), (1, 0));
    assert_eq!(count(&["17", "5"]), (1, 1));
}

/// A member nobody knows that is `null` held nothing, so nothing was left out.
#[test]
fn an_unknown_member_that_is_null_is_not_counted() {
    let report = |v: &str| {
        let text = format!(
            r#"{{"format":"displaycaps-report-v1","schema_version":"1.2.0","canary":{v},"snapshot":{{"schema_version":"1.2.0","endpoints":[{{"class":"external","status":{{"state":"known","value":"connected","confidence":"measured","reason":null,"canary":{v}}}}}]}}}}"#
        );
        prepare_report("attach.displaycaps", json::parse(&text).expect("json"))
    };
    for (v, want) in [("null", 0), ("1", 2)] {
        let draft = report(v);
        assert_eq!(omitted(&draft, "attach.displaycaps"), want);
        let text = json::to_canonical(&draft).expect("canonical");
        assert!(!text.contains("canary"), "{text}");
    }
}

/// A value the library masked already holds nothing, so it isn't counted as left out.
#[test]
fn a_librarys_masked_values_are_not_counted() {
    let report = json::parse(
        r#"{"format":"displaycaps-report-v1","schema_version":"1.2.0","snapshot":{"schema_version":"1.2.0","endpoints":[{"class":"external","sink":{"identity":{"serial":{"kind":"serial","redacted":"redacted"}}}}]}}"#,
    )
    .expect("json");
    let draft = prepare_report("attach.displaycaps", report);
    assert_eq!(omitted(&draft, "attach.displaycaps"), 0);
}

/// Counts-only check of real library output (inside the lab guest only): every report in the
/// directory `ICEREPORT_CAPS_REAL` names (`*.json`, each an `inputcaps-report-v1` or
/// `displaycaps-report-v1` document) goes through `prepare()`; this prints counts and rule
/// names, never a value, and fails on any heuristic hit.
#[test]
#[ignore = "needs ICEREPORT_CAPS_REAL; run in the lab guest only"]
fn real_caps_output_counts_only() {
    let Some(dir) = std::env::var_os("ICEREPORT_CAPS_REAL") else {
        eprintln!("ICEREPORT_CAPS_REAL not set");
        return;
    };
    let mut total_hits = 0;
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    files.sort();
    for (n, path) in files.iter().enumerate() {
        let report = load(path);
        let field = match report.get("format").and_then(Value::as_str) {
            Some("inputcaps-report-v1") => "attach.inputcaps",
            Some("displaycaps-report-v1") => "attach.displaycaps",
            _ => {
                eprintln!("report {n}: not a caps report");
                continue;
            }
        };
        let before = json::to_canonical(&report).map_or(0, |c| c.len());
        let draft = prepare_report(field, report);
        let value = kept_value(&draft, field);
        let after = json::to_canonical(value).map_or(0, |c| c.len());
        let ledger = draft
            .get("ledger")
            .and_then(Value::as_array)
            .map_or(0, <[Value]>::len);
        let left = omitted(&draft, field);
        let hits = heuristics(value);
        let rules: Vec<&str> = hits.iter().map(|(_, r)| *r).collect();
        eprintln!(
            "report {n}: {field}, {before} bytes in, {after} kept, {left} left out, {ledger} ledger entries, {} heuristic hits {rules:?}",
            hits.len()
        );
        total_hits += hits.len();
    }
    assert_eq!(total_hits, 0, "heuristic hits in real output");
}
