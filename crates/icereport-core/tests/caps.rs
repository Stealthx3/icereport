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
    let request = obj(vec![
        ("schema", s("icereport.request/1")),
        ("category", s("ui")),
        (
            "fields",
            Value::Array(vec![obj(vec![
                ("id", s(field)),
                (
                    "purpose",
                    s("which devices are connected and how the app sees them"),
                ),
                ("params", obj(vec![("max_bytes", Value::integer(60_000))])),
            ])]),
        ),
        ("budget", obj(vec![("max_bytes", Value::integer(65_536))])),
        ("policy", s("warn")),
    ]);
    let input = obj(vec![
        ("request", request),
        ("values", obj(vec![(field, report)])),
    ]);
    let catalog = Catalog::standard().expect("catalog");
    let draft = prepare_input(input, &ReportKey::new([9; 32]), &catalog).expect("prepare");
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
        if hex_run(&text) >= 12 && !path.ends_with("/sdl_guid") {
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

#[test]
fn placeholders_carry_nothing_from_the_key_or_device() {
    let path = case_files()
        .into_iter()
        .find(|p| p.ends_with("inputcaps-linux.json"))
        .expect("case");
    let case = load(&path);
    let report = copy(case.get("report").expect("report"));
    let catalog = Catalog::standard().expect("catalog");
    let run = |key: u8| {
        let input = obj(vec![
            (
                "request",
                obj(vec![
                    ("schema", s("icereport.request/1")),
                    ("category", s("ui")),
                    (
                        "fields",
                        Value::Array(vec![obj(vec![
                            ("id", s("attach.inputcaps")),
                            ("purpose", s("which controllers are connected")),
                            ("params", obj(vec![("max_bytes", Value::integer(60_000))])),
                        ])]),
                    ),
                    ("budget", obj(vec![("max_bytes", Value::integer(65_536))])),
                ]),
            ),
            ("values", obj(vec![("attach.inputcaps", copy(&report))])),
        ]);
        prepare_input(input, &ReportKey::new([key; 32]), &catalog)
            .expect("prepare")
            .to_json()
    };
    // Numbers are positional within a report, so two reports of the same devices give the same
    // placeholders; what differs is that nothing in them derives from the device. The canary test
    // shows no identifier survives; here, the same report under two keys is byte-identical, so
    // no placeholder carries key- or device-derived material.
    let a = json::to_canonical(&run(1)).expect("canonical");
    let b = json::to_canonical(&run(2)).expect("canonical");
    assert_eq!(a, b);
}

#[test]
fn unknown_members_never_pass() {
    // A future library version adds a member the allowlist doesn't name: it is dropped.
    let report = json::parse(
        r#"{"format":"inputcaps-report-v1","library_version":"9.0.0","schema_version":"9.0.0",
            "generation":1,"truncated":true,"snapshot":null,
            "owner_full_name":"Canary Person","summary":{"devices":[],"findings":[],
            "location":"Canary Street 1"}}"#,
    )
    .expect("json");
    let draft = prepare_report("attach.inputcaps", report);
    let text = json::to_canonical(&draft).expect("canonical");
    assert!(!text.contains("Canary"), "{text}");
    assert!(text.contains("\"truncated\":true"));
}

#[test]
fn a_report_that_does_not_fit_is_dropped() {
    let report =
        json::parse(r#"{"format":"displaycaps-report-v1","summary":[1,2,3]}"#).expect("json");
    let draft = prepare_report("attach.displaycaps", report);
    let text = json::to_canonical(&draft).expect("canonical");
    // The summary member doesn't fit its rule and is omitted; the format alone remains.
    assert!(!text.contains("[1,2,3]"), "{text}");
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
        let hits = heuristics(value);
        let rules: Vec<&str> = hits.iter().map(|(_, r)| *r).collect();
        eprintln!(
            "report {n}: {field}, {before} bytes in, {after} kept, {ledger} ledger entries, {} heuristic hits {rules:?}",
            hits.len()
        );
        total_hits += hits.len();
    }
    assert_eq!(total_hits, 0, "heuristic hits in real output");
}
