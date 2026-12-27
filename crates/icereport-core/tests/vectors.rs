// SPDX-License-Identifier: MIT OR Apache-2.0
//! Conformance runner for `icereport.vector/1` (spec/vectors.md), for the kinds the core
//! implements so far: `validate`. Every vector must match byte for byte in RFC 8785 form, and no
//! canary may appear in any output, error detail included.

use icereport_core::json::{self, Value};
use icereport_core::{Catalog, Request};
use std::path::{Path, PathBuf};

fn vectors(kind: &str) -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/vectors")
        .join(kind);
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .expect("vector folder")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    files
}

fn obj(members: Vec<(&str, Value)>) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

/// Runs one validate vector; returns (result, every human-readable detail produced).
fn run_validate(input: &Value, catalog: &Catalog) -> (Value, Vec<String>) {
    let outcome = if let Some(text) = input.get("request_text").and_then(Value::as_str) {
        Request::parse(text.as_bytes(), catalog)
    } else {
        Request::from_value(input.get("request").expect("request input"), catalog)
    };
    match outcome {
        Ok(req) => (
            obj(vec![
                ("outcome", Value::string("ok")),
                ("output", obj(vec![("request", req.to_json())])),
            ]),
            Vec::new(),
        ),
        Err(errors) => {
            let details = errors.iter().map(ToString::to_string).collect();
            let list = errors
                .iter()
                .map(|e| {
                    obj(vec![
                        ("code", Value::string(e.code.as_str())),
                        ("path", Value::string(&e.path)),
                    ])
                })
                .collect();
            (
                obj(vec![
                    ("outcome", Value::string("error")),
                    ("errors", Value::Array(list)),
                ]),
                details,
            )
        }
    }
}

#[test]
fn validate_vectors() {
    let catalog = Catalog::standard().expect("catalog");
    let files = vectors("validate");
    assert!(files.len() >= 28, "validate vectors missing");
    let mut failures = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path).expect("read vector");
        let v = json::parse(&text).expect("vector is strict JSON");
        assert_eq!(
            v.get("schema").and_then(Value::as_str),
            Some("icereport.vector/1")
        );
        assert_eq!(v.get("kind").and_then(Value::as_str), Some("validate"));
        let id = v.get("id").and_then(Value::as_str).expect("id");
        if let Some(req) = v
            .get("requires")
            .and_then(|r| r.get("catalog"))
            .and_then(Value::as_str)
        {
            assert!(
                req <= catalog.version(),
                "{id}: needs catalog {req}; skipped vectors are not passes"
            );
        }
        let (result, details) = run_validate(v.get("input").expect("input"), &catalog);
        let got = json::to_canonical(&result).expect("integer-only output");
        let want =
            json::to_canonical(v.get("expect").expect("expect")).expect("integer-only expect");
        if got != want {
            failures.push(format!("{id}\n  got:  {got}\n  want: {want}"));
        }
        // Canary search (spec/vectors.md step 6). NFKC folding arrives with the scrubber's
        // normalize stage; validate outputs are ASCII-safe either way.
        if let Some(canaries) = v.get("canaries").and_then(Value::as_array) {
            let haystack = format!("{got}\n{}", details.join("\n")).to_lowercase();
            for c in canaries {
                let c = c.as_str().expect("canary string").to_lowercase();
                if haystack.contains(&c) {
                    failures.push(format!("{id}: canary leaked into an output"));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} failed:\n{}",
        failures.len(),
        files.len(),
        failures.join("\n")
    );
}

#[test]
fn example_requests_validate() {
    let catalog = Catalog::standard().expect("catalog");
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/examples/requests");
    let mut n = 0;
    for e in std::fs::read_dir(dir).expect("examples") {
        let path = e.expect("entry").path();
        let bytes = std::fs::read(&path).expect("read");
        if let Err(errors) = Request::parse(&bytes, &catalog) {
            panic!("{}: {errors:?}", path.display());
        }
        n += 1;
    }
    assert!(n >= 5);
}

fn hex32(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

/// Canary search, spec/vectors.md step 6: case-insensitive after Unicode NFKC.
fn fold(s: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    s.nfkc().collect::<String>().to_lowercase()
}

#[test]
fn prepare_vectors() {
    let catalog = Catalog::standard().expect("catalog");
    let files = vectors("prepare");
    assert!(files.len() >= 16, "prepare vectors missing");
    let mut failures = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path).expect("read vector");
        let v = json::parse(&text).expect("vector is strict JSON");
        assert_eq!(v.get("kind").and_then(Value::as_str), Some("prepare"));
        let id = v.get("id").and_then(Value::as_str).expect("id").to_owned();
        let key_hex = v
            .get("fixed")
            .and_then(|f| f.get("report_key"))
            .and_then(Value::as_str)
            .expect("fixed.report_key");
        let key = icereport_core::ReportKey::new(hex32(key_hex));
        let Value::Object(members) = v else {
            unreachable!()
        };
        let mut input = None;
        let mut expect = None;
        let mut canaries = Vec::new();
        for (k, val) in members {
            match k.as_str() {
                "input" => input = Some(val),
                "expect" => expect = Some(val),
                "canaries" => {
                    canaries = val
                        .as_array()
                        .expect("canaries")
                        .iter()
                        .map(|c| c.as_str().expect("canary").to_owned())
                        .collect();
                }
                _ => {}
            }
        }
        let (result, details) =
            match icereport_core::prepare_input(input.expect("input"), &key, &catalog) {
                Ok(draft) => (
                    obj(vec![
                        ("outcome", Value::string("ok")),
                        ("output", obj(vec![("draft", draft.to_json())])),
                    ]),
                    Vec::new(),
                ),
                Err(errors) => (
                    obj(vec![
                        ("outcome", Value::string("error")),
                        (
                            "errors",
                            Value::Array(
                                errors
                                    .iter()
                                    .map(|e| {
                                        obj(vec![
                                            ("code", Value::string(e.code)),
                                            ("path", Value::string(&e.path)),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ]),
                    errors.iter().map(ToString::to_string).collect::<Vec<_>>(),
                ),
            };
        let got = json::to_canonical(&result).expect("integer-only output");
        let want = json::to_canonical(&expect.expect("expect")).expect("integer-only expect");
        if got != want {
            failures.push(format!("{id}\n  got:  {got}\n  want: {want}"));
        }
        let haystack = fold(&format!("{got}\n{}", details.join("\n")));
        for c in &canaries {
            if haystack.contains(&fold(c)) {
                failures.push(format!("{id}: canary leaked into an output"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} failed:\n{}",
        failures.len(),
        files.len(),
        failures.join("\n")
    );
}
