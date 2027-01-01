// SPDX-License-Identifier: MIT OR Apache-2.0
//! Conformance runner for the `consent` vectors (spec/vectors.md, spec/consent.md): every vector
//! must match byte for byte in RFC 8785 form.

use icereport_consent::conformance::decide_input;
use icereport_consent::{Keys, TokenKey};
use icereport_core::Catalog;
use icereport_core::json::{self, Value};
use std::path::Path;

fn obj(members: Vec<(&str, Value)>) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

#[test]
fn consent_vectors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/consent");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("vector folder")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert!(files.len() >= 30, "consent vectors missing");
    let catalog = Catalog::standard().expect("catalog");
    // The suite key (spec/consent.md#conformance-vectors): kid `suite-1`, bytes 00..1f. Public,
    // so it lives only here, in the runner.
    let mut suite = Keys::new();
    suite.insert(
        "suite-1",
        TokenKey::new((0u8..32).collect()).expect("32 bytes"),
    );
    let mut failures = Vec::new();
    for f in &files {
        let v = json::parse(&std::fs::read_to_string(f).expect("read")).expect("vector JSON");
        let id = v.get("id").and_then(Value::as_str).expect("id").to_owned();
        let fixed = v.get("fixed").expect("fixed");
        let now = fixed.get("now").and_then(Value::as_str).expect("now");
        let receipt = fixed
            .get("receipt_id")
            .and_then(Value::as_str)
            .expect("receipt_id");
        let result = match decide_input(
            v.get("input").expect("input"),
            now,
            receipt,
            &catalog,
            &suite,
        ) {
            Ok(d) => obj(vec![
                ("outcome", Value::string("ok")),
                ("output", obj(vec![("decision", d.to_json())])),
            ]),
            Err(errs) => obj(vec![
                ("outcome", Value::string("error")),
                (
                    "errors",
                    Value::Array(
                        errs.iter()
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
        };
        let got = json::to_canonical(&result).expect("canonical result");
        let want = json::to_canonical(v.get("expect").expect("expect")).expect("canonical expect");
        if got != want {
            failures.push(format!("{id}\n  got:  {got}\n  want: {want}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} failing:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn malformed_runner_input_is_an_error_not_a_panic() {
    let catalog = Catalog::standard().expect("catalog");
    let input = json::parse(
        r#"{"draft":{},"rule_packs":["strategy-a@0.1.0",7],"keys":{"k":"zz"},"signals":["nope"],"connector_caps":{"private":"yes"},"destination":{"id":"github:a/b"}}"#,
    )
    .unwrap();
    let errs = decide_input(
        &input,
        "not a time",
        "0000000000000000000000000r",
        &catalog,
        &Keys::new(),
    )
    .unwrap_err();
    let got: Vec<(&str, &str)> = errs.iter().map(|e| (e.code, e.path.as_str())).collect();
    for want in [
        ("CONSENT_INPUT", "/now"),
        ("CONSENT_INPUT", "/keys/k"),
        ("CONSENT_INPUT", "/signals/0"),
        ("CONSENT_INPUT", "/connector_caps"),
        ("CONSENT_INPUT", "/destination"),
        ("CONSENT_INPUT", "/rule_packs/1"),
    ] {
        assert!(got.contains(&want), "{want:?} missing from {got:?}");
    }
}
