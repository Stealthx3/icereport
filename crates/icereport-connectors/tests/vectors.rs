// SPDX-License-Identifier: MIT OR Apache-2.0
//! Conformance runner for the `render` vectors (spec/vectors.md, spec/render.md): every vector
//! must match byte for byte in RFC 8785 form.

use icereport_connectors::conformance::render_input;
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
fn render_vectors() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/render");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("vector folder")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert!(files.len() >= 15, "render vectors missing");
    let mut failures = Vec::new();
    for f in &files {
        let v = json::parse(&std::fs::read_to_string(f).expect("read")).expect("vector JSON");
        let id = v.get("id").and_then(Value::as_str).expect("id").to_owned();
        let result = match render_input(v.get("input").expect("input")) {
            Ok(h) => obj(vec![
                ("outcome", Value::string("ok")),
                ("output", obj(vec![("http", h.to_json())])),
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
        let got = json::to_canonical(&result).expect("canonical");
        let want = json::to_canonical(v.get("expect").expect("expect")).expect("canonical");
        if got != want {
            failures.push(format!("{id}\n  got:  {got:.600}\n  want: {want:.600}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} failing:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
