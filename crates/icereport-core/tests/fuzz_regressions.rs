// SPDX-License-Identifier: MIT OR Apache-2.0
//! Replays the fuzz oracles (PLAN 1.7) on the stable toolchain: every input saved under
//! `fuzz/regressions/<target>/` (crashes and leaks found by fuzzing join it before they are
//! fixed), plus the spec's own example requests and vector inputs as seeds.

#[path = "support/oracles.rs"]
mod oracles;

use std::path::Path;

fn files(dir: &Path) -> Vec<Vec<u8>> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<_> = entries
        .map(|e| e.expect("entry").path())
        .filter(|p| p.is_file())
        .collect();
    paths.sort();
    paths
        .iter()
        .map(|p| std::fs::read(p).expect("read"))
        .collect()
}

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

#[test]
fn saved_fuzz_inputs_pass_their_oracles() {
    let r = root().join("fuzz/regressions");
    for data in files(&r.join("json_roundtrip")) {
        oracles::json_roundtrip(&data);
    }
    for data in files(&r.join("request_parse")) {
        oracles::request(&data);
    }
    for data in files(&r.join("prepare_input")) {
        oracles::prepare(&data);
    }
    for data in files(&r.join("scrub_canary")) {
        oracles::scrub_canary(&data);
    }
}

#[test]
fn spec_inputs_pass_the_oracles() {
    let examples = files(&root().join("spec/examples/requests"));
    assert!(examples.len() >= 5);
    for data in &examples {
        oracles::json_roundtrip(data);
        oracles::request(data);
    }
    let prepare = files(&root().join("spec/vectors/prepare"));
    assert!(prepare.len() >= 40);
    for data in &prepare {
        let text = String::from_utf8(data.clone()).expect("utf-8");
        let v = icereport_core::json::parse(&text).expect("vector");
        let input = v.get("input").expect("input");
        // Re-serialize the input as a document, as a fuzzer would hand it over.
        if let Ok(doc) = icereport_core::json::to_canonical(input) {
            oracles::prepare(doc.as_bytes());
            for k in 0u8..12 {
                let mut d = vec![k, 128];
                d.extend_from_slice(doc.as_bytes());
                oracles::scrub_canary(&d);
            }
        }
    }
}
