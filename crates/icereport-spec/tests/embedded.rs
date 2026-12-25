// SPDX-License-Identifier: MIT OR Apache-2.0
//! The embedded spec files parse, name the right document ids, and agree with each other.
//! (tools/check_spec.py validates them against their JSON Schemas; this test proves the bytes the
//! crates ship are the same, well-formed documents.)

use serde_json::Value;
use std::collections::BTreeSet;

fn parse(s: &str) -> Value {
    serde_json::from_str(s).expect("embedded spec file is valid JSON")
}

#[test]
fn schemas_parse_and_name_their_ids() {
    for (doc, id) in [
        (
            icereport_spec::REQUEST_SCHEMA,
            icereport_spec::REQUEST_SCHEMA_ID,
        ),
        (
            icereport_spec::CATALOG_SCHEMA,
            icereport_spec::CATALOG_SCHEMA_ID,
        ),
        (
            icereport_spec::PROFILES_SCHEMA,
            icereport_spec::PROFILES_SCHEMA_ID,
        ),
        (
            icereport_spec::RULEPACK_SCHEMA,
            icereport_spec::RULEPACK_SCHEMA_ID,
        ),
        (
            icereport_spec::VECTOR_SCHEMA,
            icereport_spec::VECTOR_SCHEMA_ID,
        ),
    ] {
        assert_eq!(parse(doc)["title"], id);
    }
}

#[test]
fn categories_match_schema_and_profiles() {
    let schema = parse(icereport_spec::REQUEST_SCHEMA);
    let from_schema: Vec<&str> = schema["$defs"]["category"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(from_schema, icereport_spec::CATEGORIES);
    let profiles = parse(icereport_spec::PROFILES);
    let from_profiles: Vec<&str> = profiles["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["category"].as_str().unwrap())
        .collect();
    assert_eq!(from_profiles, icereport_spec::CATEGORIES);
}

#[test]
fn every_profile_field_is_in_the_catalog() {
    let catalog = parse(icereport_spec::CATALOG);
    assert_eq!(catalog["schema"], icereport_spec::CATALOG_SCHEMA_ID);
    let ids: BTreeSet<&str> = catalog["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids.len(),
        catalog["fields"].as_array().unwrap().len(),
        "duplicate field id"
    );
    for p in parse(icereport_spec::PROFILES)["profiles"]
        .as_array()
        .unwrap()
    {
        for b in p["baseline"].as_array().unwrap() {
            let id = b["id"].as_str().unwrap();
            assert!(
                ids.contains(id),
                "{} baseline names unknown field {id}",
                p["category"]
            );
        }
    }
}

#[test]
fn free_text_is_never_below_s2() {
    for f in parse(icereport_spec::CATALOG)["fields"].as_array().unwrap() {
        let t = f["type"].as_str().unwrap();
        let class = f["class"].as_str().unwrap();
        if matches!(t, "text" | "log" | "stacktrace" | "json" | "attachment") {
            assert!(
                matches!(class, "S2" | "S3"),
                "{} is {t} but {class}",
                f["id"]
            );
        }
        if t == "binary" {
            assert_eq!(class, "S3", "{}", f["id"]);
        }
    }
}

#[test]
fn default_rule_pack_is_strategy_a_everywhere() {
    let pack = parse(icereport_spec::RULEPACK_STRATEGY_A);
    assert_eq!(pack["schema"], icereport_spec::RULEPACK_SCHEMA_ID);
    assert_eq!(pack["strategy"], "A");
    assert_eq!(pack["regions"][0], "*");
    assert_eq!(pack["status"], "draft");
}
