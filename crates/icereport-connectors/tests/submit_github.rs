// SPDX-License-Identifier: MIT OR Apache-2.0
//! A report end to end, without network: `prepare()`, a minted token, `submit()` through the
//! consent gate, and the GitHub connector's request description.

use icereport_connectors::{GitHub, Method};
use icereport_consent::{
    Claims, Connector, Context, Keys, Ledger, PackSet, Scope, TokenKey, draft_digest, mint,
    parse_time, submit,
};
use icereport_core::catalog::Class;
use icereport_core::json::{self, Value};
use icereport_core::{Catalog, ReportKey, prepare_input};
use std::path::Path;

fn t(s: &str) -> i64 {
    parse_time(s).unwrap()
}

#[test]
fn a_consented_report_becomes_one_github_request() {
    let catalog = Catalog::standard().unwrap();
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/vectors/prepare/prep-policy-auto-trim.json");
    let v = json::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
    let Value::Object(members) = v else { panic!() };
    let input = members.into_iter().find(|(k, _)| k == "input").unwrap().1;
    let draft = prepare_input(input, &ReportKey::new([3; 32]), &catalog).unwrap();

    let github = GitHub::from_config(
        &json::parse(
            r#"{"owner":"example-org","repo":"example-app","mode":"token","private":true}"#,
        )
        .unwrap(),
    )
    .unwrap();
    // GitHub keeps data in the US; a German user's report goes abroad.
    assert_eq!(github.caps("crash").country.as_deref(), Some("US"));

    let claims = Claims {
        kid: "host-1".into(),
        nonce: "00000000000000000000000000000001".into(),
        issued_at: t("2026-12-27T10:00:00.000Z"),
        expires_at: t("2026-12-27T10:10:00.000Z"),
        scope: Scope::Report,
        draft: Some(draft_digest(&draft)),
        category: "crash".into(),
        classes: vec![Class::S1, Class::S2],
        basis: "consent".into(),
        capture_method: "user_action".into(),
        preview: true,
        notice: format!("sha256:{}", "00".repeat(32)),
        packs: vec!["strategy-a@0.1.0".into()],
        region: "DE".into(),
        separate: vec!["cross_border".into()],
        child: false,
        parental_consent: false,
    };
    let key: Vec<u8> = (1u8..=32).collect();
    let token = mint(&claims, &TokenKey::new(key.clone()).unwrap()).unwrap();
    let mut keys = Keys::new();
    keys.insert("host-1", TokenKey::new(key).unwrap());
    let mut ledger = Ledger::new();
    ledger
        .grant(&claims, t("2026-12-27T10:00:00.000Z"))
        .unwrap();
    let packs = PackSet::select(&["strategy-a@0.1.0"]).unwrap();
    let ctx = Context {
        keys: &keys,
        packs: &packs,
        region: "DE",
        signals: &[],
        notice: None,
        now: t("2026-12-27T10:01:00.000Z"),
        receipt_id: "0000000000000000000000000g",
        catalog: &catalog,
    };
    let (req, _decision) = submit(&draft, Some(&token), &mut ledger, &ctx, &github).unwrap();
    let req = req.unwrap();
    assert_eq!(req.method, Method::Post);
    assert_eq!(
        req.url,
        "https://api.github.com/repos/example-org/example-app/issues"
    );
    assert_eq!(req.secret.as_deref(), Some("github_token"));
    assert!(req.headers.iter().all(|(k, _)| k != "authorization"));
    assert!(req.body.unwrap().contains("Log tail"));
    // Single use: the same token again is refused inside submit().
    assert!(submit(&draft, Some(&token), &mut ledger, &ctx, &github).is_err());
}

#[test]
fn security_goes_private_only_where_the_repository_allows() {
    let cfg = |extra: &str| {
        GitHub::from_config(
            &json::parse(&format!(
                r#"{{"owner":"example-org","repo":"example-app","mode":"token"{extra}}}"#
            ))
            .unwrap(),
        )
        .unwrap()
    };
    assert!(!cfg("").caps("security").private);
    assert!(
        cfg(r#","private_vulnerability_reporting":true"#)
            .caps("security")
            .private
    );
    assert!(
        !cfg(r#","private_vulnerability_reporting":true"#)
            .caps("crash")
            .private
    );
}
