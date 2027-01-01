// SPDX-License-Identifier: MIT OR Apache-2.0
//! A report end to end, without network: `prepare()`, a minted token, `submit()` through the
//! consent gate, and the GitHub connector's request description.

mod common;

use common::{Setup, gh, prepare};
use icereport_connectors::{Method, Plan, Route};
use icereport_consent::Connector;
use icereport_core::json::{self, Value};
use std::path::Path;

#[test]
fn a_consented_report_becomes_one_github_request() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/vectors/prepare/prep-policy-auto-trim.json");
    let v = json::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
    let Value::Object(members) = v else { panic!() };
    let input = members.into_iter().find(|(k, _)| k == "input").unwrap().1;
    let draft = prepare(input);

    let github = gh(r#","mode":"token","private":true"#);
    // GitHub keeps data in the US; a German user's report goes abroad.
    assert_eq!(github.caps("crash").country.as_deref(), Some("US"));

    let mut setup = Setup::new(&draft, &github);
    let (plan, _decision) = setup.submit(&draft, &github).unwrap();
    // No stack trace or error kind: no fingerprint, so no dedupe search.
    let Plan::Send {
        request: req,
        route,
    } = plan.unwrap()
    else {
        panic!("a report without a fingerprint is sent directly")
    };
    assert_eq!(route, Route::Issue);
    assert_eq!(req.method, Method::Post);
    assert_eq!(
        req.url,
        "https://api.github.com/repos/example-org/example-app/issues"
    );
    assert_eq!(req.secret.as_deref(), Some("github_token"));
    assert!(req.headers.iter().all(|(k, _)| k != "authorization"));
    assert!(req.body.unwrap().contains("Log tail"));
    // Single use: the same token again is refused inside submit().
    assert!(setup.submit(&draft, &github).is_err());
}

#[test]
fn security_goes_private_only_where_the_repository_allows() {
    let cfg = |extra: &str| gh(&format!(r#","mode":"token"{extra}"#));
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
