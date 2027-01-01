// SPDX-License-Identifier: MIT OR Apache-2.0
//! A report end to end, without network: `prepare()`, a minted token, `submit()` through the
//! consent gate, and the GitHub connector's request description.

mod common;

use common::{Setup, crash_with_stack, gh, prepare};
use icereport_connectors::{Method, Plan, Route, draft_text};
use icereport_consent::Connector;
use icereport_core::Catalog;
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

/// The text for a saved file is the body of the issue, and isn't cut at GitHub's limit.
#[test]
fn a_saved_report_reads_like_the_issue_and_is_never_cut() {
    let text = |d: &icereport_core::Draft| draft_text(d, &Catalog::standard().unwrap()).unwrap();
    let github = gh(r#","mode":"token","private":true"#);
    let draft = crash_with_stack();
    let mut setup = Setup::new(&draft, &github);
    let (plan, _) = setup.submit(&draft, &github).unwrap();
    let Plan::Dedupe(dedupe) = plan.unwrap() else {
        panic!("a report with a fingerprint is searched for first")
    };
    let (request, _) = dedupe.resolve(200, r#"{"total_count":0,"items":[]}"#);
    let body = json::parse(&request.body.unwrap()).unwrap();
    assert_eq!(
        body.get("body").and_then(Value::as_str),
        Some(&*text(&draft))
    );

    let long = |n| "the picture freezes again and again\\n".repeat(n);
    let (tail, excerpt) = (long(1700), long(850));
    let input = format!(
        r#"{{"request":{{"schema":"icereport.request/1","category":"crash","budget":{{"max_bytes":1000000}},"fields":[{{"id":"log.tail","purpose":"events before the fault","params":{{"lines":5000}}}},{{"id":"log.excerpt","purpose":"events around the fault","params":{{"lines":2000}}}}]}},"values":{{"log.tail":"{tail}tail-end","log.excerpt":"{excerpt}excerpt-end"}}}}"#
    );
    let t = text(&prepare(json::parse(&input).unwrap()));
    assert!(
        t.len() > icereport_connectors::github::BODY_LIMIT,
        "{}",
        t.len()
    );
    assert!(t.contains("tail-end") && t.contains("excerpt-end"));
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
