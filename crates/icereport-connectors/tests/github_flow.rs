// SPDX-License-Identifier: MIT OR Apache-2.0
//! The GitHub connector after the first request (spec/render.md#responses): dedupe, receipts and
//! withdrawal, with hand-written expectations.

mod common;

use common::{Setup, crash_with_stack, gh};
use icereport_connectors::{Method, Plan, Receipt, ResponseError, Route, Withdrawal};
use icereport_core::json::{self, Value};
use std::path::Path;

fn dedupe_plan(extra: &str) -> Plan {
    let draft = crash_with_stack();
    let mut setup = Setup::new(&draft);
    setup.submit(&draft, &gh(extra)).unwrap().0.unwrap()
}

#[test]
fn dedupe_is_a_plan_from_the_gate_and_ends_in_one_request() {
    let draft = crash_with_stack();
    let mut setup = Setup::new(&draft);
    let g = gh(r#","mode":"token""#);
    let Plan::Dedupe(d) = setup.submit(&draft, &g).unwrap().0.unwrap() else {
        panic!("a crash with a stack has a fingerprint")
    };
    // The token's use was recorded before the plan existed: no second plan, comment or issue.
    assert!(setup.submit(&draft, &g).is_err());

    let search = d.search();
    assert_eq!(search.method, Method::Get);
    assert_eq!(search.secret.as_deref(), Some("github_token"));
    assert!(search.url.starts_with(
        "https://api.github.com/search/issues?q=repo%3Aexample-org%2Fexample-app%20is%3Aissue%20is%3Aopen%20in%3Abody%20author%3A%40me%20%22icereport%3Afingerprint%3D"
    ));
    assert!(search.url.ends_with("%22&per_page=1"));
    assert!(search.body.is_none());

    // A match the token's own identity opened: one comment.
    let (c, route) = d.resolve(200, r#"{"total_count":2,"items":[{"number":17}]}"#);
    assert_eq!(route, Route::Comment);
    assert_eq!(c.method, Method::Post);
    assert_eq!(
        c.url,
        "https://api.github.com/repos/example-org/example-app/issues/17/comments"
    );
    let body = json::parse(c.body.as_deref().unwrap()).unwrap();
    assert!(body.get("body").and_then(Value::as_str).unwrap().starts_with(
        "<!-- icereport:duplicate -->\nAnother report with the same fingerprint:\n\n<!-- icereport:fingerprint="
    ));

    // No match, or a failed search: one new issue.
    for (status, body) in [
        (200, r#"{"total_count":0,"items":[]}"#),
        (403, "rate limited"),
        (200, "{}"),
    ] {
        let Plan::Dedupe(d) = dedupe_plan(r#","mode":"token""#) else {
            panic!()
        };
        let (req, route) = d.resolve(status, body);
        assert_eq!(route, Route::Issue);
        assert_eq!(
            req.url,
            "https://api.github.com/repos/example-org/example-app/issues"
        );
    }

    // Relay and URL modes don't search from the host.
    assert!(matches!(
        dedupe_plan(r#","mode":"url""#),
        Plan::Send {
            route: Route::Url,
            ..
        }
    ));
}

#[test]
fn a_planted_issue_with_a_predicted_fingerprint_is_not_searched() {
    // An attacker opens an issue carrying `icereport:fingerprint=<F>` for a fingerprint they
    // predicted from a public stack trace. The search asks only for issues the token's own
    // identity opened, so GitHub never returns the planted issue and the report is not posted
    // as a comment that notifies the attacker.
    let Plan::Dedupe(d) = dedupe_plan(r#","mode":"token""#) else {
        panic!()
    };
    let q = d.search().url.clone();
    assert!(q.contains("author%3A%40me"), "search must filter by author");
    // GitHub answers the filtered search with no match: a new issue, not a comment.
    let (_, route) = d.resolve(200, r#"{"total_count":0,"items":[]}"#);
    assert_eq!(route, Route::Issue);
}

#[test]
fn receipts_from_responses() {
    let g = gh(r#","mode":"token","private_vulnerability_reporting":true"#);
    let r = g
        .receipt(
            "0000000000000000000000000a",
            Route::Issue,
            201,
            r#"{"number":42,"html_url":"https://github.com/example-org/example-app/issues/42","title":"x"}"#,
        )
        .unwrap();
    assert_eq!(
        json::to_canonical(&r.to_json()).unwrap(),
        r#"{"destination":"github:example-org/example-app","number":42,"receipt_id":"0000000000000000000000000a","route":"issue","schema":"icereport.receipt/1","url":"https://github.com/example-org/example-app/issues/42"}"#
    );
    let a = g
        .receipt(
            "0000000000000000000000000a",
            Route::Advisory,
            201,
            r#"{"ghsa_id":"GHSA-xxxx-yyyy-zzzz"}"#,
        )
        .unwrap();
    assert_eq!(a.ghsa.as_deref(), Some("GHSA-xxxx-yyyy-zzzz"));
    let c = g
        .receipt(
            "0000000000000000000000000a",
            Route::Comment,
            201,
            r#"{"id":9001}"#,
        )
        .unwrap();
    assert_eq!(c.number, Some(9001));
    let u = g
        .receipt("0000000000000000000000000a", Route::Url, 0, "")
        .unwrap();
    assert_eq!(u.number, None);
    let e = g
        .receipt(
            "0000000000000000000000000a",
            Route::Issue,
            422,
            "secret details",
        )
        .unwrap_err();
    assert_eq!(e, ResponseError::Status(422));
    assert!(!e.to_string().contains("secret"));

    let relay = gh(r#","mode":"relay","relay_url":"https://relay.example.com/v1/report""#);
    let rr = relay
        .receipt(
            "0000000000000000000000000a",
            Route::Issue,
            200,
            r#"{"schema":"icereport.relay-response/1","route":"comment","number":77,"withdraw_token":"abcdefghijklmnopqrstuvwx"}"#,
        )
        .unwrap();
    assert_eq!((rr.route, rr.number), (Route::Comment, Some(77)));
    assert!(
        relay
            .receipt(
                "0000000000000000000000000a",
                Route::Issue,
                200,
                r#"{"number":1}"#
            )
            .is_err()
    );
}

fn send(w: Option<Withdrawal>) -> icereport_connectors::HttpRequest {
    match w {
        Some(Withdrawal::Send(r)) => r,
        other => panic!("expected a single request, got {other:?}"),
    }
}

#[test]
fn withdrawal_where_github_allows_it() {
    let g = gh(r#","mode":"token""#);
    let base = Receipt {
        receipt_id: "0000000000000000000000000a".into(),
        destination: "github:example-org/example-app".into(),
        route: Route::Issue,
        number: Some(42),
        ghsa: None,
        url: None,
        withdraw_token: None,
    };
    let inspect = |r: &Receipt| match g.withdraw(r) {
        Some(Withdrawal::Inspect(i)) => i,
        other => panic!("an issue is read first, got {other:?}"),
    };
    let i = inspect(&base);
    assert_eq!(
        (i.request().method, i.request().url.as_str()),
        (
            Method::Get,
            "https://api.github.com/repos/example-org/example-app/issues/42"
        )
    );
    // No comments: retitled, blanked and closed.
    let w = i.resolve(200, r#"{"number":42,"comments":0}"#).unwrap();
    assert_eq!(w.method, Method::Patch);
    assert_eq!(
        w.url,
        "https://api.github.com/repos/example-org/example-app/issues/42"
    );
    assert_eq!(
        w.body.as_deref(),
        Some(
            r#"{"body":"The reporter withdrew this report, and its content was removed.","state":"closed","state_reason":"not_planned","title":"[withdrawn]"}"#
        )
    );
    // Duplicates (or discussion) underneath: only the original report's text is replaced, and
    // the issue stays open for the reports in its comments.
    let w = inspect(&base)
        .resolve(200, r#"{"number":42,"comments":3}"#)
        .unwrap();
    assert_eq!(
        w.body.as_deref(),
        Some(r#"{"body":"The reporter withdrew this report, and its content was removed."}"#)
    );
    assert_eq!(
        inspect(&base).resolve(404, "gone").unwrap_err(),
        ResponseError::Status(404)
    );

    let comment = Receipt {
        route: Route::Comment,
        number: Some(9001),
        ..base.clone()
    };
    assert_eq!(
        send(g.withdraw(&comment)).url,
        "https://api.github.com/repos/example-org/example-app/issues/comments/9001"
    );
    assert!(
        g.withdraw(&Receipt {
            route: Route::Advisory,
            number: None,
            ..base.clone()
        })
        .is_none()
    );
    assert!(
        g.withdraw(&Receipt {
            route: Route::Url,
            number: None,
            ..base.clone()
        })
        .is_none()
    );
    // Another repository's receipt is not ours to withdraw.
    assert!(
        g.withdraw(&Receipt {
            destination: "github:other/repo".into(),
            ..base.clone()
        })
        .is_none()
    );

    let relay = gh(r#","mode":"relay","relay_url":"https://relay.example.com/v1/report""#);
    assert!(
        relay.withdraw(&base).is_none(),
        "relay withdrawal needs the relay's token"
    );
    let w = send(relay.withdraw(&Receipt {
        withdraw_token: Some("abcdefghijklmnopqrstuvwx".into()),
        ..base
    }));
    assert_eq!(
        (w.method, w.url.as_str(), w.secret.as_deref()),
        (Method::Post, "https://relay.example.com/v1/report", None)
    );
    assert_eq!(
        w.body.as_deref(),
        Some(
            r#"{"action":"withdraw","number":42,"repo":"example-org/example-app","route":"issue","schema":"icereport.relay/1","withdraw_token":"abcdefghijklmnopqrstuvwx"}"#
        )
    );
}

/// GitHub's documented query parameters for `issues/new` ("Creating an issue from a URL query").
const DOCUMENTED: &[&str] = &[
    "title",
    "body",
    "labels",
    "assignees",
    "milestone",
    "projects",
    "template",
    "type",
];

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap(), 16).unwrap(),
            );
            i += 3;
        } else {
            assert!(
                b[i].is_ascii_alphanumeric() || b"-._~".contains(&b[i]),
                "unencoded {:?}",
                b[i] as char
            );
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).expect("UTF-8")
}

#[test]
fn prefilled_urls_use_only_documented_parameters() {
    for (vector, cut) in [("render-url-issue", false), ("render-url-overflow", true)] {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../spec/vectors/render/{vector}.json"));
        let v = json::parse(&std::fs::read_to_string(p).unwrap()).unwrap();
        let req = icereport_connectors::conformance::render_input(v.get("input").unwrap()).unwrap();
        assert_eq!(req.method, Method::Open);
        assert!(req.url.len() <= icereport_connectors::github::URL_LIMIT);
        let query = req
            .url
            .strip_prefix("https://github.com/example-org/example-app/issues/new?")
            .expect("the issues/new form of the configured repository");
        let mut seen = Vec::new();
        for pair in query.split('&') {
            let (k, val) = pair.split_once('=').expect("key=value");
            assert!(
                DOCUMENTED.contains(&k),
                "{vector}: undocumented parameter {k}"
            );
            assert!(!seen.contains(&k), "{vector}: {k} twice");
            seen.push(k);
            let text = decode(val);
            if k == "labels" {
                assert!(text.split(',').all(|l| !l.is_empty()));
            }
            if k == "body" {
                assert!(text.contains("report**, filed with icereport"));
                assert_eq!(text.contains("on your clipboard"), cut);
            }
        }
        assert_eq!(seen, ["title", "labels", "body"]);
        assert_eq!(
            req.clipboard.is_some(),
            cut,
            "{vector}: the whole body goes to the clipboard when cut"
        );
    }
}
