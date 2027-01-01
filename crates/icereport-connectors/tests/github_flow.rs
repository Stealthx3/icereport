// SPDX-License-Identifier: MIT OR Apache-2.0
//! The GitHub connector after the first request (spec/render.md#responses): dedupe, receipts and
//! withdrawal, with hand-written expectations.

mod common;

use common::{Setup, crash_with_stack, gh};
use icereport_connectors::{GitHub, Method, Plan, Receipt, ResponseError, Route};
use icereport_core::json::{self, Value};
use std::path::Path;

fn dedupe_plan(extra: &str) -> Plan {
    let draft = crash_with_stack();
    let g = gh(extra);
    let mut setup = Setup::new(&draft, &g);
    setup.submit(&draft, &g).unwrap().0.unwrap()
}

#[test]
fn dedupe_is_a_plan_from_the_gate_and_ends_in_one_request() {
    let draft = crash_with_stack();
    let g = gh(r#","mode":"token""#);
    let mut setup = Setup::new(&draft, &g);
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
        r#"{"destination":"github:example-org/example-app","number":42,"receipt_id":"0000000000000000000000000a","route":"issue","schema":"icereport.receipt/1","url":"https://github.com/example-org/example-app/issues/42","via":"direct"}"#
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

/// The host must not follow a redirect (spec/render.md#http). A redirect it hands over is refused,
/// whatever its body says, and so is the 0 a browser gives for one it was told not to follow.
#[test]
fn a_redirect_is_not_a_receipt() {
    let id = "0000000000000000000000000a";
    let relayed = r#"{"schema":"icereport.relay-response/1","route":"issue","number":42}"#;
    let created = r#"{"number":42}"#;
    let (relay, direct) = (
        relay_at("https://relay.example.com/v1/report"),
        gh(r#","mode":"token""#),
    );
    for (connector, body) in [(&relay, relayed), (&direct, created)] {
        assert!(connector.receipt(id, Route::Issue, 201, body).is_ok());
        for status in [0, 301, 302, 303, 307, 308] {
            assert_eq!(
                connector.receipt(id, Route::Issue, status, body),
                Err(ResponseError::Status(status))
            );
        }
    }
}

#[test]
fn withdrawal_where_github_allows_it() {
    let g = gh(r#","mode":"token""#);
    let base = Receipt {
        receipt_id: "0000000000000000000000000a".into(),
        destination: "github:example-org/example-app".into(),
        via: "direct".into(),
        route: Route::Issue,
        number: Some(42),
        ghsa: None,
        url: None,
        withdraw_token: None,
    };
    // An issue is retitled and blanked but never closed: a duplicate report may be commented
    // onto it at any moment, and closing would bury it. The marker goes with the body, so no
    // later report is deduped onto it.
    let w = g.withdraw(&base).unwrap();
    assert_eq!(w.method, Method::Patch);
    assert_eq!(
        w.url,
        "https://api.github.com/repos/example-org/example-app/issues/42"
    );
    assert_eq!(
        w.body.as_deref(),
        Some(
            r#"{"body":"The reporter withdrew this report, and its content was removed.","title":"[withdrawn]"}"#
        )
    );
    assert!(!w.body.as_deref().unwrap().contains("closed"));

    let comment = Receipt {
        route: Route::Comment,
        number: Some(9001),
        ..base.clone()
    };
    assert_eq!(
        g.withdraw(&comment).unwrap().url,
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

    // GitHub ignores case in a repository's name.
    assert!(
        g.withdraw(&Receipt {
            destination: "github:Example-Org/Example-App".into(),
            ..base.clone()
        })
        .is_some()
    );

    let relay = gh(r#","mode":"relay","relay_url":"https://relay.example.com/v1/report""#);
    assert!(
        relay.withdraw(&base).is_none(),
        "relay withdrawal needs the relay's token"
    );
    let w = relay
        .withdraw(&Receipt {
            via: "https://relay.example.com/v1/report".into(),
            withdraw_token: Some("abcdefghijklmnopqrstuvwx".into()),
            ..base
        })
        .unwrap();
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

fn sent_through(relay: &GitHub) -> Receipt {
    relay
        .receipt(
            "0000000000000000000000000a",
            Route::Issue,
            201,
            r#"{"schema":"icereport.relay-response/1","route":"issue","number":42,"withdraw_token":"abcdefghijklmnopqrstuvwx"}"#,
        )
        .unwrap()
}

fn relay_at(url: &str) -> GitHub {
    gh(&format!(r#","mode":"relay","relay_url":"{url}""#))
}

/// The withdraw token belongs to the relay that issued it. After a move to another relay, the new
/// one must not receive it.
#[test]
fn a_withdraw_token_goes_only_to_the_relay_that_issued_it() {
    let receipt = sent_through(&relay_at("https://relay-a.example.com/v1/report"));
    for other in [
        "https://relay-b.example.com/v1/report",
        "https://relay-a.example.com/other/report",
        "https://relay-a.example.com:8443/v1/report",
    ] {
        assert!(relay_at(other).withdraw(&receipt).is_none(), "{other}");
    }
    // Nor does a receipt from a relay turn into a request with the host's own token.
    assert!(gh(r#","mode":"token""#).withdraw(&receipt).is_none());
    // The same relay, written another way.
    let same = relay_at("https://RELAY-A.example.com:443/v1/report");
    assert!(same.withdraw(&receipt).is_some());
    assert_eq!(receipt.via, "https://relay-a.example.com/v1/report");
}

#[test]
fn a_stored_receipt_says_how_it_was_sent() {
    let receipt = sent_through(&relay_at("https://relay-a.example.com/v1/report"));
    let stored = receipt.to_json();
    assert_eq!(Receipt::from_json(&stored), Some(receipt));
    let text = json::to_canonical(&stored).unwrap();
    let without = text.replace(r#","via":"https://relay-a.example.com/v1/report""#, "");
    assert_ne!(without, text);
    assert_eq!(Receipt::from_json(&json::parse(&without).unwrap()), None);
    let url = gh(r#","mode":"url""#)
        .receipt("0000000000000000000000000a", Route::Url, 0, "")
        .unwrap();
    assert_eq!(url.via, "browser");
}
