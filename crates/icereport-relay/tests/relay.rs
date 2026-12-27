// SPDX-License-Identifier: MIT OR Apache-2.0
//! The relay's logic with simulated GitHub responses (spec/relay.md).

use icereport_connectors::Method;
use icereport_core::json::{self, Value};
use icereport_relay::{Limits, Relay, RepoConfig, Step, WithdrawKey};
use std::path::Path;

const NOW: i64 = 1_798_365_600_000;

fn relay(pvr: bool, private: bool) -> Relay {
    Relay::new(
        vec![RepoConfig {
            full_name: "example-org/example-app".into(),
            installation_id: 7,
            private,
            private_vulnerability_reporting: pvr,
        }],
        WithdrawKey::new([9; 32]),
        Limits {
            per_client: 3,
            global: 100,
        },
    )
}

/// The relay request body an app sends, taken from a `render` vector's expected output.
fn relay_body(vector: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../spec/vectors/render/{vector}.json"));
    let v = json::parse(&std::fs::read_to_string(p).unwrap()).unwrap();
    v.get("expect")
        .and_then(|e| e.get("output"))
        .and_then(|o| o.get("http"))
        .and_then(|h| h.get("body"))
        .and_then(Value::as_str)
        .unwrap()
        .to_owned()
}

fn call(step: Step) -> (u64, icereport_connectors::HttpRequest) {
    match step {
        Step::Call {
            installation_id,
            request,
        } => (installation_id, request),
        Step::Done(a) => panic!("expected a call, got {a:?}"),
    }
}

fn done(step: Step) -> (u16, Value) {
    match step {
        Step::Done(a) => (a.status, json::parse(&a.body).unwrap()),
        Step::Call { .. } => panic!("expected an answer"),
    }
}

#[test]
fn new_issue_then_withdraw() {
    let mut r = relay(false, false);
    let mut job = r
        .accept(relay_body("render-relay-issue").as_bytes(), "c1", NOW)
        .unwrap();
    let (inst, search) = call(job.start());
    assert_eq!(inst, 7);
    assert_eq!(search.method, Method::Get);
    assert!(search.url.contains("icereport%3Afingerprint%3D"));
    let (_, create) = call(job.next(&r, 200, r#"{"total_count":0,"items":[]}"#));
    assert!(
        create
            .url
            .ends_with("/repos/example-org/example-app/issues")
    );
    let (status, answer) = done(job.next(
        &r,
        201,
        r#"{"number":5,"html_url":"https://github.com/example-org/example-app/issues/5"}"#,
    ));
    assert_eq!(status, 201);
    assert_eq!(answer.get("route").and_then(Value::as_str), Some("issue"));
    let token = answer
        .get("withdraw_token")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();

    let withdraw = format!(
        r#"{{"schema":"icereport.relay/1","action":"withdraw","repo":"example-org/example-app","route":"issue","number":5,"withdraw_token":"{token}"}}"#
    );
    let mut w = r.accept(withdraw.as_bytes(), "c1", NOW).unwrap();
    let (_, patch) = call(w.start());
    assert_eq!(patch.method, Method::Patch);
    assert!(patch.url.ends_with("/issues/5"));
    let (status, answer) = done(w.next(&r, 200, "{}"));
    assert_eq!(
        (status, answer.get("withdrawn")),
        (200, Some(&Value::Bool(true)))
    );

    // Another issue's number with this token: refused.
    let forged = withdraw.replace("\"number\":5", "\"number\":6");
    assert_eq!(
        r.accept(forged.as_bytes(), "c1", NOW).unwrap_err().status,
        401
    );
}

#[test]
fn duplicate_becomes_a_comment() {
    let mut r = relay(false, false);
    let mut job = r
        .accept(
            relay_body("render-fingerprint-stable").as_bytes(),
            "c1",
            NOW,
        )
        .unwrap();
    let _ = job.start();
    let (_, comment) = call(job.next(&r, 200, r#"{"total_count":1,"items":[{"number":5}]}"#));
    assert!(comment.url.ends_with("/issues/5/comments"));
    let (status, answer) = done(job.next(&r, 201, r#"{"id":444}"#));
    assert_eq!(status, 201);
    assert_eq!(answer.get("route").and_then(Value::as_str), Some("comment"));
    assert_eq!(
        answer.get("number").and_then(Value::as_safe_integer),
        Some(444)
    );
}

#[test]
fn security_routes() {
    let body = relay_body("render-security-advisory-relay");
    let mut with_pvr = relay(true, false);
    let job = with_pvr.accept(body.as_bytes(), "c1", NOW).unwrap();
    assert!(
        call(job.start())
            .1
            .url
            .ends_with("/security-advisories/reports")
    );
    // A relay whose repository has no private vulnerability reporting refuses that route, and a
    // security issue to a public repository.
    assert_eq!(
        relay(false, false)
            .accept(body.as_bytes(), "c1", NOW)
            .unwrap_err()
            .status,
        403
    );
    let as_issue = body.replace("\"private_vulnerability_report\"", "\"issue\"");
    assert_eq!(
        relay(false, false)
            .accept(as_issue.as_bytes(), "c1", NOW)
            .unwrap_err()
            .status,
        403
    );
    assert!(
        relay(false, true)
            .accept(as_issue.as_bytes(), "c1", NOW)
            .is_ok()
    );
}

#[test]
fn refusals() {
    let body = relay_body("render-relay-issue");
    let mut r = relay(false, false);
    // Only configured repositories.
    let other = body.replace("example-org/example-app", "example-org/other");
    assert_eq!(
        r.accept(other.as_bytes(), "c1", NOW).unwrap_err().status,
        403
    );
    // The scrubber runs again: an address the app failed to scrub is refused.
    let leak = body.replace(
        "Saving to",
        "Mail canary.relay.7f3a@example.com about saving to",
    );
    assert_eq!(
        r.accept(leak.as_bytes(), "c1", NOW).unwrap_err().status,
        422
    );
    // Unknown members and malformed JSON.
    let extra = body.replacen('{', r#"{"x":1,"#, 1);
    assert_eq!(
        r.accept(extra.as_bytes(), "c1", NOW).unwrap_err().status,
        400
    );
    assert_eq!(r.accept(b"not json", "c1", NOW).unwrap_err().status, 400);
    // Rate limit: three per client per hour, then 429; another client still gets through.
    for _ in 0..3 {
        assert!(r.accept(body.as_bytes(), "c2", NOW).is_ok());
    }
    let limited = r.accept(body.as_bytes(), "c2", NOW).unwrap_err();
    assert_eq!(limited.status, 429);
    assert!(!limited.body.contains("example"));
    assert!(r.accept(body.as_bytes(), "c3", NOW).is_ok());
    assert!(
        r.accept(body.as_bytes(), "c2", NOW + 3_600_000).is_ok(),
        "a new hour"
    );
}

#[test]
fn rendered_reports_pass_the_rescrub() {
    // Every relay body the renderer produces must get through the relay's own scan.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/render");
    let mut seen = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let name = e
            .unwrap()
            .path()
            .file_stem()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        if !name.contains("relay")
            && name != "render-fingerprint-stable"
            && name != "render-fingerprint-error-fields"
        {
            continue;
        }
        let mut r = relay(true, false);
        assert!(
            r.accept(relay_body(&name).as_bytes(), "c", NOW).is_ok(),
            "{name}"
        );
        seen += 1;
    }
    assert!(seen >= 4);
}
