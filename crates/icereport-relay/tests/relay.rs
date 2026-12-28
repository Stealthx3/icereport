// SPDX-License-Identifier: MIT OR Apache-2.0
//! The relay's logic with simulated GitHub responses (spec/relay.md).

use icereport_connectors::Method;
use icereport_core::json::{self, Value};
use icereport_relay::{Limits, Relay, RepoConfig, Step, WithdrawKey};
use std::path::Path;

const NOW: i64 = 1_798_365_600_000;

fn relay_with(pvr: bool, private: bool, per_client: u32) -> Relay {
    Relay::new(
        vec![RepoConfig {
            full_name: "example-org/example-app".into(),
            installation_id: 7,
            private,
            private_vulnerability_reporting: pvr,
            app: "Example App".into(),
            labels: vec!["from-relay".into()],
        }],
        WithdrawKey::new([9; 32]),
        Limits {
            per_client,
            global: 100,
        },
        "example-relay",
    )
}

fn relay(pvr: bool, private: bool) -> Relay {
    relay_with(pvr, private, 50)
}

/// A relay request carrying `draft` (JSON text).
fn report_body(draft: &str) -> String {
    format!(r#"{{"draft":{draft},"repo":"example-org/example-app","schema":"icereport.relay/1"}}"#)
}

/// A crash draft whose stack trace (and so whose fingerprint) is `stack`.
fn crash_draft(stack: &str) -> String {
    format!(
        r#"{{"category":"crash","fields":[{{"id":"error.stacktrace","status":"kept","value":{}}}],"schema":"icereport.draft/1","summary":[]}}"#,
        json::to_canonical(&Value::string(stack)).unwrap()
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
            repo,
            request,
            ..
        } => {
            assert_eq!(repo, "example-org/example-app");
            (installation_id, request)
        }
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
    let r = relay(false, false);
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
    // The relay rendered the issue with its own title and labels.
    let posted = json::parse(create.body.as_deref().unwrap()).unwrap();
    assert_eq!(
        posted.get("title").and_then(Value::as_str),
        Some("Example App: crash report (2.0.1)")
    );
    assert_eq!(
        json::to_canonical(posted.get("labels").unwrap()).unwrap(),
        r#"["icereport","category:crash","from-relay"]"#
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
    // The issue is read first: it has duplicate comments, so only its body is replaced.
    let (_, get) = call(w.start());
    assert_eq!(get.method, Method::Get);
    assert!(get.url.ends_with("/issues/5"));
    let (_, patch) = call(w.next(&r, 200, r#"{"number":5,"comments":2}"#));
    assert_eq!(patch.method, Method::Patch);
    assert!(patch.url.ends_with("/issues/5"));
    assert_eq!(
        patch.body.as_deref(),
        Some(r#"{"body":"The reporter withdrew this report, and its content was removed."}"#)
    );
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
    let r = relay(false, false);
    let mut job = r
        .accept(relay_body("render-relay-issue").as_bytes(), "c1", NOW)
        .unwrap();
    let _ = job.start();
    let (_, comment) = call(job.next(
        &r,
        200,
        r#"{"total_count":1,"items":[{"number":5,"user":{"login":"example-relay[bot]"}}]}"#,
    ));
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
    let with_pvr = relay(true, false);
    let job = with_pvr.accept(body.as_bytes(), "c1", NOW).unwrap();
    assert!(
        call(job.start())
            .1
            .url
            .ends_with("/security-advisories/reports")
    );
    // The relay decides the route from its own config: without private vulnerability reporting
    // a security report to a public repository is refused, and a private one takes an issue.
    assert_eq!(
        relay(false, false)
            .accept(body.as_bytes(), "c1", NOW)
            .unwrap_err()
            .status,
        403
    );
    let job = relay(false, true)
        .accept(body.as_bytes(), "c1", NOW)
        .unwrap();
    assert!(call(job.start()).1.url.ends_with("/issues"));
}

#[test]
fn a_planted_issue_never_collects_relay_reports() {
    // An attacker opens an issue with `icereport:fingerprint=<F>` for a predicted fingerprint.
    // The relay's search asks only for issues its own App opened...
    let r = relay(false, false);
    let mut job = r
        .accept(relay_body("render-relay-issue").as_bytes(), "c1", NOW)
        .unwrap();
    let (_, search) = call(job.start());
    assert!(
        search.url.contains("author%3Aapp%2Fexample-relay"),
        "{}",
        search.url
    );
    // ...and even if a search answered with someone else's issue, the relay checks the author
    // and files a new issue instead of commenting there.
    let (_, create) = call(job.next(
        &r,
        200,
        r#"{"total_count":1,"items":[{"number":66,"user":{"login":"attacker"}}]}"#,
    ));
    assert!(
        create
            .url
            .ends_with("/repos/example-org/example-app/issues")
    );
}

#[test]
fn client_markdown_is_refused() {
    let r = relay(false, false);
    // The old shape, with a client-rendered title, body and labels: refused before anything.
    let rendered = r#"{"body":"@team ![x](https://evil.example/b.png)","category":"crash","labels":["icereport"],"repo":"example-org/example-app","route":"issue","schema":"icereport.relay/1","title":"x"}"#;
    assert_eq!(
        r.accept(rendered.as_bytes(), "c1", NOW).unwrap_err().status,
        400
    );
    // Extra members on the draft or its fields, or a field that isn't kept: refused.
    for draft in [
        r#"{"body":"x","category":"crash","fields":[],"schema":"icereport.draft/1","summary":[]}"#,
        r#"{"category":"crash","fields":[{"id":"log.tail","markdown":"x","status":"kept","value":"x"}],"schema":"icereport.draft/1","summary":[]}"#,
        r#"{"category":"crash","fields":[{"id":"log.tail","status":"dropped","value":"x"}],"schema":"icereport.draft/1","summary":[]}"#,
    ] {
        assert_eq!(
            r.accept(report_body(draft).as_bytes(), "c1", NOW)
                .unwrap_err()
                .status,
            400,
            "{draft}"
        );
    }
    // Mentions, images and HTML in a value are posted inside a fence, where none renders.
    let hostile = report_body(&crash_draft(
        "@team <img src=x onerror=alert(1)> [x](https://evil.example)\n```",
    ));
    let mut job = r.accept(hostile.as_bytes(), "c1", NOW).unwrap();
    let _ = job.start();
    let (_, create) = call(job.next(&r, 200, r#"{"total_count":0,"items":[]}"#));
    let posted = json::parse(create.body.as_deref().unwrap()).unwrap();
    let body = posted.get("body").and_then(Value::as_str).unwrap();
    assert!(
        body.contains("\n````text\n@team <img"),
        "the value sits inside a fence longer than its backtick run"
    );
    assert_eq!(body.matches("@team").count(), 1);
}

#[test]
fn marker_prefixes_do_not_skip_the_rescrub() {
    let r = relay(false, false);
    // A value line that starts like the fingerprint marker but carries an address.
    for value in [
        "<!-- icereport:fingerprint=0 --> someone@example.com",
        "<!-- icereport:fingerprint=0123456789abcdef -->",
        "<!-- icereport:duplicate -->",
    ] {
        let body = report_body(&crash_draft(&format!("at load (src/app.rs:1)\n{value}")));
        assert_eq!(
            r.accept(body.as_bytes(), "c1", NOW).unwrap_err().status,
            422,
            "{value}"
        );
    }
}

#[test]
fn refusals() {
    let body = relay_body("render-relay-issue");
    let r = relay_with(false, false, 3);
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
    assert_eq!(r.accept(b"not json", "c4", NOW).unwrap_err().status, 400);
    // Refused requests count too: c1 spent its three on the refusals above.
    assert_eq!(
        r.accept(body.as_bytes(), "c1", NOW).unwrap_err().status,
        429
    );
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
        if !name.contains("relay") {
            continue;
        }
        let r = relay(true, false);
        assert!(
            r.accept(relay_body(&name).as_bytes(), "c", NOW).is_ok(),
            "{name}"
        );
        seen += 1;
    }
    assert!(seen >= 2);
}
