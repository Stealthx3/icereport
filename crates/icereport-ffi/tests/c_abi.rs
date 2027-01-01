// SPDX-License-Identifier: MIT OR Apache-2.0
//! The C ABI, called as a C host calls it: conformance vectors byte for byte, the whole path from
//! `prepare` to a receipt, the gate's refusals, and bad arguments.

#![allow(unsafe_code)]

mod support;

use icereport::*;
use icereport_core::json::{self, Value};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use support::*;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn vectors(kind: &str) -> Vec<Value> {
    let dir = root().join("spec/vectors").join(kind);
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("vectors")
        .map(|e| e.expect("entry").path())
        .collect();
    files.sort();
    assert!(!files.is_empty());
    files
        .iter()
        .map(|p| json::parse(&std::fs::read_to_string(p).expect("read")).expect("vector"))
        .collect()
}

fn canonical(v: &Value) -> String {
    json::to_canonical(v).expect("canonical")
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

fn id(v: &Value) -> &str {
    v.get("id").and_then(Value::as_str).expect("id")
}

/// A vector's input as JSON text. Some hold numbers the canonical form refuses, so serde_json
/// writes them.
fn input_text(id: &str) -> String {
    let path = root().join(format!("spec/vectors/prepare/{id}.json"));
    let text = std::fs::read_to_string(path).expect("read");
    let v: serde_json::Value = serde_json::from_str(&text).expect("vector");
    v["input"].to_string()
}

/// The result a vector expects, as this ABI gives it: the output's only member, or the errors.
fn expected(v: &Value) -> Result<String, String> {
    let e = v.get("expect").expect("expect");
    match e.get("output") {
        Some(o) => Ok(canonical(&o.as_object().expect("output")[0].1)),
        None => Err(format!(
            r#"{{"errors":{}}}"#,
            canonical(e.get("errors").expect("errors"))
        )),
    }
}

#[test]
fn validate_vectors_are_byte_identical() {
    for v in vectors("validate") {
        let input = v.get("input").expect("input");
        let request = match input.get("request_text").and_then(Value::as_str) {
            Some(t) if t.contains('\0') => continue,
            Some(t) => t.to_owned(),
            None => canonical(input.get("request").expect("request")),
        };
        let request = c(&request);
        // SAFETY: a valid string.
        let got = take(unsafe { icereport_validate(request.as_ptr()) });
        assert_eq!(got, expected(&v), "{}", id(&v));
    }
}

#[test]
fn prepare_vectors_are_byte_identical() {
    for v in vectors("prepare") {
        let input = c(&input_text(id(&v)));
        let key = v.get("fixed").and_then(|f| f.get("report_key"));
        let key = hex(key.and_then(Value::as_str).expect("report_key"));
        // SAFETY: a valid string, a buffer of its length, and a handle freed once.
        let got = unsafe {
            made(icereport_prepare(input.as_ptr(), key.as_ptr(), key.len())).map(|d| {
                let json = take(icereport_draft_json(d)).expect("draft");
                icereport_draft_free(d);
                json
            })
        };
        assert_eq!(got, expected(&v), "{}", id(&v));
    }
}

#[test]
fn a_consented_report_reaches_its_receipt_and_is_withdrawn() {
    let host = Host::new();
    let token = host.grant(r#""S2""#).expect("token");
    let plan = host.submit(Some(&token)).expect("plan");
    // SAFETY: live handles, valid strings, and the plan freed once.
    unsafe {
        let decision = take(icereport_plan_decision(plan)).expect("decision");
        assert!(decision.contains(r#""fields":["user.description"]"#));
        let step = take(icereport_plan_step(plan)).expect("step");
        // The text for a saved file is the body that is sent, here JSON in JSON.
        let text = take(icereport_draft_text(host.draft)).expect("text");
        assert!(text.contains("<EMAIL#1>"));
        let escaped = |s: &str| json::to_canonical(&Value::string(s)).expect("string");
        let inner = escaped(&text);
        let twice = escaped(&inner[1..inner.len() - 1]);
        assert!(step.contains(&twice[1..twice.len() - 1]), "{text}");
        assert!(step.starts_with(r#"{"request":{"#) && step.contains(r#""method":"POST""#));
        assert!(step.contains("<EMAIL#1>") && !step.contains("dana.lee"));

        // A failed response keeps the step, so the host can try again.
        for status in [502, 307, 0] {
            let failed = take(icereport_plan_respond(plan, status, null()));
            let want = r#"{"errors":[{"code":"RESPONSE_STATUS","path":""}]}"#;
            assert_eq!(failed, Err(want.to_owned()), "{status}");
        }
        assert_eq!(take(icereport_plan_step(plan)), Ok(step));

        let created =
            c(r#"{"number":42,"html_url":"https://github.com/example-org/example-app/issues/42"}"#);
        let sent = take(icereport_plan_respond(plan, 201, created.as_ptr())).expect("receipt");
        assert!(sent.starts_with(r#"{"receipt":{"#) && sent.contains(r#""number":42"#));
        assert!(take(icereport_plan_respond(plan, 201, created.as_ptr())).is_err());
        icereport_plan_free(plan);

        let receipt = c(&sent[r#"{"receipt":"#.len()..sent.len() - 1]);
        let w = take(icereport_withdraw(host.connector, receipt.as_ptr())).expect("withdraw");
        assert!(w.contains(r#""method":"PATCH""#) && w.contains("/issues/42"));
    }
    assert!(host.ledger_json().contains(r#""event":"use""#));
}

/// A draft with a fingerprint is searched for first; the plan then ends in one request.
#[test]
fn a_fingerprint_adds_a_search_step() {
    let mut host = Host::new();
    let request = r#"{"schema":"icereport.request/1","category":"crash","fields":[{"id":"error.stacktrace","purpose":"locate the fault"}]}"#;
    let input = c(&format!(
        r#"{{"request":{request},"values":{{"error.stacktrace":"at load (src/app.rs:42)"}}}}"#
    ));
    // SAFETY: valid arguments; the replaced draft is freed once, the new one by `Host`.
    unsafe {
        let draft = made(icereport_prepare(input.as_ptr(), KEY.as_ptr(), KEY.len()));
        icereport_draft_free(host.draft);
        host.draft = draft.expect("draft");
        let token = host.grant(r#""S0","S1","S2""#).expect("token");
        let plan = host.submit(Some(&token)).expect("plan");
        let search = take(icereport_plan_step(plan)).expect("search");
        assert!(search.contains(r#""method":"GET""#), "{search}");
        let none = c(r#"{"total_count":0,"items":[]}"#);
        let send = take(icereport_plan_respond(plan, 200, none.as_ptr())).expect("send");
        assert!(send.contains(r#""method":"POST""#), "{send}");
        icereport_plan_free(plan);
    }
}

#[test]
fn submit_refuses_without_a_covering_unused_token() {
    let host = Host::new();
    let code = |r: Result<*mut IcereportPlan, String>| r.expect_err("refused");
    assert!(code(host.submit(None)).contains("CONSENT_TOKEN_MISSING"));
    let empty = host.ledger_json();

    let narrow = host.grant(r#""S0""#).expect("token");
    assert!(code(host.submit(Some(&narrow))).contains("CONSENT_CLASS"));
    assert_ne!(host.ledger_json(), empty);

    let host = Host::new();
    let token = host.grant(r#""S2""#).expect("token");
    let edited = token.replace("10:10:00", "10:11:00");
    assert!(code(host.submit(Some(&edited))).contains("CONSENT_SIGNATURE"));
    let plan = host.submit(Some(&token)).expect("plan");
    // SAFETY: a live plan, freed once.
    unsafe { icereport_plan_free(plan) };
    assert!(code(host.submit(Some(&token))).contains("CONSENT_REPLAYED"));

    let host = Host::new();
    let token = host.grant(r#""S2""#).expect("token");
    // SAFETY: a live ledger and valid strings.
    let ok = unsafe {
        icereport_ledger_withdraw(
            host.ledger,
            c"*".as_ptr(),
            c"2026-12-27T10:00:30.000Z".as_ptr(),
        )
    };
    assert!(ok);
    assert!(code(host.submit(Some(&token))).contains("CONSENT_WITHDRAWN"));
}

/// Consent is for one destination: where the report goes, and through whom.
#[test]
fn a_token_is_refused_by_another_destination() {
    let submit_to = |config: &str| {
        let mut host = Host::new();
        let token = host.grant(r#""S2""#).expect("token");
        let config = c(config);
        // SAFETY: valid strings; the replaced connector is freed once, the new one by `Host`.
        unsafe {
            let other = made(icereport_connector_new(c"github".as_ptr(), config.as_ptr()));
            icereport_connector_free(host.connector);
            host.connector = other.expect("connector");
        }
        host.submit(Some(&token)).map(|plan| {
            // SAFETY: a live plan, freed once.
            unsafe { icereport_plan_free(plan) }
        })
    };
    let refused = r#"{"errors":[{"code":"CONSENT_DESTINATION","path":"/token/destination"}]}"#;
    let relay = r#","mode":"relay","relay_url":"https://relay.example.com/v1/report""#;
    for (repo, mode) in [
        ("another-app", r#","mode":"token""#),
        ("example-app", r#","mode":"url""#),
        ("example-app", relay),
    ] {
        let config = format!(r#"{{"owner":"example-org","repo":"{repo}","app":"Example"{mode}}}"#);
        assert_eq!(submit_to(&config), Err(refused.to_owned()), "{config}");
    }
    // GitHub ignores case in a repository's name.
    assert_eq!(
        submit_to(&GITHUB.replace("example-app", "Example-App")),
        Ok(())
    );
}

#[test]
fn the_context_must_say_which_notice_was_shown() {
    let host = Host::new();
    let token = host.grant(r#""S2""#).expect("token");
    let submit = |context: &str| host.submit_with(Some(&token), context).map(|_| ());
    let missing = CONTEXT.replace(r#","notice":null"#, "");
    assert_eq!(
        submit(&missing),
        Err(r#"{"errors":[{"code":"API_INPUT","path":"/notice"}]}"#.to_owned())
    );
    let another = CONTEXT.replace("null", &format!(r#""sha256:{}""#, "0".repeat(64)));
    assert!(
        submit(&another)
            .expect_err("another")
            .contains("CONSENT_NOTICE")
    );
    // An explicit `null` goes without the check.
    let plan = host.submit_with(Some(&token), CONTEXT).expect("plan");
    // SAFETY: a live plan, freed once.
    unsafe { icereport_plan_free(plan) };
}

#[test]
fn a_document_that_is_not_json_is_named() {
    let host = Host::new();
    let token = host.grant(r#""S2""#).expect("token");
    let error = |name: &str, offset: usize| {
        format!(r#"{{"errors":[{{"code":"API_JSON","offset":{offset},"path":"/{name}"}}]}}"#)
    };
    let submit = |t: &str, x: &str| host.submit_with(Some(t), x).map(|_| ());
    assert_eq!(submit("{\"a\":x", CONTEXT), Err(error("token", 5)));
    assert_eq!(submit(&token, "{]"), Err(error("context", 1)));
    let bad = c"[1,]".as_ptr();
    // SAFETY: live handles and valid strings.
    unsafe {
        let prepared = made(icereport_prepare(bad, KEY.as_ptr(), KEY.len()));
        assert_eq!(prepared.map(|_| ()), Err(error("input", 3)));
        let connector = made(icereport_connector_new(c"github".as_ptr(), bad));
        assert_eq!(connector.map(|_| ()), Err(error("config", 3)));
        let ledger = made(icereport_ledger_new(bad));
        assert_eq!(ledger.map(|_| ()), Err(error("ledger", 3)));
        assert_eq!(take(icereport_signals(bad)), Err(error("switches", 3)));
        let notice = take(icereport_notice(host.connector, bad));
        assert_eq!(notice, Err(error("input", 3)));
        let withdraw = take(icereport_withdraw(host.connector, bad));
        assert_eq!(withdraw, Err(error("receipt", 3)));
        let granted = take(icereport_grant(host.ledger, host.keys, bad));
        assert_eq!(granted, Err(error("claims", 3)));
    }
}

/// Two calls at once with one report token: the ledger handle is locked, so one of them wins.
#[test]
fn one_token_is_used_once_across_threads() {
    struct Shared(Host);
    // SAFETY: the library asserts at compile time that what its handles point to is `Sync`; only
    // the raw pointers aren't.
    unsafe impl Sync for Shared {}
    let host = Shared(Host::new());
    let token = host.0.grant(r#""S2""#).expect("token");
    let sent = std::thread::scope(|s| {
        let runs: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    let shared = &host;
                    shared.0.submit(Some(&token)).map(|plan| {
                        // SAFETY: this thread's own plan, freed once.
                        unsafe { icereport_plan_free(plan) }
                    })
                })
            })
            .collect();
        runs.into_iter()
            .map(|r| r.join().expect("no panic"))
            .filter(Result::is_ok)
            .count()
    });
    assert_eq!(sent, 1);
}

#[test]
fn bad_arguments_are_errors_not_crashes() {
    let key = KEY.as_ptr();
    let bad = [0xFFu8, 0];
    // SAFETY: NULL is allowed everywhere; the other arguments are valid.
    unsafe {
        let null_error = |name: &str| {
            Err(format!(
                r#"{{"errors":[{{"code":"API_NULL","path":"/{name}"}}]}}"#
            ))
        };
        assert_eq!(take(icereport_validate(null())), null_error("request"));
        assert_eq!(take(icereport_draft_json(null())), null_error("draft"));
        assert_eq!(take(icereport_draft_text(null())), null_error("draft"));
        assert_eq!(take(icereport_ledger_json(null())), null_error("ledger"));
        assert_eq!(take(icereport_plan_step(null())), null_error("plan"));
        assert!(made(icereport_prepare(null(), key, 32)).is_err());
        assert!(made(icereport_prepare(c"{}".as_ptr(), null(), 32)).is_err());
        let short = made(icereport_prepare(c"{}".as_ptr(), key, 31)).map(|_| ());
        assert!(short.expect_err("short key").contains("/report_key_len"));
        // A buffer nobody filled with random bytes.
        let zero = [0u8; 32];
        let unfilled = made(icereport_prepare(c"{}".as_ptr(), zero.as_ptr(), 32)).map(|_| ());
        let error = r#"{"errors":[{"code":"API_INPUT","path":"/report_key"}]}"#;
        assert_eq!(unfilled, Err(error.to_owned()));
        assert!(!icereport_keys_add(null_mut(), KID.as_ptr(), key, 32));
        let utf8 = take(icereport_validate(bad.as_ptr().cast()));
        assert!(utf8.expect_err("not UTF-8").contains("API_UTF8"));

        let host = Host::new();
        assert!(!icereport_keys_add(host.keys, KID.as_ptr(), key, 31));
        assert!(last_error().contains("API_INPUT"));
        assert!(!icereport_keys_add(
            host.keys,
            KID.as_ptr(),
            zero.as_ptr(),
            32
        ));
        assert!(last_error().contains(r#""path":"/key""#));
        // Another thread's error is its own.
        std::thread::spawn(|| assert_eq!(last_error(), ""))
            .join()
            .expect("thread");

        icereport_string_free(null_mut());
        icereport_draft_free(null_mut());
        icereport_connector_free(null_mut());
        icereport_keys_free(null_mut());
        icereport_ledger_free(null_mut());
        icereport_plan_free(null_mut());
    }
}

/// The fuzz target's oracle on the spec's own documents, and on a few that aren't JSON.
#[test]
fn every_call_takes_any_document() {
    for doc in [
        "", "{}", "[]", "null", "*", "{\"a\":", "\u{fffd}", NONCE, CONTEXT, GITHUB, REQUEST,
    ] {
        every_call(doc.as_bytes());
    }
    every_call(&[0xFF, 0xFE]);
    for v in vectors("consent").iter().take(12) {
        let input = v.get("input").expect("input");
        for m in ["token", "draft", "ledger"] {
            if let Some(d) = input.get(m) {
                every_call(canonical(d).as_bytes());
            }
        }
    }
}

#[test]
fn the_abi_number_is_the_same_everywhere() {
    let build =
        std::fs::read_to_string(root().join("crates/icereport-ffi/build.rs")).expect("read");
    assert!(build.contains(&format!("libicereport.so.{ICEREPORT_ABI_VERSION}\"")));
    assert_eq!(icereport_abi_version(), ICEREPORT_ABI_VERSION);
    // SAFETY: a valid static string.
    let version = unsafe { std::ffi::CStr::from_ptr(icereport_version()) };
    assert_eq!(version.to_str(), Ok(env!("CARGO_PKG_VERSION")));
}

/// Also in a release build (`cargo test --release`), where Rust leaves the check out by default.
#[test]
fn a_number_that_overflows_is_an_error() {
    let max = std::hint::black_box(u32::MAX);
    assert!(std::panic::catch_unwind(|| max + 1).is_err());
}
