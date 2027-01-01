// SPDX-License-Identifier: MIT OR Apache-2.0
//! The C ABI as a C caller sees it, shared by tests/c_abi.rs and the fuzz target `c_abi`.

#![allow(dead_code, unsafe_code)]

use icereport::*;
use std::ffi::{CStr, CString, c_char};
use std::ptr::null;

pub const KEY: [u8; 32] = [7; 32];
pub const KID: &CStr = c"host-1";
pub const NONCE: &str = "00112233445566778899aabbccddeeff";
pub const REQUEST: &str = r#"{"schema":"icereport.request/1","category":"crash","fields":[{"id":"user.description","purpose":"what the user saw"}]}"#;
pub const GITHUB: &str =
    r#"{"owner":"example-org","repo":"example-app","mode":"token","app":"Example"}"#;
/// Goes without the notice check; [`Host::context`] has it.
pub const CONTEXT: &str = r#"{"rule_packs":["strategy-a@0.1.0"],"region":"DE","signals":[],"now":"2026-12-27T10:01:00.000Z","receipt_id":"01j9zq4v7e3k8m2n5p6r7s8t9v","notice":null}"#;

pub fn c(s: &str) -> CString {
    CString::new(s).expect("no NUL")
}

/// The last error's text; empty after a success. A panic the library caught is a bug, so it fails
/// the test, and under fuzzing the target, which would otherwise never see it.
pub fn last_error() -> String {
    // SAFETY: the library returns a valid string, copied before the next call.
    let error = unsafe { CStr::from_ptr(icereport_last_error()) }
        .to_str()
        .expect("UTF-8")
        .to_owned();
    assert!(!error.contains(r#""code":"API_INTERNAL""#), "{error}");
    error
}

/// Takes a returned string: its text, or the error when it is NULL.
pub fn take(p: *mut c_char) -> Result<String, String> {
    let error = last_error();
    if p.is_null() {
        assert!(error.starts_with(r#"{"errors":[{"code":""#), "{error:?}");
        return Err(error);
    }
    assert!(error.is_empty(), "{error}");
    // SAFETY: a string from this library, copied and then freed once.
    let s = unsafe { CStr::from_ptr(p) }
        .to_str()
        .expect("UTF-8")
        .to_owned();
    // SAFETY: as above.
    unsafe { icereport_string_free(p) };
    Ok(s)
}

/// A returned handle, or the error when it is NULL.
pub fn made<T>(p: *mut T) -> Result<*mut T, String> {
    let error = last_error();
    assert_eq!(p.is_null(), !error.is_empty(), "{error}");
    if p.is_null() { Err(error) } else { Ok(p) }
}

/// The value of a string member, found by text: enough for digests.
pub fn member(json: &str, name: &str) -> String {
    let at = json.rfind(&format!(r#""{name}":""#)).expect(name) + name.len() + 4;
    json[at..].split('"').next().expect("closed").to_owned()
}

/// `notice` is the output of `icereport_notice`: its digest and where it says the report goes.
pub fn claims(draft: &str, notice: &str, classes: &str) -> String {
    let at = notice.find(r#""destination_id":{"#).expect("destination") + 17;
    let destination = &notice[at..=at + notice[at..].find('}').expect("closed")];
    let notice = member(notice, "digest");
    format!(
        r#"{{"schema":"icereport.token/1","kid":"host-1","nonce":"{NONCE}","issued_at":"2026-12-27T10:00:00.000Z","expires_at":"2026-12-27T10:10:00.000Z","scope":"report","draft":"{draft}","category":"crash","classes":[{classes}],"destination":{destination},"basis":"consent","capture":{{"method":"user_action","preview":true}},"notice":"{notice}","profile":{{"packs":["strategy-a@0.1.0"],"region":"DE"}},"separate":["cross_border","public_destination"],"subject":{{"child":false,"parental_consent":false}}}}"#
    )
}

/// Everything up to `submit`, freed on drop.
pub struct Host {
    pub draft: *mut IcereportDraft,
    pub connector: *mut IcereportConnector,
    pub keys: *mut IcereportKeys,
    pub ledger: *mut IcereportLedger,
    pub notice: String,
}

impl Host {
    pub fn new() -> Self {
        let input = c(&format!(
            r#"{{"request":{REQUEST},"values":{{"user.description":"Mail to dana.lee@example.com failed"}}}}"#
        ));
        let notice_input = c(&format!(
            r#"{{"request":{REQUEST},"rule_packs":["strategy-a@0.1.0"],"region":"DE","app":"Example","destination":"GitHub","controller":"Example Org","contact":"privacy@example.com","basis":"consent"}}"#
        ));
        let github = c(GITHUB);
        // SAFETY: every argument is a live handle, a valid string or a valid buffer.
        unsafe {
            let draft = made(icereport_prepare(input.as_ptr(), KEY.as_ptr(), KEY.len()));
            let connector = made(icereport_connector_new(c"github".as_ptr(), github.as_ptr()));
            let connector = connector.expect("connector");
            let keys = made(icereport_keys_new()).expect("keys");
            assert!(icereport_keys_add(
                keys,
                KID.as_ptr(),
                KEY.as_ptr(),
                KEY.len()
            ));
            let notice = take(icereport_notice(connector, notice_input.as_ptr())).expect("notice");
            Self {
                draft: draft.expect("draft"),
                connector,
                keys,
                ledger: made(icereport_ledger_new(null())).expect("ledger"),
                notice,
            }
        }
    }

    pub fn grant(&self, classes: &str) -> Result<String, String> {
        // SAFETY: live handles and valid strings.
        unsafe {
            let digest = take(icereport_draft_digest(self.draft))?;
            let claims = c(&claims(&digest, &self.notice, classes));
            take(icereport_grant(self.ledger, self.keys, claims.as_ptr()))
        }
    }

    /// The context with the digest of the notice shown.
    pub fn context(&self) -> String {
        let digest = member(&self.notice, "digest");
        CONTEXT.replace("null", &format!(r#""{digest}""#))
    }

    pub fn submit(&self, token: Option<&str>) -> Result<*mut IcereportPlan, String> {
        self.submit_with(token, &self.context())
    }

    pub fn submit_with(
        &self,
        token: Option<&str>,
        context: &str,
    ) -> Result<*mut IcereportPlan, String> {
        let token = token.map(c);
        let context = c(context);
        // SAFETY: live handles and valid strings.
        unsafe {
            made(icereport_submit(
                self.draft,
                token.as_ref().map_or(null(), |t| t.as_ptr()),
                self.ledger,
                self.keys,
                context.as_ptr(),
                self.connector,
            ))
        }
    }

    pub fn ledger_json(&self) -> String {
        // SAFETY: a live handle.
        take(unsafe { icereport_ledger_json(self.ledger) }).expect("ledger")
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        // SAFETY: each handle came from the library and is freed once.
        unsafe {
            icereport_draft_free(self.draft);
            icereport_connector_free(self.connector);
            icereport_keys_free(self.keys);
            icereport_ledger_free(self.ledger);
        }
    }
}

/// Every call with `data` as each of its arguments: no crash, and NULL exactly when there is an
/// error. `data` holds no value the library may repeat in an error.
pub fn every_call(data: &[u8]) {
    let Ok(doc) = CString::new(data) else {
        return;
    };
    let host = Host::new();
    let token = host.grant(r#""S2""#).expect("token");
    let token = c(&token);
    let context = c(CONTEXT);
    let d = doc.as_ptr();
    // SAFETY: live handles, NUL-terminated strings, and a buffer of the length given.
    unsafe {
        let _ = take(icereport_validate(d));
        let _ = take(icereport_signals(d));
        if let Ok(p) = made(icereport_prepare(d, KEY.as_ptr(), KEY.len())) {
            take(icereport_draft_json(p)).expect("draft");
            take(icereport_draft_digest(p)).expect("digest");
            take(icereport_draft_notes(p, null())).expect("notes");
            take(icereport_draft_text(p)).expect("text");
            icereport_draft_free(p);
        }
        let _ = made(icereport_prepare(d, data.as_ptr(), data.len())).map(|p| {
            icereport_draft_free(p);
        });
        let _ = take(icereport_draft_notes(host.draft, d));
        let _ = made(icereport_connector_new(c"github".as_ptr(), d)).map(|p| {
            icereport_connector_free(p);
        });
        assert!(made(icereport_connector_new(d, d)).is_err());
        let _ = take(icereport_connector_caps(host.connector, d));
        let _ = take(icereport_notice(host.connector, d));
        let _ = take(icereport_withdraw(host.connector, d));
        let added = icereport_keys_add(host.keys, d, data.as_ptr(), data.len());
        assert_eq!(added, last_error().is_empty());
        let _ = made(icereport_ledger_new(d)).map(|p| icereport_ledger_free(p));
        let _ = take(icereport_grant(host.ledger, host.keys, d));
        for (t, x) in [(d, context.as_ptr()), (token.as_ptr(), d)] {
            let _ = made(icereport_submit(
                host.draft,
                t,
                host.ledger,
                host.keys,
                x,
                host.connector,
            ))
            .map(|p| icereport_plan_free(p));
        }
        let plan = host.submit(token.to_str().ok());
        if let Ok(plan) = plan {
            take(icereport_plan_decision(plan)).expect("decision");
            for status in [200, 201, 500] {
                let _ = take(icereport_plan_respond(plan, status, d));
            }
            take(icereport_plan_step(plan)).expect("step");
            icereport_plan_free(plan);
        }
        let now = c"2026-12-28T10:00:00.000Z".as_ptr();
        for (n, t) in [(d, now), (c"*".as_ptr(), d)] {
            let ok = icereport_ledger_withdraw(host.ledger, n, t);
            assert_eq!(ok, last_error().is_empty());
        }
    }
    // Whatever happened, the ledger the host would store loads again.
    let stored = c(&host.ledger_json());
    // SAFETY: a valid string, and a handle freed once.
    unsafe {
        let p = made(icereport_ledger_new(stored.as_ptr())).expect("a stored ledger loads");
        icereport_ledger_free(p);
    }
}
