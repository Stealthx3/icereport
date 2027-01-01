// SPDX-License-Identifier: MIT OR Apache-2.0
//! `submit()` end to end through the public API: a real `prepare()` draft, a minted token, the
//! ledger, and a connector that counts its calls. The Phase 2 gate: `submit()` refuses missing,
//! narrow, expired and replayed tokens, and the connector never sees a refused draft.

use icereport_consent::{
    Claims, Connector, ConnectorCaps, Consented, Context, Destination, Keys, Ledger, PackSet, Scope,
    TokenKey, draft_digest, mint, parse_time, submit,
};
use icereport_core::catalog::Class;
use icereport_core::json::{self, Value};
use icereport_core::{Catalog, Draft, ReportKey, prepare_input};
use std::cell::Cell;
use std::path::Path;

struct Counting {
    calls: Cell<u32>,
}

impl Connector for Counting {
    type Output = Vec<String>;
    fn caps(&self, _category: &str) -> ConnectorCaps {
        ConnectorCaps {
            private: true,
            self_hosted: false,
            country: Some("DE".into()),
        }
    }
    fn destination(&self) -> Destination {
        destination()
    }
    fn render(&self, c: &Consented<'_>) -> Vec<String> {
        self.calls.set(self.calls.get() + 1);
        c.draft().fields.iter().map(|f| f.id.clone()).collect()
    }
}

fn destination() -> Destination {
    Destination {
        id: "github:example-org/example-app".into(),
        via: "direct".into(),
    }
}

fn draft(catalog: &Catalog) -> Draft {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/vectors/prepare/prep-policy-auto-trim.json");
    let v = json::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
    let Value::Object(members) = v else { panic!() };
    let input = members.into_iter().find(|(k, _)| k == "input").unwrap().1;
    prepare_input(input, &ReportKey::new([7; 32]), catalog).expect("draft")
}

fn t(s: &str) -> i64 {
    parse_time(s).unwrap()
}

fn claims(d: &Draft, classes: Vec<Class>, expires: &str) -> Claims {
    Claims {
        kid: "host-1".into(),
        nonce: "0123456789abcdef0123456789abcdef".into(),
        issued_at: t("2026-12-27T10:00:00.000Z"),
        expires_at: t(expires),
        scope: Scope::Report,
        draft: Some(draft_digest(d)),
        category: "crash".into(),
        classes,
        destination: destination(),
        basis: "consent".into(),
        capture_method: "user_action".into(),
        preview: true,
        notice: format!("sha256:{}", "ab".repeat(32)),
        packs: vec!["strategy-a@0.1.0".into()],
        region: "DE".into(),
        separate: vec![],
        child: false,
        parental_consent: false,
    }
}

fn codes(
    r: Result<(Vec<String>, icereport_consent::Decision), Vec<icereport_consent::GateError>>,
) -> Vec<&'static str> {
    r.map(|_| Vec::new())
        .unwrap_or_else(|e| e.iter().map(|x| x.code).collect())
}

#[test]
fn submit_gate() {
    let catalog = Catalog::standard().unwrap();
    let d = draft(&catalog);
    let key_bytes: Vec<u8> = (100u8..132).collect();
    let mut keys = Keys::new();
    keys.insert("host-1", TokenKey::new(key_bytes.clone()).unwrap());
    let signing = TokenKey::new(key_bytes).unwrap();
    let packs = PackSet::select(&["strategy-a@0.1.0"]).unwrap();
    let conn = Counting {
        calls: Cell::new(0),
    };
    let ctx = |now: &str| Context {
        keys: &keys,
        packs: &packs,
        region: "DE",
        signals: &[],
        notice: None,
        now: t(now),
        receipt_id: "0000000000000000000000000r",
        catalog: &catalog,
    };
    let now = "2026-12-27T10:05:00.000Z";

    let good = claims(&d, vec![Class::S1, Class::S2], "2026-12-27T10:10:00.000Z");
    let token = mint(&good, &signing).unwrap();
    let mut ledger = Ledger::new();
    ledger.grant(&good, t("2026-12-27T10:00:00.000Z")).unwrap();

    // Missing.
    assert_eq!(
        codes(submit(&d, None, &mut ledger, &ctx(now), &conn)),
        ["CONSENT_TOKEN_MISSING"]
    );

    // Narrow.
    let narrow = claims(&d, vec![Class::S1], "2026-12-27T10:10:00.000Z");
    let mut nl = Ledger::new();
    nl.grant(&narrow, t("2026-12-27T10:00:00.000Z")).unwrap();
    let nt = mint(&narrow, &signing).unwrap();
    assert_eq!(
        codes(submit(&d, Some(&nt), &mut nl, &ctx(now), &conn)),
        ["CONSENT_CLASS"]
    );

    // Expired.
    assert_eq!(
        codes(submit(
            &d,
            Some(&token),
            &mut ledger,
            &ctx("2026-12-27T10:10:00.000Z"),
            &conn
        )),
        ["CONSENT_EXPIRED"]
    );
    assert_eq!(
        conn.calls.get(),
        0,
        "no refused draft reaches the connector"
    );

    // Accepted once ...
    let before = ledger.entries().len();
    let (out, decision) =
        submit(&d, Some(&token), &mut ledger, &ctx(now), &conn).expect("accepted");
    assert_eq!(conn.calls.get(), 1);
    assert_eq!(out, ["os.version", "log.tail"]);
    // submit() recorded the use itself, before rendering.
    assert_eq!(ledger.entries().len(), before + 1);
    assert_eq!(ledger.entries().last(), Some(&decision.ledger_entry));

    // ... and replayed, with no help from the host.
    assert_eq!(
        codes(submit(&d, Some(&token), &mut ledger, &ctx(now), &conn)),
        ["CONSENT_REPLAYED"]
    );
    assert_eq!(conn.calls.get(), 1);

    // Refused submissions leave the ledger alone.
    assert_eq!(ledger.entries().len(), before + 1);

    // An out-of-range clock is refused before anything is written.
    let far = Context {
        now: icereport_consent::parse_time("9999-12-31T23:59:59.999Z").unwrap() + 1,
        ..ctx(now)
    };
    assert!(codes(submit(&d, Some(&token), &mut ledger, &far, &conn)).contains(&"CONSENT_NOW"));
    assert!(ledger.withdraw("*", far.now).is_err());
    assert_eq!(ledger.entries().len(), before + 1);

    // The ledger round-trips through its JSON form with the chain intact.
    let doc = ledger.to_json();
    let back =
        Ledger::from_json(&json::parse(&json::to_canonical(&doc).unwrap()).unwrap()).unwrap();
    assert_eq!(back, ledger);

    // Withdrawal takes one call.
    ledger.withdraw("*", t("2026-12-27T10:06:00.000Z")).unwrap();
    assert!(
        codes(submit(
            &d,
            Some(&token),
            &mut ledger,
            &ctx("2026-12-27T10:07:00.000Z"),
            &conn
        ))
        .contains(&"CONSENT_WITHDRAWN")
    );
}

#[test]
fn keys_are_long_and_never_printed() {
    assert!(TokenKey::new(vec![1; 31]).is_err());
    let k = TokenKey::new(vec![0x41; 32]).unwrap();
    assert_eq!(format!("{k:?}"), "TokenKey(..)");
}

#[test]
fn mint_refuses_malformed_claims() {
    let catalog = Catalog::standard().unwrap();
    let d = draft(&catalog);
    let mut c = claims(&d, vec![], "2026-12-27T10:10:00.000Z");
    c.nonce = "short".into();
    let key = TokenKey::new(vec![9; 32]).unwrap();
    let errs = mint(&c, &key).unwrap_err();
    let paths: Vec<&str> = errs.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["/token/nonce", "/token/classes"]);
}
