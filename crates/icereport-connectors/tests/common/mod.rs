// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared test setup: a prepared draft, a minted token and `submit()` through the consent gate.

#![allow(dead_code)]

use icereport_connectors::GitHub;
use icereport_consent::{
    Claims, Connector, Context, Decision, GateError, Keys, Ledger, PackSet, Scope, TokenKey,
    draft_digest, mint, parse_time, submit,
};
use icereport_core::catalog::Class;
use icereport_core::json::{self, Value};
use icereport_core::{Catalog, Draft, ReportKey, prepare_input};

pub fn t(s: &str) -> i64 {
    parse_time(s).unwrap()
}

pub fn gh(extra: &str) -> GitHub {
    GitHub::from_config(
        &json::parse(&format!(
            r#"{{"owner":"example-org","repo":"example-app"{extra}}}"#
        ))
        .unwrap(),
    )
    .unwrap()
}

/// A prepared `crash` draft from a `prepare` input (`{request, values}`).
pub fn prepare(input: Value) -> Draft {
    prepare_input(
        input,
        &ReportKey::new([3; 32]),
        &Catalog::standard().unwrap(),
    )
    .unwrap()
}

/// A crash draft with a stack trace, so it has a fingerprint.
pub fn crash_with_stack() -> Draft {
    prepare(
        json::parse(
            r#"{"request":{"schema":"icereport.request/1","category":"crash","fields":[{"id":"error.stacktrace","purpose":"locate the fault"}]},"values":{"error.stacktrace":"at load (src/app.rs:42)\nat open (src/main.rs:7)"}}"#,
        )
        .unwrap(),
    )
}

/// Everything `submit()` needs for one report token.
pub struct Setup {
    pub keys: Keys,
    pub ledger: Ledger,
    pub packs: PackSet,
    pub catalog: Catalog,
    pub token: Value,
}

impl Setup {
    /// A granted report token bound to `draft` and to where `connector` sends.
    pub fn new(draft: &Draft, connector: &impl Connector) -> Self {
        let claims = Claims {
            kid: "host-1".into(),
            nonce: "00000000000000000000000000000001".into(),
            issued_at: t("2026-12-27T10:00:00.000Z"),
            expires_at: t("2026-12-27T10:10:00.000Z"),
            scope: Scope::Report,
            draft: Some(draft_digest(draft)),
            category: "crash".into(),
            classes: vec![Class::S1, Class::S2],
            destination: connector.destination(),
            basis: "consent".into(),
            capture_method: "user_action".into(),
            preview: true,
            notice: format!("sha256:{}", "00".repeat(32)),
            packs: vec!["strategy-a@0.1.0".into()],
            region: "DE".into(),
            separate: vec!["cross_border".into(), "public_destination".into()],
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
        Self {
            keys,
            ledger,
            packs: PackSet::select(&["strategy-a@0.1.0"]).unwrap(),
            catalog: Catalog::standard().unwrap(),
            token,
        }
    }

    /// `submit()` with this setup's token.
    pub fn submit<C: Connector>(
        &mut self,
        draft: &Draft,
        connector: &C,
    ) -> Result<(C::Output, Decision), Vec<GateError>> {
        let ctx = Context {
            keys: &self.keys,
            packs: &self.packs,
            region: "DE",
            signals: &[],
            notice: None,
            now: t("2026-12-27T10:01:00.000Z"),
            receipt_id: "0000000000000000000000000g",
            catalog: &self.catalog,
        };
        submit(draft, Some(&self.token), &mut self.ledger, &ctx, connector)
    }
}
