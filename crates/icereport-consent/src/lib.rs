// SPDX-License-Identifier: MIT OR Apache-2.0
//! The consent toolkit: consent tokens, the consent ledger, rule packs, notices and the `submit()`
//! gate (spec/consent.md, spec/rule-packs.md, spec/notice.md). No network, UI, filesystem or async runtime: the host
//! passes the time, the random nonce and receipt id, and stores the ledger.

#![forbid(unsafe_code)]

pub mod gate;
pub mod ledger;
pub mod notice;
pub mod pack;
pub mod signals;
pub mod token;
mod util;

pub use gate::{Connector, ConnectorCaps, Consented, Context, Decision, decide, submit};
pub use ledger::{Ledger, LedgerError};
pub use notice::{Notice, NoticeError, NoticeInfo, Strings};
pub use pack::{PackSet, Resolved, Signal};
pub use token::{Claims, Keys, Scope, TokenKey, mint};
pub use util::{format_time, parse_time};

use icereport_core::Catalog;
use icereport_core::json::Value;

/// The wire schema id this crate implements.
pub const REQUEST_SCHEMA_ID: &str = icereport_spec::REQUEST_SCHEMA_ID;

/// A gate error: a code and a JSON Pointer into the gate's input, never a value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct GateError {
    /// JSON Pointer (sorted first, as conformance errors are).
    pub path: String,
    /// `CONSENT_…` or `LEDGER_…`.
    pub code: &'static str,
}

impl GateError {
    pub(crate) fn new(code: &'static str, path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            code,
        }
    }
}

impl core::fmt::Display for GateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} at {}", self.code, self.path)
    }
}

impl core::error::Error for GateError {}

/// The digest a report-scope token binds: `sha256:` and the hex SHA-256 of the draft's
/// RFC 8785 form.
#[must_use]
pub fn draft_digest(draft: &icereport_core::Draft) -> String {
    util::digest(&draft.to_json()).expect("drafts carry only strings and safe integers")
}

/// Whether `s` is a receipt id: 26 of `0-9a-z`.
#[must_use]
pub fn is_receipt_id(s: &str) -> bool {
    s.len() == 26
        && s.bytes()
            .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase())
}

/// The suite's vector signing key id (spec/consent.md#conformance-vectors).
pub const SUITE_KID: &str = "suite-1";

/// Runs the gate over a `consent` vector's input (spec/vectors.md, spec/consent.md).
///
/// # Errors
/// Every gate error. Unknown rule-pack names are `CONSENT_PACKS` at `/rule_packs/<i>`.
///
/// # Panics
/// On an input the vector schema rejects (malformed `keys`, `signals` or `connector_caps`).
pub fn decide_input(
    input: &Value,
    now: &str,
    receipt_id: &str,
    catalog: &Catalog,
) -> Result<Decision, Vec<GateError>> {
    let now = parse_time(now).expect("fixed.now is a timestamp");
    let mut keys = Keys::new();
    match input.get("keys").and_then(Value::as_object) {
        None => keys.insert(
            SUITE_KID,
            TokenKey::new((0u8..32).collect()).expect("32 bytes"),
        ),
        Some(m) => {
            for (kid, hex) in m {
                let bytes = hex.as_str().and_then(util::unhex).expect("hex key");
                keys.insert(kid.clone(), TokenKey::new(bytes).expect("key of 32+ bytes"));
            }
        }
    }
    let signals: Vec<Signal> = input
        .get("signals")
        .and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .map(|s| s.as_str().and_then(Signal::parse).expect("signal name"))
        .collect();
    let caps = match input.get("connector_caps") {
        None => ConnectorCaps {
            private: false,
            self_hosted: false,
            country: None,
        },
        Some(c) => ConnectorCaps {
            private: matches!(c.get("private"), Some(Value::Bool(true))),
            self_hosted: matches!(c.get("self_hosted"), Some(Value::Bool(true))),
            country: c.get("country").and_then(Value::as_str).map(str::to_owned),
        },
    };
    let refs: Vec<&str> = input
        .get("rule_packs")
        .and_then(Value::as_array)
        .unwrap_or_default()
        .iter()
        .map(|r| r.as_str().expect("pack ref"))
        .collect();
    let mut errs = Vec::new();
    let packs = PackSet::select(&refs).unwrap_or_else(|missing| {
        let found: Vec<&str> = refs
            .iter()
            .enumerate()
            .filter(|(i, _)| !missing.contains(i))
            .map(|(_, r)| *r)
            .collect();
        errs.extend(
            missing
                .into_iter()
                .map(|i| GateError::new("CONSENT_PACKS", format!("/rule_packs/{i}"))),
        );
        PackSet::select(&found).expect("only shipped packs left")
    });
    let region = input
        .get("region")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let ledger = match input.get("ledger") {
        None => Ok(Ledger::new()),
        Some(l) => Ledger::from_entries(l, "/ledger"),
    };
    let ctx = Context {
        keys: &keys,
        packs: &packs,
        region,
        signals: &signals,
        notice: input.get("notice").and_then(Value::as_str),
        now,
        receipt_id,
        catalog,
    };
    gate::run_json(
        input.get("draft").unwrap_or(&Value::Null),
        input.get("token"),
        ledger.as_ref().map_err(Clone::clone),
        &ctx,
        &caps,
        errs,
    )
}
