// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs the gate over a `consent` conformance vector's input (spec/vectors.md, spec/consent.md).
//! Behind the non-default `conformance` feature: it is for conformance runners, not for hosts,
//! which call [`submit`](crate::submit) with their own keys. It has no built-in key; the runner
//! passes the keys a vector without `keys` uses.

use crate::destination::Destination;
use crate::gate::{self, ConnectorCaps, Context, Decision};
use crate::pack::{PackSet, Signal};
use crate::token::{Keys, TokenKey};
use crate::{GateError, Ledger, util};
use icereport_core::Catalog;
use icereport_core::json::Value;

fn input_error(path: impl Into<String>) -> GateError {
    GateError::new("CONSENT_INPUT", path)
}

/// Runs the gate over a vector's `input`, with `fixed.now` and `fixed.receipt_id`.
/// `default_keys` are used when the input has no `keys` member.
///
/// # Errors
/// Every gate error. A malformed input member the vector schema rejects (`keys`, `signals`,
/// `connector_caps`, `destination`, `rule_packs`, `now`) is `CONSENT_INPUT` at its path; an unknown rule-pack
/// name is `CONSENT_PACKS` at `/rule_packs/<i>`. Never panics on input.
pub fn decide_input(
    input: &Value,
    now: &str,
    receipt_id: &str,
    catalog: &Catalog,
    default_keys: &Keys,
) -> Result<Decision, Vec<GateError>> {
    let mut errs = Vec::new();
    let now = util::parse_time(now);
    if now.is_none() {
        errs.push(input_error("/now"));
    }
    let mut own_keys = Keys::new();
    let keys = match input.get("keys") {
        None => default_keys,
        Some(Value::Object(m)) => {
            for (kid, hex) in m {
                match hex.as_str().and_then(util::unhex).map(TokenKey::new) {
                    Some(Ok(k)) => own_keys.insert(kid.clone(), k),
                    _ => errs.push(input_error(format!("/keys/{}", util::ptr(kid)))),
                }
            }
            &own_keys
        }
        Some(_) => {
            errs.push(input_error("/keys"));
            &own_keys
        }
    };
    let mut signals = Vec::new();
    match input.get("signals") {
        None => {}
        Some(Value::Array(a)) => {
            for (i, s) in a.iter().enumerate() {
                match s.as_str().and_then(Signal::parse) {
                    Some(sig) => signals.push(sig),
                    None => errs.push(input_error(format!("/signals/{i}"))),
                }
            }
        }
        Some(_) => errs.push(input_error("/signals")),
    }
    let caps = match input.get("connector_caps") {
        None => ConnectorCaps {
            private: false,
            self_hosted: false,
            country: None,
        },
        Some(c) => {
            let flag = |k: &str| match c.get(k) {
                Some(Value::Bool(b)) => Some(*b),
                _ => None,
            };
            let country = match c.get("country") {
                None | Some(Value::Null) => Some(None),
                Some(Value::String(s)) => Some(Some(s.clone())),
                _ => None,
            };
            match (flag("private"), flag("self_hosted"), country) {
                (Some(private), Some(self_hosted), Some(country)) => ConnectorCaps {
                    private,
                    self_hosted,
                    country,
                },
                _ => {
                    errs.push(input_error("/connector_caps"));
                    ConnectorCaps {
                        private: false,
                        self_hosted: false,
                        country: None,
                    }
                }
            }
        }
    };
    let destination = match input.get("destination") {
        None => None,
        Some(d) => {
            let d = Destination::from_json(d);
            if d.is_none() {
                errs.push(input_error("/destination"));
            }
            d
        }
    }
    .unwrap_or_else(|| Destination {
        id: "github:example-org/example-app".to_owned(),
        via: "direct".to_owned(),
    });
    let mut refs = Vec::new();
    match input.get("rule_packs").and_then(Value::as_array) {
        Some(a) => {
            for (i, r) in a.iter().enumerate() {
                match r.as_str() {
                    Some(s) => refs.push((i, s)),
                    None => errs.push(input_error(format!("/rule_packs/{i}"))),
                }
            }
        }
        None => errs.push(input_error("/rule_packs")),
    }
    let mut found = Vec::new();
    for (i, r) in &refs {
        if PackSet::select(&[*r]).is_ok() {
            found.push(*r);
        } else {
            errs.push(GateError::new("CONSENT_PACKS", format!("/rule_packs/{i}")));
        }
    }
    // Every name in `found` was just selected on its own, so this can't fail.
    let packs = PackSet::select(&found).unwrap_or_default();
    let region = match input.get("region") {
        None => "unknown",
        Some(r) => r.as_str().unwrap_or("\u{0}"),
    };
    let ledger = match input.get("ledger") {
        None => Ok(Ledger::new()),
        Some(l) => Ledger::from_entries(l, "/ledger"),
    };
    let ctx = Context {
        keys,
        packs: &packs,
        region,
        signals: &signals,
        notice: input.get("notice").and_then(Value::as_str),
        now: now.unwrap_or(0),
        receipt_id,
        catalog,
    };
    gate::run_json(
        input.get("draft").unwrap_or(&Value::Null),
        input.get("token"),
        ledger.as_ref().map_err(Clone::clone),
        &ctx,
        &caps,
        &destination,
        errs,
    )
}
