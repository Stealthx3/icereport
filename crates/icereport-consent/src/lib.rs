// SPDX-License-Identifier: MIT OR Apache-2.0
//! The consent toolkit: consent tokens, the consent ledger, rule packs, notices and the `submit()`
//! gate (spec/consent.md, spec/rule-packs.md, spec/notice.md). No network, UI, filesystem or async runtime: the host
//! passes the time, the random nonce and receipt id, and stores the ledger.

#![forbid(unsafe_code)]

#[cfg(feature = "conformance")]
pub mod conformance;
pub mod destination;
pub mod gate;
pub mod ledger;
pub mod notice;
pub mod pack;
pub mod signals;
pub mod token;
mod util;

pub use destination::Destination;
pub use gate::{Connector, ConnectorCaps, Consented, Context, Decision, decide, submit};
pub use ledger::{Ledger, LedgerError};
pub use notice::{Notice, NoticeError, NoticeInfo, Strings};
pub use pack::{PackSet, Resolved, Signal};
pub use token::{Claims, Keys, Scope, TokenKey, mint, mint_json};
pub use util::{format_time, parse_time};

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
