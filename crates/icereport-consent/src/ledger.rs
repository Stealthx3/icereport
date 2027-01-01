// SPDX-License-Identifier: MIT OR Apache-2.0
//! The consent ledger (`icereport.ledger/1`, spec/consent.md#ledger): an append-only,
//! hash-chained log of grants, uses and withdrawals. The host stores it; the core has no
//! filesystem.

use crate::GateError;
use crate::destination::Destination;
use crate::token::{Claims, Scope};
use crate::util::{digest, format_time, is_digest, is_hex, obj, parse_time, ptr};
use icereport_core::catalog::Class;
use icereport_core::json::Value;

/// The ledger schema id.
pub const LEDGER_SCHEMA_ID: &str = "icereport.ledger/1";

/// The `prev` of the first entry.
pub const GENESIS: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// What an entry records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The user granted consent; the host minted a token.
    Grant {
        /// Scope.
        scope: Scope,
        /// Category.
        category: String,
        /// Granted classes.
        classes: Vec<Class>,
        /// Where the user agreed to send.
        destination: Destination,
        /// Token expiry, ms since the epoch.
        expires_at: i64,
    },
    /// A token was used for a submission.
    Use {
        /// The submission's receipt id.
        receipt_id: String,
    },
    /// Consent was withdrawn (`nonce` `*`: every grant before it).
    Withdraw,
}

/// One ledger entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Position, from 1.
    pub seq: u64,
    /// When, ms since the epoch.
    pub at: i64,
    /// The token nonce (or `*` for a withdrawal of every grant).
    pub nonce: String,
    /// What happened.
    pub event: Event,
    /// The previous entry's hash.
    pub prev: String,
    /// This entry's hash.
    pub hash: String,
}

impl Entry {
    fn body(&self) -> Vec<(&'static str, Value)> {
        let mut m = vec![
            (
                "seq",
                Value::integer(i64::try_from(self.seq).unwrap_or(i64::MAX)),
            ),
            ("at", Value::string(format_time(self.at))),
            ("nonce", Value::string(&self.nonce)),
        ];
        match &self.event {
            Event::Grant {
                scope,
                category,
                classes,
                destination,
                expires_at,
            } => {
                m.push(("event", Value::string("grant")));
                m.push(("scope", Value::string(scope.as_str())));
                m.push(("category", Value::string(category)));
                m.push((
                    "classes",
                    Value::Array(classes.iter().map(|c| Value::string(c.as_str())).collect()),
                ));
                m.push(("destination", destination.to_json()));
                m.push(("expires_at", Value::string(format_time(*expires_at))));
            }
            Event::Use { receipt_id } => {
                m.push(("event", Value::string("use")));
                m.push(("receipt_id", Value::string(receipt_id)));
            }
            Event::Withdraw => m.push(("event", Value::string("withdraw"))),
        }
        m.push(("prev", Value::string(&self.prev)));
        m
    }

    fn compute_hash(&self) -> String {
        digest(&obj(self.body())).expect("ledger entries hold strings and safe integers")
    }

    /// The entry as JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut m = self.body();
        m.push(("hash", Value::string(&self.hash)));
        obj(m)
    }
}

/// Why an append was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerError {
    /// The time is before the last entry's.
    TimeGoesBack,
    /// The entry doesn't follow the ledger's last entry (`seq` or `prev`).
    NotNext,
    /// The nonce isn't 32 hex digits (or `*` for a withdrawal).
    Nonce,
    /// The time is outside the years 0000–9999, which a ledger can't spell.
    TimeOutOfRange,
}

impl core::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::TimeGoesBack => "ledger time would go backwards",
            Self::NotNext => "entry doesn't follow the ledger's last entry",
            Self::Nonce => "malformed nonce",
            Self::TimeOutOfRange => "time outside the years 0000-9999",
        })
    }
}

impl core::error::Error for LedgerError {}

/// The consent ledger.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ledger {
    entries: Vec<Entry>,
}

/// What the ledger says about one nonce.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Status<'a> {
    pub grant: Option<&'a Event>,
    pub withdrawn: bool,
    pub used: bool,
}

impl Ledger {
    /// An empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The entries, oldest first.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    fn last_hash(&self) -> &str {
        self.entries.last().map_or(GENESIS, |e| e.hash.as_str())
    }

    fn push(&mut self, at: i64, nonce: &str, event: Event) -> Result<&Entry, LedgerError> {
        if !(crate::util::MIN_TIME..=crate::util::MAX_TIME).contains(&at) {
            return Err(LedgerError::TimeOutOfRange);
        }
        if let Event::Grant { expires_at, .. } = &event
            && !(crate::util::MIN_TIME..=crate::util::MAX_TIME).contains(expires_at)
        {
            return Err(LedgerError::TimeOutOfRange);
        }
        if self.entries.last().is_some_and(|e| at < e.at) {
            return Err(LedgerError::TimeGoesBack);
        }
        let mut e = Entry {
            seq: self.entries.len() as u64 + 1,
            at,
            nonce: nonce.to_owned(),
            event,
            prev: self.last_hash().to_owned(),
            hash: String::new(),
        };
        e.hash = e.compute_hash();
        self.entries.push(e);
        Ok(self.entries.last().expect("just pushed"))
    }

    /// Records a grant for a token the host just minted.
    ///
    /// # Errors
    /// Time going backwards, or a malformed nonce.
    pub fn grant(&mut self, claims: &Claims, at: i64) -> Result<&Entry, LedgerError> {
        if !is_hex(&claims.nonce, 32) {
            return Err(LedgerError::Nonce);
        }
        self.push(
            at,
            &claims.nonce,
            Event::Grant {
                scope: claims.scope,
                category: claims.category.clone(),
                classes: claims.classes.clone(),
                destination: claims.destination.clone(),
                expires_at: claims.expires_at,
            },
        )
    }

    /// Records a withdrawal of one grant (`nonce`) or of every grant so far (`*`).
    ///
    /// # Errors
    /// Time going backwards, or a malformed nonce.
    pub fn withdraw(&mut self, nonce: &str, at: i64) -> Result<&Entry, LedgerError> {
        if nonce != "*" && !is_hex(nonce, 32) {
            return Err(LedgerError::Nonce);
        }
        self.push(at, nonce, Event::Withdraw)
    }

    /// The `use` entry that would come next (the gate puts it in its decision).
    pub(crate) fn next_use(&self, nonce: &str, receipt_id: &str, at: i64) -> Entry {
        let mut e = Entry {
            seq: self.entries.len() as u64 + 1,
            at,
            nonce: nonce.to_owned(),
            event: Event::Use {
                receipt_id: receipt_id.to_owned(),
            },
            prev: self.last_hash().to_owned(),
            hash: String::new(),
        };
        e.hash = e.compute_hash();
        e
    }

    /// Appends the `use` entry from a decision.
    ///
    /// # Errors
    /// The entry doesn't follow this ledger's last entry (another entry came in between).
    pub fn record(&mut self, entry: &Entry) -> Result<(), LedgerError> {
        if !(crate::util::MIN_TIME..=crate::util::MAX_TIME).contains(&entry.at) {
            return Err(LedgerError::TimeOutOfRange);
        }
        if entry.seq != self.entries.len() as u64 + 1
            || entry.prev != self.last_hash()
            || entry.hash != entry.compute_hash()
        {
            return Err(LedgerError::NotNext);
        }
        if self.entries.last().is_some_and(|e| entry.at < e.at) {
            return Err(LedgerError::TimeGoesBack);
        }
        self.entries.push(entry.clone());
        Ok(())
    }

    pub(crate) fn status(&self, nonce: &str) -> Status<'_> {
        let mut st = Status::default();
        let mut granted_at = None;
        for (i, e) in self.entries.iter().enumerate() {
            match &e.event {
                g @ Event::Grant { .. } if e.nonce == nonce && st.grant.is_none() => {
                    st.grant = Some(g);
                    granted_at = Some(i);
                }
                Event::Withdraw if granted_at.is_some() && (e.nonce == nonce || e.nonce == "*") => {
                    st.withdrawn = true;
                }
                Event::Use { .. } if e.nonce == nonce => st.used = true,
                _ => {}
            }
        }
        st
    }

    /// The ledger as an `icereport.ledger/1` document.
    #[must_use]
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("schema", Value::string(LEDGER_SCHEMA_ID)),
            (
                "entries",
                Value::Array(self.entries.iter().map(Entry::to_json).collect()),
            ),
        ])
    }

    /// Loads an `icereport.ledger/1` document, checking every entry and the chain.
    ///
    /// # Errors
    /// `LEDGER_SHAPE` and `LEDGER_CHAIN` errors, paths under `/entries`.
    pub fn from_json(doc: &Value) -> Result<Self, Vec<GateError>> {
        if doc.get("schema").and_then(Value::as_str) != Some(LEDGER_SCHEMA_ID)
            || doc.as_object().is_none_or(|m| m.len() != 2)
        {
            return Err(vec![GateError::new("LEDGER_SHAPE", "")]);
        }
        Self::from_entries(doc.get("entries").unwrap_or(&Value::Null), "/entries")
    }

    /// Loads an entries array; error paths start with `prefix`.
    ///
    /// # Errors
    /// `LEDGER_SHAPE` for a malformed or out-of-order entry, `LEDGER_CHAIN` for a broken chain.
    pub fn from_entries(v: &Value, prefix: &str) -> Result<Self, Vec<GateError>> {
        let Some(items) = v.as_array() else {
            return Err(vec![GateError::new("LEDGER_SHAPE", prefix)]);
        };
        let mut ledger = Self::new();
        let mut errs = Vec::new();
        for (i, item) in items.iter().enumerate() {
            let at_path = |m: &str| {
                if m.is_empty() {
                    format!("{prefix}/{i}")
                } else {
                    format!("{prefix}/{i}/{}", ptr(m))
                }
            };
            match parse_entry(item) {
                Err(member) => {
                    errs.push(GateError::new("LEDGER_SHAPE", at_path(&member)));
                    break;
                }
                Ok(e) => {
                    if e.seq != ledger.entries.len() as u64 + 1 {
                        errs.push(GateError::new("LEDGER_SHAPE", at_path("seq")));
                        break;
                    }
                    if ledger.entries.last().is_some_and(|p| e.at < p.at) {
                        errs.push(GateError::new("LEDGER_SHAPE", at_path("at")));
                        break;
                    }
                    if e.prev != ledger.last_hash() {
                        errs.push(GateError::new("LEDGER_CHAIN", at_path("prev")));
                        break;
                    }
                    if e.hash != e.compute_hash() {
                        errs.push(GateError::new("LEDGER_CHAIN", at_path("hash")));
                        break;
                    }
                    ledger.entries.push(e);
                }
            }
        }
        if errs.is_empty() {
            Ok(ledger)
        } else {
            Err(errs)
        }
    }
}

/// Parses one entry; `Err` names the member at fault (`""` for the entry itself).
fn parse_entry(v: &Value) -> Result<Entry, String> {
    let m = v.as_object().ok_or_else(String::new)?;
    let s = |k: &str| v.get(k).and_then(Value::as_str).ok_or_else(|| k.to_owned());
    let event = s("event")?;
    let allowed: &[&str] = match event {
        "grant" => &[
            "seq",
            "at",
            "event",
            "nonce",
            "scope",
            "category",
            "classes",
            "destination",
            "expires_at",
            "prev",
            "hash",
        ],
        "use" => &["seq", "at", "event", "nonce", "receipt_id", "prev", "hash"],
        "withdraw" => &["seq", "at", "event", "nonce", "prev", "hash"],
        _ => return Err("event".into()),
    };
    if let Some((k, _)) = m.iter().find(|(k, _)| !allowed.contains(&k.as_str())) {
        return Err(k.clone());
    }
    let seq = v
        .get("seq")
        .and_then(Value::as_safe_integer)
        .and_then(|n| u64::try_from(n).ok())
        .filter(|n| *n >= 1)
        .ok_or("seq")?;
    let at = parse_time(s("at")?).ok_or("at")?;
    let nonce = s("nonce")?;
    if !(is_hex(nonce, 32) || (event == "withdraw" && nonce == "*")) {
        return Err("nonce".into());
    }
    let ev = match event {
        "grant" => Event::Grant {
            scope: Scope::parse(s("scope")?).ok_or("scope")?,
            category: s("category")
                .ok()
                .filter(|c| crate::token::is_category(c))
                .ok_or("category")?
                .to_owned(),
            classes: v
                .get("classes")
                .and_then(Value::as_array)
                .and_then(|a| {
                    let cs: Option<Vec<Class>> = a
                        .iter()
                        .map(|c| c.as_str().and_then(Class::parse))
                        .collect();
                    cs.filter(|cs| !cs.is_empty() && cs.windows(2).all(|w| w[0] < w[1]))
                })
                .ok_or("classes")?,
            destination: v
                .get("destination")
                .and_then(Destination::from_json)
                .ok_or("destination")?,
            expires_at: parse_time(s("expires_at")?).ok_or("expires_at")?,
        },
        "use" => Event::Use {
            receipt_id: s("receipt_id")
                .ok()
                .filter(|r| crate::is_receipt_id(r))
                .ok_or("receipt_id")?
                .to_owned(),
        },
        _ => Event::Withdraw,
    };
    let prev = s("prev")?;
    if !is_digest(prev) {
        return Err("prev".into());
    }
    let hash = s("hash")?;
    if !is_digest(hash) {
        return Err("hash".into());
    }
    Ok(Entry {
        seq,
        at,
        nonce: nonce.to_owned(),
        event: ev,
        prev: prev.to_owned(),
        hash: hash.to_owned(),
    })
}
