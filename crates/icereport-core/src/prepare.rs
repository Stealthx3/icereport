// SPDX-License-Identifier: MIT OR Apache-2.0
//! `prepare()`: from a request and the host's values to a draft (spec/draft.md).
//!
//! Raw values enter by move, are scrubbed or dropped field by field, and are wiped when
//! `prepare()` returns; the draft holds only scrubbed values, the ledger and the findings.

use crate::caps;
use crate::catalog::{Catalog, Class, ScrubMode, ValueType};
use crate::detect::{self, KnownKind, KnownMatcher, PiiType};
use crate::generalize::generalize;
use crate::json::{self, Value};
use crate::minimize::{Trim, TrimValue, auto_trim_request, request_findings};
use crate::normalize::normalize;
use crate::request::{Policy, Request, RequestError, is_custom_id};
use crate::scrub::{ReportKey, Scrubber};
use core::fmt;
use zeroize::Zeroize;

/// Most known values per report.
pub const MAX_KNOWN_VALUES: usize = 64;
/// Most allowlist entries per report.
pub const MAX_ALLOWLIST: usize = 256;
/// Deepest nesting of a `json` value.
pub const MAX_JSON_DEPTH: usize = 32;
/// Replacements under this confidence raise MIN-004 (`low-confidence`).
pub const LOW_CONFIDENCE: u8 = 70;

/// An input error from `prepare()` (spec/draft.md#input-errors), or a request error moved under
/// `/request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareError {
    /// `REQ_…` or `PREP_…`.
    pub code: &'static str,
    /// JSON Pointer into the `prepare` input.
    pub path: String,
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {}", self.code, self.path)
    }
}

impl core::error::Error for PrepareError {}

fn perr(code: &'static str, path: impl Into<String>) -> PrepareError {
    PrepareError {
        code,
        path: path.into(),
    }
}

/// JSON Pointer escaping of one reference token (RFC 6901).
#[must_use]
pub fn pointer_token(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

/// A known value from the host. Wiped on drop.
pub struct KnownValue {
    /// Its kind.
    pub kind: KnownKind,
    /// The value.
    pub value: String,
}

impl Drop for KnownValue {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// The host's values, by field id. Every string inside is wiped on drop.
pub struct RawValues(Vec<(String, Value)>);

impl RawValues {
    /// Wraps values.
    #[must_use]
    pub fn new(values: Vec<(String, Value)>) -> Self {
        Self(values)
    }

    fn take(&mut self, id: &str) -> Option<Value> {
        let i = self.0.iter().position(|(k, _)| k == id)?;
        Some(self.0.swap_remove(i).1)
    }
}

/// Overwrites every string in `v` (keys included).
pub fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(members) => {
            for (k, val) in members.iter_mut() {
                k.zeroize();
                wipe(val);
            }
        }
        _ => {}
    }
}

impl Drop for RawValues {
    fn drop(&mut self) {
        for (k, v) in &mut self.0 {
            k.zeroize();
            wipe(v);
        }
    }
}

/// Why a field was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DropReason {
    /// Doesn't match its type.
    Type,
    /// A validated value hit a detector.
    Detector,
    /// Over its size cap.
    Size,
    /// JSON nested too deep.
    Depth,
    /// Attachment format not accepted.
    Format,
    /// Not scrubbable with confidence in this build.
    Unsupported,
    /// Dropped by `auto-trim` to fit the budget (logged in `trimmed`, no finding of its own).
    Trimmed,
}

impl DropReason {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Type => "type",
            Self::Detector => "detector",
            Self::Size => "size",
            Self::Depth => "depth",
            Self::Format => "format",
            Self::Unsupported => "unsupported",
            Self::Trimmed => "trimmed",
        }
    }
}

/// A field's outcome.
#[derive(Debug, PartialEq)]
pub enum FieldStatus {
    /// Kept, with its scrubbed value.
    Kept(Value),
    /// Dropped.
    Dropped(DropReason),
    /// No value given.
    Absent,
}

/// One field of a draft.
#[derive(Debug, PartialEq)]
pub struct DraftField {
    /// The field id.
    pub id: String,
    /// Its class.
    pub class: Class,
    /// What happened to it.
    pub status: FieldStatus,
    /// For a kept field with a granularity ladder: the level its value is at.
    pub level: Option<String>,
    /// For a kept attachment: at least how many members its allowlist didn't know or refused, so
    /// the preview can say that something was left out (never what). 0 for every other field.
    pub omitted: usize,
}

/// Which part of a JSON member a replacement is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Part {
    /// An object key.
    Key,
    /// A value.
    Value,
}

/// One ledger entry (never the original).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    /// The field id.
    pub field: String,
    /// JSON Pointer to the string inside the scrubbed value.
    pub path: String,
    /// Key or value.
    pub part: Part,
    /// Placeholder offset, UTF-8 bytes.
    pub offset: usize,
    /// Placeholder length, UTF-8 bytes.
    pub length: usize,
    /// What was replaced.
    pub kind: PiiType,
    /// Detector id.
    pub detector: &'static str,
    /// Confidence.
    pub confidence: u8,
}

/// A minimization finding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    /// `MIN-00n`.
    pub code: &'static str,
    /// The field it is about.
    pub field: String,
    /// Detail, where the code has one.
    pub reason: Option<&'static str>,
}

/// What `prepare()` returns.
#[derive(Debug, PartialEq)]
pub struct Draft {
    /// The validated request it came from.
    pub request: Request,
    /// One entry per requested field, in request order.
    pub fields: Vec<DraftField>,
    /// Every replacement.
    pub ledger: Vec<LedgerEntry>,
    /// The findings, sorted by code then field.
    pub findings: Vec<Finding>,
    /// RFC 8785 size of the payload.
    pub payload_bytes: usize,
    /// What `auto-trim` changed, in the order it did it.
    pub trimmed: Vec<Trim>,
}

/// Parses a `prepare` input document (spec/draft.md#input) and prepares it.
///
/// # Errors
/// Every input error, sorted by path then code; request errors come alone, under `/request`.
pub fn prepare_input(
    input: Value,
    key: &ReportKey,
    catalog: &Catalog,
) -> Result<Draft, Vec<PrepareError>> {
    let members = match input {
        Value::Object(members) => members,
        mut other => {
            wipe(&mut other);
            return Err(vec![perr("PREP_INPUT", "")]);
        }
    };
    let mut request = None;
    let mut values = None;
    let mut known = None;
    let mut allow = None;
    for (mut k, v) in members {
        match k.as_str() {
            "request" => request = Some(v),
            "values" => values = Some(v),
            "known_values" => known = Some(v),
            "allowlist" => allow = Some(v),
            _ => {
                let mut v = v;
                wipe(&mut v);
                k.zeroize();
            }
        }
    }
    let request = match request {
        Some(r) => Request::from_value(&r, catalog).map_err(|errs| {
            errs.into_iter()
                .map(|e: RequestError| perr(e.code.as_str(), format!("/request{}", e.path)))
                .collect::<Vec<_>>()
        }),
        None => Err(vec![perr("PREP_INPUT", "/request")]),
    };
    let request = match request {
        Ok(r) => r,
        Err(errors) => {
            for v in [&mut values, &mut known, &mut allow].into_iter().flatten() {
                wipe(v);
            }
            return Err(errors);
        }
    };

    let mut errors = Vec::new();
    // Values for fields the request doesn't list stay in `RawValues` unread and are wiped with it.
    let raw = match values {
        None => {
            errors.push(perr("PREP_INPUT", "/values"));
            RawValues::new(Vec::new())
        }
        Some(Value::Object(m)) => RawValues::new(m),
        Some(mut other) => {
            wipe(&mut other);
            errors.push(perr("PREP_INPUT", "/values"));
            RawValues::new(Vec::new())
        }
    };
    let mut known_values = Vec::new();
    match known {
        None => {}
        Some(Value::Array(items)) if items.len() <= MAX_KNOWN_VALUES => {
            for (n, mut item) in items.into_iter().enumerate() {
                let kind = item
                    .get("kind")
                    .and_then(Value::as_str)
                    .and_then(KnownKind::parse);
                let ok_shape = item.as_object().is_some_and(|m| {
                    m.len() == 2 && m.iter().all(|(k, _)| k == "kind" || k == "value")
                });
                let value = item
                    .get("value")
                    .and_then(Value::as_str)
                    .filter(|s| (1..=256).contains(&s.chars().count()))
                    .map(str::to_owned);
                match (kind, value, ok_shape) {
                    (Some(kind), Some(value), true) => {
                        known_values.push(KnownValue { kind, value })
                    }
                    (_, mut v, _) => {
                        if let Some(s) = v.as_mut() {
                            s.zeroize();
                        }
                        errors.push(perr("PREP_KNOWN_VALUE", format!("/known_values/{n}")));
                    }
                }
                wipe(&mut item);
            }
        }
        Some(mut other) => {
            wipe(&mut other);
            errors.push(perr("PREP_INPUT", "/known_values"));
        }
    }
    let mut allowlist = Vec::new();
    match allow {
        None => {}
        Some(Value::Array(items)) if items.len() <= MAX_ALLOWLIST => {
            for (n, item) in items.into_iter().enumerate() {
                match item {
                    Value::String(s) if (1..=256).contains(&s.chars().count()) => allowlist.push(s),
                    mut other => {
                        wipe(&mut other);
                        errors.push(perr("PREP_ALLOWLIST", format!("/allowlist/{n}")));
                    }
                }
            }
        }
        Some(mut other) => {
            wipe(&mut other);
            errors.push(perr("PREP_INPUT", "/allowlist"));
        }
    }
    if !errors.is_empty() {
        allowlist.iter_mut().for_each(Zeroize::zeroize);
        errors.sort_by(|a, b| {
            a.path
                .as_bytes()
                .cmp(b.path.as_bytes())
                .then(a.code.cmp(b.code))
        });
        return Err(errors);
    }
    Ok(prepare(
        request,
        raw,
        &known_values,
        &allowlist,
        key,
        catalog,
    ))
}

/// How one field is handled, from its catalog entry or custom definition.
struct Spec<'c> {
    class: Class,
    value_type: ValueType,
    scrub: ScrubMode,
    enum_values: &'c [String],
    formats: &'c [String],
    /// The field id, for its generalization rule.
    id: &'c str,
    /// The level a laddered field's value ends at.
    level: Option<&'c str>,
    /// Set when that level is coarser than the finest: the value is generalized to it.
    generalize_to: Option<&'c str>,
}

/// Prepares a validated request with the host's values (spec/draft.md).
#[must_use]
pub fn prepare(
    mut request: Request,
    mut values: RawValues,
    known: &[KnownValue],
    allowlist: &[String],
    key: &ReportKey,
    catalog: &Catalog,
) -> Draft {
    let matchers: Vec<KnownMatcher> = known
        .iter()
        .filter_map(|k| {
            let mut n = normalize(&k.value);
            let m = KnownMatcher::new(k.kind, &n);
            n.zeroize();
            m
        })
        .collect();
    let allow: Vec<String> = allowlist.iter().map(|a| normalize(a)).collect();
    let mut scrubber = Scrubber::new(&matchers, &allow, key);
    let profile = catalog.profile(request.category.as_str());
    let mut trimmed = if request.policy == Policy::AutoTrim {
        auto_trim_request(&mut request, catalog, profile)
    } else {
        Vec::new()
    };

    let mut fields = Vec::with_capacity(request.fields.len());
    let mut ledger = Vec::new();
    for f in &request.fields {
        let spec = field_spec(&request, catalog, &f.id, f.params.granularity.as_deref());
        let max_bytes = f.params.max_bytes.unwrap_or(u32::MAX) as usize;
        let mut omitted = 0;
        let status = match values.take(&f.id) {
            None => FieldStatus::Absent,
            Some(v) => {
                let mut field_ledger = Vec::new();
                let st = process(
                    v,
                    &spec,
                    max_bytes,
                    f.params.lines.map(|l| l as usize),
                    &mut scrubber,
                    &mut field_ledger,
                    &mut omitted,
                );
                if matches!(st, FieldStatus::Kept(_)) {
                    field_ledger.sort_by(|a: &Pending, b: &Pending| {
                        a.path
                            .as_bytes()
                            .cmp(b.path.as_bytes())
                            .then(a.part.cmp(&b.part))
                            .then(a.rep.offset.cmp(&b.rep.offset))
                    });
                    ledger.extend(field_ledger.into_iter().map(|p| LedgerEntry {
                        field: f.id.clone(),
                        path: p.path,
                        part: p.part,
                        offset: p.rep.offset,
                        length: p.rep.length,
                        kind: p.rep.kind,
                        detector: p.rep.detector,
                        confidence: p.rep.confidence,
                    }));
                }
                st
            }
        };
        let level = match status {
            FieldStatus::Kept(_) => spec.level.map(str::to_owned),
            _ => None,
        };
        fields.push(DraftField {
            id: f.id.clone(),
            class: spec.class,
            status,
            level,
            omitted,
        });
    }

    let mut payload_bytes = payload_size(&fields);
    if request.policy == Policy::AutoTrim {
        // Over budget: first give up attachments' snapshots (their summaries stay), then drop
        // kept fields outside the baseline, each last first, until it fits.
        for i in (0..fields.len()).rev() {
            if payload_bytes <= request.budget_max_bytes as usize {
                break;
            }
            let id = fields[i].id.clone();
            let attachment = catalog
                .get(&id)
                .is_some_and(|e| e.value_type == ValueType::Attachment);
            if attachment
                && profile.is_none_or(|p| p.baseline_field(&id).is_none())
                && let FieldStatus::Kept(v) = &mut fields[i].status
                && caps::drop_snapshot(v)
            {
                ledger.retain(|e| e.field != id || !e.path.starts_with("/snapshot/"));
                trimmed.push(Trim {
                    action: "summary",
                    field: id,
                    from: None,
                    to: None,
                });
                payload_bytes = payload_size(&fields);
            }
        }
        for i in (0..fields.len()).rev() {
            if payload_bytes <= request.budget_max_bytes as usize {
                break;
            }
            let outside = profile.is_none_or(|p| p.baseline_field(&fields[i].id).is_none());
            if outside && matches!(fields[i].status, FieldStatus::Kept(_)) {
                let id = fields[i].id.clone();
                fields[i].status = FieldStatus::Dropped(DropReason::Trimmed);
                fields[i].level = None;
                ledger.retain(|e| e.field != id);
                trimmed.push(Trim {
                    action: "drop",
                    field: id,
                    from: None,
                    to: None,
                });
                payload_bytes = payload_size(&fields);
            }
        }
    }
    let mut findings = findings(&fields, &ledger);
    findings.extend(request_findings(&request, catalog, profile));
    if payload_bytes > request.budget_max_bytes as usize {
        findings.push(Finding {
            code: "MIN-003",
            field: String::new(),
            reason: Some("payload"),
        });
    }
    findings.sort_by(|a, b| {
        a.code
            .cmp(b.code)
            .then(a.field.as_bytes().cmp(b.field.as_bytes()))
            .then(a.reason.cmp(&b.reason))
    });
    Draft {
        request,
        fields,
        ledger,
        findings,
        payload_bytes,
        trimmed,
    }
}

/// RFC 8785 size of the payload: `{ <field id>: <scrubbed value> }` over kept fields.
fn payload_size(fields: &[DraftField]) -> usize {
    let payload = Value::Object(
        fields
            .iter()
            .filter_map(|f| match &f.status {
                FieldStatus::Kept(v) => Some((f.id.clone(), shallow(v))),
                _ => None,
            })
            .collect(),
    );
    json::to_canonical(&payload).map_or(0, |s| s.len())
}

/// A structural copy of a scrubbed value, for measuring (scrubbed values aren't raw).
fn shallow(v: &Value) -> Value {
    match v {
        Value::Null => Value::Null,
        Value::Bool(b) => Value::Bool(*b),
        Value::Number(n) => Value::Number(*n),
        Value::String(s) => Value::String(s.clone()),
        Value::Array(items) => Value::Array(items.iter().map(shallow).collect()),
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), shallow(v))).collect()),
    }
}

fn field_spec<'c>(
    request: &'c Request,
    catalog: &'c Catalog,
    id: &'c str,
    level: Option<&'c str>,
) -> Spec<'c> {
    if is_custom_id(id)
        && let Some(def) = request.custom_field(id)
    {
        let t = def.value_type;
        let scrub = if t == ValueType::Binary {
            ScrubMode::Binary
        } else if t.is_free_text() {
            ScrubMode::Full
        } else {
            ScrubMode::Validate
        };
        return Spec {
            class: def.class,
            value_type: t,
            scrub,
            enum_values: &def.values,
            formats: &[],
            id,
            level: None,
            generalize_to: None,
        };
    }
    match catalog.get(id) {
        Some(e) => Spec {
            class: e.class,
            value_type: e.value_type,
            scrub: e.scrub,
            enum_values: &e.values,
            formats: &e.formats,
            id,
            level: e.granularity.as_ref().and(level),
            generalize_to: match (&e.granularity, level) {
                (Some(g), Some(l)) if g.position(l) != Some(g.levels.len() - 1) => Some(l),
                _ => None,
            },
        },
        // Validation guarantees every field is known; refuse to collect if not.
        None => Spec {
            class: Class::S3,
            value_type: ValueType::Binary,
            scrub: ScrubMode::Binary,
            enum_values: &[],
            formats: &[],
            id,
            level: None,
            generalize_to: None,
        },
    }
}

/// A replacement with its place in the field's value.
struct Pending {
    path: String,
    part: Part,
    rep: crate::scrub::Replacement,
}

fn is_version(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'~' | b'_' | b'-'))
}

fn is_token(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=128).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'/' | b':' | b'+' | b'_' | b'-')
        })
}

fn process(
    mut v: Value,
    spec: &Spec<'_>,
    max_bytes: usize,
    lines: Option<usize>,
    scrubber: &mut Scrubber<'_>,
    ledger: &mut Vec<Pending>,
    omitted: &mut usize,
) -> FieldStatus {
    let status = match spec.scrub {
        ScrubMode::Binary => FieldStatus::Dropped(DropReason::Unsupported),
        ScrubMode::Validate => validate(&v, spec, max_bytes, scrubber),
        ScrubMode::Full => full(&v, spec, max_bytes, lines, scrubber, ledger, omitted),
    };
    // A kept validated value is the host's value itself; move it out, wipe the rest.
    if let FieldStatus::Kept(Value::Null) = status
        && spec.scrub == ScrubMode::Validate
    {
        let Some(level) = spec.generalize_to else {
            return FieldStatus::Kept(v);
        };
        let out = match generalize(spec.id, level, &v) {
            Ok(g) => FieldStatus::Kept(g),
            Err(r) => FieldStatus::Dropped(r),
        };
        wipe(&mut v);
        return out;
    }
    wipe(&mut v);
    status
}

/// Validated types: returns `Kept(Null)` as a marker that the original value is kept as is.
fn validate(v: &Value, spec: &Spec<'_>, max_bytes: usize, scrubber: &Scrubber<'_>) -> FieldStatus {
    let mut strings: Vec<String> = Vec::new();
    let ok = match (spec.value_type, v) {
        (ValueType::Enum, Value::String(s)) => {
            strings.push(s.clone());
            spec.enum_values.iter().any(|e| e == s)
        }
        (ValueType::Integer, Value::Number(n)) => match n.as_safe_integer() {
            Some(i) => {
                strings.push(i.to_string());
                true
            }
            None => false,
        },
        (ValueType::Boolean, Value::Bool(_)) => true,
        (ValueType::Version, Value::String(s)) => {
            strings.push(s.clone());
            is_version(s)
        }
        (ValueType::Token, Value::String(s)) => {
            strings.push(s.clone());
            is_token(s)
        }
        (ValueType::TokenList, Value::Array(items)) => {
            items.len() <= 64
                && items.iter().all(|i| match i {
                    Value::String(s) if is_token(s) => {
                        strings.push(s.clone());
                        true
                    }
                    _ => false,
                })
        }
        _ => false,
    };
    let result = if !ok {
        FieldStatus::Dropped(DropReason::Type)
    } else if encoded_len(v) > max_bytes {
        FieldStatus::Dropped(DropReason::Size)
    } else if strings.iter().any(|s| scrubber.any_hit(s)) {
        FieldStatus::Dropped(DropReason::Detector)
    } else {
        FieldStatus::Kept(Value::Null)
    };
    for s in &mut strings {
        s.zeroize();
    }
    result
}

/// The size a value counts against `max_bytes`: a string's UTF-8 bytes, otherwise its RFC 8785
/// length (non-integers in their ECMAScript form).
fn encoded_len(v: &Value) -> usize {
    match v {
        Value::String(s) => s.len(),
        other => lenient_len(other),
    }
}

fn lenient_len(v: &Value) -> usize {
    match v {
        Value::Null => 4,
        Value::Bool(true) => 4,
        Value::Bool(false) => 5,
        Value::Number(n) => json::es_number(n.as_f64()).map_or(4, |s| s.len()),
        Value::String(s) => json::to_canonical(&Value::String(s.clone())).map_or(0, |c| c.len()),
        Value::Array(items) => {
            2 + items.iter().map(lenient_len).sum::<usize>() + items.len().saturating_sub(1)
        }
        Value::Object(m) => {
            2 + m
                .iter()
                .map(|(k, v)| lenient_len(&Value::String(k.clone())) + 1 + lenient_len(v))
                .sum::<usize>()
                + m.len().saturating_sub(1)
        }
    }
}

fn depth(v: &Value) -> usize {
    match v {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(m) => 1 + m.iter().map(|(_, v)| depth(v)).max().unwrap_or(0),
        _ => 0,
    }
}

fn full(
    v: &Value,
    spec: &Spec<'_>,
    max_bytes: usize,
    lines: Option<usize>,
    scrubber: &mut Scrubber<'_>,
    ledger: &mut Vec<Pending>,
    omitted: &mut usize,
) -> FieldStatus {
    match spec.value_type {
        ValueType::Text | ValueType::Stacktrace => {
            let Value::String(s) = v else {
                return FieldStatus::Dropped(DropReason::Type);
            };
            if s.len() > max_bytes {
                return FieldStatus::Dropped(DropReason::Size);
            }
            let (out, reps) = scrubber.scrub(s);
            if out.len() > max_bytes {
                return FieldStatus::Dropped(DropReason::Size);
            }
            push_reps(ledger, String::new(), Part::Value, reps);
            FieldStatus::Kept(Value::String(out))
        }
        ValueType::Log => {
            let Value::String(s) = v else {
                return FieldStatus::Dropped(DropReason::Type);
            };
            log(s, max_bytes, lines, scrubber, ledger)
        }
        ValueType::Json => {
            if depth(v) > MAX_JSON_DEPTH {
                return FieldStatus::Dropped(DropReason::Depth);
            }
            if lenient_len(v) > max_bytes {
                return FieldStatus::Dropped(DropReason::Size);
            }
            let mut pending = Vec::new();
            let Some(out) = scrub_json(v, "", scrubber, &mut pending) else {
                return FieldStatus::Dropped(DropReason::Type);
            };
            if canonical_len(&out) > max_bytes {
                return FieldStatus::Dropped(DropReason::Size);
            }
            ledger.extend(pending);
            FieldStatus::Kept(out)
        }
        ValueType::Attachment => match attachment(v, spec, max_bytes, scrubber, ledger, omitted) {
            Ok(out) => FieldStatus::Kept(out),
            Err(reason) => FieldStatus::Dropped(reason),
        },
        _ => FieldStatus::Dropped(DropReason::Type),
    }
}

fn canonical_len(v: &Value) -> usize {
    json::to_canonical(v).map_or(usize::MAX, |c| c.len())
}

/// An attachment: rebuilt from its format's allowlist (spec/caps.md), then scrubbed as JSON.
fn attachment(
    v: &Value,
    spec: &Spec<'_>,
    max_bytes: usize,
    scrubber: &mut Scrubber<'_>,
    ledger: &mut Vec<Pending>,
    omitted: &mut usize,
) -> Result<Value, DropReason> {
    let Value::Object(_) = v else {
        return Err(DropReason::Type);
    };
    // A format the field doesn't take, or one without an allowlist, is never passed through.
    let list = v
        .get("format")
        .and_then(Value::as_str)
        .filter(|f| spec.formats.iter().any(|a| a == f))
        .and_then(caps::allowlist)
        .ok_or(DropReason::Format)?;
    if depth(v) > MAX_JSON_DEPTH {
        return Err(DropReason::Depth);
    }
    // The field's own cap applies to what is kept; this one only bounds the work.
    if lenient_len(v) > caps::MAX_RAW_BYTES {
        return Err(DropReason::Size);
    }
    let mut rebuilt = caps::intake(list, v, spec.id, scrubber)?;
    let mut pending: Vec<Pending> = rebuilt
        .replaced
        .into_iter()
        .map(|r| Pending {
            path: r.path,
            part: Part::Value,
            rep: crate::scrub::Replacement {
                offset: 0,
                length: r.length,
                kind: r.kind,
                detector: caps::DETECTOR,
                confidence: 100,
            },
        })
        .collect();
    let scrubbed = scrub_json(&rebuilt.value, "", scrubber, &mut pending);
    // The rebuilt value still holds raw (unscrubbed) text: wipe it like the input.
    wipe(&mut rebuilt.value);
    let mut out = scrubbed.ok_or(DropReason::Type)?;
    if canonical_len(&out) > max_bytes {
        // Keep the summary rather than nothing, as the libraries do for their own cap.
        if !caps::drop_snapshot(&mut out) || canonical_len(&out) > max_bytes {
            return Err(DropReason::Size);
        }
        pending.retain(|p| !p.path.starts_with("/snapshot/"));
    }
    *omitted = rebuilt.omitted;
    ledger.extend(pending);
    Ok(out)
}

fn push_reps(
    ledger: &mut Vec<Pending>,
    path: String,
    part: Part,
    reps: Vec<crate::scrub::Replacement>,
) {
    for rep in reps {
        ledger.push(Pending {
            path: path.clone(),
            part,
            rep,
        });
    }
}

fn log(
    s: &str,
    max_bytes: usize,
    lines: Option<usize>,
    scrubber: &mut Scrubber<'_>,
    ledger: &mut Vec<Pending>,
) -> FieldStatus {
    let body = s.strip_suffix('\n').unwrap_or(s);
    let all: Vec<&str> = body.split('\n').collect();
    let keep = lines.unwrap_or(all.len()).min(all.len());
    let mut kept = &all[all.len() - keep..];
    let joined_len =
        |ls: &[&str]| ls.iter().map(|l| l.len()).sum::<usize>() + ls.len().saturating_sub(1);
    while kept.len() > 1 && joined_len(kept) > max_bytes {
        kept = &kept[1..];
    }
    let mut raw = kept.join("\n");
    let (mut out, mut reps) = scrubber.scrub(&raw);
    raw.zeroize();
    while out.len() > max_bytes {
        let Some(nl) = out.find('\n') else {
            return FieldStatus::Dropped(DropReason::Size);
        };
        let cut = nl + 1;
        out.drain(..cut);
        reps.retain(|r| r.offset >= cut);
        for r in &mut reps {
            r.offset -= cut;
        }
    }
    push_reps(ledger, String::new(), Part::Value, reps);
    FieldStatus::Kept(Value::String(out))
}

/// Scrubs a JSON value; `None` when it holds a non-finite number.
fn scrub_json(
    v: &Value,
    path: &str,
    scrubber: &mut Scrubber<'_>,
    ledger: &mut Vec<Pending>,
) -> Option<Value> {
    Some(match v {
        Value::Null => Value::Null,
        Value::Bool(b) => Value::Bool(*b),
        Value::Number(n) => match n.as_safe_integer() {
            Some(i) => {
                let digits = i.unsigned_abs().to_string();
                let mut hits = Vec::new();
                if digits.len() >= 13 {
                    detect::cards(&digits, &mut hits);
                }
                if hits.is_empty() {
                    Value::Number(*n)
                } else {
                    redact_whole(PiiType::Card, "pattern.card", 95, path, ledger)
                }
            }
            None => Value::String(json::es_number(n.as_f64())?),
        },
        Value::String(s) => {
            let (out, reps) = scrubber.scrub(s);
            push_reps(ledger, path.to_owned(), Part::Value, reps);
            Value::String(out)
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (i, item) in items.iter().enumerate() {
                out.push(scrub_json(item, &format!("{path}/{i}"), scrubber, ledger)?);
            }
            Value::Array(out)
        }
        Value::Object(members) => {
            let mut out: Vec<(String, Value)> = Vec::with_capacity(members.len());
            for (k, val) in members {
                let (mut key, key_reps) = scrubber.scrub(k);
                // A scrubbed key may collide with an earlier one: suffix " (2)", " (3)", …
                if out.iter().any(|(e, _)| *e == key) {
                    let base = key.clone();
                    let mut n = 2;
                    while out.iter().any(|(e, _)| *e == key) {
                        key = format!("{base} ({n})");
                        n += 1;
                    }
                }
                let member_path = format!("{path}/{}", pointer_token(&key));
                push_reps(ledger, member_path.clone(), Part::Key, key_reps);
                let secret_scalar = detect::is_secret_key(&normalize(k))
                    && matches!(val, Value::String(_) | Value::Number(_));
                let new_val = if secret_scalar {
                    redact_whole(PiiType::Secret, "json.secret_key", 95, &member_path, ledger)
                } else {
                    scrub_json(val, &member_path, scrubber, ledger)?
                };
                out.push((key, new_val));
            }
            Value::Object(out)
        }
    })
}

fn redact_whole(
    kind: PiiType,
    detector: &'static str,
    confidence: u8,
    path: &str,
    ledger: &mut Vec<Pending>,
) -> Value {
    let p = Scrubber::placeholder(kind);
    ledger.push(Pending {
        path: path.to_owned(),
        part: Part::Value,
        rep: crate::scrub::Replacement {
            offset: 0,
            length: p.len(),
            kind,
            detector,
            confidence,
        },
    });
    Value::String(p)
}

fn findings(fields: &[DraftField], ledger: &[LedgerEntry]) -> Vec<Finding> {
    let mut out = Vec::new();
    for f in fields {
        match &f.status {
            FieldStatus::Dropped(DropReason::Size) => out.push(Finding {
                code: "MIN-003",
                field: f.id.clone(),
                reason: Some("size"),
            }),
            FieldStatus::Dropped(DropReason::Trimmed) => {}
            FieldStatus::Dropped(r) => out.push(Finding {
                code: "MIN-004",
                field: f.id.clone(),
                reason: Some(r.as_str()),
            }),
            FieldStatus::Kept(_) => {
                let mine = || ledger.iter().filter(|e| e.field == f.id);
                if mine().any(|e| e.confidence < LOW_CONFIDENCE) {
                    out.push(Finding {
                        code: "MIN-004",
                        field: f.id.clone(),
                        reason: Some("low-confidence"),
                    });
                }
                if (f.id == "user.description" || f.id == "user.steps") && mine().next().is_some() {
                    out.push(Finding {
                        code: "MIN-008",
                        field: f.id.clone(),
                        reason: None,
                    });
                }
            }
            FieldStatus::Absent => {}
        }
    }
    out
}

impl Draft {
    /// The draft as `icereport.draft/1` JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let s = |x: &str| Value::string(x);
        let i = |n: usize| Value::integer(i64::try_from(n).unwrap_or(i64::MAX));
        let obj = |m: Vec<(&str, Value)>| {
            Value::Object(m.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
        };
        let fields = self
            .fields
            .iter()
            .map(|f| {
                let mut m = vec![("id", s(&f.id)), ("class", s(f.class.as_str()))];
                match &f.status {
                    FieldStatus::Kept(v) => {
                        m.push(("status", s("kept")));
                        m.push(("value", shallow(v)));
                        if let Some(l) = &f.level {
                            m.push(("level", s(l)));
                        }
                        if f.omitted > 0 {
                            m.push(("omitted", i(f.omitted)));
                        }
                    }
                    FieldStatus::Dropped(r) => {
                        m.push(("status", s("dropped")));
                        m.push(("reason", s(r.as_str())));
                    }
                    FieldStatus::Absent => m.push(("status", s("absent"))),
                }
                obj(m)
            })
            .collect();
        let ledger = self
            .ledger
            .iter()
            .map(|e| {
                obj(vec![
                    ("field", s(&e.field)),
                    ("path", s(&e.path)),
                    ("part", s(if e.part == Part::Key { "key" } else { "value" })),
                    ("offset", i(e.offset)),
                    ("length", i(e.length)),
                    ("type", s(e.kind.as_str())),
                    ("detector", s(e.detector)),
                    (
                        "mode",
                        s(if e.kind.pseudonymized() {
                            "pseudonymize"
                        } else {
                            "redact"
                        }),
                    ),
                    ("confidence", i(usize::from(e.confidence))),
                ])
            })
            .collect();
        let mut counts: Vec<(&'static str, usize)> = Vec::new();
        for e in &self.ledger {
            let t = e.kind.as_str();
            match counts.iter_mut().find(|(k, _)| *k == t) {
                Some((_, c)) => *c += 1,
                None => counts.push((t, 1)),
            }
        }
        counts.sort_by(|a, b| a.0.cmp(b.0));
        let summary = counts
            .into_iter()
            .map(|(t, c)| obj(vec![("type", s(t)), ("count", i(c))]))
            .collect();
        let findings = self
            .findings
            .iter()
            .map(|f| {
                let mut m = vec![("code", s(f.code))];
                if !f.field.is_empty() {
                    m.push(("field", s(&f.field)));
                }
                if let Some(r) = f.reason {
                    m.push(("reason", s(r)));
                }
                m.push((
                    "blocking",
                    Value::Bool(self.request.policy == Policy::Strict),
                ));
                obj(m)
            })
            .collect();
        let trim_value = |v: &TrimValue| match v {
            TrimValue::Level(l) => s(l),
            TrimValue::Count(n) => i(*n as usize),
        };
        let trimmed = self
            .trimmed
            .iter()
            .map(|t| {
                let mut m = vec![("action", s(t.action))];
                if !t.field.is_empty() {
                    m.push(("field", s(&t.field)));
                }
                if let Some(v) = &t.from {
                    m.push(("from", trim_value(v)));
                }
                if let Some(v) = &t.to {
                    m.push(("to", trim_value(v)));
                }
                obj(m)
            })
            .collect();
        obj(vec![
            ("schema", s(icereport_spec::DRAFT_SCHEMA_ID)),
            ("category", s(self.request.category.as_str())),
            ("policy", s(self.request.policy.as_str())),
            (
                "budget",
                obj(vec![
                    ("max_bytes", i(self.request.budget_max_bytes as usize)),
                    ("payload_bytes", i(self.payload_bytes)),
                ]),
            ),
            ("fields", Value::Array(fields)),
            ("ledger", Value::Array(ledger)),
            ("summary", Value::Array(summary)),
            ("findings", Value::Array(findings)),
            ("trimmed", Value::Array(trimmed)),
        ])
    }
}
