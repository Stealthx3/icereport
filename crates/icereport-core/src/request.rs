// SPDX-License-Identifier: MIT OR Apache-2.0
//! The wire request, `icereport.request/1` (spec/request.md): two-pass validation and the
//! normalized form.
//!
//! Pass 1 parses the document into typed form; the JSON Schema's rules are written out here by
//! hand (the core takes no schema-validator dependency), and `tests/vectors.rs` plus
//! `tools/check_spec.py` keep the two in step. Pass 2 checks the request against the catalog and
//! reports every error, sorted. A request carries no values, so nothing here is sensitive.

use crate::catalog::{Catalog, Class, Param, ValueType};
use crate::json::{self, Value};
use core::fmt;

/// Default `budget.max_bytes`.
pub const DEFAULT_BUDGET: u32 = icereport_spec::DEFAULT_BUDGET_BYTES;
/// Default `max_bytes` of a custom field without its own.
pub const CUSTOM_DEFAULT_MAX_BYTES: u32 = 4096;
/// Default `max_bytes` of a custom `binary` field without its own.
pub const CUSTOM_BINARY_DEFAULT_MAX_BYTES: u32 = 262_144;

/// A validation error code (spec/request.md#validation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ErrorCode {
    /// The document is over 65,536 bytes.
    TooLarge,
    /// Not well-formed JSON, not UTF-8, or a duplicate key.
    Json,
    /// `schema` missing, not a string, or not `icereport.request/1`.
    SchemaId,
    /// The document fails the JSON Schema.
    Shape,
    /// The same field id requested twice.
    DuplicateField,
    /// A standard-namespace id the catalog doesn't contain.
    UnknownField,
    /// An `x.` id with no definition.
    CustomUndeclared,
    /// Two custom definitions share an id.
    CustomDuplicate,
    /// A custom definition's class is too low for its type.
    CustomClass,
    /// A param the field doesn't accept.
    ParamUnsupported,
    /// A param value outside the field's own limits.
    ParamValue,
}

impl ErrorCode {
    /// The wire code (`REQ_…`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "REQ_TOO_LARGE",
            Self::Json => "REQ_JSON",
            Self::SchemaId => "REQ_SCHEMA_ID",
            Self::Shape => "REQ_SHAPE",
            Self::DuplicateField => "REQ_DUPLICATE_FIELD",
            Self::UnknownField => "REQ_UNKNOWN_FIELD",
            Self::CustomUndeclared => "REQ_CUSTOM_UNDECLARED",
            Self::CustomDuplicate => "REQ_CUSTOM_DUPLICATE",
            Self::CustomClass => "REQ_CUSTOM_CLASS",
            Self::ParamUnsupported => "REQ_PARAM_UNSUPPORTED",
            Self::ParamValue => "REQ_PARAM_VALUE",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One validation error: a code and a JSON Pointer (`""` for document errors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestError {
    /// The code.
    pub code: ErrorCode,
    /// JSON Pointer (RFC 6901) to the offending value.
    pub path: String,
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            write!(f, "{}", self.code)
        } else {
            write!(f, "{} at {}", self.code, self.path)
        }
    }
}

impl core::error::Error for RequestError {}

/// Report category (selects the profile).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    /// `crash`
    Crash,
    /// `ui`
    Ui,
    /// `performance`
    Performance,
    /// `data-integrity`
    DataIntegrity,
    /// `network`
    Network,
    /// `install`
    Install,
    /// `security` (never sent to a public destination)
    Security,
    /// `custom`
    Custom,
}

impl Category {
    /// Parses a wire name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "crash" => Self::Crash,
            "ui" => Self::Ui,
            "performance" => Self::Performance,
            "data-integrity" => Self::DataIntegrity,
            "network" => Self::Network,
            "install" => Self::Install,
            "security" => Self::Security,
            "custom" => Self::Custom,
            _ => return None,
        })
    }

    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Crash => "crash",
            Self::Ui => "ui",
            Self::Performance => "performance",
            Self::DataIntegrity => "data-integrity",
            Self::Network => "network",
            Self::Install => "install",
            Self::Security => "security",
            Self::Custom => "custom",
        }
    }
}

/// How findings affect `submit()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Policy {
    /// Findings are returned; the host decides (the default).
    #[default]
    Warn,
    /// Findings block submission.
    Strict,
    /// Fields are trimmed to what the profile allows.
    AutoTrim,
}

impl Policy {
    /// Parses a wire name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "warn" => Self::Warn,
            "strict" => Self::Strict,
            "auto-trim" => Self::AutoTrim,
            _ => return None,
        })
    }

    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Strict => "strict",
            Self::AutoTrim => "auto-trim",
        }
    }
}

/// Parameters of one requested field. In a normalized [`Request`], defaults are filled in.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Params {
    /// Granularity level.
    pub granularity: Option<String>,
    /// Line count.
    pub lines: Option<u32>,
    /// Time window in seconds.
    pub window_seconds: Option<u32>,
    /// Size cap in bytes (always present once normalized).
    pub max_bytes: Option<u32>,
}

impl Params {
    fn given(&self) -> impl Iterator<Item = Param> {
        [
            self.granularity.as_ref().map(|_| Param::Granularity),
            self.lines.map(|_| Param::Lines),
            self.window_seconds.map(|_| Param::WindowSeconds),
            self.max_bytes.map(|_| Param::MaxBytes),
        ]
        .into_iter()
        .flatten()
    }
}

/// One requested field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRequest {
    /// The field id (standard or `x.<app>.<name>`).
    pub id: String,
    /// Why it is needed, if the host said.
    pub purpose: Option<String>,
    /// Its parameters.
    pub params: Params,
}

/// A host-defined field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomField {
    /// `x.<app>.<name>`
    pub id: String,
    /// Sensitivity class.
    pub class: Class,
    /// Value type (never `attachment`).
    pub value_type: ValueType,
    /// Plain-language meaning, shown in the notice.
    pub description: String,
    /// Allowed values, for `enum` (empty when not given).
    pub values: Vec<String>,
    /// Allowed media types, for `binary` (empty when not given).
    pub media_types: Vec<String>,
    /// The definition's own size cap.
    pub max_bytes: Option<u32>,
}

impl CustomField {
    /// The cap a field using this definition gets when it asks for none, and the most it may ask
    /// for.
    #[must_use]
    pub fn effective_max_bytes(&self) -> u32 {
        self.max_bytes
            .unwrap_or(if self.value_type == ValueType::Binary {
                CUSTOM_BINARY_DEFAULT_MAX_BYTES
            } else {
                CUSTOM_DEFAULT_MAX_BYTES
            })
    }
}

/// A validated request in normalized form (spec/request.md#normalized-form).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The category.
    pub category: Category,
    /// The fields, in request order, with defaults filled in.
    pub fields: Vec<FieldRequest>,
    /// The host's field definitions, in request order.
    pub custom_fields: Vec<CustomField>,
    /// Payload budget in bytes.
    pub budget_max_bytes: u32,
    /// Findings policy.
    pub policy: Policy,
}

impl Request {
    /// Validates a request document (both passes) and returns its normalized form.
    ///
    /// # Errors
    /// Every [`RequestError`], sorted by path then code; a document error is always alone.
    pub fn parse(document: &[u8], catalog: &Catalog) -> Result<Self, Vec<RequestError>> {
        if document.len() > icereport_spec::MAX_REQUEST_BYTES {
            return Err(vec![doc_error(ErrorCode::TooLarge)]);
        }
        let value = json::parse_bytes(document).map_err(|_| vec![doc_error(ErrorCode::Json)])?;
        Self::from_value(&value, catalog)
    }

    /// Validates an already-parsed request (pass 1 from the schema-id check on, then pass 2).
    /// The size and JSON checks apply to documents; use [`Request::parse`] for those.
    ///
    /// # Errors
    /// As [`Request::parse`].
    pub fn from_value(value: &Value, catalog: &Catalog) -> Result<Self, Vec<RequestError>> {
        if value.get("schema").and_then(Value::as_str) != Some(icereport_spec::REQUEST_SCHEMA_ID) {
            return Err(vec![doc_error(ErrorCode::SchemaId)]);
        }
        let raw = shape(value).ok_or_else(|| vec![doc_error(ErrorCode::Shape)])?;
        let errors = semantics(&raw, catalog);
        if errors.is_empty() {
            Ok(normalize(raw, catalog))
        } else {
            Err(errors)
        }
    }

    /// The normalized form as JSON, as `validate` vectors compare it.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let fields = self
            .fields
            .iter()
            .map(|f| {
                let mut m = vec![("id".to_owned(), Value::string(&f.id))];
                if let Some(p) = &f.purpose {
                    m.push(("purpose".to_owned(), Value::string(p)));
                }
                let mut params = Vec::new();
                if let Some(g) = &f.params.granularity {
                    params.push(("granularity".to_owned(), Value::string(g)));
                }
                if let Some(n) = f.params.lines {
                    params.push(("lines".to_owned(), Value::integer(n.into())));
                }
                if let Some(n) = f.params.window_seconds {
                    params.push(("window_seconds".to_owned(), Value::integer(n.into())));
                }
                if let Some(n) = f.params.max_bytes {
                    params.push(("max_bytes".to_owned(), Value::integer(n.into())));
                }
                m.push(("params".to_owned(), Value::Object(params)));
                Value::Object(m)
            })
            .collect();
        let custom = self
            .custom_fields
            .iter()
            .map(|c| {
                let mut m = vec![
                    ("id".to_owned(), Value::string(&c.id)),
                    ("class".to_owned(), Value::string(c.class.as_str())),
                    (
                        "type".to_owned(),
                        Value::string(value_type_name(c.value_type)),
                    ),
                    ("description".to_owned(), Value::string(&c.description)),
                ];
                if !c.values.is_empty() {
                    m.push(("values".to_owned(), string_array(&c.values)));
                }
                if !c.media_types.is_empty() {
                    m.push(("media_types".to_owned(), string_array(&c.media_types)));
                }
                if let Some(n) = c.max_bytes {
                    m.push(("max_bytes".to_owned(), Value::integer(n.into())));
                }
                Value::Object(m)
            })
            .collect();
        Value::Object(vec![
            (
                "schema".to_owned(),
                Value::string(icereport_spec::REQUEST_SCHEMA_ID),
            ),
            ("category".to_owned(), Value::string(self.category.as_str())),
            ("fields".to_owned(), Value::Array(fields)),
            ("custom_fields".to_owned(), Value::Array(custom)),
            (
                "budget".to_owned(),
                Value::Object(vec![(
                    "max_bytes".to_owned(),
                    Value::integer(self.budget_max_bytes.into()),
                )]),
            ),
            ("policy".to_owned(), Value::string(self.policy.as_str())),
        ])
    }

    /// The definition of a custom field id, if the request has one (the first, if repeated).
    #[must_use]
    pub fn custom_field(&self, id: &str) -> Option<&CustomField> {
        self.custom_fields.iter().find(|c| c.id == id)
    }
}

fn string_array(items: &[String]) -> Value {
    Value::Array(items.iter().map(Value::string).collect())
}

fn value_type_name(t: ValueType) -> &'static str {
    match t {
        ValueType::Enum => "enum",
        ValueType::Integer => "integer",
        ValueType::Boolean => "boolean",
        ValueType::Version => "version",
        ValueType::Token => "token",
        ValueType::TokenList => "token_list",
        ValueType::Text => "text",
        ValueType::Log => "log",
        ValueType::Stacktrace => "stacktrace",
        ValueType::Json => "json",
        ValueType::Attachment => "attachment",
        ValueType::Binary => "binary",
    }
}

fn doc_error(code: ErrorCode) -> RequestError {
    RequestError {
        code,
        path: String::new(),
    }
}

// ---------------------------------------------------------------------------------------------
// Pass 1: the JSON Schema (spec/schema/request-1.schema.json), written out.

/// A request that passed the schema, before defaults.
struct Raw {
    category: Category,
    fields: Vec<FieldRequest>,
    custom_fields: Vec<CustomField>,
    budget: Option<u32>,
    policy: Option<Policy>,
}

/// Members of an object, if `v` is an object whose keys are all in `allowed` and include all of
/// `required`.
fn closed<'v>(v: &'v Value, allowed: &[&str], required: &[&str]) -> Option<&'v [(String, Value)]> {
    let members = v.as_object()?;
    if !members.iter().all(|(k, _)| allowed.contains(&k.as_str())) {
        return None;
    }
    if !required.iter().all(|r| members.iter().any(|(k, _)| k == r)) {
        return None;
    }
    Some(members)
}

/// An integer (JSON Schema's sense: `5.0` counts) within `min..=max`.
fn int_in(v: &Value, min: u32, max: u32) -> Option<u32> {
    let Value::Number(n) = v else { return None };
    if !n.is_integral() {
        return None;
    }
    let x = n.as_f64();
    if x < f64::from(min) || x > f64::from(max) {
        return None;
    }
    // Integral and within u32 bounds, so exact.
    n.as_safe_integer().and_then(|i| u32::try_from(i).ok())
}

/// A string of `min..=max` code points (JSON Schema's `minLength`/`maxLength`).
fn str_len(v: &Value, min: usize, max: usize) -> Option<&str> {
    let s = v.as_str()?;
    let n = s.chars().count();
    (min..=max).contains(&n).then_some(s)
}

/// `[a-z][a-z0-9_]*`
fn is_segment(s: &str) -> bool {
    let mut b = s.bytes();
    matches!(b.next(), Some(b'a'..=b'z'))
        && b.all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// `^([a-wyz][a-z0-9_]*|x[a-z0-9_]+)(\.[a-z][a-z0-9_]*)+$`: two or more segments, the first not
/// exactly `x`.
#[must_use]
pub fn is_standard_id(s: &str) -> bool {
    let mut parts = s.split('.');
    let first = parts.next().unwrap_or_default();
    let rest: Vec<&str> = parts.collect();
    is_segment(first) && first != "x" && !rest.is_empty() && rest.iter().all(|p| is_segment(p))
}

/// `^x\.[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`: `x`, then two or more segments.
#[must_use]
pub fn is_custom_id(s: &str) -> bool {
    let mut parts = s.split('.');
    let first = parts.next().unwrap_or_default();
    let rest: Vec<&str> = parts.collect();
    first == "x" && rest.len() >= 2 && rest.iter().all(|p| is_segment(p))
}

fn field_id(v: &Value) -> Option<&str> {
    let s = str_len(v, 0, 96)?;
    (is_standard_id(s) || is_custom_id(s)).then_some(s)
}

/// `^[a-z][a-z0-9_]{0,31}$`
fn is_level_id(s: &str) -> bool {
    s.len() <= 32 && is_segment(s)
}

/// `^[a-z0-9][a-z0-9_.+-]{0,63}$`
fn is_enum_value(s: &str) -> bool {
    let mut b = s.bytes();
    s.len() <= 64
        && matches!(b.next(), Some(b'a'..=b'z' | b'0'..=b'9'))
        && b.all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'+' | b'-'))
}

/// `^x_[a-z0-9_]{1,62}$`
fn is_extension_name(s: &str) -> bool {
    s.len() >= 3
        && s.len() <= 64
        && s.starts_with("x_")
        && s.bytes()
            .skip(2)
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// A string array of `min..=max` unique items, each passing `item`.
fn unique_strings(
    v: &Value,
    min: usize,
    max: usize,
    item: impl Fn(&str) -> bool,
) -> Option<Vec<String>> {
    let items = v.as_array()?;
    if !(min..=max).contains(&items.len()) {
        return None;
    }
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for i in items {
        let s = i.as_str()?;
        if !item(s) || out.iter().any(|o| o == s) {
            return None;
        }
        out.push(s.to_owned());
    }
    Some(out)
}

fn params(v: &Value) -> Option<Params> {
    let members = closed(
        v,
        &["granularity", "lines", "window_seconds", "max_bytes"],
        &[],
    )?;
    if members.is_empty() {
        return None; // minProperties 1
    }
    let mut p = Params::default();
    for (k, val) in members {
        match k.as_str() {
            "granularity" => {
                let s = val.as_str()?;
                if !is_level_id(s) {
                    return None;
                }
                p.granularity = Some(s.to_owned());
            }
            "lines" => p.lines = Some(int_in(val, 1, 5000)?),
            "window_seconds" => p.window_seconds = Some(int_in(val, 1, 86_400)?),
            _ => p.max_bytes = Some(int_in(val, 64, 1_048_576)?),
        }
    }
    Some(p)
}

fn field_request(v: &Value) -> Option<FieldRequest> {
    closed(v, &["id", "purpose", "params"], &["id"])?;
    let id = field_id(v.get("id")?)?.to_owned();
    let purpose = match v.get("purpose") {
        None => None,
        Some(p) => Some(str_len(p, 1, 280)?.to_owned()),
    };
    let params = match v.get("params") {
        None => Params::default(),
        Some(p) => params(p)?,
    };
    Some(FieldRequest {
        id,
        purpose,
        params,
    })
}

fn custom_field(v: &Value) -> Option<CustomField> {
    closed(
        v,
        &[
            "id",
            "class",
            "type",
            "description",
            "values",
            "media_types",
            "max_bytes",
        ],
        &["id", "class", "type", "description"],
    )?;
    let id = str_len(v.get("id")?, 0, 96)?;
    if !is_custom_id(id) {
        return None;
    }
    let class = Class::parse(v.get("class")?.as_str()?)?;
    let value_type = ValueType::parse(v.get("type")?.as_str()?)?;
    if value_type == ValueType::Attachment {
        return None;
    }
    let description = str_len(v.get("description")?, 1, 280)?.to_owned();
    let values = match v.get("values") {
        None => Vec::new(),
        Some(x) => unique_strings(x, 1, 64, is_enum_value)?,
    };
    let media_types = match v.get("media_types") {
        None => Vec::new(),
        Some(x) => unique_strings(x, 1, 8, |s| {
            matches!(s, "image/png" | "image/jpeg" | "image/webp")
        })?,
    };
    let max_bytes = match v.get("max_bytes") {
        None => None,
        Some(x) => Some(int_in(x, 64, 1_048_576)?),
    };
    if value_type == ValueType::Enum && values.is_empty() {
        return None;
    }
    if value_type == ValueType::Binary && media_types.is_empty() {
        return None;
    }
    Some(CustomField {
        id: id.to_owned(),
        class,
        value_type,
        description,
        values,
        media_types,
        max_bytes,
    })
}

fn shape(v: &Value) -> Option<Raw> {
    closed(
        v,
        &[
            "schema",
            "category",
            "fields",
            "custom_fields",
            "budget",
            "policy",
            "extensions",
        ],
        &["schema", "category", "fields"],
    )?;
    let category = Category::parse(v.get("category")?.as_str()?)?;
    let field_values = v.get("fields")?.as_array()?;
    if !(1..=64).contains(&field_values.len()) {
        return None;
    }
    let fields = field_values
        .iter()
        .map(field_request)
        .collect::<Option<Vec<_>>>()?;
    let custom_fields = match v.get("custom_fields") {
        None => Vec::new(),
        Some(c) => {
            let items = c.as_array()?;
            if items.len() > 32 {
                return None;
            }
            items.iter().map(custom_field).collect::<Option<Vec<_>>>()?
        }
    };
    let budget = match v.get("budget") {
        None => None,
        Some(b) => {
            closed(b, &["max_bytes"], &[])?;
            match b.get("max_bytes") {
                None => None,
                Some(m) => Some(int_in(m, 1024, 1_048_576)?),
            }
        }
    };
    let policy = match v.get("policy") {
        None => None,
        Some(p) => Some(Policy::parse(p.as_str()?)?),
    };
    if let Some(ext) = v.get("extensions") {
        let members = ext.as_object()?;
        if members.len() > 16 || !members.iter().all(|(k, _)| is_extension_name(k)) {
            return None;
        }
    }
    Some(Raw {
        category,
        fields,
        custom_fields,
        budget,
        policy,
    })
}

// ---------------------------------------------------------------------------------------------
// Pass 2: semantics.

fn push(errors: &mut Vec<RequestError>, code: ErrorCode, path: String) {
    errors.push(RequestError { code, path });
}

fn semantics(raw: &Raw, catalog: &Catalog) -> Vec<RequestError> {
    let mut errors = Vec::new();

    for (n, c) in raw.custom_fields.iter().enumerate() {
        if raw.custom_fields[..n].iter().any(|p| p.id == c.id) {
            push(
                &mut errors,
                ErrorCode::CustomDuplicate,
                format!("/custom_fields/{n}/id"),
            );
        }
        if c.class < c.value_type.minimum_class() {
            push(
                &mut errors,
                ErrorCode::CustomClass,
                format!("/custom_fields/{n}/class"),
            );
        }
    }

    for (n, f) in raw.fields.iter().enumerate() {
        let id_path = format!("/fields/{n}/id");
        if raw.fields[..n].iter().any(|p| p.id == f.id) {
            push(&mut errors, ErrorCode::DuplicateField, id_path.clone());
        }
        let param_path = |p: Param| format!("/fields/{n}/params/{}", p.as_str());
        if is_custom_id(&f.id) {
            let Some(def) = raw.custom_fields.iter().find(|c| c.id == f.id) else {
                push(&mut errors, ErrorCode::CustomUndeclared, id_path);
                continue;
            };
            for p in f.params.given() {
                if p != Param::MaxBytes {
                    push(&mut errors, ErrorCode::ParamUnsupported, param_path(p));
                }
            }
            if f.params
                .max_bytes
                .is_some_and(|m| m > def.effective_max_bytes())
            {
                push(
                    &mut errors,
                    ErrorCode::ParamValue,
                    param_path(Param::MaxBytes),
                );
            }
        } else {
            let Some(entry) = catalog.get(&f.id) else {
                push(&mut errors, ErrorCode::UnknownField, id_path);
                continue;
            };
            for p in f.params.given() {
                if !entry.accepts(p) {
                    push(&mut errors, ErrorCode::ParamUnsupported, param_path(p));
                    continue;
                }
                let bad = match p {
                    Param::Granularity => f.params.granularity.as_deref().is_some_and(|g| {
                        entry
                            .granularity
                            .as_ref()
                            .and_then(|l| l.position(g))
                            .is_none()
                    }),
                    Param::Lines => f
                        .params
                        .lines
                        .is_some_and(|l| entry.max_lines.is_some_and(|m| l > m)),
                    Param::WindowSeconds => false,
                    Param::MaxBytes => f.params.max_bytes.is_some_and(|m| m > entry.max_bytes),
                };
                if bad {
                    push(&mut errors, ErrorCode::ParamValue, param_path(p));
                }
            }
        }
    }

    errors.sort_by(|a, b| {
        a.path
            .as_bytes()
            .cmp(b.path.as_bytes())
            .then_with(|| a.code.as_str().cmp(b.code.as_str()))
    });
    errors
}

// ---------------------------------------------------------------------------------------------
// Normalization.

fn normalize(raw: Raw, catalog: &Catalog) -> Request {
    let Raw {
        category,
        mut fields,
        custom_fields,
        budget,
        policy,
    } = raw;
    for f in &mut fields {
        if is_custom_id(&f.id) {
            if let Some(def) = custom_fields.iter().find(|c| c.id == f.id) {
                f.params.max_bytes.get_or_insert(def.effective_max_bytes());
            }
        } else if let Some(entry) = catalog.get(&f.id) {
            if let Some(ladder) = &entry.granularity {
                f.params
                    .granularity
                    .get_or_insert_with(|| ladder.levels[ladder.default].id.clone());
            }
            if let Some(lines) = entry.default_lines {
                f.params.lines.get_or_insert(lines);
            }
            f.params.max_bytes.get_or_insert(entry.max_bytes);
        }
    }
    Request {
        category,
        fields,
        custom_fields,
        budget_max_bytes: budget.unwrap_or(DEFAULT_BUDGET),
        policy: policy.unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_patterns() {
        assert!(is_standard_id("app.version"));
        assert!(is_standard_id("xy.thing"));
        assert!(!is_standard_id("x.thing"));
        assert!(!is_standard_id("app"));
        assert!(!is_standard_id("App.version"));
        assert!(!is_standard_id("app..version"));
        assert!(!is_standard_id("app.version\n"));
        assert!(is_custom_id("x.demo.thing"));
        assert!(is_custom_id("x.demo.thing.more"));
        assert!(!is_custom_id("x.thing"));
        assert!(!is_custom_id("x.demo.9thing"));
    }

    #[test]
    fn small_patterns() {
        assert!(is_level_id("a"));
        assert!(is_level_id(&"a".repeat(32)));
        assert!(!is_level_id(&"a".repeat(33)));
        assert!(is_enum_value("10"));
        assert!(is_enum_value("a.b+c-d_e"));
        assert!(!is_enum_value("-a"));
        assert!(is_extension_name("x_a"));
        assert!(!is_extension_name("x_"));
        assert!(!is_extension_name("x_A"));
        assert!(!is_extension_name(&format!("x_{}", "a".repeat(63))));
    }

    #[test]
    fn integers_accept_integral_floats() {
        let cat = Catalog::standard().expect("catalog");
        let doc = br#"{"schema":"icereport.request/1","category":"crash","fields":[{"id":"log.tail","params":{"lines":20.0}}],"budget":{"max_bytes":4096.0}}"#;
        let r = Request::parse(doc, &cat).expect("valid");
        assert_eq!(r.fields[0].params.lines, Some(20));
        assert_eq!(r.budget_max_bytes, 4096);
        let bad = br#"{"schema":"icereport.request/1","category":"crash","fields":[{"id":"log.tail","params":{"lines":20.5}}]}"#;
        assert_eq!(
            Request::parse(bad, &cat).expect_err("not an integer"),
            vec![doc_error(ErrorCode::Shape)]
        );
    }

    #[test]
    fn custom_max_bytes_is_capped_by_its_definition() {
        let cat = Catalog::standard().expect("catalog");
        let doc = br#"{"schema":"icereport.request/1","category":"custom","fields":[{"id":"x.demo.note","params":{"max_bytes":5000}}],"custom_fields":[{"id":"x.demo.note","class":"S2","type":"text","description":"A note"}]}"#;
        assert_eq!(
            Request::parse(doc, &cat).expect_err("over the default cap"),
            vec![RequestError {
                code: ErrorCode::ParamValue,
                path: "/fields/0/params/max_bytes".into()
            }]
        );
    }
}
