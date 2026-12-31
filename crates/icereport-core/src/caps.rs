// SPDX-License-Identifier: MIT OR Apache-2.0
//! Caps intake (spec/caps.md): the allowlists for attachments from the Caps libraries.
//!
//! Everything a Caps library returns is raw, its own redaction included (owner's rule, 30 Dec
//! 2026). An attachment is rebuilt from its allowlist: only listed members are copied, so a
//! member the allowlist doesn't name never reaches the scrubber's output. Identifiers (device
//! ids, serials, Bluetooth addresses, container ids, sink keys, and the libraries' own hashes of
//! them) are replaced by per-report pseudonyms. The full JSON scrub then runs over what is left.

use crate::detect::PiiType;
use crate::json::{self, Value};
use crate::scrub::Scrubber;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// The allowlist document id.
pub const ALLOWLIST_SCHEMA_ID: &str = "icereport.caps-allowlist/1";

/// The ledger detector name for an identifier the allowlist replaced.
pub const DETECTOR: &str = "caps.id";

/// Members a technical subtree never keeps: where a value came from, and free text.
const TECH_STRIP: [&str; 10] = [
    "provenance",
    "detail",
    "evidence",
    "description",
    "text",
    "reference",
    "raw",
    "label",
    "path",
    "syspath",
];

/// Longest string a technical subtree keeps.
const TECH_MAX_STRING: usize = 64;

/// A technical string with this many hex digits in a row is dropped: it may be a serial, a
/// hash or raw bytes (raw EDID as hex, CAPS-3), never a capability.
const TECH_MAX_HEX: usize = 12;

/// The longest run of ASCII hex digits in `s`.
fn hex_run(s: &str) -> usize {
    let (mut best, mut run) = (0, 0);
    for b in s.bytes() {
        run = if b.is_ascii_hexdigit() { run + 1 } else { 0 };
        best = best.max(run);
    }
    best
}

/// Deepest nesting the interpreter follows (inputs are already capped at 32).
const MAX_DEPTH: usize = 64;

/// One allowlist rule (spec/caps.md#rules).
#[derive(Debug)]
enum Rule {
    Scalar,
    Token,
    Text,
    Tech,
    CecAddress,
    Name,
    Id(PiiType),
    Object {
        members: Vec<(String, Rule)>,
        required: Vec<String>,
        device: bool,
    },
    Array(Box<Rule>),
    Value(Box<Rule>),
    Tagged {
        tag: String,
        variants: Vec<(String, Variant)>,
    },
    Either(Vec<Rule>),
    Ref(String),
}

#[derive(Debug)]
enum Variant {
    Members(Vec<(String, Rule)>),
    Whole(Rule),
}

/// A parsed allowlist for one attachment format.
#[derive(Debug)]
pub struct Allowlist {
    format: String,
    defs: BTreeMap<String, Rule>,
    root: Rule,
}

/// Why an allowlist document didn't parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistError(pub String);

fn err<T>(msg: impl Into<String>) -> Result<T, AllowlistError> {
    Err(AllowlistError(msg.into()))
}

fn parse_members(v: &Value, at: &str) -> Result<Vec<(String, Rule)>, AllowlistError> {
    let Some(members) = v.as_object() else {
        return err(format!("{at}: members must be an object"));
    };
    members
        .iter()
        .map(|(k, r)| Ok((k.clone(), parse_rule(r, &format!("{at}/{k}"))?)))
        .collect()
}

fn parse_rule(v: &Value, at: &str) -> Result<Rule, AllowlistError> {
    if let Some(s) = v.as_str() {
        return Ok(match s {
            "scalar" => Rule::Scalar,
            "token" => Rule::Token,
            "text" => Rule::Text,
            "tech" => Rule::Tech,
            "cec_address" => Rule::CecAddress,
            "name" => Rule::Name,
            _ => return err(format!("{at}: unknown rule {s:?}")),
        });
    }
    let Some(obj) = v.as_object() else {
        return err(format!("{at}: a rule is a string or an object"));
    };
    let keys: Vec<&str> = obj.iter().map(|(k, _)| k.as_str()).collect();
    let Some((main, body)) = obj
        .iter()
        .find(|(k, _)| k != "required")
        .map(|(k, b)| (k.as_str(), b))
    else {
        return err(format!("{at}: an empty rule"));
    };
    match main {
        "object" | "device" => {
            let mut required = Vec::new();
            if let Some(r) = v.get("required") {
                for item in r.as_array().unwrap_or_default() {
                    let Some(s) = item.as_str() else {
                        return err(format!("{at}: required lists member names"));
                    };
                    required.push(s.to_owned());
                }
            }
            if keys.iter().any(|k| *k != main && *k != "required") {
                return err(format!("{at}: unexpected members {keys:?}"));
            }
            let members = parse_members(body, at)?;
            if let Some(missing) = required
                .iter()
                .find(|r| !members.iter().any(|(k, _)| k == *r))
            {
                return err(format!("{at}: required member {missing:?} has no rule"));
            }
            Ok(Rule::Object {
                members,
                required,
                device: main == "device",
            })
        }
        _ if keys.len() != 1 => err(format!("{at}: unexpected members {keys:?}")),
        "array" => Ok(Rule::Array(Box::new(parse_rule(body, at)?))),
        "value" => Ok(Rule::Value(Box::new(parse_rule(body, at)?))),
        "ref" => match body.as_str() {
            Some(name) => Ok(Rule::Ref(name.to_owned())),
            None => err(format!("{at}: ref names a definition")),
        },
        "id" => match body.as_str() {
            Some("ID") => Ok(Rule::Id(PiiType::Id)),
            Some("MAC") => Ok(Rule::Id(PiiType::Mac)),
            _ => err(format!("{at}: id is \"ID\" or \"MAC\"")),
        },
        "either" => {
            let alts = body.as_array().unwrap_or_default();
            if alts.len() < 2 {
                return err(format!("{at}: either needs two or more rules"));
            }
            alts.iter()
                .enumerate()
                .map(|(i, r)| parse_rule(r, &format!("{at}/{i}")))
                .collect::<Result<_, _>>()
                .map(Rule::Either)
        }
        "tagged" => {
            let Some(tag) = body.get("tag").and_then(Value::as_str) else {
                return err(format!("{at}: tagged needs a tag"));
            };
            let Some(vs) = body.get("variants").and_then(Value::as_object) else {
                return err(format!("{at}: tagged needs variants"));
            };
            let mut variants = Vec::with_capacity(vs.len());
            for (name, r) in vs {
                let vat = format!("{at}/{name}");
                let variant = if r.as_object().is_some() {
                    Variant::Members(parse_members(r, &vat)?)
                } else {
                    Variant::Whole(parse_rule(r, &vat)?)
                };
                variants.push((name.clone(), variant));
            }
            Ok(Rule::Tagged {
                tag: tag.to_owned(),
                variants,
            })
        }
        _ => err(format!("{at}: unknown rule {main:?}")),
    }
}

impl Allowlist {
    /// Parses an allowlist document.
    ///
    /// # Errors
    /// When the document isn't a valid `icereport.caps-allowlist/1` or a `ref` names no
    /// definition.
    pub fn parse(text: &str) -> Result<Self, AllowlistError> {
        let doc = json::parse(text).map_err(|e| AllowlistError(format!("{e:?}")))?;
        if doc.get("schema").and_then(Value::as_str) != Some(ALLOWLIST_SCHEMA_ID) {
            return err("schema must be icereport.caps-allowlist/1");
        }
        let Some(format) = doc.get("format").and_then(Value::as_str) else {
            return err("format is missing");
        };
        let mut defs = BTreeMap::new();
        if let Some(d) = doc.get("defs") {
            let Some(d) = d.as_object() else {
                return err("defs must be an object");
            };
            for (name, r) in d {
                defs.insert(name.clone(), parse_rule(r, &format!("/defs/{name}"))?);
            }
        }
        let Some(root) = doc.get("root") else {
            return err("root is missing");
        };
        let root = parse_rule(root, "/root")?;
        let list = Self {
            format: format.to_owned(),
            defs,
            root,
        };
        list.check_refs(&list.root)?;
        for r in list.defs.values() {
            list.check_refs(r)?;
        }
        Ok(list)
    }

    fn check_refs(&self, r: &Rule) -> Result<(), AllowlistError> {
        match r {
            Rule::Ref(name) if !self.defs.contains_key(name) => {
                err(format!("ref {name:?} names no definition"))
            }
            Rule::Object { members, .. } => {
                members.iter().try_for_each(|(_, r)| self.check_refs(r))
            }
            Rule::Array(r) | Rule::Value(r) => self.check_refs(r),
            Rule::Either(rs) => rs.iter().try_for_each(|r| self.check_refs(r)),
            Rule::Tagged { variants, .. } => variants.iter().try_for_each(|(_, v)| match v {
                Variant::Members(ms) => ms.iter().try_for_each(|(_, r)| self.check_refs(r)),
                Variant::Whole(r) => self.check_refs(r),
            }),
            _ => Ok(()),
        }
    }

    /// The attachment format this allowlist is for.
    #[must_use]
    pub fn format(&self) -> &str {
        &self.format
    }
}

/// The allowlist documents in the spec, by format.
const DOCUMENTS: [(&str, &str); 2] = [
    (
        "inputcaps-report-v1",
        icereport_spec::CAPS_INPUTCAPS_REPORT_V1,
    ),
    (
        "displaycaps-report-v1",
        icereport_spec::CAPS_DISPLAYCAPS_REPORT_V1,
    ),
];

/// The formats that have an allowlist.
pub fn formats() -> impl Iterator<Item = &'static str> {
    DOCUMENTS.iter().map(|(f, _)| *f)
}

/// The allowlist for `format`; `None` when the spec has none (or, never in a tested build, when
/// it didn't parse: the attachment is then dropped, never passed through).
#[must_use]
pub fn allowlist(format: &str) -> Option<&'static Allowlist> {
    static PARSED: OnceLock<Vec<Option<Allowlist>>> = OnceLock::new();
    let parsed = PARSED.get_or_init(|| {
        DOCUMENTS
            .iter()
            .map(|(f, text)| Allowlist::parse(text).ok().filter(|a| a.format == *f))
            .collect()
    });
    DOCUMENTS
        .iter()
        .position(|(f, _)| *f == format)
        .and_then(|i| parsed[i].as_ref())
}

/// One identifier the allowlist replaced: where its placeholder is, never the original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replaced {
    /// JSON Pointer to the placeholder string in the rebuilt value.
    pub path: String,
    /// What it stood for.
    pub kind: PiiType,
    /// The placeholder's length in bytes.
    pub length: usize,
}

struct Cx<'s, 'k> {
    list: &'static Allowlist,
    scrubber: &'s mut Scrubber<'k>,
    replaced: Vec<Replaced>,
}

/// Rebuilds `v` from `list`; `None` when the value doesn't fit the allowlist's root.
pub fn intake(
    list: &'static Allowlist,
    v: &Value,
    scrubber: &mut Scrubber<'_>,
) -> Option<(Value, Vec<Replaced>)> {
    let mut cx = Cx {
        list,
        scrubber,
        replaced: Vec::new(),
    };
    let out = apply(&list.root, v, "", false, 0, &mut cx)?;
    Some((out, cx.replaced))
}

fn is_token(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=128).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'/' | b':' | b'+' | b'_' | b'-')
        })
}

fn pointer(path: &str, key: &str) -> String {
    format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"))
}

/// A device's transport, read as a plain value or inside a `Value` wrapper.
fn unwrapped(v: Option<&Value>) -> Option<&Value> {
    let v = v?;
    match v.get("state") {
        Some(_) => v.get("value"),
        None => Some(v),
    }
}

/// Whether a device object describes a Bluetooth device (CAPS-4): its transport is
/// `bluetooth`, or its bus type is 5 (BUS_BLUETOOTH).
fn is_bluetooth(v: &Value) -> bool {
    let transport = unwrapped(v.get("transport")).and_then(Value::as_str);
    let bus = unwrapped(v.get("identity").and_then(|i| i.get("bustype")))
        .and_then(Value::as_safe_integer);
    transport == Some("bluetooth") || bus == Some(5)
}

/// A CEC physical address as a number: an integer, or the dotted form `a.b.c.d` of four hex
/// digits (CAPS-2), so no address detector mistakes it for an IP address.
fn cec_address(v: &Value) -> Option<Value> {
    if let Some(n) = v.as_safe_integer() {
        return (0..=0xFFFF).contains(&n).then(|| Value::integer(n));
    }
    let s = v.as_str()?;
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut n = 0i64;
    for p in parts {
        let mut chars = p.chars();
        let (Some(c), None) = (chars.next(), chars.next()) else {
            return None;
        };
        n = n * 16 + i64::from(c.to_digit(16)?);
    }
    Some(Value::integer(n))
}

/// A copy of a scalar or string; `None` for arrays and objects. (`Value` is deliberately not
/// `Clone`: raw values are copied only where an allowlist rule keeps them.)
fn leaf(v: &Value) -> Option<Value> {
    match v {
        Value::Null => Some(Value::Null),
        Value::Bool(b) => Some(Value::Bool(*b)),
        Value::Number(n) => Some(Value::Number(*n)),
        Value::String(s) => Some(Value::String(s.clone())),
        Value::Array(_) | Value::Object(_) => None,
    }
}

fn tech(v: &Value, depth: usize) -> Option<Value> {
    if depth > MAX_DEPTH {
        return None;
    }
    match v {
        Value::Null | Value::Bool(_) | Value::Number(_) => leaf(v),
        Value::String(s) => {
            (s.len() <= TECH_MAX_STRING && is_token(s) && hex_run(s) < TECH_MAX_HEX)
                .then(|| Value::String(s.clone()))
        }
        Value::Array(items) => Some(Value::Array(
            items.iter().filter_map(|i| tech(i, depth + 1)).collect(),
        )),
        Value::Object(members) => {
            // A library's sensitive value never passes as a technical one.
            if v.get("clear").is_some() || v.get("redacted").is_some() {
                return None;
            }
            Some(Value::Object(
                members
                    .iter()
                    .filter(|(k, _)| !TECH_STRIP.contains(&k.as_str()))
                    .filter_map(|(k, val)| Some((k.clone(), tech(val, depth + 1)?)))
                    .collect(),
            ))
        }
    }
}

fn object(
    members: &[(String, Rule)],
    v: &Value,
    path: &str,
    bluetooth: bool,
    depth: usize,
    cx: &mut Cx<'_, '_>,
    keep_tag: Option<&str>,
) -> Option<Vec<(String, Value)>> {
    let input = v.as_object()?;
    let mut out = Vec::new();
    for (k, val) in input {
        if keep_tag == Some(k.as_str()) {
            out.push((k.clone(), leaf(val)?));
            continue;
        }
        let Some((_, rule)) = members.iter().find(|(m, _)| m == k) else {
            continue;
        };
        if let Some(kept) = apply(rule, val, &pointer(path, k), bluetooth, depth + 1, cx) {
            out.push((k.clone(), kept));
        }
    }
    Some(out)
}

fn apply(
    rule: &Rule,
    v: &Value,
    path: &str,
    bluetooth: bool,
    depth: usize,
    cx: &mut Cx<'_, '_>,
) -> Option<Value> {
    if depth > MAX_DEPTH {
        return None;
    }
    if matches!(v, Value::Null) {
        return Some(Value::Null);
    }
    match rule {
        Rule::Scalar => matches!(v, Value::Bool(_) | Value::Number(_))
            .then(|| leaf(v))
            .flatten(),
        Rule::Token => match v {
            Value::Bool(_) | Value::Number(_) => leaf(v),
            Value::String(s) if is_token(s) => leaf(v),
            _ => None,
        },
        Rule::Text => leaf(v),
        Rule::Tech => tech(v, depth),
        Rule::CecAddress => cec_address(v),
        Rule::Name => {
            if bluetooth {
                return None;
            }
            match v {
                Value::String(_) => leaf(v),
                Value::Object(m) if m.len() == 1 && m[0].0 == "plain" => {
                    let s = m[0].1.as_str()?;
                    Some(Value::Object(vec![("plain".to_owned(), Value::string(s))]))
                }
                _ => None,
            }
        }
        Rule::Id(kind) => {
            let (kind, raw) = match v {
                Value::String(s) => (*kind, s.as_str()),
                Value::Object(_) => {
                    let kind = if v.get("kind").and_then(Value::as_str) == Some("bluetooth_address")
                    {
                        PiiType::Mac
                    } else {
                        *kind
                    };
                    match (v.get("clear"), v.get("redacted")) {
                        (Some(Value::String(s)), None) => (kind, s.as_str()),
                        // A masked value says nothing to re-key.
                        (None, Some(Value::String(s))) if s != "redacted" => (kind, s.as_str()),
                        _ => return None,
                    }
                }
                _ => return None,
            };
            if raw.is_empty() {
                return None;
            }
            let placeholder = cx.scrubber.pseudonym(kind, raw);
            cx.replaced.push(Replaced {
                path: path.to_owned(),
                kind,
                length: placeholder.len(),
            });
            Some(Value::String(placeholder))
        }
        Rule::Object {
            members,
            required,
            device,
        } => {
            let bluetooth = if *device { is_bluetooth(v) } else { bluetooth };
            let out = object(members, v, path, bluetooth, depth, cx, None)?;
            let mut out = Value::Object(out);
            if required.iter().all(|r| out.get(r).is_some()) {
                Some(out)
            } else {
                crate::prepare::wipe(&mut out);
                None
            }
        }
        Rule::Array(item) => {
            let items = v.as_array()?;
            let mut out = Vec::with_capacity(items.len());
            for i in items {
                let at = format!("{path}/{}", out.len());
                if let Some(kept) = apply(item, i, &at, bluetooth, depth + 1, cx) {
                    out.push(kept);
                }
            }
            Some(Value::Array(out))
        }
        Rule::Value(inner) => {
            let state = v.get("state")?.as_str().filter(|s| is_token(s))?;
            let mut out = vec![("state".to_owned(), Value::string(state))];
            for key in ["confidence", "reason"] {
                if let Some(s) = v.get(key).and_then(Value::as_str).filter(|s| is_token(s)) {
                    out.push((key.to_owned(), Value::string(s)));
                }
            }
            if let Some(val) = v.get("value") {
                let kept = apply(
                    inner,
                    val,
                    &pointer(path, "value"),
                    bluetooth,
                    depth + 1,
                    cx,
                )?;
                out.push(("value".to_owned(), kept));
            }
            Some(Value::Object(out))
        }
        Rule::Tagged { tag, variants } => {
            let name = v.get(tag)?.as_str()?;
            let (_, variant) = variants.iter().find(|(n, _)| n == name)?;
            match variant {
                Variant::Members(ms) => {
                    object(ms, v, path, bluetooth, depth, cx, Some(tag)).map(Value::Object)
                }
                Variant::Whole(r) => apply(r, v, path, bluetooth, depth + 1, cx),
            }
        }
        Rule::Either(alts) => alts
            .iter()
            .find_map(|r| apply(r, v, path, bluetooth, depth + 1, cx)),
        Rule::Ref(name) => {
            let list = cx.list;
            let r = list.defs.get(name)?;
            apply(r, v, path, bluetooth, depth + 1, cx)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spec_allowlist_parses() {
        for (format, text) in DOCUMENTS {
            let list = Allowlist::parse(text).unwrap_or_else(|e| panic!("{format}: {e:?}"));
            assert_eq!(list.format(), format);
            assert!(allowlist(format).is_some());
        }
    }

    #[test]
    fn cec_addresses_become_numbers() {
        assert_eq!(
            cec_address(&Value::string("1.0.0.0")),
            Some(Value::integer(0x1000))
        );
        assert_eq!(
            cec_address(&Value::string("2.1.f.0")),
            Some(Value::integer(0x21F0))
        );
        assert_eq!(
            cec_address(&Value::integer(4096)),
            Some(Value::integer(4096))
        );
        assert_eq!(cec_address(&Value::string("192.0.2.1")), None);
        assert_eq!(cec_address(&Value::integer(70_000)), None);
    }

    #[test]
    fn tech_drops_sensitive_values_and_free_text() {
        let v = json::parse(
            r#"{"a":1,"s":{"kind":"serial","redacted":"sha256:0123456789abcdef"},
                "provenance":{"source":{"kind":"file","path":"/sys/x"}},
                "name":"two words","ok":"hdmi","p":"/dev/input/event3"}"#,
        )
        .expect("json");
        let out = tech(&v, 0).expect("object");
        assert_eq!(
            json::to_canonical(&out).expect("canonical"),
            r#"{"a":1,"ok":"hdmi"}"#
        );
    }

    #[test]
    fn bad_documents_are_refused() {
        for (doc, why) in [
            (r#"{"schema":"x","format":"f","root":"tech"}"#, "schema"),
            (
                r#"{"schema":"icereport.caps-allowlist/1","format":"f","root":"nope"}"#,
                "rule",
            ),
            (
                r#"{"schema":"icereport.caps-allowlist/1","format":"f","root":{"ref":"x"}}"#,
                "ref",
            ),
            (
                r#"{"schema":"icereport.caps-allowlist/1","format":"f","root":{"object":{"a":"tech"},"required":["b"]}}"#,
                "required",
            ),
        ] {
            assert!(Allowlist::parse(doc).is_err(), "{why}");
        }
    }
}
