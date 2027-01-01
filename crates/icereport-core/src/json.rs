// SPDX-License-Identifier: MIT OR Apache-2.0
//! Strict JSON (RFC 8259) and canonical JSON (RFC 8785, JCS).
//!
//! The core parses requests itself rather than through a general-purpose library, because the
//! spec needs things such libraries don't give by default: duplicate keys are an error
//! (`REQ_JSON`), object member order is kept for error paths, nesting is bounded, and the canonical
//! form used by conformance vectors is produced byte for byte.
//!
//! Parse errors carry an offset and a fixed message, never the document's text, so they are safe
//! to log (raw values are never logged). What was parsed before the error is wiped (threat T17).

use crate::prepare::wipe;
use core::cmp::Ordering;
use core::fmt;
use zeroize::Zeroize;

/// Deepest nesting of arrays and objects the parser accepts. Deeper documents are refused with
/// [`ParseError`]; this bounds recursion (threat T40, resource exhaustion).
pub const MAX_DEPTH: usize = 128;

/// Largest integer magnitude an output may carry (2^53 − 1), so every language reads it exactly.
pub const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

/// A parsed JSON value. Object members keep their document order.
///
/// `Value` is deliberately not `Clone`: the same type carries raw report values in `prepare()`,
/// and raw values are never copied (CLAUDE.md engineering rules). Code that builds an output from
/// an input moves the parts it keeps.
#[derive(Debug, PartialEq)]
pub enum Value {
    /// `null`
    Null,
    /// `true` or `false`
    Bool(bool),
    /// A number. JSON has one number type; see [`Number`].
    Number(Number),
    /// A string, as Unicode scalar values.
    String(String),
    /// An array.
    Array(Vec<Value>),
    /// An object, members in document order, keys unique.
    Object(Vec<(String, Value)>),
}

/// A JSON number, held as an IEEE 754 double, which is what RFC 8785 and JSON Schema reason about.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Number(f64);

impl Number {
    /// A number from an integer. Callers keep integers within ±[`MAX_SAFE_INTEGER`].
    #[must_use]
    pub fn from_i64(n: i64) -> Self {
        // Exact for |n| ≤ 2^53, the only range the core produces.
        #[allow(clippy::cast_precision_loss)]
        Self(n as f64)
    }

    /// The value as a double.
    #[must_use]
    pub fn as_f64(self) -> f64 {
        self.0
    }

    /// The value as an integer, when it is one (JSON Schema's definition: no fractional part,
    /// so `5.0` counts) and lies within ±[`MAX_SAFE_INTEGER`].
    #[must_use]
    pub fn as_safe_integer(self) -> Option<i64> {
        let x = self.0;
        #[allow(clippy::cast_precision_loss)]
        let limit = MAX_SAFE_INTEGER as f64;
        if x.is_finite() && x.fract() == 0.0 && x.abs() <= limit {
            // In range and integral, so the cast is exact.
            #[allow(clippy::cast_possible_truncation)]
            Some(x as i64)
        } else {
            None
        }
    }

    /// Whether the value is integral (any magnitude), as JSON Schema's `integer` type means it.
    #[must_use]
    pub fn is_integral(self) -> bool {
        self.0.is_finite() && self.0.fract() == 0.0
    }
}

impl Value {
    /// The member `key` of an object, or `None` (also for non-objects).
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// The string, if this is one.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    /// The array's items, if this is one.
    #[must_use]
    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    /// The object's members, if this is one.
    #[must_use]
    pub fn as_object(&self) -> Option<&[(String, Value)]> {
        match self {
            Value::Object(members) => Some(members),
            _ => None,
        }
    }

    /// The integer, if this is a number that is a safe integer.
    #[must_use]
    pub fn as_safe_integer(&self) -> Option<i64> {
        match self {
            Value::Number(n) => n.as_safe_integer(),
            _ => None,
        }
    }

    /// A string value.
    #[must_use]
    pub fn string(s: impl Into<String>) -> Self {
        Value::String(s.into())
    }

    /// An integer value.
    #[must_use]
    pub fn integer(n: i64) -> Self {
        Value::Number(Number::from_i64(n))
    }
}

/// Why a document isn't accepted as JSON. Holds no document text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// Byte offset where the problem was found.
    pub offset: usize,
    /// What was wrong.
    pub kind: ParseErrorKind,
}

/// The kinds of [`ParseError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseErrorKind {
    /// The bytes are not UTF-8.
    NotUtf8,
    /// The document ended too early.
    UnexpectedEnd,
    /// A byte that can't start or continue a value here.
    UnexpectedByte,
    /// Text after the value.
    TrailingData,
    /// A number that doesn't follow RFC 8259's grammar.
    BadNumber,
    /// A bad escape, an unescaped control character, or a lone surrogate.
    BadString,
    /// The same key twice in one object.
    DuplicateKey,
    /// Nesting deeper than [`MAX_DEPTH`].
    TooDeep,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            ParseErrorKind::NotUtf8 => "not UTF-8",
            ParseErrorKind::UnexpectedEnd => "unexpected end of document",
            ParseErrorKind::UnexpectedByte => "unexpected character",
            ParseErrorKind::TrailingData => "data after the JSON value",
            ParseErrorKind::BadNumber => "malformed number",
            ParseErrorKind::BadString => "malformed string",
            ParseErrorKind::DuplicateKey => "duplicate object key",
            ParseErrorKind::TooDeep => "nesting too deep",
        };
        write!(f, "{what} at byte {}", self.offset)
    }
}

impl core::error::Error for ParseError {}

/// Parses a complete JSON document from bytes (RFC 8259, strict: UTF-8 without a byte-order mark,
/// no duplicate keys, no trailing data, nesting at most [`MAX_DEPTH`]).
///
/// # Errors
/// [`ParseError`] when the bytes aren't such a document.
pub fn parse_bytes(bytes: &[u8]) -> Result<Value, ParseError> {
    match core::str::from_utf8(bytes) {
        Ok(text) => parse(text),
        Err(e) => Err(ParseError {
            offset: e.valid_up_to(),
            kind: ParseErrorKind::NotUtf8,
        }),
    }
}

/// Parses a complete JSON document from text. See [`parse_bytes`].
///
/// # Errors
/// [`ParseError`] when the text isn't such a document.
pub fn parse(text: &str) -> Result<Value, ParseError> {
    let mut p = Parser {
        s: text,
        b: text.as_bytes(),
        i: 0,
    };
    p.ws();
    let mut v = p.value(0)?;
    p.ws();
    if p.i != p.b.len() {
        wipe(&mut v);
        return Err(p.err(ParseErrorKind::TrailingData));
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a str,
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn err(&self, kind: ParseErrorKind) -> ParseError {
        ParseError {
            offset: self.i,
            kind,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.i += 1;
        }
    }

    fn eat(&mut self, lit: &[u8]) -> Result<(), ParseError> {
        if self.b[self.i..].starts_with(lit) {
            self.i += lit.len();
            Ok(())
        } else if self.b.len() - self.i < lit.len() && lit.starts_with(&self.b[self.i..]) {
            self.i = self.b.len();
            Err(self.err(ParseErrorKind::UnexpectedEnd))
        } else {
            Err(self.err(ParseErrorKind::UnexpectedByte))
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, ParseError> {
        match self.peek() {
            None => Err(self.err(ParseErrorKind::UnexpectedEnd)),
            Some(b'n') => self.eat(b"null").map(|()| Value::Null),
            Some(b't') => self.eat(b"true").map(|()| Value::Bool(true)),
            Some(b'f') => self.eat(b"false").map(|()| Value::Bool(false)),
            Some(b'"') => {
                let mut out = String::new();
                match self.string(&mut out) {
                    Ok(()) => Ok(Value::String(out)),
                    Err(e) => {
                        out.zeroize();
                        Err(e)
                    }
                }
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'[') => {
                let mut items = Vec::new();
                match self.array(&mut items, depth + 1) {
                    Ok(()) => Ok(Value::Array(items)),
                    Err(e) => {
                        wipe(&mut Value::Array(items));
                        Err(e)
                    }
                }
            }
            Some(b'{') => {
                let mut members = Vec::new();
                match self.object(&mut members, depth + 1) {
                    Ok(()) => Ok(Value::Object(members)),
                    Err(e) => {
                        wipe(&mut Value::Object(members));
                        Err(e)
                    }
                }
            }
            Some(_) => Err(self.err(ParseErrorKind::UnexpectedByte)),
        }
    }

    /// Reads an array into `items`, which the caller wipes on an error.
    fn array(&mut self, items: &mut Vec<Value>, depth: usize) -> Result<(), ParseError> {
        if depth > MAX_DEPTH {
            return Err(self.err(ParseErrorKind::TooDeep));
        }
        self.i += 1; // [
        self.ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(());
        }
        loop {
            self.ws();
            items.push(self.value(depth)?);
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(());
                }
                None => return Err(self.err(ParseErrorKind::UnexpectedEnd)),
                Some(_) => return Err(self.err(ParseErrorKind::UnexpectedByte)),
            }
        }
    }

    /// Reads an object into `members`, which the caller wipes on an error.
    fn object(
        &mut self,
        members: &mut Vec<(String, Value)>,
        depth: usize,
    ) -> Result<(), ParseError> {
        if depth > MAX_DEPTH {
            return Err(self.err(ParseErrorKind::TooDeep));
        }
        let start = self.i;
        self.i += 1; // {
        self.ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(());
        }
        loop {
            self.ws();
            match self.peek() {
                Some(b'"') => {}
                None => return Err(self.err(ParseErrorKind::UnexpectedEnd)),
                Some(_) => return Err(self.err(ParseErrorKind::UnexpectedByte)),
            }
            // In `members` before it is read, so an error anywhere after this wipes it too.
            let n = members.len();
            members.push((String::new(), Value::Null));
            self.string(&mut members[n].0)?;
            self.ws();
            match self.peek() {
                Some(b':') => self.i += 1,
                None => return Err(self.err(ParseErrorKind::UnexpectedEnd)),
                Some(_) => return Err(self.err(ParseErrorKind::UnexpectedByte)),
            }
            self.ws();
            members[n].1 = self.value(depth)?;
            self.ws();
            match self.peek() {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    break;
                }
                None => return Err(self.err(ParseErrorKind::UnexpectedEnd)),
                Some(_) => return Err(self.err(ParseErrorKind::UnexpectedByte)),
            }
        }
        // Duplicate keys: sort the keys and compare neighbours (O(n log n), unlike pairwise).
        let mut keys: Vec<&str> = members.iter().map(|(k, _)| k.as_str()).collect();
        keys.sort_unstable();
        if keys.windows(2).any(|w| w[0] == w[1]) {
            return Err(ParseError {
                offset: start,
                kind: ParseErrorKind::DuplicateKey,
            });
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32, ParseError> {
        let mut n = 0u32;
        for _ in 0..4 {
            let d = match self.peek() {
                Some(c @ b'0'..=b'9') => u32::from(c - b'0'),
                Some(c @ b'a'..=b'f') => u32::from(c - b'a' + 10),
                Some(c @ b'A'..=b'F') => u32::from(c - b'A' + 10),
                None => return Err(self.err(ParseErrorKind::UnexpectedEnd)),
                Some(_) => return Err(self.err(ParseErrorKind::BadString)),
            };
            n = n * 16 + d;
            self.i += 1;
        }
        Ok(n)
    }

    /// The source length of the string starting here, up to its closing quote: at least its
    /// length once decoded, because no escape is shorter than what it stands for.
    fn string_len(&self) -> usize {
        let mut i = self.i;
        while let Some(c) = self.b.get(i) {
            match c {
                b'"' => break,
                b'\\' => i += 2,
                _ => i += 1,
            }
        }
        i.min(self.b.len()) - self.i
    }

    /// Reads a string into the empty `out`, which the caller wipes on an error.
    fn string(&mut self, out: &mut String) -> Result<(), ParseError> {
        self.i += 1; // opening quote
        // Never outgrown, so no half-built copy stays behind in a freed buffer.
        out.reserve_exact(self.string_len());
        let mut run = self.i; // start of the current unescaped run
        loop {
            let Some(c) = self.peek() else {
                return Err(self.err(ParseErrorKind::UnexpectedEnd));
            };
            match c {
                b'"' => {
                    out.push_str(&self.s[run..self.i]);
                    self.i += 1;
                    return Ok(());
                }
                b'\\' => {
                    out.push_str(&self.s[run..self.i]);
                    self.i += 1;
                    let Some(e) = self.peek() else {
                        return Err(self.err(ParseErrorKind::UnexpectedEnd));
                    };
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                // A high surrogate must be followed by an escaped low surrogate.
                                if self.b[self.i..].starts_with(b"\\u") {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err(self.err(ParseErrorKind::BadString));
                                    }
                                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                                } else {
                                    return Err(self.err(ParseErrorKind::BadString));
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err(self.err(ParseErrorKind::BadString));
                            } else {
                                hi
                            };
                            match char::from_u32(cp) {
                                Some(ch) => out.push(ch),
                                None => return Err(self.err(ParseErrorKind::BadString)),
                            }
                        }
                        _ => {
                            self.i -= 1;
                            return Err(self.err(ParseErrorKind::BadString));
                        }
                    }
                    run = self.i;
                }
                0x00..=0x1F => return Err(self.err(ParseErrorKind::BadString)),
                _ => self.i += 1,
            }
        }
    }

    fn number(&mut self) -> Result<Value, ParseError> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => {
                while let Some(b'0'..=b'9') = self.peek() {
                    self.i += 1;
                }
            }
            None => return Err(self.err(ParseErrorKind::UnexpectedEnd)),
            Some(_) => return Err(self.err(ParseErrorKind::BadNumber)),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err(ParseErrorKind::BadNumber));
            }
            while let Some(b'0'..=b'9') = self.peek() {
                self.i += 1;
            }
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.i += 1;
            if let Some(b'+' | b'-') = self.peek() {
                self.i += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.err(ParseErrorKind::BadNumber));
            }
            while let Some(b'0'..=b'9') = self.peek() {
                self.i += 1;
            }
        }
        // The grammar above is a subset of what f64's parser accepts, so this can't fail; out of
        // range magnitudes become ±infinity, which no schema bound accepts.
        match self.s[start..self.i].parse::<f64>() {
            Ok(x) => Ok(Value::Number(Number(x))),
            Err(_) => Err(ParseError {
                offset: start,
                kind: ParseErrorKind::BadNumber,
            }),
        }
    }
}

/// Why a value has no canonical form for conformance outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalError;

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("outputs may contain only integers within ±(2^53 − 1)")
    }
}

impl core::error::Error for CanonicalError {}

/// Serializes `v` in RFC 8785 canonical form: no whitespace, object members sorted by the UTF-16
/// code units of their keys, minimal string escaping.
///
/// Conformance outputs contain only integers within ±(2^53 − 1) (spec/vectors.md), so any other
/// number is refused rather than formatted.
///
/// # Errors
/// [`CanonicalError`] when `v` holds a number that isn't such an integer.
pub fn to_canonical(v: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_canonical(v, &mut out)?;
    Ok(out)
}

fn write_canonical(v: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            let i = n.as_safe_integer().ok_or(CanonicalError)?;
            // -0 is an integer that serializes as 0 in JCS; `i64` has no negative zero.
            out.push_str(&i.to_string());
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (n, item) in items.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(members) => {
            let mut sorted: Vec<&(String, Value)> = members.iter().collect();
            sorted.sort_by(|a, b| utf16_cmp(&a.0, &b.0));
            out.push('{');
            for (n, (k, val)) in sorted.into_iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_canonical(val, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// The RFC 8785 form of a number (ECMAScript `Number.prototype.toString`), or `None` for a
/// non-finite one. Drafts carry non-integer numbers as strings in this form (spec/draft.md).
#[must_use]
pub fn es_number(x: f64) -> Option<String> {
    if !x.is_finite() {
        return None;
    }
    if x == 0.0 {
        return Some("0".to_owned());
    }
    // `{:e}` gives the shortest digits that round-trip, as ECMAScript requires.
    let sci = format!("{:e}", x.abs());
    let (mant, exp) = sci.split_once('e')?;
    let exp: i32 = exp.parse().ok()?;
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let k = i32::try_from(digits.len()).ok()?;
    let n = exp + 1;
    let mut s = String::new();
    if x < 0.0 {
        s.push('-');
    }
    let u = |v: i32| usize::try_from(v).unwrap_or(0);
    if k <= n && n <= 21 {
        s.push_str(&digits);
        s.push_str(&"0".repeat(u(n - k)));
    } else if 0 < n && n <= 21 {
        s.push_str(&digits[..u(n)]);
        s.push('.');
        s.push_str(&digits[u(n)..]);
    } else if -6 < n && n <= 0 {
        s.push_str("0.");
        s.push_str(&"0".repeat(u(-n)));
        s.push_str(&digits);
    } else {
        s.push_str(&digits[..1]);
        if k > 1 {
            s.push('.');
            s.push_str(&digits[1..]);
        }
        s.push('e');
        if n >= 1 {
            s.push('+');
        }
        s.push_str(&(n - 1).to_string());
    }
    Some(s)
}

/// Compares two strings by their UTF-16 code units, as RFC 8785 §3.2.3 sorts keys.
#[must_use]
pub fn utf16_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let n = c as u32;
                out.push_str("\\u00");
                out.push(char::from(HEX[(n >> 4) as usize]));
                out.push(char::from(HEX[(n & 0xF) as usize]));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(text: &str) -> ParseErrorKind {
        parse(text).expect_err("should fail").kind
    }

    #[test]
    fn parses_and_canonicalizes() {
        let v = parse(r#" { "b": [1, 2.0, -0, true, null], "a": "x\u00e9\n\"", "\u20ac": {} } "#)
            .expect("valid");
        assert_eq!(
            to_canonical(&v).expect("integers only"),
            "{\"a\":\"xé\\n\\\"\",\"b\":[1,2,0,true,null],\"€\":{}}"
        );
    }

    #[test]
    fn keys_sort_by_utf16_code_units() {
        // U+FB01 (one UTF-16 unit, 0xFB01) sorts after U+1F600 (surrogates 0xD83D…) in UTF-16,
        // though before it by code point.
        let v = parse("{\"\u{fb01}\":1,\"\u{1f600}\":2}").expect("valid");
        assert_eq!(
            to_canonical(&v).expect("ok"),
            "{\"\u{1f600}\":2,\"\u{fb01}\":1}"
        );
    }

    #[test]
    fn control_characters_escape_in_lower_case_hex() {
        let v = Value::string("\u{1}\u{1f}\u{7f}");
        assert_eq!(to_canonical(&v).expect("ok"), "\"\\u0001\\u001f\u{7f}\"");
    }

    #[test]
    fn refuses_non_integers_in_outputs() {
        assert_eq!(
            to_canonical(&parse("1.5").expect("valid")),
            Err(CanonicalError)
        );
        assert_eq!(
            to_canonical(&parse("9007199254740992").expect("valid")),
            Err(CanonicalError)
        );
        assert_eq!(
            to_canonical(&parse("-9007199254740991").expect("valid")).as_deref(),
            Ok("-9007199254740991")
        );
    }

    #[test]
    fn strictness() {
        assert_eq!(kind("{\"a\":1,\"a\":2}"), ParseErrorKind::DuplicateKey);
        assert_eq!(kind("[1,]"), ParseErrorKind::UnexpectedByte);
        assert_eq!(kind("{\"a\":1,}"), ParseErrorKind::UnexpectedByte);
        assert_eq!(kind("01"), ParseErrorKind::TrailingData);
        assert_eq!(kind("1."), ParseErrorKind::BadNumber);
        assert_eq!(kind("-"), ParseErrorKind::UnexpectedEnd);
        assert_eq!(kind("+1"), ParseErrorKind::UnexpectedByte);
        assert_eq!(kind("\"\\ud800\""), ParseErrorKind::BadString);
        assert_eq!(kind("\"\\udc00\""), ParseErrorKind::BadString);
        assert_eq!(kind("\"a\u{1}\""), ParseErrorKind::BadString);
        assert_eq!(kind("\"\\x\""), ParseErrorKind::BadString);
        assert_eq!(kind("\u{feff}{}"), ParseErrorKind::UnexpectedByte);
        assert_eq!(kind("nul"), ParseErrorKind::UnexpectedEnd);
        assert_eq!(kind("{} {}"), ParseErrorKind::TrailingData);
        assert_eq!(kind(""), ParseErrorKind::UnexpectedEnd);
        assert_eq!(
            parse_bytes(b"\"\xff\"").expect_err("not utf-8").kind,
            ParseErrorKind::NotUtf8
        );
    }

    #[test]
    fn ecmascript_number_form() {
        let f = |x: f64| es_number(x).expect("finite");
        assert_eq!(f(1.5), "1.5");
        assert_eq!(f(-0.0), "0");
        assert_eq!(f(100.0), "100");
        assert_eq!(f(1e21), "1e+21");
        assert_eq!(f(1e20), "100000000000000000000");
        assert_eq!(f(0.000_001), "0.000001");
        assert_eq!(f(1e-7), "1e-7");
        assert_eq!(f(123.456), "123.456");
        assert_eq!(f(-2.5e-10), "-2.5e-10");
        assert_eq!(f(9_007_199_254_740_993.0), "9007199254740992");
        assert_eq!(f(0.1 + 0.2), "0.30000000000000004");
        assert_eq!(es_number(f64::INFINITY), None);
    }

    #[test]
    fn surrogate_pairs_decode() {
        assert_eq!(
            parse("\"\\ud83d\\ude00\"").expect("valid"),
            Value::string("\u{1f600}")
        );
    }

    #[test]
    fn depth_is_bounded() {
        let ok = "[".repeat(MAX_DEPTH) + &"]".repeat(MAX_DEPTH);
        assert!(parse(&ok).is_ok());
        let deep = "[".repeat(MAX_DEPTH + 1) + &"]".repeat(MAX_DEPTH + 1);
        assert_eq!(kind(&deep), ParseErrorKind::TooDeep);
        let deep_obj = "{\"a\":".repeat(MAX_DEPTH + 1) + "1" + &"}".repeat(MAX_DEPTH + 1);
        assert_eq!(kind(&deep_obj), ParseErrorKind::TooDeep);
    }

    #[test]
    fn integers_follow_json_schema() {
        let n = |t: &str| match parse(t).expect("valid") {
            Value::Number(n) => n,
            _ => unreachable!(),
        };
        assert_eq!(n("5.0").as_safe_integer(), Some(5));
        assert_eq!(n("5e2").as_safe_integer(), Some(500));
        assert_eq!(n("5.5").as_safe_integer(), None);
        assert!(!n("1e400").is_integral());
    }
}
