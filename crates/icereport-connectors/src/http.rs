// SPDX-License-Identifier: MIT OR Apache-2.0
//! HTTP request descriptions (`icereport.http/1`, spec/render.md#http). Connectors are sans-I/O:
//! they describe the request and the host executes it, adding any credential from its own secret
//! store. A description never holds a credential, only the name of the secret to use.

use icereport_core::json::Value;

/// What the host should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// An HTTP `GET`.
    Get,
    /// An HTTP `POST`.
    Post,
    /// An HTTP `PATCH`.
    Patch,
    /// An HTTP `DELETE`.
    Delete,
    /// Open `url` in the user's browser (the user sends the report themselves).
    Open,
}

impl Method {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Open => "OPEN",
        }
    }
}

/// A request description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// What to do.
    pub method: Method,
    /// Where.
    pub url: String,
    /// Headers, sorted by name (lower case). Never an `authorization` header.
    pub headers: Vec<(String, String)>,
    /// The exact body text, if any.
    pub body: Option<String>,
    /// The name of the host secret to send as `Authorization: Bearer <secret>`, if any.
    pub secret: Option<String>,
    /// Text the host should put on the clipboard (prefilled-URL overflow).
    pub clipboard: Option<String>,
}

impl HttpRequest {
    /// The description as `icereport.http/1` JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut m = vec![
            ("schema".to_owned(), Value::string("icereport.http/1")),
            ("method".to_owned(), Value::string(self.method.as_str())),
            ("url".to_owned(), Value::string(&self.url)),
            (
                "headers".to_owned(),
                Value::Array(
                    self.headers
                        .iter()
                        .map(|(k, v)| Value::Array(vec![Value::string(k), Value::string(v)]))
                        .collect(),
                ),
            ),
        ];
        if let Some(b) = &self.body {
            m.push(("body".to_owned(), Value::string(b)));
        }
        if let Some(s) = &self.secret {
            m.push(("secret".to_owned(), Value::string(s)));
        }
        if let Some(c) = &self.clipboard {
            m.push(("clipboard".to_owned(), Value::string(c)));
        }
        Value::Object(m)
    }
}

/// Percent-encodes everything but RFC 3986 unreserved characters.
#[must_use]
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding() {
        assert_eq!(percent_encode("a b/é~"), "a%20b%2F%C3%A9~");
    }
}
