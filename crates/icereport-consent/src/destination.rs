// SPDX-License-Identifier: MIT OR Apache-2.0
//! Where a report goes, and through whom (spec/consent.md#destination).

use crate::util::obj;
use icereport_core::json::Value;

/// One destination, as the connector names it. The notice shows it, the token and the ledger's
/// grant record it, and the gate compares the token's with the connector's, byte for byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// `{kind}:{name}` in lower case, such as `github:example-org/example-app`.
    pub id: String,
    /// `browser` (the user files the report), `direct` (the app sends it), or the relay:
    /// scheme, lower-case host, port unless it is the default, and path.
    pub via: String,
}

impl Destination {
    /// The destination as JSON: `{"id", "via"}`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("id", Value::string(&self.id)),
            ("via", Value::string(&self.via)),
        ])
    }

    /// Reads `{"id", "via"}`; `None` when it isn't exactly that, well formed.
    #[must_use]
    pub fn from_json(v: &Value) -> Option<Self> {
        let s = |k: &str| v.get(k).and_then(Value::as_str);
        let (id, via) = (s("id")?, s("via")?);
        (v.as_object()?.len() == 2 && valid_id(id) && valid_via(via)).then(|| Self {
            id: id.to_owned(),
            via: via.to_owned(),
        })
    }

    /// The relay as the notice writes it: host, port if it has one, and path unless it is only `/`.
    /// `None` without a relay.
    #[must_use]
    pub fn relay(&self) -> Option<&str> {
        let (_, rest) = self.via.split_once("://")?;
        Some(match rest.split_once('/') {
            Some((host, "")) => host,
            _ => rest,
        })
    }

    /// How the notice writes the id: a repository as `github.com/{owner}/{repo}`.
    pub(crate) fn address(&self) -> String {
        match self.id.strip_prefix("github:") {
            Some(repo) => format!("github.com/{repo}"),
            None => self.id.clone(),
        }
    }
}

fn valid_id(s: &str) -> bool {
    s.split_once(':').is_some_and(|(kind, name)| {
        (1..=32).contains(&kind.len())
            && kind.as_bytes()[0].is_ascii_lowercase()
            && kind
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            && (1..=256).contains(&name.len())
            && name
                .bytes()
                .all(|c| c.is_ascii_graphic() && !c.is_ascii_uppercase())
    })
}

fn valid_via(s: &str) -> bool {
    matches!(s, "browser" | "direct")
        || s.strip_prefix("https://")
            .or_else(|| s.strip_prefix("http://"))
            .is_some_and(|rest| {
                !rest.is_empty()
                    && s.chars().count() <= 2048
                    && !rest
                        .chars()
                        .any(|c| c.is_control() || matches!(c, ' ' | '?' | '#'))
            })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_well_formed_destinations_are_read() {
        let read = |id: &str, via: &str| {
            Destination::from_json(&obj(vec![
                ("id", Value::string(id)),
                ("via", Value::string(via)),
            ]))
        };
        let relay = "https://relay.example.com:8443/v1/report";
        for via in ["browser", "direct", relay, "http://localhost/a"] {
            let d = read("github:example-org/example-app", via).expect(via);
            assert_eq!(
                Destination::from_json(&d.to_json()).as_ref(),
                Some(&d),
                "{via}"
            );
        }
        let d = read("github:example-org/example-app", relay).expect("relay");
        assert_eq!(d.relay(), Some("relay.example.com:8443/v1/report"));
        let d = read("github:a/b", "https://relay.example.com/").expect("relay");
        assert_eq!(d.relay(), Some("relay.example.com"));
        for id in ["", "github", "github:", ":a", "github:A/b", "github:a b"] {
            assert_eq!(read(id, "direct"), None, "{id}");
        }
        for via in ["", "relay", "https://", "https://r.example.com/?k=1"] {
            assert_eq!(read("github:a/b", via), None, "{via}");
        }
        let extra = obj(vec![
            ("id", Value::string("github:a/b")),
            ("via", Value::string("direct")),
            ("route", Value::string("issue")),
        ]);
        assert_eq!(Destination::from_json(&extra), None);
        assert_eq!(Destination::from_json(&Value::Null), None);
    }
}
