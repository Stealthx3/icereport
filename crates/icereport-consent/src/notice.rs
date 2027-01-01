// SPDX-License-Identifier: MIT OR Apache-2.0
//! The notice generator (`icereport.notice/1`, spec/notice.md): turns a request, the resolved
//! rules and the host's destination details into a layered, plain-language notice from a
//! localizable string table. It refuses to produce a notice that lacks a required element.

use crate::destination::Destination;
use crate::gate::ConnectorCaps;
use crate::pack::{NOTICE_ELEMENTS, Resolved};
use crate::util::{digest, obj};
use icereport_core::json::{self, Value};
use icereport_core::prepare::{DraftField, FieldStatus};
use icereport_core::{Catalog, Request};
use std::collections::BTreeMap;

/// The notice schema id.
pub const NOTICE_SCHEMA_ID: &str = "icereport.notice/1";

/// The English strings this build ships.
const EN: &str = include_str!("../../../spec/strings/en.json");

/// Every key a string table must define.
const KEYS: &[&str] = &[
    "notice.summary",
    "category.crash",
    "category.ui",
    "category.performance",
    "category.data-integrity",
    "category.network",
    "category.install",
    "category.security",
    "category.custom",
    "class.S0",
    "class.S1",
    "class.S2",
    "class.S3",
    "title.fields",
    "fields.item",
    "fields.item_no_purpose",
    "title.purposes",
    "purposes.default",
    "title.destination",
    "destination",
    "destination.browser",
    "destination.direct",
    "destination.relay",
    "title.public_visibility",
    "public_visibility.public",
    "public_visibility.private",
    "title.recipients",
    "recipients.default",
    "title.retention",
    "retention",
    "retention.until_deleted",
    "retention.browser",
    "retention.ask",
    "title.controller_contact",
    "controller_contact",
    "title.lawful_basis",
    "lawful_basis.consent",
    "lawful_basis.legitimate_interest",
    "lawful_basis.contract",
    "lawful_basis.legal_obligation",
    "title.rights",
    "rights",
    "title.withdrawal",
    "withdrawal",
    "title.cross_border",
    "cross_border.abroad",
    "cross_border.unknown",
    "cross_border.home",
    "title.no_sale_or_share",
    "no_sale_or_share",
    "title.automated_decisions",
    "automated_decisions",
    "attachment.omitted",
    "attachment.summary_only",
];

/// A string table (`icereport.strings/1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Strings {
    locale: String,
    table: BTreeMap<String, String>,
}

/// Why a notice wasn't produced. `path` names the element or input at fault.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NoticeError {
    /// `/<element>`, `/strings/<key>` or `/retention_days`.
    pub path: String,
    /// `NOTICE_ELEMENT`, `NOTICE_STRINGS` or `NOTICE_RETENTION`.
    pub code: &'static str,
}

impl core::fmt::Display for NoticeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} at {}", self.code, self.path)
    }
}

impl core::error::Error for NoticeError {}

fn nerr(code: &'static str, path: impl Into<String>) -> NoticeError {
    NoticeError {
        path: path.into(),
        code,
    }
}

impl Strings {
    /// The shipped English table.
    ///
    /// # Panics
    /// If the shipped table is incomplete (a build defect, caught by the tests).
    #[must_use]
    pub fn english() -> Self {
        Self::from_json(EN).expect("shipped English strings are complete")
    }

    /// A host-supplied table. Every key must be present, and every placeholder a key's English
    /// text uses must appear in its translation.
    ///
    /// # Errors
    /// `NOTICE_STRINGS` at `/strings/<key>` for each missing or malformed key.
    pub fn from_json(doc: &str) -> Result<Self, Vec<NoticeError>> {
        let v = json::parse(doc).map_err(|_| vec![nerr("NOTICE_STRINGS", "")])?;
        if v.get("schema").and_then(Value::as_str) != Some("icereport.strings/1") {
            return Err(vec![nerr("NOTICE_STRINGS", "/schema")]);
        }
        let locale = v
            .get("locale")
            .and_then(Value::as_str)
            .filter(|l| !l.is_empty() && l.len() <= 35)
            .ok_or_else(|| vec![nerr("NOTICE_STRINGS", "/locale")])?
            .to_owned();
        let m = v
            .get("strings")
            .and_then(Value::as_object)
            .ok_or_else(|| vec![nerr("NOTICE_STRINGS", "/strings")])?;
        let table: BTreeMap<String, String> = m
            .iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
            .collect();
        let english = if locale == "en" {
            None
        } else {
            Some(Self::english())
        };
        let mut errs = Vec::new();
        for k in KEYS {
            let Some(text) = table.get(*k) else {
                errs.push(nerr("NOTICE_STRINGS", format!("/strings/{k}")));
                continue;
            };
            if let Some(en) = &english {
                let want = placeholders(&en.table[*k]);
                if placeholders(text) != want {
                    errs.push(nerr("NOTICE_STRINGS", format!("/strings/{k}")));
                }
            }
        }
        if errs.is_empty() {
            Ok(Self { locale, table })
        } else {
            Err(errs)
        }
    }

    /// What a preview says beside a kept attachment (spec/caps.md#omitted): that details were left
    /// out, and that only the summary is included. Empty for any other field.
    #[must_use]
    pub fn attachment_notes(&self, field: &DraftField) -> Vec<String> {
        let FieldStatus::Kept(value) = &field.status else {
            return Vec::new();
        };
        let mut notes = Vec::new();
        if field.omitted > 0 {
            let n = field.omitted.to_string();
            notes.push(self.get("attachment.omitted", &[("n", n.as_str())]));
        }
        if value.get("format").is_some()
            && value.get("snapshot") == Some(&Value::Null)
            && value.get("truncated") == Some(&Value::Bool(true))
        {
            notes.push(self.get("attachment.summary_only", &[]));
        }
        notes
    }

    /// The text for `key` with its `{name}` placeholders filled in one pass: a substituted value
    /// is never scanned again, so a value containing `{contact}` stays as written.
    fn get(&self, key: &str, args: &[(&str, &str)]) -> String {
        let template = self.table.get(key).map_or("", String::as_str);
        let mut out = String::with_capacity(template.len());
        let mut rest = template;
        while let Some(open) = rest.find('{') {
            out.push_str(&rest[..open]);
            let after = &rest[open + 1..];
            match after.find('}').and_then(|close| {
                args.iter()
                    .find(|(n, _)| *n == &after[..close])
                    .map(|(_, v)| (close, v))
            }) {
                Some((close, value)) => {
                    out.push_str(value);
                    rest = &after[close + 1..];
                }
                None => {
                    out.push('{');
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        out
    }
}

/// The placeholder names in a template, sorted.
fn placeholders(s: &str) -> Vec<&str> {
    let mut out: Vec<&str> = s
        .split('{')
        .skip(1)
        .filter_map(|p| p.split_once('}').map(|(n, _)| n))
        .collect();
    out.sort_unstable();
    out
}

/// What the host tells the generator about itself and the destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeInfo {
    /// The app's name.
    pub app: String,
    /// The destination's name as users know it (`the Example project on GitHub`).
    pub destination: String,
    /// Where the reports really go, from the connector (never from the host).
    pub destination_id: Destination,
    /// The connector's capabilities (never taken from the request).
    pub caps: ConnectorCaps,
    /// Who is responsible for the reports.
    pub controller: String,
    /// How to reach them.
    pub contact: String,
    /// Who receives reports, if not just the destination's maintainers.
    pub recipients: Option<String>,
    /// How many days reports are kept, for a host that really deletes them by then. `None`: until
    /// someone deletes the issue on GitHub, the rules' default elsewhere.
    pub retention_days: Option<i64>,
    /// The lawful basis the host relies on.
    pub basis: String,
}

/// A generated notice and its digest (what a token's `notice` records).
#[derive(Debug, PartialEq)]
pub struct Notice {
    /// The `icereport.notice/1` document.
    pub json: Value,
    /// `sha256:` and the hex SHA-256 of its RFC 8785 form.
    pub digest: String,
}

/// Generates the notice.
///
/// # Errors
/// `NOTICE_ELEMENT` when the host's details can't fill a required element (a missing controller
/// or contact), `NOTICE_RETENTION` when the retention is above the rules' maximum, or is promised
/// for a public issue that no relay stands behind.
pub fn generate(
    request: &Request,
    catalog: &Catalog,
    resolved: &Resolved,
    info: &NoticeInfo,
    strings: &Strings,
) -> Result<Notice, Vec<NoticeError>> {
    let r = &resolved.rules;
    let mut errs = Vec::new();
    let public = !info.caps.private;
    // GitHub keeps an issue until someone deletes it, so without a number from the host the
    // notice promises none there.
    let github = info.destination_id.id.starts_with("github:");
    let days = info
        .retention_days
        .or((!github).then_some(r.retention.default_days));
    let unkept = github && public && info.destination_id.relay().is_none() && days.is_some();
    let over = match (days, r.retention.max_days) {
        (Some(d), max) => d < 1 || max.is_some_and(|m| d > m),
        (None, max) => max.is_some(),
    };
    if unkept || over {
        errs.push(nerr("NOTICE_RETENTION", "/retention_days"));
    }
    let required = |e: &str| r.notice.contains(e);
    let asks = required("retention") && days.is_none();
    if (required("controller_contact") && info.controller.trim().is_empty())
        || ((required("controller_contact") || asks) && info.contact.trim().is_empty())
    {
        errs.push(nerr("NOTICE_ELEMENT", "/controller_contact"));
    }
    if info.destination.trim().is_empty() {
        errs.push(nerr("NOTICE_ELEMENT", "/destination"));
    }
    if !crate::pack::BASES.contains(&info.basis.as_str()) {
        errs.push(nerr("NOTICE_ELEMENT", "/lawful_basis"));
    }
    if !errs.is_empty() {
        errs.sort();
        return Err(errs);
    }

    let dest = [("destination", info.destination.as_str())];
    let country = resolved
        .region
        .get(..2)
        .filter(|_| resolved.region != "unknown");
    let mut sections = Vec::new();
    // Public visibility is always shown, and first, when the destination is public (threat T43).
    // Where the report goes is always shown too: the token records it (threat T38).
    for element in NOTICE_ELEMENTS {
        let show = required(element)
            || *element == "destination"
            || (*element == "public_visibility" && public);
        if !show {
            continue;
        }
        let text: Vec<String> = match *element {
            "fields" => request
                .fields
                .iter()
                .map(|f| {
                    let (title, class) = match catalog.get(&f.id) {
                        Some(e) => (e.title.clone(), e.class),
                        None => {
                            let c = request.custom_fields.iter().find(|c| c.id == f.id);
                            (
                                c.map_or_else(|| f.id.clone(), |c| c.description.clone()),
                                c.map_or(icereport_core::catalog::Class::S2, |c| c.class),
                            )
                        }
                    };
                    let class = strings.get(&format!("class.{}", class.as_str()), &[]);
                    match &f.purpose {
                        Some(p) => strings.get(
                            "fields.item",
                            &[("title", &title), ("class", &class), ("purpose", p)],
                        ),
                        None => strings.get(
                            "fields.item_no_purpose",
                            &[("title", &title), ("class", &class)],
                        ),
                    }
                })
                .collect(),
            "purposes" => {
                let mut ps: Vec<String> = Vec::new();
                for f in &request.fields {
                    if let Some(p) = &f.purpose
                        && !ps.contains(p)
                    {
                        ps.push(p.clone());
                    }
                }
                if ps.is_empty() {
                    vec![strings.get("purposes.default", &[])]
                } else {
                    ps
                }
            }
            "destination" => vec![strings.get("destination", &dest), address(info, strings)],
            "public_visibility" => vec![strings.get(
                if public {
                    "public_visibility.public"
                } else {
                    "public_visibility.private"
                },
                &dest,
            )],
            "recipients" => vec![
                info.recipients
                    .clone()
                    .unwrap_or_else(|| strings.get("recipients.default", &dest)),
            ],
            "retention" => match days {
                Some(d) => vec![strings.get("retention", &[("days", &d.to_string())])],
                None => {
                    let mut lines = vec![strings.get("retention.until_deleted", &dest)];
                    // The user's own issue, under their own account.
                    if public && info.destination_id.via == "browser" {
                        lines.push(strings.get("retention.browser", &[]));
                    }
                    lines.push(strings.get("retention.ask", &[("contact", &info.contact)]));
                    lines
                }
            },
            "controller_contact" => vec![strings.get(
                "controller_contact",
                &[("controller", &info.controller), ("contact", &info.contact)],
            )],
            "lawful_basis" => vec![strings.get(&format!("lawful_basis.{}", info.basis), &[])],
            "rights" => vec![strings.get("rights", &[("controller", &info.controller)])],
            "withdrawal" => vec![strings.get("withdrawal", &[])],
            "cross_border" => vec![match (country, info.caps.country.as_deref()) {
                (Some(a), Some(b)) if a == b => strings.get("cross_border.home", &[]),
                (_, Some(b)) => strings.get("cross_border.abroad", &[("country", b)]),
                _ => strings.get("cross_border.unknown", &[]),
            }],
            "no_sale_or_share" => vec![strings.get("no_sale_or_share", &[])],
            _ => vec![strings.get("automated_decisions", &[])],
        };
        let section = obj(vec![
            ("element", Value::string(*element)),
            (
                "title",
                Value::string(strings.get(&format!("title.{element}"), &[])),
            ),
            (
                "text",
                Value::Array(text.into_iter().map(Value::string).collect()),
            ),
            (
                "prominent",
                Value::Bool(*element == "public_visibility" && public),
            ),
        ]);
        if *element == "public_visibility" && public {
            sections.insert(0, section);
        } else {
            sections.push(section);
        }
    }
    let category = request.category.as_str();
    let doc = obj(vec![
        ("schema", Value::string(NOTICE_SCHEMA_ID)),
        ("locale", Value::string(&strings.locale)),
        (
            "summary",
            Value::string(strings.get(
                "notice.summary",
                &[
                    ("app", &info.app),
                    (
                        "category",
                        &strings.get(&format!("category.{category}"), &[]),
                    ),
                    ("destination", &info.destination),
                ],
            )),
        ),
        (
            "profile",
            obj(vec![
                ("packs", crate::util::strings(&resolved.packs)),
                ("region", Value::string(&resolved.region)),
            ]),
        ),
        ("destination_id", info.destination_id.to_json()),
        ("sections", Value::Array(sections)),
    ]);
    let digest = digest(&doc).expect("notices hold strings and booleans");
    Ok(Notice { json: doc, digest })
}

/// The real address, whatever name the host gives the destination, and who carries the report.
fn address(info: &NoticeInfo, strings: &Strings) -> String {
    let d = &info.destination_id;
    let address = d.address();
    match (d.via.as_str(), d.relay()) {
        ("browser", _) => strings.get("destination.browser", &[("address", &address)]),
        (_, Some(relay)) => strings.get(
            "destination.relay",
            &[("address", &address), ("relay", relay)],
        ),
        _ => strings.get("destination.direct", &[("address", &address)]),
    }
}
