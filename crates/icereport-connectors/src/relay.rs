// SPDX-License-Identifier: MIT OR Apache-2.0
//! The relay's side of the GitHub connector (spec/relay.md). Built only with the non-default
//! `relay` feature, for the self-host relay template: it renders a draft the relay received into
//! the requests the relay sends with its App token, without a consent gate (the app ran the gate
//! before sending). A host never enables it.

use crate::github_flow::{Inspect, ResponseError, Withdrawal, read_search};
use crate::{GitHub, HttpRequest, Method, Receipt, RenderError, Route};
use icereport_core::json::Value;

/// A report the relay rendered from a client's draft with its own configuration: the client
/// supplies values, never markdown, a title or labels.
#[derive(Debug)]
pub struct Report {
    /// The draft's category.
    pub category: String,
    /// It goes to private vulnerability reporting.
    pub advisory: bool,
    /// The fingerprint, if the draft has one.
    pub fingerprint: Option<String>,
    title: String,
    body: String,
    labels: Vec<String>,
}

impl Report {
    /// The rendered issue body, for the relay's re-scrub.
    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }

    /// The rendered title.
    #[must_use]
    pub fn title(&self) -> &str {
        &self.title
    }
}

impl GitHub {
    /// Renders a received draft (`icereport.draft/1`) with this configuration.
    ///
    /// # Errors
    /// As the connector's render errors.
    pub fn relay_render(&self, draft: &Value) -> Result<Report, Vec<RenderError>> {
        let issue = self.issue(draft)?;
        Ok(Report {
            category: issue.category,
            advisory: issue.advisory,
            fingerprint: issue.fingerprint,
            title: issue.title,
            body: issue.full,
            labels: issue.labels,
        })
    }

    /// `POST …/issues`, or `POST …/security-advisories/reports` for a private report.
    #[must_use]
    pub fn relay_create(&self, report: &Report) -> HttpRequest {
        let o = |m: Vec<(&str, Value)>| {
            Some(Value::Object(
                m.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
            ))
        };
        if report.advisory {
            self.relay_json(
                Method::Post,
                "security-advisories/reports",
                o(vec![
                    ("description", Value::string(&report.body)),
                    ("summary", Value::string(&report.title)),
                ]),
            )
        } else {
            self.relay_json(
                Method::Post,
                "issues",
                o(vec![
                    ("body", Value::string(&report.body)),
                    (
                        "labels",
                        Value::Array(report.labels.iter().map(Value::string).collect()),
                    ),
                    ("title", Value::string(&report.title)),
                ]),
            )
        }
    }

    /// The dedupe search, limited to issues `author` opened (`app/<slug>` for the relay's App).
    #[must_use]
    pub fn relay_search(&self, fingerprint: &str, author: &str) -> HttpRequest {
        self.search_request(fingerprint, author)
    }

    /// `POST …/issues/{n}/comments` with the report under the duplicate marker.
    #[must_use]
    pub fn relay_comment(&self, issue_number: u64, report: &Report) -> HttpRequest {
        self.relay_json(
            Method::Post,
            &format!("issues/{issue_number}/comments"),
            Some(Value::Object(vec![(
                "body".to_owned(),
                Value::string(Self::comment_body(&report.body)),
            )])),
        )
    }

    /// How the relay withdraws an issue or comment it created (the token-mode rules).
    #[must_use]
    pub fn relay_withdraw(&self, route: Route, number: u64) -> Option<Withdrawal> {
        self.withdraw(&Receipt {
            receipt_id: String::new(),
            destination: format!("github:{}/{}", self.owner(), self.repo()),
            route,
            number: Some(number),
            ghsa: None,
            url: None,
            withdraw_token: None,
        })
    }

    fn relay_json(&self, method: Method, path: &str, body: Option<Value>) -> HttpRequest {
        self.json_request(
            method,
            format!(
                "https://api.github.com/repos/{}/{}/{path}",
                self.owner(),
                self.repo()
            ),
            body,
        )
    }
}

/// Reads a dedupe search: the first match's number when `bot_login` (the App's `<slug>[bot]`)
/// opened it, else `None` to create an issue. GitHub's author filter should already have left
/// everything else out; this is the second check.
///
/// # Errors
/// A failed or malformed response.
pub fn relay_read_search(
    status: u16,
    body: &str,
    bot_login: &str,
) -> Result<Option<u64>, ResponseError> {
    let n = read_search(status, body)?;
    let v = icereport_core::json::parse(body).map_err(|_| ResponseError::Shape)?;
    let login = v
        .get("items")
        .and_then(Value::as_array)
        .and_then(<[Value]>::first)
        .and_then(|i| i.get("user"))
        .and_then(|u| u.get("login"))
        .and_then(Value::as_str);
    Ok(n.filter(|_| login == Some(bot_login)))
}

/// Reads an issue before the relay withdraws it.
///
/// # Errors
/// A failed or malformed response.
pub fn relay_inspect(
    inspect: Inspect,
    status: u16,
    body: &str,
) -> Result<HttpRequest, ResponseError> {
    inspect.resolve(status, body)
}
