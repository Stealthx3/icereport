// SPDX-License-Identifier: MIT OR Apache-2.0
//! The GitHub connector after the first request (spec/render.md#responses): reading responses
//! into receipts, deduplicating by fingerprint, and withdrawing a report. All sans-I/O: each step
//! is a request description or a parsed response.

use crate::RenderError;
use crate::github::{GitHub, Mode, TOKEN_SECRET};
use crate::http::{HttpRequest, Method, percent_encode};
use icereport_core::json::{self, Value};

/// The receipt schema id.
pub const RECEIPT_SCHEMA_ID: &str = "icereport.receipt/1";

/// Where a report ended up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// A new issue.
    Issue,
    /// A comment on an open issue with the same fingerprint.
    Comment,
    /// A private vulnerability report.
    Advisory,
    /// A prefilled URL the user submitted themselves.
    Url,
}

impl Route {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Issue => "issue",
            Self::Comment => "comment",
            Self::Advisory => "private_vulnerability_report",
            Self::Url => "url",
        }
    }
}

/// What the host keeps after a submission (`icereport.receipt/1`). It links to the destination,
/// never to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// The random receipt id from the consent decision.
    pub receipt_id: String,
    /// `github:{owner}/{repo}`.
    pub destination: String,
    /// Where it went.
    pub route: Route,
    /// The issue number, or the comment id for a comment.
    pub number: Option<u64>,
    /// The GHSA id of a private vulnerability report.
    pub ghsa: Option<String>,
    /// The web address of what was created.
    pub url: Option<String>,
    /// Relay mode: the relay's token for withdrawing this report.
    pub withdraw_token: Option<String>,
}

impl Receipt {
    /// The receipt as JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut m = vec![
            ("schema".to_owned(), Value::string(RECEIPT_SCHEMA_ID)),
            ("receipt_id".to_owned(), Value::string(&self.receipt_id)),
            ("destination".to_owned(), Value::string(&self.destination)),
            ("route".to_owned(), Value::string(self.route.as_str())),
        ];
        if let Some(n) = self.number {
            m.push((
                "number".to_owned(),
                Value::integer(i64::try_from(n).unwrap_or(i64::MAX)),
            ));
        }
        for (k, v) in [
            ("ghsa", &self.ghsa),
            ("url", &self.url),
            ("withdraw_token", &self.withdraw_token),
        ] {
            if let Some(v) = v {
                m.push((k.to_owned(), Value::string(v)));
            }
        }
        Value::Object(m)
    }
}

/// A response the connector couldn't use. Never carries the response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseError {
    /// Not a success status: the HTTP status code.
    Status(u16),
    /// A success status with a body that isn't what the API documents.
    Shape,
}

impl core::fmt::Display for ResponseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Status(s) => write!(f, "RESPONSE_STATUS {s}"),
            Self::Shape => f.write_str("RESPONSE_SHAPE"),
        }
    }
}

impl core::error::Error for ResponseError {}

fn parse_ok(status: u16, body: &str) -> Result<Value, ResponseError> {
    if !(200..300).contains(&status) {
        return Err(ResponseError::Status(status));
    }
    json::parse(body).map_err(|_| ResponseError::Shape)
}

fn number(v: &Value, key: &str) -> Option<u64> {
    v.get(key)
        .and_then(Value::as_safe_integer)
        .and_then(|n| u64::try_from(n).ok())
        .filter(|n| *n > 0)
}

fn https_url(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|u| u.starts_with("https://") && !u.chars().any(char::is_whitespace))
        .map(str::to_owned)
}

impl GitHub {
    fn destination(&self) -> String {
        format!("github:{}/{}", self.owner(), self.repo())
    }

    fn api(&self, path: &str) -> String {
        format!(
            "https://api.github.com/repos/{}/{}/{path}",
            self.owner(),
            self.repo()
        )
    }

    fn json_request(&self, method: Method, url: String, body: Option<Value>) -> HttpRequest {
        HttpRequest {
            method,
            url,
            headers: vec![
                (
                    "accept".to_owned(),
                    "application/vnd.github+json".to_owned(),
                ),
                ("content-type".to_owned(), "application/json".to_owned()),
                ("user-agent".to_owned(), "icereport".to_owned()),
                ("x-github-api-version".to_owned(), "2022-11-28".to_owned()),
            ],
            body: body.map(|b| json::to_canonical(&b).unwrap_or_default()),
            secret: Some(TOKEN_SECRET.to_owned()),
            clipboard: None,
        }
    }

    /// Token mode, step 1 of dedupe: search open issues for the draft's fingerprint. `None` when
    /// the draft has no fingerprint, the report is a private vulnerability report, or the mode
    /// isn't `token` (the relay dedupes itself; a prefilled URL can't).
    ///
    /// # Errors
    /// As [`GitHub::render_json`].
    pub fn dedupe_search(&self, draft: &Value) -> Result<Option<HttpRequest>, Vec<RenderError>> {
        let issue = self.issue(draft)?;
        let (Some(fp), false, Mode::Token) = (issue.fingerprint, issue.advisory, self.mode())
        else {
            return Ok(None);
        };
        Ok(Some(self.search_request(&fp)))
    }

    /// Step 2 of dedupe: the first matching open issue's number, or `None` to create one.
    ///
    /// # Errors
    /// A failed or malformed search response.
    pub fn read_search(&self, status: u16, body: &str) -> Result<Option<u64>, ResponseError> {
        let v = parse_ok(status, body)?;
        let total = v
            .get("total_count")
            .and_then(Value::as_safe_integer)
            .ok_or(ResponseError::Shape)?;
        if total == 0 {
            return Ok(None);
        }
        let first = v
            .get("items")
            .and_then(Value::as_array)
            .and_then(<[Value]>::first)
            .ok_or(ResponseError::Shape)?;
        number(first, "number")
            .map(Some)
            .ok_or(ResponseError::Shape)
    }

    /// Step 3 of dedupe: the draft as a comment on the matching issue, instead of a new issue.
    ///
    /// # Errors
    /// As [`GitHub::render_json`].
    pub fn comment(
        &self,
        draft: &Value,
        issue_number: u64,
    ) -> Result<HttpRequest, Vec<RenderError>> {
        Ok(self.comment_request(issue_number, &self.issue(draft)?.full))
    }

    /// `POST …/issues/{n}/comments` with an already rendered body under the duplicate marker
    /// (the relay's step 3).
    #[must_use]
    pub fn comment_request(&self, issue_number: u64, rendered_body: &str) -> HttpRequest {
        let body = format!(
            "<!-- icereport:duplicate -->\nAnother report with the same fingerprint:\n\n{rendered_body}"
        );
        self.json_request(
            Method::Post,
            self.api(&format!("issues/{issue_number}/comments")),
            Some(Value::Object(vec![(
                "body".to_owned(),
                Value::string(body),
            )])),
        )
    }

    /// `POST …/issues` from already rendered parts (the relay's create step).
    #[must_use]
    pub fn issue_request(&self, title: &str, body: &str, labels: &[String]) -> HttpRequest {
        self.json_request(
            Method::Post,
            self.api("issues"),
            Some(Value::Object(vec![
                ("body".to_owned(), Value::string(body)),
                (
                    "labels".to_owned(),
                    Value::Array(labels.iter().map(Value::string).collect()),
                ),
                ("title".to_owned(), Value::string(title)),
            ])),
        )
    }

    /// `POST …/security-advisories/reports` from already rendered parts.
    #[must_use]
    pub fn advisory_request(&self, summary: &str, description: &str) -> HttpRequest {
        self.json_request(
            Method::Post,
            self.api("security-advisories/reports"),
            Some(Value::Object(vec![
                ("description".to_owned(), Value::string(description)),
                ("summary".to_owned(), Value::string(summary)),
            ])),
        )
    }

    /// The dedupe search for a known fingerprint (the relay's step 1).
    #[must_use]
    pub fn search_request(&self, fingerprint: &str) -> HttpRequest {
        let q = format!(
            "repo:{}/{} is:issue is:open in:body \"icereport:fingerprint={fingerprint}\"",
            self.owner(),
            self.repo()
        );
        let mut req = self.json_request(
            Method::Get,
            format!(
                "https://api.github.com/search/issues?q={}&per_page=1",
                percent_encode(&q)
            ),
            None,
        );
        req.headers.retain(|(k, _)| k != "content-type");
        req
    }

    /// Reads the response to the request that sent the report into a receipt.
    ///
    /// # Errors
    /// A failed or malformed response.
    pub fn receipt(
        &self,
        receipt_id: &str,
        route: Route,
        status: u16,
        body: &str,
    ) -> Result<Receipt, ResponseError> {
        let mut r = Receipt {
            receipt_id: receipt_id.to_owned(),
            destination: self.destination(),
            route,
            number: None,
            ghsa: None,
            url: None,
            withdraw_token: None,
        };
        if route == Route::Url {
            return Ok(r);
        }
        let v = parse_ok(status, body)?;
        match (self.mode(), route) {
            (Mode::Relay, _) => {
                if v.get("schema").and_then(Value::as_str) != Some("icereport.relay-response/1") {
                    return Err(ResponseError::Shape);
                }
                r.route = match v.get("route").and_then(Value::as_str) {
                    Some("issue") => Route::Issue,
                    Some("comment") => Route::Comment,
                    Some("private_vulnerability_report") => Route::Advisory,
                    _ => return Err(ResponseError::Shape),
                };
                r.number = number(&v, "number");
                r.ghsa = v.get("ghsa").and_then(Value::as_str).map(str::to_owned);
                r.withdraw_token = v
                    .get("withdraw_token")
                    .and_then(Value::as_str)
                    .filter(|t| (16..=128).contains(&t.len()))
                    .map(str::to_owned);
            }
            (_, Route::Advisory) => {
                r.ghsa = Some(
                    v.get("ghsa_id")
                        .and_then(Value::as_str)
                        .filter(|g| g.starts_with("GHSA-"))
                        .ok_or(ResponseError::Shape)?
                        .to_owned(),
                );
            }
            (_, Route::Comment) => {
                r.number = Some(number(&v, "id").ok_or(ResponseError::Shape)?);
            }
            _ => r.number = Some(number(&v, "number").ok_or(ResponseError::Shape)?),
        }
        r.url = https_url(&v, "html_url");
        Ok(r)
    }

    /// The request that withdraws a report, where GitHub allows one: an issue is closed and its
    /// title and body replaced; a comment's body is replaced; relay mode asks the relay with the
    /// receipt's withdraw token. `None` for a private vulnerability report (only maintainers can
    /// close one) and for a prefilled URL (the user filed it by hand). GitHub keeps an issue's
    /// edit history, so the replaced text stays visible to people who can see the history until
    /// a maintainer deletes it (spec/render.md#withdraw).
    #[must_use]
    pub fn withdraw(&self, receipt: &Receipt) -> Option<HttpRequest> {
        if receipt.destination != self.destination() {
            return None;
        }
        let notice = "The reporter withdrew this report, and its content was removed.";
        match (self.mode(), receipt.route, receipt.number) {
            (Mode::Relay, Route::Issue | Route::Comment, Some(n)) => {
                let token = receipt.withdraw_token.as_deref()?;
                let body = Value::Object(vec![
                    ("schema".to_owned(), Value::string("icereport.relay/1")),
                    ("action".to_owned(), Value::string("withdraw")),
                    (
                        "repo".to_owned(),
                        Value::string(format!("{}/{}", self.owner(), self.repo())),
                    ),
                    ("route".to_owned(), Value::string(receipt.route.as_str())),
                    (
                        "number".to_owned(),
                        Value::integer(i64::try_from(n).unwrap_or(i64::MAX)),
                    ),
                    ("withdraw_token".to_owned(), Value::string(token)),
                ]);
                let mut req =
                    self.json_request(Method::Post, self.relay_url()?.to_owned(), Some(body));
                req.secret = None;
                req.headers
                    .retain(|(k, _)| k != "x-github-api-version" && k != "accept");
                req.headers
                    .insert(0, ("accept".to_owned(), "application/json".to_owned()));
                Some(req)
            }
            (Mode::Token, Route::Issue, Some(n)) => Some(self.json_request(
                Method::Patch,
                self.api(&format!("issues/{n}")),
                Some(Value::Object(vec![
                    ("body".to_owned(), Value::string(notice)),
                    ("state".to_owned(), Value::string("closed")),
                    ("state_reason".to_owned(), Value::string("not_planned")),
                    ("title".to_owned(), Value::string("[withdrawn]")),
                ])),
            )),
            (Mode::Token, Route::Comment, Some(n)) => Some(self.json_request(
                Method::Patch,
                self.api(&format!("issues/comments/{n}")),
                Some(Value::Object(vec![(
                    "body".to_owned(),
                    Value::string(notice),
                )])),
            )),
            _ => None,
        }
    }
}
