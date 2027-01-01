// SPDX-License-Identifier: MIT OR Apache-2.0
//! The GitHub connector after the first request (spec/render.md#responses): reading responses
//! into receipts, deduplicating by fingerprint, and withdrawing a report. All sans-I/O: each step
//! is a request description or a parsed response.

use crate::RenderError;
use crate::github::{GitHub, Mode, TOKEN_SECRET};
use crate::http::{HttpRequest, Method, percent_encode};
use icereport_consent::Connector as _;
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
    /// `github:{owner}/{repo}`, in lower case ([`Connector::destination`]).
    pub destination: String,
    /// How it was sent ([`GitHub::via`]): `browser`, `direct` or the relay.
    pub via: String,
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
    /// Reads a receipt the host stored (`icereport.receipt/1`); `None` when it isn't one.
    #[must_use]
    pub fn from_json(v: &Value) -> Option<Self> {
        const MEMBERS: [&str; 9] = [
            "schema",
            "receipt_id",
            "destination",
            "via",
            "route",
            "number",
            "ghsa",
            "url",
            "withdraw_token",
        ];
        let known = v
            .as_object()?
            .iter()
            .all(|(k, _)| MEMBERS.contains(&k.as_str()));
        if !known || v.get("schema")?.as_str()? != RECEIPT_SCHEMA_ID {
            return None;
        }
        let text = |k: &str| match v.get(k) {
            None => Some(None),
            Some(s) => s.as_str().map(|s| Some(s.to_owned())),
        };
        Some(Self {
            receipt_id: text("receipt_id")??,
            destination: text("destination")??,
            via: text("via")??,
            route: match v.get("route")?.as_str()? {
                "issue" => Route::Issue,
                "comment" => Route::Comment,
                "private_vulnerability_report" => Route::Advisory,
                "url" => Route::Url,
                _ => return None,
            },
            number: match v.get("number") {
                None => None,
                Some(_) => Some(number(v, "number")?),
            },
            ghsa: text("ghsa")?,
            url: text("url")?,
            withdraw_token: text("withdraw_token")?,
        })
    }

    /// The receipt as JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        let mut m = vec![
            ("schema".to_owned(), Value::string(RECEIPT_SCHEMA_ID)),
            ("receipt_id".to_owned(), Value::string(&self.receipt_id)),
            ("destination".to_owned(), Value::string(&self.destination)),
            ("via".to_owned(), Value::string(&self.via)),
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
    fn api(&self, path: &str) -> String {
        format!(
            "https://api.github.com/repos/{}/{}/{path}",
            self.owner(),
            self.repo()
        )
    }

    pub(crate) fn json_request(
        &self,
        method: Method,
        url: String,
        body: Option<Value>,
    ) -> HttpRequest {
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

    /// The search for open issues with fingerprint `fp` that `author` opened (spec/render.md#dedupe).
    /// The author filter keeps a planted issue carrying a predicted fingerprint from collecting
    /// later reports (threat T48).
    pub(crate) fn search_request(&self, fp: &str, author: &str) -> HttpRequest {
        let q = format!(
            "repo:{}/{} is:issue is:open in:body author:{author} \"icereport:fingerprint={fp}\"",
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

    /// The body of a duplicate report posted as a comment.
    pub(crate) fn comment_body(full: &str) -> String {
        format!("<!-- icereport:duplicate -->\nAnother report with the same fingerprint:\n\n{full}")
    }

    /// What a consented draft becomes (spec/render.md#plan). Reached only through
    /// [`icereport_consent::Connector::render`], so only after `submit()` recorded the token's use.
    pub(crate) fn plan(&self, draft: &Value) -> Result<Plan, Vec<RenderError>> {
        let request = self.render_json(draft)?;
        let issue = self.issue(draft)?;
        let route = match (self.mode(), issue.advisory) {
            (Mode::Url, _) => Route::Url,
            (_, true) => Route::Advisory,
            _ => Route::Issue,
        };
        Ok(match (issue.fingerprint, issue.advisory, self.mode()) {
            (Some(fp), false, Mode::Token) => Plan::Dedupe(Dedupe {
                search: self.search_request(&fp, "@me"),
                comment_url: self.api("issues"),
                comment_body: Self::comment_body(&issue.full),
                create: request,
            }),
            _ => Plan::Send { request, route },
        })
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
            destination: self.destination().id,
            via: self.via(),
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

    /// The request that withdraws a report, where GitHub allows it (spec/render.md#withdraw). A
    /// comment's body is replaced. An issue's title and body are replaced and it is left open: it
    /// is never closed, because a duplicate report may be commented onto it at any moment, and
    /// closing it would bury that report (with the fingerprint marker gone, no later report is
    /// deduped onto it either). Relay mode asks the relay with the receipt's withdraw token.
    /// `None` for a private vulnerability report (only maintainers can close one), for a
    /// prefilled URL (the user filed it by hand) and for a receipt from another destination or
    /// another relay, which must not see the first one's withdraw token.
    /// GitHub keeps an issue's edit history, so the replaced text stays visible to people who can
    /// see the history until a maintainer deletes it.
    #[must_use]
    pub fn withdraw(&self, receipt: &Receipt) -> Option<HttpRequest> {
        let own = self.destination();
        if !receipt.destination.eq_ignore_ascii_case(&own.id) || receipt.via != own.via {
            return None;
        }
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
                    ("body".to_owned(), Value::string(WITHDRAWN_NOTICE)),
                    ("title".to_owned(), Value::string("[withdrawn]")),
                ])),
            )),
            (Mode::Token, Route::Comment, Some(n)) => Some(self.json_request(
                Method::Patch,
                self.api(&format!("issues/comments/{n}")),
                Some(Value::Object(vec![(
                    "body".to_owned(),
                    Value::string(WITHDRAWN_NOTICE),
                )])),
            )),
            _ => None,
        }
    }
}

/// The text a withdrawn report is replaced with.
pub const WITHDRAWN_NOTICE: &str =
    "The reporter withdrew this report, and its content was removed.";

/// Where the first match of a dedupe search points: an issue number, or `None` to create one.
pub(crate) fn read_search(status: u16, body: &str) -> Result<Option<u64>, ResponseError> {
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

/// What `submit()` hands back for a GitHub report (spec/render.md#plan). The token's use was
/// recorded once before the plan existed, and the plan ends in exactly one issue, comment or
/// private report. It can't be cloned, and a host can't build one from a draft.
#[derive(Debug)]
#[must_use]
pub enum Plan {
    /// Execute `request`, then read its response with [`GitHub::receipt`] and `route`.
    Send {
        /// The request.
        request: HttpRequest,
        /// The route to pass to [`GitHub::receipt`].
        route: Route,
    },
    /// Token-mode dedupe: execute [`Dedupe::search`], then hand its response to
    /// [`Dedupe::resolve`].
    Dedupe(Dedupe),
}

/// A dedupe step: a search, then either a comment on the match or a new issue.
#[derive(Debug)]
pub struct Dedupe {
    search: HttpRequest,
    create: HttpRequest,
    comment_url: String,
    comment_body: String,
}

impl Dedupe {
    /// The search to execute first.
    #[must_use]
    pub fn search(&self) -> &HttpRequest {
        &self.search
    }

    /// Reads the search response and returns the one request that sends the report, with its
    /// route for [`GitHub::receipt`]: a comment on the first open match the transport's own
    /// identity opened, or a new issue. A failed or malformed search files a new issue, so a
    /// report is never lost to a dedupe error.
    #[must_use]
    pub fn resolve(self, status: u16, body: &str) -> (HttpRequest, Route) {
        match read_search(status, body) {
            Ok(Some(n)) => {
                let mut req = self.create;
                req.url = format!("{}/{n}/comments", self.comment_url);
                req.body = json::to_canonical(&Value::Object(vec![(
                    "body".to_owned(),
                    Value::string(self.comment_body),
                )]))
                .ok();
                (req, Route::Comment)
            }
            _ => (self.create, Route::Issue),
        }
    }
}
