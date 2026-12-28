// SPDX-License-Identifier: MIT OR Apache-2.0
//! The relay's logic (spec/relay.md), sans-I/O. A self-hosted relay holds a GitHub App key so
//! shipped apps never carry a credential. For each `icereport.relay/1` request it counts the
//! request against its rate limits, checks the repository against its own list, renders the
//! client's draft itself with the GitHub connector and its own configuration (so it never posts
//! markdown a client wrote), re-runs the scrubber over the result as defence in depth, then walks
//! the GitHub steps (dedupe search, then comment or create; or withdraw) as request descriptions.
//! The server in `relay/` runs those requests with an installation token and answers the app.
//! This crate has no network, filesystem or clock.

#![forbid(unsafe_code)]

use hmac::{Hmac, KeyInit, Mac};
use icereport_connectors::relay::{Report, relay_inspect, relay_read_search};
use icereport_connectors::{GitHub, HttpRequest, Inspect, ResponseError, Route, Withdrawal};
use icereport_core::ReportKey;
use icereport_core::json::{self, Value};
use icereport_core::scrub::Scrubber;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::Mutex;
use zeroize::Zeroize;

/// The request schema id.
pub const RELAY_SCHEMA_ID: &str = "icereport.relay/1";
/// The response schema id.
pub const RESPONSE_SCHEMA_ID: &str = "icereport.relay-response/1";
/// The largest request body the relay reads.
pub const MAX_REQUEST_BYTES: usize = 200_000;

/// One repository the relay may post to. The relay renders reports with these settings; the
/// client chooses none of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoConfig {
    /// `owner/repo`.
    pub full_name: String,
    /// The GitHub App installation that covers it.
    pub installation_id: u64,
    /// The repository is private.
    pub private: bool,
    /// It accepts private vulnerability reports.
    pub private_vulnerability_reporting: bool,
    /// The app name in report titles.
    pub app: String,
    /// Extra labels on every issue.
    pub labels: Vec<String>,
}

/// Rate limits, per fixed hour window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Reports per client per hour.
    pub per_client: u32,
    /// Reports per hour across all clients.
    pub global: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            per_client: 10,
            global: 500,
        }
    }
}

/// The key the relay signs withdraw tokens with (32 bytes, wiped on drop, never printed).
pub struct WithdrawKey([u8; 32]);

impl WithdrawKey {
    /// Wraps key bytes.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    fn mac(&self, repo: &str, route: Route, number: u64) -> Hmac<Sha256> {
        let mut m = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC accepts any key length");
        m.update(format!("icereport.withdraw/1\n{repo}\n{}\n{number}", route.as_str()).as_bytes());
        m
    }

    fn token(&self, repo: &str, route: Route, number: u64) -> String {
        let bytes = self.mac(repo, route, number).finalize().into_bytes();
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn verify(&self, repo: &str, route: Route, number: u64, token: &str) -> bool {
        let Some(bytes) = unhex(token) else {
            return false;
        };
        self.mac(repo, route, number).verify_slice(&bytes).is_ok()
    }
}

impl Drop for WithdrawKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for WithdrawKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WithdrawKey(..)")
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() != 64 || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    (0..32)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
        .collect()
}

/// What the relay answers the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// HTTP status.
    pub status: u16,
    /// JSON body.
    pub body: String,
}

fn refuse(status: u16, code: &str) -> Answer {
    Answer {
        status,
        body: format!(r#"{{"code":"{code}","schema":"icereport.relay-error/1"}}"#),
    }
}

/// The relay. It is `Sync`: the server shares one across its workers.
#[derive(Debug)]
pub struct Relay {
    repos: Vec<RepoConfig>,
    key: WithdrawKey,
    limits: Limits,
    /// The GitHub App's slug: dedupe matches only issues `app/{slug}` opened.
    app_slug: String,
    /// (hour, client) → count; `""` is the global counter.
    counts: Mutex<BTreeMap<(i64, String), u32>>,
}

/// One step of a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Run this request with an installation token for `installation_id`, then pass the
    /// response to [`Job::next`].
    Call {
        /// The installation whose token the request needs.
        installation_id: u64,
        /// The token's scope: the repository (`owner/repo`) the request touches.
        repo: String,
        /// The token also needs `repository_advisories: write` (a private report).
        advisories: bool,
        /// The request (its `secret` names the GitHub token; the server supplies it).
        request: HttpRequest,
    },
    /// Answer the app.
    Done(Answer),
}

#[derive(Debug)]
enum State {
    Searching,
    Creating(Route),
    Inspecting(Route, u64, Box<Inspect>),
    Withdrawing(Route, u64),
    Finished,
}

/// The GitHub steps for one accepted request.
#[derive(Debug)]
pub struct Job {
    github: GitHub,
    repo: String,
    installation_id: u64,
    report: Option<Report>,
    advisories: bool,
    author: String,
    bot_login: String,
    first: Option<HttpRequest>,
    state: State,
}

fn members_within(v: &Value, allowed: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.iter().all(|(k, _)| allowed.contains(&k.as_str())))
}

impl Relay {
    /// A relay for these repositories. `app_slug` is the GitHub App's slug (letters, digits and
    /// `-`); the relay dedupes only against issues its App opened.
    #[must_use]
    pub fn new(repos: Vec<RepoConfig>, key: WithdrawKey, limits: Limits, app_slug: &str) -> Self {
        Self {
            repos,
            key,
            limits,
            app_slug: app_slug.to_owned(),
            counts: Mutex::new(BTreeMap::new()),
        }
    }

    /// Takes one request from an app. `client` is an opaque per-client key the server derives
    /// (a salted hash, never a raw address); `now_ms` is the server's clock. Every request
    /// counts against the rate limits, refused ones included, so a client can't make the relay
    /// run its checks for free.
    ///
    /// # Errors
    /// An [`Answer`] refusing the request: 429 rate-limited, 413 too large, 400 malformed or
    /// carrying anything but a draft, 403 repository or route not allowed, 422 the scrubber found
    /// something, 401 bad withdraw token.
    pub fn accept(&self, request: &[u8], client: &str, now_ms: i64) -> Result<Job, Answer> {
        self.count(client, now_ms)?;
        if request.len() > MAX_REQUEST_BYTES {
            return Err(refuse(413, "RELAY_TOO_LARGE"));
        }
        let v = json::parse_bytes(request).map_err(|_| refuse(400, "RELAY_SHAPE"))?;
        if v.get("schema").and_then(Value::as_str) != Some(RELAY_SCHEMA_ID) {
            return Err(refuse(400, "RELAY_SHAPE"));
        }
        let s = |k: &str| v.get(k).and_then(Value::as_str);
        let repo_name = s("repo").ok_or_else(|| refuse(400, "RELAY_SHAPE"))?;
        let repo = self
            .repos
            .iter()
            .find(|r| r.full_name == repo_name)
            .ok_or_else(|| refuse(403, "RELAY_REPO"))?;
        let (owner, name) = repo_name
            .split_once('/')
            .ok_or_else(|| refuse(403, "RELAY_REPO"))?;
        let config = Value::Object(vec![
            ("owner".to_owned(), Value::string(owner)),
            ("repo".to_owned(), Value::string(name)),
            ("mode".to_owned(), Value::string("token")),
            ("private".to_owned(), Value::Bool(repo.private)),
            (
                "private_vulnerability_reporting".to_owned(),
                Value::Bool(repo.private_vulnerability_reporting),
            ),
            ("app".to_owned(), Value::string(&repo.app)),
            (
                "labels".to_owned(),
                Value::Array(repo.labels.iter().map(Value::string).collect()),
            ),
        ]);
        let github = GitHub::from_config(&config).map_err(|_| refuse(403, "RELAY_REPO"))?;
        let mut job = Job {
            github,
            repo: repo_name.to_owned(),
            installation_id: repo.installation_id,
            report: None,
            advisories: false,
            author: format!("app/{}", self.app_slug),
            bot_login: format!("{}[bot]", self.app_slug),
            first: None,
            state: State::Finished,
        };

        if s("action") == Some("withdraw") {
            let allowed = [
                "schema",
                "action",
                "repo",
                "route",
                "number",
                "withdraw_token",
            ];
            if !members_within(&v, &allowed) {
                return Err(refuse(400, "RELAY_SHAPE"));
            }
            let route = match s("route") {
                Some("issue") => Route::Issue,
                Some("comment") => Route::Comment,
                _ => return Err(refuse(400, "RELAY_SHAPE")),
            };
            let number = v
                .get("number")
                .and_then(Value::as_safe_integer)
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| refuse(400, "RELAY_SHAPE"))?;
            let token = s("withdraw_token").unwrap_or("");
            if !self.key.verify(repo_name, route, number, token) {
                return Err(refuse(401, "RELAY_WITHDRAW_TOKEN"));
            }
            match job.github.relay_withdraw(route, number) {
                Some(Withdrawal::Send(req)) => {
                    job.first = Some(req);
                    job.state = State::Withdrawing(route, number);
                }
                Some(Withdrawal::Inspect(i)) => {
                    job.first = Some(i.request().clone());
                    job.state = State::Inspecting(route, number, Box::new(i));
                }
                None => return Err(refuse(400, "RELAY_SHAPE")),
            }
            return Ok(job);
        }

        // A report carries a draft and nothing else: no title, body, labels, route or markers.
        // The relay renders it (threat T49).
        if !members_within(&v, &["schema", "repo", "draft"]) {
            return Err(refuse(400, "RELAY_SHAPE"));
        }
        let draft = v.get("draft").ok_or_else(|| refuse(400, "RELAY_SHAPE"))?;
        let fields_ok = draft
            .get("fields")
            .and_then(Value::as_array)
            .is_some_and(|fs| {
                fs.iter().all(|f| {
                    members_within(f, &["id", "status", "value"])
                        && f.get("status").and_then(Value::as_str) == Some("kept")
                })
            });
        if !members_within(draft, &["schema", "category", "fields", "summary"]) || !fields_ok {
            return Err(refuse(400, "RELAY_SHAPE"));
        }
        let report = job.github.relay_render(draft).map_err(|errs| {
            if errs.iter().any(|e| e.code == "RENDER_PRIVATE_ONLY") {
                // A security report to a public repository without private reporting (T42).
                refuse(403, "RELAY_ROUTE")
            } else {
                refuse(400, "RELAY_SHAPE")
            }
        })?;
        // Defence in depth: the app scrubbed already; nothing the relay is about to post may
        // still hit a detector, and no value may carry icereport's own markers.
        if scrub_hit(report.title(), false) || scrub_hit(report.body(), true) {
            return Err(refuse(422, "RELAY_SCRUB"));
        }
        let (first, state) = match (&report.fingerprint, report.advisory) {
            (Some(fp), false) => (job.github.relay_search(fp, &job.author), State::Searching),
            (_, advisory) => (
                job.github.relay_create(&report),
                State::Creating(if advisory {
                    Route::Advisory
                } else {
                    Route::Issue
                }),
            ),
        };
        job.first = Some(first);
        job.state = state;
        job.advisories = report.advisory;
        job.report = Some(report);
        Ok(job)
    }

    /// Counts a request against the per-client and global limits for the current hour.
    fn count(&self, client: &str, now_ms: i64) -> Result<(), Answer> {
        let hour = now_ms.div_euclid(3_600_000);
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Old windows go; the map never grows past one hour of clients.
        counts.retain(|(h, _), _| *h == hour);
        let global = counts.get(&(hour, String::new())).copied().unwrap_or(0);
        let mine = counts.get(&(hour, client.to_owned())).copied().unwrap_or(0);
        if global >= self.limits.global || mine >= self.limits.per_client {
            return Err(refuse(429, "RELAY_RATE"));
        }
        *counts.entry((hour, String::new())).or_default() += 1;
        *counts.entry((hour, client.to_owned())).or_default() += 1;
        Ok(())
    }

    /// The withdraw token for a created issue or comment.
    fn withdraw_token(&self, repo: &str, route: Route, number: u64) -> String {
        self.key.token(repo, route, number)
    }
}

/// Whether `line` is exactly the fingerprint marker the renderer writes.
fn is_fingerprint_marker(line: &str) -> bool {
    line.strip_prefix("<!-- icereport:fingerprint=")
        .and_then(|r| r.strip_suffix(" -->"))
        .is_some_and(|h| h.len() == 16 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

/// Whether the scrubber's detectors find anything in `text`, or a line carries an icereport
/// marker it shouldn't. Only the first line of a body may be the fingerprint marker, and only
/// in its exact form; it is the one line left out of the scan.
fn scrub_hit(text: &str, body: bool) -> bool {
    let key = ReportKey::new([0; 32]);
    let scrubber = Scrubber::new(&[], &[], &key);
    text.lines().enumerate().any(|(i, l)| {
        if body && i == 0 && is_fingerprint_marker(l) {
            return false;
        }
        l.contains("icereport:fingerprint")
            || l.contains("icereport:duplicate")
            || scrubber.any_hit(l)
    })
}

impl Job {
    /// The first step.
    #[must_use]
    pub fn start(&self) -> Step {
        match &self.first {
            Some(request) => Step::Call {
                installation_id: self.installation_id,
                repo: self.repo.clone(),
                advisories: self.advisories,
                request: request.clone(),
            },
            None => Step::Done(refuse(400, "RELAY_SHAPE")),
        }
    }

    /// The step after a response to the last request.
    #[must_use]
    pub fn next(&mut self, relay: &Relay, status: u16, body: &str) -> Step {
        let (installation_id, repo, advisories) =
            (self.installation_id, self.repo.clone(), self.advisories);
        let call = |request| Step::Call {
            installation_id,
            repo,
            advisories,
            request,
        };
        match std::mem::replace(&mut self.state, State::Finished) {
            State::Searching => {
                let Some(report) = &self.report else {
                    return Step::Done(refuse(502, "RELAY_UPSTREAM"));
                };
                // A failed search files a new issue: the app's consent is already spent, so the
                // report must not be lost to dedupe.
                match relay_read_search(status, body, &self.bot_login) {
                    Ok(Some(n)) => {
                        self.state = State::Creating(Route::Comment);
                        call(self.github.relay_comment(n, report))
                    }
                    _ => {
                        self.state = State::Creating(Route::Issue);
                        call(self.github.relay_create(report))
                    }
                }
            }
            State::Creating(route) => match self.github.receipt("", route, status, body) {
                Ok(r) => {
                    let mut m = vec![
                        ("schema".to_owned(), Value::string(RESPONSE_SCHEMA_ID)),
                        ("route".to_owned(), Value::string(route.as_str())),
                    ];
                    if let Some(n) = r.number {
                        m.push((
                            "number".to_owned(),
                            Value::integer(i64::try_from(n).unwrap_or(i64::MAX)),
                        ));
                        m.push((
                            "withdraw_token".to_owned(),
                            Value::string(relay.withdraw_token(&self.repo, route, n)),
                        ));
                    }
                    if let Some(g) = r.ghsa {
                        m.push(("ghsa".to_owned(), Value::string(g)));
                    }
                    if let Some(u) = r.url {
                        m.push(("html_url".to_owned(), Value::string(u)));
                    }
                    Step::Done(Answer {
                        status: 201,
                        body: json::to_canonical(&Value::Object(m)).unwrap_or_default(),
                    })
                }
                Err(e) => Step::Done(upstream(e)),
            },
            State::Inspecting(route, number, inspect) => {
                match relay_inspect(*inspect, status, body) {
                    Ok(patch) => {
                        self.state = State::Withdrawing(route, number);
                        call(patch)
                    }
                    Err(e) => Step::Done(upstream(e)),
                }
            }
            State::Withdrawing(route, number) => {
                if (200..300).contains(&status) {
                    Step::Done(Answer {
                        status: 200,
                        body: json::to_canonical(&Value::Object(vec![
                            ("schema".to_owned(), Value::string(RESPONSE_SCHEMA_ID)),
                            ("route".to_owned(), Value::string(route.as_str())),
                            (
                                "number".to_owned(),
                                Value::integer(i64::try_from(number).unwrap_or(i64::MAX)),
                            ),
                            ("withdrawn".to_owned(), Value::Bool(true)),
                        ]))
                        .unwrap_or_default(),
                    })
                } else {
                    Step::Done(upstream(ResponseError::Status(status)))
                }
            }
            State::Finished => Step::Done(refuse(502, "RELAY_UPSTREAM")),
        }
    }
}

fn upstream(e: ResponseError) -> Answer {
    match e {
        ResponseError::Status(403 | 429) => refuse(503, "RELAY_UPSTREAM_BUSY"),
        _ => refuse(502, "RELAY_UPSTREAM"),
    }
}
