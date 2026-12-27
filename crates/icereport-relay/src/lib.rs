// SPDX-License-Identifier: MIT OR Apache-2.0
//! The relay's logic (spec/relay.md), sans-I/O. A self-hosted relay holds a GitHub App key so
//! shipped apps never carry a credential. For each `icereport.relay/1` request it checks the
//! repository against its own list, re-runs the scrubber over the rendered text as defence in
//! depth, rate-limits, then walks the GitHub steps (dedupe search, then comment or create; or
//! withdraw) as request descriptions. The server in `relay/` runs those requests with an
//! installation token and answers the app. This crate has no network, filesystem or clock.

#![forbid(unsafe_code)]

use hmac::{Hmac, KeyInit, Mac};
use icereport_connectors::markdown::utf16_len;
use icereport_connectors::{GitHub, HttpRequest, Receipt, ResponseError, Route};
use icereport_core::ReportKey;
use icereport_core::json::{self, Value};
use icereport_core::scrub::Scrubber;
use sha2::Sha256;
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// The request schema id.
pub const RELAY_SCHEMA_ID: &str = "icereport.relay/1";
/// The response schema id.
pub const RESPONSE_SCHEMA_ID: &str = "icereport.relay-response/1";
/// The largest request body the relay reads.
pub const MAX_REQUEST_BYTES: usize = 200_000;

/// One repository the relay may post to.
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

/// The relay.
#[derive(Debug)]
pub struct Relay {
    repos: Vec<RepoConfig>,
    key: WithdrawKey,
    limits: Limits,
    /// (hour, client) → count; `""` is the global counter.
    counts: BTreeMap<(i64, String), u32>,
}

/// One step of a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Run this request with an installation token for `installation_id`, then pass the
    /// response to [`Job::next`].
    Call {
        /// The installation whose token the request needs.
        installation_id: u64,
        /// The request (its `secret` names the GitHub token; the server supplies it).
        request: HttpRequest,
    },
    /// Answer the app.
    Done(Answer),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Searching,
    Creating(Route),
    Withdrawing(Route, u64),
}

/// The GitHub steps for one accepted request.
#[derive(Debug)]
pub struct Job {
    github: GitHub,
    repo: String,
    installation_id: u64,
    title: String,
    body: String,
    labels: Vec<String>,
    fingerprint_search: Option<String>,
    state: State,
}

impl Relay {
    /// A relay for these repositories.
    #[must_use]
    pub fn new(repos: Vec<RepoConfig>, key: WithdrawKey, limits: Limits) -> Self {
        Self {
            repos,
            key,
            limits,
            counts: BTreeMap::new(),
        }
    }

    /// Takes one request from an app. `client` is an opaque per-client key the server derives
    /// (a salted hash, never a raw address); `now_ms` is the server's clock.
    ///
    /// # Errors
    /// An [`Answer`] refusing the request: 413 too large, 400 malformed, 403 repository or route
    /// not allowed, 422 the scrubber found something, 429 rate-limited, 401 bad withdraw token.
    pub fn accept(&mut self, request: &[u8], client: &str, now_ms: i64) -> Result<Job, Answer> {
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
            .cloned()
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
        ]);
        let github = GitHub::from_config(&config).map_err(|_| refuse(403, "RELAY_REPO"))?;
        let route = match s("route") {
            Some("issue") => Route::Issue,
            Some("comment") => Route::Comment,
            Some("private_vulnerability_report") => Route::Advisory,
            _ => return Err(refuse(400, "RELAY_SHAPE")),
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
            if v.as_object()
                .is_none_or(|m| m.iter().any(|(k, _)| !allowed.contains(&k.as_str())))
            {
                return Err(refuse(400, "RELAY_SHAPE"));
            }
            let number = v
                .get("number")
                .and_then(Value::as_safe_integer)
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| refuse(400, "RELAY_SHAPE"))?;
            let token = s("withdraw_token").unwrap_or("");
            if route == Route::Advisory || !self.key.verify(repo_name, route, number, token) {
                return Err(refuse(401, "RELAY_WITHDRAW_TOKEN"));
            }
            self.count(client, now_ms)?;
            return Ok(Job {
                github,
                repo: repo_name.to_owned(),
                installation_id: repo.installation_id,
                title: String::new(),
                body: String::new(),
                labels: Vec::new(),
                fingerprint_search: None,
                state: State::Withdrawing(route, number),
            });
        }

        let allowed = [
            "schema",
            "repo",
            "route",
            "category",
            "title",
            "body",
            "labels",
            "fingerprint",
        ];
        if v.get("action").is_some()
            || v.as_object()
                .is_none_or(|m| m.iter().any(|(k, _)| !allowed.contains(&k.as_str())))
        {
            return Err(refuse(400, "RELAY_SHAPE"));
        }
        let category = s("category")
            .filter(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
            .ok_or_else(|| refuse(400, "RELAY_SHAPE"))?;
        let title = s("title")
            .filter(|t| (1..=256).contains(&t.chars().count()))
            .ok_or_else(|| refuse(400, "RELAY_SHAPE"))?;
        let body = s("body")
            .filter(|b| utf16_len(b) <= icereport_connectors::github::BODY_LIMIT)
            .ok_or_else(|| refuse(400, "RELAY_SHAPE"))?;
        let labels: Vec<String> = v
            .get("labels")
            .and_then(Value::as_array)
            .filter(|a| a.len() <= 12)
            .and_then(|a| {
                a.iter()
                    .map(|l| {
                        l.as_str()
                            .filter(|l| (1..=50).contains(&l.chars().count()))
                            .map(str::to_owned)
                    })
                    .collect()
            })
            .ok_or_else(|| refuse(400, "RELAY_SHAPE"))?;
        let fingerprint = match v.get("fingerprint") {
            None => None,
            Some(f) => Some(
                f.as_str()
                    .filter(|f| {
                        f.len() == 16 && f.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
                    })
                    .ok_or_else(|| refuse(400, "RELAY_SHAPE"))?
                    .to_owned(),
            ),
        };
        // The route must match the category and the repository (threat T42).
        let advisory = category == "security" && repo.private_vulnerability_reporting;
        match route {
            Route::Advisory if !advisory => return Err(refuse(403, "RELAY_ROUTE")),
            Route::Issue if category == "security" && !repo.private => {
                return Err(refuse(403, "RELAY_ROUTE"));
            }
            Route::Comment | Route::Url => return Err(refuse(400, "RELAY_SHAPE")),
            _ => {}
        }
        // Defence in depth: the app scrubbed already; nothing in what it sends may still hit a
        // detector.
        if scrub_hit(title) || scrub_hit(body) || labels.iter().any(|l| scrub_hit(l)) {
            return Err(refuse(422, "RELAY_SCRUB"));
        }
        self.count(client, now_ms)?;
        let state = match (route, &fingerprint) {
            (Route::Issue, Some(_)) => State::Searching,
            _ => State::Creating(route),
        };
        Ok(Job {
            github,
            repo: repo_name.to_owned(),
            installation_id: repo.installation_id,
            title: title.to_owned(),
            body: body.to_owned(),
            labels,
            fingerprint_search: fingerprint,
            state,
        })
    }

    /// Counts a request against the per-client and global limits for the current hour.
    fn count(&mut self, client: &str, now_ms: i64) -> Result<(), Answer> {
        let hour = now_ms.div_euclid(3_600_000);
        // Old windows go; the map never grows past one hour of clients.
        self.counts.retain(|(h, _), _| *h == hour);
        let global = self
            .counts
            .get(&(hour, String::new()))
            .copied()
            .unwrap_or(0);
        let mine = self
            .counts
            .get(&(hour, client.to_owned()))
            .copied()
            .unwrap_or(0);
        if global >= self.limits.global || mine >= self.limits.per_client {
            return Err(refuse(429, "RELAY_RATE"));
        }
        *self.counts.entry((hour, String::new())).or_default() += 1;
        *self.counts.entry((hour, client.to_owned())).or_default() += 1;
        Ok(())
    }

    /// The withdraw token for a created issue or comment.
    fn withdraw_token(&self, repo: &str, route: Route, number: u64) -> String {
        self.key.token(repo, route, number)
    }
}

/// Whether the scrubber's detectors find anything in `text`. The fingerprint marker and the
/// duplicate marker are icereport's own and are left out of the scan.
fn scrub_hit(text: &str) -> bool {
    let key = ReportKey::new([0; 32]);
    let scrubber = Scrubber::new(&[], &[], &key);
    text.lines()
        .filter(|l| {
            !(l.starts_with("<!-- icereport:fingerprint=")
                || l.starts_with("<!-- icereport:duplicate"))
        })
        .any(|l| scrubber.any_hit(l))
}

impl Job {
    /// The first step.
    #[must_use]
    pub fn start(&self) -> Step {
        let request = match &self.state {
            State::Searching => self
                .github
                .search_request(self.fingerprint_search.as_deref().unwrap_or_default()),
            State::Creating(Route::Advisory) => {
                self.github.advisory_request(&self.title, &self.body)
            }
            State::Creating(_) => self
                .github
                .issue_request(&self.title, &self.body, &self.labels),
            State::Withdrawing(route, number) => {
                let receipt = Receipt {
                    receipt_id: String::new(),
                    destination: format!("github:{}", self.repo),
                    route: *route,
                    number: Some(*number),
                    ghsa: None,
                    url: None,
                    withdraw_token: None,
                };
                match self.github.withdraw(&receipt) {
                    Some(r) => r,
                    None => return Step::Done(refuse(400, "RELAY_SHAPE")),
                }
            }
        };
        Step::Call {
            installation_id: self.installation_id,
            request,
        }
    }

    /// The step after a response to the last request.
    #[must_use]
    pub fn next(&mut self, relay: &Relay, status: u16, body: &str) -> Step {
        let call = |request| Step::Call {
            installation_id: self.installation_id,
            request,
        };
        match self.state.clone() {
            State::Searching => match self.github.read_search(status, body) {
                Ok(Some(n)) => {
                    self.state = State::Creating(Route::Comment);
                    call(self.github.comment_request(n, &self.body))
                }
                Ok(None) => {
                    self.state = State::Creating(Route::Issue);
                    call(
                        self.github
                            .issue_request(&self.title, &self.body, &self.labels),
                    )
                }
                Err(e) => Step::Done(upstream(e)),
            },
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
        }
    }
}

fn upstream(e: ResponseError) -> Answer {
    match e {
        ResponseError::Status(403 | 429) => refuse(503, "RELAY_UPSTREAM_BUSY"),
        _ => refuse(502, "RELAY_UPSTREAM"),
    }
}
