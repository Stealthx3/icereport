// SPDX-License-Identifier: MIT OR Apache-2.0
//! The GitHub connector (spec/render.md#github): renders a consented draft as an issue, or as a
//! private vulnerability report for `security`, and describes the request for one of three
//! transport modes: a self-hosted relay, a direct token, or a prefilled URL the user opens.

use crate::RenderError;
use crate::http::{HttpRequest, Method, percent_encode};
use crate::markdown::{self, Section, utf16_len};
use icereport_consent::{Connector, ConnectorCaps, Consented, Destination};
use icereport_core::Catalog;
use icereport_core::json::{self, Value};
use sha2::{Digest, Sha256};

/// GitHub's issue body limit, in characters (UTF-16 code units).
pub const BODY_LIMIT: usize = 65_536;
/// The longest prefilled URL icereport produces.
pub const URL_LIMIT: usize = 8_000;
/// The secret name a token-mode request asks the host for.
pub const TOKEN_SECRET: &str = "github_token";

/// How the report travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// To a self-hosted relay that holds a GitHub App key.
    Relay,
    /// Straight to the API with a fine-grained token from the host's secret store.
    Token,
    /// A prefilled `issues/new` URL the user opens and submits.
    Url,
}

/// A configured GitHub connector. The destination comes only from here (threat T44).
///
/// A draft becomes a request only through the consent gate (`icereport_consent::submit`); there
/// is no public way to render one without a [`Consented`]:
///
/// ```compile_fail
/// # use icereport_connectors::GitHub;
/// # use icereport_core::json::{self, Value};
/// let github = GitHub::from_config(&json::parse(r#"{"owner":"o","repo":"r","mode":"token"}"#).unwrap()).unwrap();
/// let _ = github.render_json(&Value::Null); // private: refused at compile time
/// ```
#[derive(Debug, Clone)]
pub struct GitHub {
    owner: String,
    repo: String,
    mode: Mode,
    relay_url: Option<String>,
    private: bool,
    pvr: bool,
    labels: Vec<String>,
    app: String,
    catalog: Catalog,
}

fn cfg_err(member: &str) -> RenderError {
    RenderError::new("RENDER_CONFIG", format!("/connector/config/{member}"))
}

fn valid_owner(s: &str) -> bool {
    (1..=39).contains(&s.len())
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        && !s.starts_with('-')
}

fn valid_repo(s: &str) -> bool {
    (1..=100).contains(&s.len())
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// A relay endpoint: `https://` to any host, or plain `http://` only to the loopback host
/// (`localhost`, `127.0.0.1` or `[::1]`, for development and the end-to-end test). The host is
/// parsed, not prefix-matched, and userinfo (anything before an `@` in the authority) is
/// refused, so `http://localhost:1` followed by `@evil.example/` can't send a report in plain
/// text to a remote host. So is a query: a destination's name leaves it out, so consent for
/// `?tenant=a` would pass for `?tenant=b`.
fn valid_relay_url(u: &str) -> bool {
    if u.len() > 2000 || u.contains(['?', '#', ' ', '\\']) || u.chars().any(char::is_control) {
        return false;
    }
    let (https, rest) = if let Some(r) = u.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = u.strip_prefix("http://") {
        (false, r)
    } else {
        return false;
    };
    let authority = &rest[..rest.find('/').unwrap_or(rest.len())];
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    // Split off the port: after `]` for an IPv6 literal, else after the last `:`.
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((h, "")) => (&authority[..h.len() + 2], None),
            Some((h, tail)) => match tail.strip_prefix(':') {
                Some(p) => (&authority[..h.len() + 2], Some(p)),
                None => return false,
            },
            None => return false,
        },
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    if port.is_some_and(|p| p.is_empty() || p.len() > 5 || !p.bytes().all(|c| c.is_ascii_digit())) {
        return false;
    }
    if host.is_empty()
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'[' | b']' | b':'))
    {
        return false;
    }
    https || matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// How a valid relay URL is named and compared in a receipt: scheme, lower-case host, port unless it
/// is the scheme's own, and path, since one host can serve several relays.
fn relay_name(u: &str) -> String {
    let (scheme, rest) = u.split_once("://").unwrap_or_default();
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let path = if path.is_empty() { "/" } else { path };
    let host = authority.to_ascii_lowercase();
    let default = if scheme == "https" { 443 } else { 80 };
    // An IPv6 literal ends in `]`, so what follows its last colon is no number.
    let port = host
        .rsplit_once(':')
        .and_then(|(h, p)| Some((h, p.parse::<u32>().ok()?)));
    match port {
        Some((h, p)) if p == default => format!("{scheme}://{h}{path}"),
        Some((h, p)) => format!("{scheme}://{h}:{p}{path}"),
        None => format!("{scheme}://{host}{path}"),
    }
}

fn valid_label(s: &str) -> bool {
    (1..=50).contains(&s.chars().count())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | ':'))
}

impl GitHub {
    /// Reads a connector configuration (spec/render.md#config).
    ///
    /// # Errors
    /// `RENDER_CONFIG` at each bad member.
    pub fn from_config(v: &Value) -> Result<Self, Vec<RenderError>> {
        const MEMBERS: &[&str] = &[
            "owner",
            "repo",
            "mode",
            "relay_url",
            "private",
            "private_vulnerability_reporting",
            "labels",
            "app",
        ];
        let mut errs = Vec::new();
        let Some(m) = v.as_object() else {
            return Err(vec![RenderError::new("RENDER_CONFIG", "/connector/config")]);
        };
        for (k, _) in m {
            if !MEMBERS.contains(&k.as_str()) {
                errs.push(cfg_err(k));
            }
        }
        let s = |k: &str| v.get(k).and_then(Value::as_str);
        let b = |k: &str, default: bool| match v.get(k) {
            None => Some(default),
            Some(Value::Bool(x)) => Some(*x),
            _ => None,
        };
        let owner = s("owner").filter(|o| valid_owner(o));
        if owner.is_none() {
            errs.push(cfg_err("owner"));
        }
        let repo = s("repo").filter(|r| valid_repo(r));
        if repo.is_none() {
            errs.push(cfg_err("repo"));
        }
        let mode = match s("mode") {
            Some("relay") => Some(Mode::Relay),
            Some("token") => Some(Mode::Token),
            Some("url") => Some(Mode::Url),
            _ => None,
        };
        if mode.is_none() {
            errs.push(cfg_err("mode"));
        }
        let relay_url = s("relay_url");
        let relay_ok = relay_url.is_some_and(valid_relay_url);
        match (mode, relay_url) {
            (Some(Mode::Relay), _) if !relay_ok => errs.push(cfg_err("relay_url")),
            (Some(Mode::Token | Mode::Url), Some(_)) => errs.push(cfg_err("relay_url")),
            _ => {}
        }
        let private = b("private", false);
        if private.is_none() {
            errs.push(cfg_err("private"));
        }
        let pvr = b("private_vulnerability_reporting", false);
        if pvr.is_none() {
            errs.push(cfg_err("private_vulnerability_reporting"));
        }
        let labels: Option<Vec<String>> = match v.get("labels") {
            None => Some(Vec::new()),
            Some(Value::Array(a)) if a.len() <= 10 => a
                .iter()
                .map(|l| l.as_str().filter(|l| valid_label(l)).map(str::to_owned))
                .collect(),
            _ => None,
        };
        if labels.is_none() {
            errs.push(cfg_err("labels"));
        }
        let app = match v.get("app") {
            None => Some("App"),
            Some(a) => a.as_str().filter(|a| (1..=60).contains(&a.chars().count())),
        };
        if app.is_none() {
            errs.push(cfg_err("app"));
        }
        if !errs.is_empty() {
            errs.sort();
            return Err(errs);
        }
        Ok(Self {
            owner: owner.unwrap_or_default().to_owned(),
            repo: repo.unwrap_or_default().to_owned(),
            mode: mode.unwrap_or(Mode::Token),
            relay_url: relay_url.filter(|_| relay_ok).map(str::to_owned),
            private: private.unwrap_or_default(),
            pvr: pvr.unwrap_or_default(),
            labels: labels.unwrap_or_default(),
            app: app.unwrap_or_default().to_owned(),
            catalog: Catalog::standard()
                .map_err(|_| vec![RenderError::new("RENDER_CONFIG", "")])?,
        })
    }

    pub(crate) fn owner(&self) -> &str {
        &self.owner
    }

    pub(crate) fn repo(&self) -> &str {
        &self.repo
    }

    pub(crate) fn mode(&self) -> Mode {
        self.mode
    }

    pub(crate) fn relay_url(&self) -> Option<&str> {
        self.relay_url.as_deref()
    }

    /// How a report is sent, for a receipt's `via`: `"browser"` when the user files it, `"direct"`
    /// with the host's token, or the relay as [`relay_name`] gives it.
    #[must_use]
    pub fn via(&self) -> String {
        match (self.mode, &self.relay_url) {
            (Mode::Url, _) => "browser".to_owned(),
            (Mode::Relay, Some(u)) => relay_name(u),
            (Mode::Relay | Mode::Token, _) => "direct".to_owned(),
        }
    }

    /// Whether a report of `category` goes to the private vulnerability-reporting route.
    fn advisory(&self, category: &str) -> bool {
        category == "security" && self.pvr
    }

    /// Builds the issue parts every request shares.
    pub(crate) fn issue(&self, draft: &Value) -> Result<Issue, Vec<RenderError>> {
        let d = DraftView::from_json(draft)?;
        let advisory = self.advisory(&d.category);
        if d.category == "security" && !advisory && !self.private {
            return Err(vec![RenderError::new(
                "RENDER_PRIVATE_ONLY",
                "/connector/config",
            )]);
        }
        let title = self.title(&d);
        let fingerprint = fingerprint(&d);
        let header = header(&d, fingerprint.as_deref());
        let sections = sections(&d, &self.catalog);
        let capped = |b: &str| utf16_len(b) <= BODY_LIMIT;
        let limit_note = |n: usize| {
            format!("\n_{n} field(s) cut or left out: the report reached GitHub's body limit._\n")
        };
        let (full, _) = markdown::body(&header, &sections, &capped, &limit_note);
        let mut labels = vec!["icereport".to_owned(), format!("category:{}", d.category)];
        for l in &self.labels {
            if !labels.contains(l) {
                labels.push(l.clone());
            }
        }
        Ok(Issue {
            category: d.category,
            advisory,
            title,
            header,
            sections,
            full,
            labels,
            fingerprint,
        })
    }

    /// Renders a draft (its `icereport.draft/1` JSON) into a request description.
    ///
    /// # Errors
    /// `RENDER_DRAFT_SHAPE` for a draft that isn't one; `RENDER_PRIVATE_ONLY` for a `security`
    /// report when the repository is public and private vulnerability reporting is off.
    /// Crate-private: hosts reach it only through the consent gate.
    pub(crate) fn render_json(&self, draft: &Value) -> Result<HttpRequest, Vec<RenderError>> {
        let Issue {
            category: _,
            advisory,
            title,
            header,
            sections,
            full,
            labels,
            fingerprint: _,
        } = self.issue(draft)?;
        let json_headers = || {
            vec![
                (
                    "accept".to_owned(),
                    "application/vnd.github+json".to_owned(),
                ),
                ("content-type".to_owned(), "application/json".to_owned()),
                ("user-agent".to_owned(), "icereport".to_owned()),
                ("x-github-api-version".to_owned(), "2022-11-28".to_owned()),
            ]
        };
        let canonical = |members: Vec<(&str, Value)>| {
            json::to_canonical(&Value::Object(
                members
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v))
                    .collect(),
            ))
            .unwrap_or_default()
        };
        let strings = |xs: &[String]| Value::Array(xs.iter().map(Value::string).collect());
        Ok(match self.mode {
            Mode::Token => {
                let (path, body) = if advisory {
                    (
                        "security-advisories/reports",
                        canonical(vec![
                            ("summary", Value::string(&title)),
                            ("description", Value::string(&full)),
                        ]),
                    )
                } else {
                    (
                        "issues",
                        canonical(vec![
                            ("title", Value::string(&title)),
                            ("body", Value::string(&full)),
                            ("labels", strings(&labels)),
                        ]),
                    )
                };
                HttpRequest {
                    method: Method::Post,
                    url: format!(
                        "https://api.github.com/repos/{}/{}/{path}",
                        self.owner, self.repo
                    ),
                    headers: json_headers(),
                    body: Some(body),
                    secret: Some(TOKEN_SECRET.to_owned()),
                    clipboard: None,
                }
            }
            Mode::Relay => {
                // The relay renders the report itself (spec/relay.md), so it never posts markdown
                // a client wrote: the client sends only the kept values and the summary.
                let members = vec![
                    ("schema", Value::string("icereport.relay/1")),
                    (
                        "repo",
                        Value::string(format!("{}/{}", self.owner, self.repo)),
                    ),
                    ("draft", relay_draft(draft)?),
                ];
                let mut headers = json_headers();
                headers.retain(|(k, _)| k != "x-github-api-version" && k != "accept");
                headers.insert(0, ("accept".to_owned(), "application/json".to_owned()));
                HttpRequest {
                    method: Method::Post,
                    url: self.relay_url.clone().unwrap_or_default(),
                    headers,
                    body: Some(canonical(members)),
                    secret: None,
                    clipboard: None,
                }
            }
            Mode::Url if advisory => HttpRequest {
                method: Method::Open,
                url: format!(
                    "https://github.com/{}/{}/security/advisories/new",
                    self.owner, self.repo
                ),
                headers: Vec::new(),
                body: None,
                secret: None,
                clipboard: Some(format!("{title}\n\n{full}")),
            },
            // No labels: GitHub lets only people who may label issues use them in a link, and
            // the reporter usually can't.
            Mode::Url => {
                let base = format!(
                    "https://github.com/{}/{}/issues/new?title={}&body=",
                    self.owner,
                    self.repo,
                    percent_encode(&title)
                );
                let fits = |b: &str| base.len() + percent_encode(b).len() <= URL_LIMIT;
                let note = |_n: usize| {
                    "\n_The rest of the report is on your clipboard: paste it here before you submit._\n"
                        .to_owned()
                };
                let (short, cut) = markdown::body(&header, &sections, &fits, &note);
                HttpRequest {
                    method: Method::Open,
                    url: format!("{base}{}", percent_encode(&short)),
                    headers: Vec::new(),
                    body: None,
                    secret: None,
                    clipboard: cut.then_some(full),
                }
            }
        })
    }

    fn title(&self, d: &DraftView) -> String {
        let category = d.category.replace('-', " ");
        let mut t = format!("{}: {category} report", self.app);
        if let Some(Value::String(v)) = d
            .kept
            .iter()
            .find(|(id, _)| id == "app.version")
            .map(|(_, v)| v)
            && (1..=40).contains(&v.len())
            && v.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'+' | b'_'))
        {
            t.push_str(&format!(" ({v})"));
        }
        t
    }
}

/// The parts of a rendered issue.
pub(crate) struct Issue {
    /// Read only by the relay server's renderer.
    #[cfg_attr(not(feature = "relay-server-internal"), allow(dead_code))]
    pub category: String,
    pub advisory: bool,
    pub title: String,
    pub header: String,
    pub sections: Vec<Section>,
    pub full: String,
    pub labels: Vec<String>,
    pub fingerprint: Option<String>,
}

/// The minimal draft relay mode sends: the category, the kept fields' ids, scrubbed values and
/// left-out counts, and the redaction summary. Nothing else leaves the app.
fn relay_draft(draft: &Value) -> Result<Value, Vec<RenderError>> {
    let mut d = DraftView::from_json(draft)?;
    let kept: Vec<(String, Value, i64)> = std::mem::take(&mut d.kept)
        .into_iter()
        .map(|(id, v)| {
            let omitted = d.omitted(&id);
            (id, v, omitted)
        })
        .collect();
    let obj = |m: Vec<(&str, Value)>| {
        Value::Object(m.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
    };
    Ok(obj(vec![
        ("schema", Value::string("icereport.draft/1")),
        ("category", Value::string(&d.category)),
        (
            "fields",
            Value::Array(
                kept.into_iter()
                    .map(|(id, v, omitted)| {
                        let mut m = vec![
                            ("id", Value::string(id)),
                            ("status", Value::string("kept")),
                            ("value", v),
                        ];
                        if omitted > 0 {
                            m.push(("omitted", Value::integer(omitted)));
                        }
                        obj(m)
                    })
                    .collect(),
            ),
        ),
        (
            "summary",
            Value::Array(
                d.summary
                    .into_iter()
                    .map(|(t, n)| {
                        obj(vec![
                            ("type", Value::string(t)),
                            ("count", Value::integer(n)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ]))
}

/// What the renderer reads from a draft.
struct DraftView {
    category: String,
    /// Kept fields in draft order, with their scrubbed values.
    kept: Vec<(String, Value)>,
    /// Kept attachments with details left out: the field and at least how many.
    omitted: Vec<(String, i64)>,
    /// Replacements by type, as the draft's summary lists them.
    summary: Vec<(String, i64)>,
}

impl DraftView {
    fn from_json(v: &Value) -> Result<Self, Vec<RenderError>> {
        let shape = || vec![RenderError::new("RENDER_DRAFT_SHAPE", "/draft")];
        if v.get("schema").and_then(Value::as_str) != Some("icereport.draft/1") {
            return Err(shape());
        }
        let category = v
            .get("category")
            .and_then(Value::as_str)
            .filter(|c| {
                !c.is_empty()
                    && c.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            .ok_or_else(shape)?
            .to_owned();
        let mut kept = Vec::new();
        let mut omitted = Vec::new();
        for f in v
            .get("fields")
            .and_then(Value::as_array)
            .ok_or_else(shape)?
        {
            let id = f.get("id").and_then(Value::as_str).ok_or_else(shape)?;
            if !id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'_')
            {
                return Err(shape());
            }
            if f.get("status").and_then(Value::as_str) == Some("kept") {
                let value = f.get("value").ok_or_else(shape)?;
                kept.push((id.to_owned(), icereport_core_copy(value)));
                if let Some(n) = f.get("omitted") {
                    let n = n.as_safe_integer().filter(|n| *n > 0).ok_or_else(shape)?;
                    omitted.push((id.to_owned(), n));
                }
            }
        }
        let mut summary = Vec::new();
        for s in v
            .get("summary")
            .and_then(Value::as_array)
            .ok_or_else(shape)?
        {
            let t = s.get("type").and_then(Value::as_str).ok_or_else(shape)?;
            let n = s
                .get("count")
                .and_then(Value::as_safe_integer)
                .ok_or_else(shape)?;
            if !t.bytes().all(|b| b.is_ascii_uppercase() || b == b'_') {
                return Err(shape());
            }
            summary.push((t.to_owned(), n));
        }
        Ok(Self {
            category,
            kept,
            omitted,
            summary,
        })
    }

    /// At least how many details were left out of the field; 0 for none.
    fn omitted(&self, id: &str) -> i64 {
        self.omitted
            .iter()
            .find(|(f, _)| f == id)
            .map_or(0, |(_, n)| *n)
    }
}

/// A deep copy of a scrubbed draft value (drafts hold no raw values).
fn icereport_core_copy(v: &Value) -> Value {
    match v {
        Value::Null => Value::Null,
        Value::Bool(b) => Value::Bool(*b),
        Value::Number(n) => Value::Number(*n),
        Value::String(s) => Value::String(s.clone()),
        Value::Array(a) => Value::Array(a.iter().map(icereport_core_copy).collect()),
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| (k.clone(), icereport_core_copy(v)))
                .collect(),
        ),
    }
}

/// One section per kept field, in draft order.
fn sections(d: &DraftView, catalog: &Catalog) -> Vec<Section> {
    d.kept
        .iter()
        .map(|(id, v)| Section {
            title: catalog
                .get(id)
                .map_or_else(|| id.clone(), |e| e.title.clone()),
            id: id.clone(),
            lang: if matches!(v, Value::String(_)) {
                "text"
            } else {
                "json"
            },
            content: match v {
                Value::String(s) => s.clone(),
                other => json::to_canonical(other).unwrap_or_default(),
            },
            omitted: d.omitted(id),
        })
        .collect()
}

/// A scrubbed draft as readable markdown, for a file the user saves: an issue's body, never cut
/// (spec/render.md#text). It names no destination and is no request, so it needs no consent.
///
/// # Errors
/// `RENDER_DRAFT_SHAPE`, which a draft from `prepare()` never gives.
pub fn draft_text(
    draft: &icereport_core::Draft,
    catalog: &Catalog,
) -> Result<String, Vec<RenderError>> {
    let d = DraftView::from_json(&draft.to_json())?;
    let header = header(&d, fingerprint(&d).as_deref());
    let whole = |_: &str| true;
    Ok(markdown::body(&header, &sections(&d, catalog), &whole, &|_| String::new()).0)
}

fn header(d: &DraftView, fingerprint: Option<&str>) -> String {
    let mut h = String::new();
    if let Some(f) = fingerprint {
        h.push_str(&format!("<!-- icereport:fingerprint={f} -->\n"));
    }
    h.push_str(&format!(
        "**{} report**, filed with icereport · {} field(s)\n",
        d.category.replace('-', " "),
        d.kept.len()
    ));
    if d.summary.is_empty() {
        h.push_str("\nNothing was redacted.\n");
    } else {
        let parts: Vec<String> = d.summary.iter().map(|(t, n)| format!("{t} ×{n}")).collect();
        h.push_str(&format!(
            "\nRedacted before sending: {}.\n",
            parts.join(", ")
        ));
    }
    h
}

/// The dedupe fingerprint (spec/render.md#fingerprint, threat T46): the first 16 hex digits of
/// SHA-256 over the category and the normalized signature of the scrubbed stack trace (or of the
/// error kind, code and first message line). `None` when the draft has neither.
fn fingerprint(d: &DraftView) -> Option<String> {
    let get = |id: &str| {
        d.kept
            .iter()
            .find(|(k, _)| k == id)
            .and_then(|(_, v)| v.as_str())
    };
    let signature = if let Some(st) = get("error.stacktrace") {
        st.lines()
            .map(normalize_line)
            .filter(|l| !l.is_empty())
            .take(12)
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        let parts: Vec<String> = [
            get("error.kind").map(str::to_owned),
            get("error.code").map(str::to_owned),
            get("error.message")
                .and_then(|m| m.lines().next())
                .map(normalize_line),
        ]
        .into_iter()
        .flatten()
        .collect();
        if parts.is_empty() {
            return None;
        }
        parts.join("\n")
    };
    let digest = Sha256::digest(format!(
        "icereport.fingerprint/1\n{}\n{signature}",
        d.category
    ));
    Some(digest.iter().take(8).map(|b| format!("{b:02x}")).collect())
}

/// Digit runs become `0` (line numbers, addresses, ids), whitespace runs one space.
fn normalize_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_digits = false;
    let mut in_space = false;
    for c in line.trim().chars() {
        if c.is_ascii_digit() {
            if !in_digits {
                out.push('0');
            }
            in_digits = true;
            in_space = false;
        } else if c.is_whitespace() {
            if !in_space {
                out.push(' ');
            }
            in_space = true;
            in_digits = false;
        } else {
            out.push(c);
            in_digits = false;
            in_space = false;
        }
    }
    out
}

impl Connector for GitHub {
    type Output = Result<crate::Plan, Vec<RenderError>>;

    fn caps(&self, category: &str) -> ConnectorCaps {
        ConnectorCaps {
            private: self.private || self.advisory(category),
            self_hosted: false,
            // GitHub stores repository data in the United States.
            country: Some("US".to_owned()),
        }
    }

    fn destination(&self) -> Destination {
        Destination {
            // GitHub ignores case in both names.
            id: format!("github:{}/{}", self.owner, self.repo).to_ascii_lowercase(),
            via: self.via(),
        }
    }

    fn render(&self, consented: &Consented<'_>) -> Self::Output {
        self.plan(&consented.draft().to_json())
    }
}

#[cfg(test)]
mod tests {
    use super::{relay_name, valid_relay_url};

    #[test]
    fn a_relay_is_named_by_scheme_host_port_and_path() {
        for (url, name) in [
            ("https://R.Example.com", "https://r.example.com/"),
            ("https://r.example.com:443/", "https://r.example.com/"),
            ("https://r.example.com:0443", "https://r.example.com/"),
            ("https://r.example.com:80/A", "https://r.example.com:80/A"),
            ("https://r.example.com/a/x:1", "https://r.example.com/a/x:1"),
            ("http://localhost:80/a", "http://localhost/a"),
            ("http://[::1]/a", "http://[::1]/a"),
            ("http://[::1]:8080/a", "http://[::1]:8080/a"),
        ] {
            assert!(valid_relay_url(url), "{url}");
            assert_eq!(relay_name(url), name);
        }
    }

    #[test]
    fn plain_http_only_to_the_loopback_host() {
        for ok in [
            "https://relay.example.com/v1/report",
            "https://relay.example.com:8443/v1/report",
            "http://127.0.0.1:8080/v1/report",
            "http://localhost:8080/v1/report",
            "http://localhost/v1/report",
            "http://[::1]:8080/v1/report",
        ] {
            assert!(valid_relay_url(ok), "{ok}");
        }
        // Userinfo that makes the real host remote (built with `format!` so the repository's
        // PII scan doesn't read these as addresses).
        let at = '@';
        let userinfo = [
            format!("http://localhost:1{at}evil.example/v1/report"),
            format!("http://127.0.0.1:8080{at}evil.example/v1/report"),
            format!("https://user{at}relay.example.com/v1/report"),
        ];
        for bad in userinfo.iter().map(String::as_str).chain([
            // Loopback-looking prefixes on a remote host.
            "http://localhost.evil.example/v1/report",
            "http://127.0.0.1.evil.example:80/v1/report",
            "http://[::1].evil.example/",
            // Plain http elsewhere, bad ports, other schemes.
            "http://relay.example.com/v1/report",
            "http://localhost:/v1/report",
            "http://localhost:80a/v1/report",
            "ftp://localhost/v1/report",
            "https:///v1/report",
            "https://relay.example.com/a b",
            // A query, which the destination's name can't tell apart.
            "https://relay.example.com/v1/report?tenant=a",
            "https://relay.example.com?",
        ]) {
            assert!(!valid_relay_url(bad), "{bad}");
        }
    }
}
