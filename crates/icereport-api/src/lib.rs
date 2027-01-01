// SPDX-License-Identifier: MIT OR Apache-2.0
//! The host-facing API every binding wraps (docs/C-ABI.md): JSON documents in, JSON documents out,
//! so the C ABI and the WebAssembly build only marshal and can't differ in behavior.
//!
//! The order is the pipeline's: [`Draft::prepare`], [`notice`] and [`Draft::notes`] for the
//! preview, [`grant`] after the user consents, then [`submit`]. `submit` takes the opaque
//! [`Draft`], not its JSON, and is the only way to a [`Plan`], so a host can't reach a request
//! without the consent gate. Nothing here does I/O, reads a clock or makes random numbers.

#![forbid(unsafe_code)]

use icereport_connectors::{
    Dedupe, GitHub, HttpRequest, Plan as GitHubPlan, Receipt, Route, draft_text,
};
use icereport_consent::signals::{self, SignalInputs, WindowsDiagnostics};
use icereport_consent::{
    self as consent, Connector as _, Context, Decision, GateError, NoticeInfo, PackSet, Resolved,
    Signal, Strings, TokenKey,
};
use icereport_core::json::{self, Value};
use icereport_core::prepare::pointer_token;
use icereport_core::{Catalog, ReportKey, Request, prepare_input};
use std::sync::OnceLock;

/// Errors as codes and JSON Pointers into the input, never a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    errors: Vec<(&'static str, String)>,
    /// Where an `API_JSON` document breaks off.
    offset: Option<usize>,
}

fn list(errors: Vec<(&'static str, String)>) -> ApiError {
    ApiError {
        errors,
        offset: None,
    }
}

impl ApiError {
    /// One error.
    #[must_use]
    pub fn new(code: &'static str, path: impl Into<String>) -> Self {
        list(vec![(code, path.into())])
    }

    /// The errors: `(code, path)`.
    #[must_use]
    pub fn errors(&self) -> &[(&'static str, String)] {
        &self.errors
    }

    /// The byte offset at which the document of an `API_JSON` error stops being JSON.
    #[must_use]
    pub fn offset(&self) -> Option<usize> {
        self.offset
    }

    /// `{"errors":[{"code","path"}, …]}`, with `offset` in an `API_JSON` error.
    #[must_use]
    pub fn to_json(&self) -> String {
        let offset = self.offset.and_then(|n| i64::try_from(n).ok());
        let errors = self
            .errors
            .iter()
            .map(|(code, path)| {
                let mut e = vec![
                    ("code", Value::string(*code)),
                    ("path", Value::string(path.as_str())),
                ];
                e.extend(offset.map(|n| ("offset", Value::integer(n))));
                obj(e)
            })
            .collect();
        text(&obj(vec![("errors", Value::Array(errors))]))
    }
}

impl core::fmt::Display for ApiError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_json())
    }
}

impl core::error::Error for ApiError {}

impl From<Vec<GateError>> for ApiError {
    fn from(errs: Vec<GateError>) -> Self {
        list(errs.into_iter().map(|e| (e.code, e.path)).collect())
    }
}

/// This API's result.
pub type Result<T> = core::result::Result<T, ApiError>;

fn obj(members: Vec<(&str, Value)>) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect(),
    )
}

/// Canonical text of a document this library built (strings, booleans and safe integers only).
fn text(v: &Value) -> String {
    json::to_canonical(v).unwrap_or_default()
}

/// Parses the document passed as `name`, which the error says.
fn parse(doc: &str, name: &str) -> Result<Value> {
    json::parse(doc).map_err(|e| ApiError {
        offset: Some(e.offset),
        ..ApiError::new("API_JSON", name)
    })
}

fn catalog() -> Result<&'static Catalog> {
    static CATALOG: OnceLock<Option<Catalog>> = OnceLock::new();
    CATALOG
        .get_or_init(|| Catalog::standard().ok())
        .as_ref()
        .ok_or_else(|| ApiError::new("API_INTERNAL", ""))
}

/// A strict reader of one input object: unknown members and wrong types are errors.
struct Input<'a> {
    v: &'a Value,
    path: &'a str,
    errors: Vec<(&'static str, String)>,
}

impl<'a> Input<'a> {
    fn new(v: &'a Value, path: &'a str, members: &[&str]) -> Self {
        let errors = match v.as_object() {
            None => vec![("API_INPUT", path.to_owned())],
            Some(m) => m
                .iter()
                .filter(|(k, _)| !members.contains(&k.as_str()))
                .map(|(k, _)| ("API_INPUT", format!("{path}/{}", pointer_token(k))))
                .collect(),
        };
        Self { v, path, errors }
    }

    fn bad(&mut self, member: &str) {
        self.errors
            .push(("API_INPUT", format!("{}/{member}", self.path)));
    }

    /// An optional member; `null` is absent.
    fn opt<T>(&mut self, member: &str, read: impl Fn(&'a Value) -> Option<T>) -> Option<T> {
        match self.v.get(member) {
            None | Some(Value::Null) => None,
            Some(v) => {
                let out = read(v);
                if out.is_none() {
                    self.bad(member);
                }
                out
            }
        }
    }

    fn need<T: Default>(&mut self, member: &str, read: impl Fn(&'a Value) -> Option<T>) -> T {
        if matches!(self.v.get(member), None | Some(Value::Null)) {
            self.bad(member);
            return T::default();
        }
        self.opt(member, read).unwrap_or_default()
    }

    fn done(mut self) -> Result<()> {
        if self.errors.is_empty() {
            return Ok(());
        }
        self.errors.sort_by(|a, b| a.1.cmp(&b.1));
        Err(list(self.errors))
    }
}

fn as_bool(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        _ => None,
    }
}

fn as_strings(v: &Value) -> Option<Vec<&str>> {
    v.as_array()?.iter().map(Value::as_str).collect()
}

/// The configured packs: `rule_packs` names shipped ones, `rule_pack_documents` holds the host's
/// own (`icereport.rulepack/1`). Exactly one of the two.
fn packs(v: &Value, path: &str) -> Result<PackSet> {
    match (v.get("rule_packs"), v.get("rule_pack_documents")) {
        (Some(names), None) => {
            let at = format!("{path}/rule_packs");
            let names = as_strings(names).ok_or_else(|| ApiError::new("API_INPUT", &*at))?;
            PackSet::select(&names).map_err(|missing| {
                list(
                    missing
                        .into_iter()
                        .map(|i| ("CONSENT_PACKS", format!("{at}/{i}")))
                        .collect(),
                )
            })
        }
        (None, Some(docs)) => {
            let at = format!("{path}/rule_pack_documents");
            let docs = docs
                .as_array()
                .ok_or_else(|| ApiError::new("API_INPUT", &*at))?;
            let docs: Vec<String> = docs.iter().map(text).collect();
            PackSet::from_documents(&docs).map_err(|_| ApiError::new("CONSENT_PACKS", at))
        }
        _ => Err(ApiError::new("API_INPUT", format!("{path}/rule_packs"))),
    }
}

fn resolve(packs: &PackSet, region: &str) -> Result<Resolved> {
    packs.resolve(region).map_err(|e| {
        if e.reason == "region" {
            ApiError::new("CONSENT_REGION", "/region")
        } else {
            ApiError::new("CONSENT_PACKS", "/rule_packs")
        }
    })
}

/// Validates an `icereport.request/1` document and returns its normalized form (spec/request.md).
///
/// # Errors
/// The `REQ_…` errors.
pub fn validate(request: &str) -> Result<String> {
    Request::parse(request.as_bytes(), catalog()?)
        .map(|r| text(&r.to_json()))
        .map_err(|errs| {
            list(
                errs.into_iter()
                    .map(|e| (e.code.as_str(), e.path))
                    .collect(),
            )
        })
}

/// A prepared draft: scrubbed, and the only thing [`submit`] sends.
#[derive(Debug)]
pub struct Draft(icereport_core::Draft);

impl Draft {
    /// Runs `prepare()` on `{request, values, known_values?, allowlist?}` (spec/draft.md#input).
    /// `key` is 32 fresh random bytes per report.
    ///
    /// # Errors
    /// The `PREP_…` and `REQ_…` errors; `API_JSON` when the input isn't strict JSON; `API_INPUT` at
    /// `/report_key` for a key of zeros only.
    pub fn prepare(input: &str, key: [u8; 32]) -> Result<Self> {
        if unfilled(&key) {
            return Err(ApiError::new("API_INPUT", "/report_key"));
        }
        let key = ReportKey::new(key);
        prepare_input(parse(input, "/input")?, &key, catalog()?)
            .map(Self)
            .map_err(|errs| list(errs.into_iter().map(|e| (e.code, e.path)).collect()))
    }

    /// The draft as `icereport.draft/1` JSON, for the preview.
    #[must_use]
    pub fn json(&self) -> String {
        text(&self.0.to_json())
    }

    /// The digest a report-scope token binds (`draft` in the token).
    #[must_use]
    pub fn digest(&self) -> String {
        consent::draft_digest(&self.0)
    }

    /// The report as readable markdown, for a file the user saves (spec/render.md#text). Not a
    /// request: it reaches nobody until the user passes the file on.
    ///
    /// # Errors
    /// Only for a bug in icereport.
    pub fn text(&self) -> Result<String> {
        draft_text(&self.0, catalog()?)
            .map_err(|errs| list(errs.into_iter().map(|e| (e.code, e.path)).collect()))
    }

    /// What the preview says beside each attachment: `{"<field id>": ["…"]}`, fields without a
    /// note left out. `strings` is an `icereport.strings/1` document; English without it.
    ///
    /// # Errors
    /// `NOTICE_STRINGS` for a bad string table.
    pub fn notes(&self, strings: Option<&str>) -> Result<String> {
        let strings = string_table(strings)?;
        let notes = self
            .0
            .fields
            .iter()
            .filter_map(|f| {
                let notes = strings.attachment_notes(f);
                let notes: Vec<Value> = notes.into_iter().map(Value::string).collect();
                (!notes.is_empty()).then(|| (f.id.clone(), Value::Array(notes)))
            })
            .collect();
        Ok(text(&Value::Object(notes)))
    }
}

/// A buffer the host never filled. As a report key it would make pseudonyms anyone can guess, as a
/// signing key tokens anyone can sign.
fn unfilled(key: &[u8]) -> bool {
    key.iter().all(|b| *b == 0)
}

fn string_table(doc: Option<&str>) -> Result<Strings> {
    match doc {
        None => Ok(Strings::english()),
        Some(d) => Strings::from_json(d)
            .map_err(|errs| list(errs.into_iter().map(|e| (e.code, e.path)).collect())),
    }
}

/// A configured destination.
#[derive(Debug, Clone)]
pub struct Connector(GitHub);

impl Connector {
    /// The connector `id` with its configuration (spec/render.md#config). Only `github` exists.
    ///
    /// # Errors
    /// `RENDER_CONNECTOR` for an unknown id, `RENDER_CONFIG` at each bad member.
    pub fn new(id: &str, config: &str) -> Result<Self> {
        if id != "github" {
            return Err(ApiError::new("RENDER_CONNECTOR", "/connector/id"));
        }
        GitHub::from_config(&parse(config, "/config")?)
            .map(Self)
            .map_err(|errs| list(errs.into_iter().map(|e| (e.code, e.path)).collect()))
    }

    /// What the destination is for a category: `{"private", "self_hosted", "country"}`.
    #[must_use]
    pub fn caps(&self, category: &str) -> String {
        let c = self.0.caps(category);
        text(&obj(vec![
            ("private", Value::Bool(c.private)),
            ("self_hosted", Value::Bool(c.self_hosted)),
            (
                "country",
                c.country.as_deref().map_or(Value::Null, Value::string),
            ),
        ]))
    }

    /// The request that withdraws a sent report, from its stored receipt: `{"request": …}`, or
    /// `{"request": null}` where the destination allows no withdrawal (spec/render.md#withdraw).
    ///
    /// # Errors
    /// `API_JSON`, or `API_INPUT` when it isn't an `icereport.receipt/1`.
    pub fn withdraw(&self, receipt: &str) -> Result<String> {
        let r = Receipt::from_json(&parse(receipt, "/receipt")?)
            .ok_or_else(|| ApiError::new("API_INPUT", "/receipt"))?;
        let request = self.0.withdraw(&r).map_or(Value::Null, |r| r.to_json());
        Ok(text(&obj(vec![("request", request)])))
    }
}

/// The notice to show before consent (spec/notice.md). Input:
/// `{request, rule_packs | rule_pack_documents, region, app, destination, controller, contact,
/// basis, recipients?, retention_days?, strings?}`. The destination's visibility and country come
/// from `connector`, and so does the notice's `destination_id`. Output:
/// `{"notice": …, "digest": "sha256:…"}`. The digest goes into the token, and the notice's
/// `profile` and `destination_id` are the token's `profile` and `destination`, so the token names
/// what the user was shown.
///
/// # Errors
/// `API_INPUT` for a bad member, `REQ_…` under `/request`, `CONSENT_PACKS`, `CONSENT_REGION`, and
/// the `NOTICE_…` errors.
pub fn notice(connector: &Connector, input: &str) -> Result<String> {
    let v = parse(input, "/input")?;
    let mut i = Input::new(
        &v,
        "",
        &[
            "request",
            "rule_packs",
            "rule_pack_documents",
            "region",
            "app",
            "destination",
            "controller",
            "contact",
            "basis",
            "recipients",
            "retention_days",
            "strings",
        ],
    );
    let request = i.need("request", |r| Some(Some(r)));
    let region = i.need("region", Value::as_str);
    let mut info = NoticeInfo {
        app: i.need("app", Value::as_str).to_owned(),
        destination: i.need("destination", Value::as_str).to_owned(),
        destination_id: connector.0.destination(),
        caps: connector.0.caps(""),
        controller: i.need("controller", Value::as_str).to_owned(),
        contact: i.need("contact", Value::as_str).to_owned(),
        recipients: i.opt("recipients", Value::as_str).map(str::to_owned),
        retention_days: i.opt("retention_days", Value::as_safe_integer),
        basis: i.need("basis", Value::as_str).to_owned(),
    };
    let strings = i.opt("strings", |s| s.as_object().map(|_| text(s)));
    i.done()?;
    let catalog = catalog()?;
    let request =
        Request::from_value(request.unwrap_or(&Value::Null), catalog).map_err(|errs| {
            list(
                errs.into_iter()
                    .map(|e| (e.code.as_str(), format!("/request{}", e.path)))
                    .collect(),
            )
        })?;
    info.caps = connector.0.caps(request.category.as_str());
    let resolved = resolve(&packs(&v, "")?, region)?;
    let strings = string_table(strings.as_deref())?;
    let n = consent::notice::generate(&request, catalog, &resolved, &info, &strings)
        .map_err(|errs| list(errs.into_iter().map(|e| (e.code, e.path)).collect()))?;
    Ok(text(&obj(vec![
        ("notice", n.json),
        ("digest", Value::string(n.digest)),
    ])))
}

/// Maps the raw privacy switches the host read to signal names (spec/signals.md). Every member is
/// optional, and an absent or `null` one means "not read": `gpc`, `android_usage_and_diagnostics`,
/// `apple_share_analytics`, `windows_allow_telemetry` (the number), `linux_problem_reporting`,
/// `managed_reporting_allowed`, `gpp_opt_out`. Output: `["gpc", …]`, for [`submit`]'s `signals`.
///
/// # Errors
/// `API_JSON` or `API_INPUT`.
pub fn signals(input: &str) -> Result<String> {
    let v = parse(input, "/switches")?;
    let mut i = Input::new(
        &v,
        "",
        &[
            "gpc",
            "android_usage_and_diagnostics",
            "apple_share_analytics",
            "windows_allow_telemetry",
            "linux_problem_reporting",
            "managed_reporting_allowed",
            "gpp_opt_out",
        ],
    );
    let inputs = SignalInputs {
        gpc: i.opt("gpc", as_bool),
        android_usage_and_diagnostics: i.opt("android_usage_and_diagnostics", as_bool),
        apple_share_analytics: i.opt("apple_share_analytics", as_bool),
        windows_diagnostics: i.opt("windows_allow_telemetry", |v| {
            WindowsDiagnostics::from_allow_telemetry(u32::try_from(v.as_safe_integer()?).ok()?)
        }),
        linux_problem_reporting: i.opt("linux_problem_reporting", as_bool),
        managed_reporting_allowed: i.opt("managed_reporting_allowed", as_bool),
        gpp_opt_out: i.opt("gpp_opt_out", as_bool),
    };
    i.done()?;
    let names = signals::read(&inputs)
        .into_iter()
        .map(|s| {
            Value::string(match s {
                Signal::Gpc => "gpc",
                Signal::OsDiagnosticsOff => "os_diagnostics_off",
                Signal::ManagedPolicyOff => "managed_policy_off",
                Signal::GppOptOut => "gpp_opt_out",
            })
        })
        .collect();
    Ok(text(&Value::Array(names)))
}

/// The host's token signing keys, by `kid`. Wiped on drop.
#[derive(Debug, Default)]
pub struct Keys(consent::Keys);

impl Keys {
    /// No keys.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a key of at least 32 bytes.
    ///
    /// # Errors
    /// `API_INPUT` at `/key` when it is shorter, or zeros only.
    pub fn add(&mut self, kid: &str, key: &[u8]) -> Result<()> {
        if unfilled(key) {
            return Err(ApiError::new("API_INPUT", "/key"));
        }
        let key = TokenKey::new(key.to_vec()).map_err(|_| ApiError::new("API_INPUT", "/key"))?;
        self.0.insert(kid, key);
        Ok(())
    }
}

/// The consent ledger (spec/consent.md#ledger). The host stores [`Ledger::json`] after every call
/// that changes it: [`grant`], [`submit`] and [`Ledger::withdraw`].
#[derive(Debug, Default)]
pub struct Ledger(consent::Ledger);

fn ledger_error(e: consent::ledger::LedgerError) -> ApiError {
    use consent::ledger::LedgerError as E;
    match e {
        E::TimeGoesBack | E::TimeOutOfRange => ApiError::new("LEDGER_TIME", "/ledger"),
        E::NotNext => ApiError::new("LEDGER_CHAIN", "/ledger"),
        E::Nonce => ApiError::new("LEDGER_NONCE", "/nonce"),
    }
}

impl Ledger {
    /// An empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads a stored ledger, checking every entry and the chain.
    ///
    /// # Errors
    /// `API_JSON`, `LEDGER_SHAPE` or `LEDGER_CHAIN`.
    pub fn from_json(doc: &str) -> Result<Self> {
        Ok(Self(consent::Ledger::from_json(&parse(doc, "/ledger")?)?))
    }

    /// The ledger as `icereport.ledger/1`.
    #[must_use]
    pub fn json(&self) -> String {
        text(&self.0.to_json())
    }

    /// Withdraws one grant by its nonce, or every grant so far with `*`. `now` is
    /// `YYYY-MM-DDTHH:MM:SS.sssZ`.
    ///
    /// # Errors
    /// `API_INPUT` at `/now`, `LEDGER_NONCE`, `LEDGER_TIME`.
    pub fn withdraw(&mut self, nonce: &str, now: &str) -> Result<()> {
        let now = consent::parse_time(now).ok_or_else(|| ApiError::new("API_INPUT", "/now"))?;
        self.0.withdraw(nonce, now).map_err(ledger_error)?;
        Ok(())
    }
}

/// Records the user's consent: signs `claims` (an `icereport.token/1` without `sig`) with the key
/// its `kid` names, appends the grant to the ledger at the token's `issued_at`, and returns the
/// token. Call it only after the user consented. On an error the ledger is unchanged.
///
/// # Errors
/// `CONSENT_TOKEN_SHAPE`, `CONSENT_SIGNATURE` for an unknown `kid`, `LEDGER_TIME`.
pub fn grant(ledger: &mut Ledger, keys: &Keys, claims: &str) -> Result<String> {
    let (token, claims) = consent::mint_json(&parse(claims, "/claims")?, &keys.0)?;
    ledger
        .0
        .grant(&claims, claims.issued_at)
        .map_err(ledger_error)?;
    Ok(text(&token))
}

/// The consent gate, then the connector (spec/consent.md#gate). `token` is what [`grant`] returned
/// (`None` is refused by the gate). `context` is `{rule_packs | rule_pack_documents, region,
/// signals, now, receipt_id, notice}`. Two members are easy to forget and so required:
/// `signals`, `[]` when the host read none, and `notice`, the digest of the notice shown, or an
/// explicit `null` to go without that check.
///
/// When the gate passes, the token's use is in the ledger before anything is rendered, so a
/// `RENDER_…` error also leaves the ledger changed. Store the ledger after every call and before
/// the plan's request is executed: a host that sends first and then stops would load a ledger in
/// which the token is still unused.
///
/// # Errors
/// `API_JSON`, `API_INPUT`, `CONSENT_…` and `LEDGER_…` (ledger unchanged); `RENDER_…`.
pub fn submit(
    draft: &Draft,
    token: Option<&str>,
    ledger: &mut Ledger,
    keys: &Keys,
    context: &str,
    connector: &Connector,
) -> Result<Plan> {
    let c = parse(context, "/context")?;
    let mut i = Input::new(
        &c,
        "",
        &[
            "rule_packs",
            "rule_pack_documents",
            "region",
            "signals",
            "now",
            "receipt_id",
            "notice",
        ],
    );
    let region = i.need("region", Value::as_str);
    let signals: Vec<Signal> = i.need("signals", |s| {
        as_strings(s)?.into_iter().map(Signal::parse).collect()
    });
    let now = i.need("now", |n| consent::parse_time(n.as_str()?));
    let receipt_id = i.need("receipt_id", Value::as_str);
    let notice = i.opt("notice", Value::as_str);
    if c.get("notice").is_none() {
        i.bad("notice");
    }
    i.done()?;
    let packs = packs(&c, "")?;
    let token = token.map(|t| parse(t, "/token")).transpose()?;
    let ctx = Context {
        keys: &keys.0,
        packs: &packs,
        region,
        signals: &signals,
        notice,
        now,
        receipt_id,
        catalog: catalog()?,
    };
    let (plan, decision) =
        consent::submit(&draft.0, token.as_ref(), &mut ledger.0, &ctx, &connector.0)?;
    let plan = plan.map_err(|errs| list(errs.into_iter().map(|e| (e.code, e.path)).collect()))?;
    Ok(Plan {
        connector: connector.0.clone(),
        decision,
        step: match plan {
            GitHubPlan::Send { request, route } => Step::Send(request, route),
            GitHubPlan::Dedupe(d) => Step::Search(Some(d)),
        },
    })
}

#[derive(Debug)]
enum Step {
    /// `None` only while a response is being read.
    Search(Option<Dedupe>),
    Send(HttpRequest, Route),
    Done(Receipt),
}

/// A consented report on its way: the host executes [`Plan::step`]'s request and hands the
/// response to [`Plan::respond`] until it gets a receipt.
#[derive(Debug)]
pub struct Plan {
    connector: GitHub,
    decision: Decision,
    step: Step,
}

impl Plan {
    /// The gate's decision (`icereport.consent/1`).
    #[must_use]
    pub fn decision(&self) -> String {
        text(&self.decision.to_json())
    }

    /// What to do now: `{"request": <icereport.http/1>}`, or `{"receipt": <icereport.receipt/1>}`
    /// when the report is sent.
    ///
    /// # Errors
    /// `API_INTERNAL` after a panic in [`Plan::respond`].
    pub fn step(&self) -> Result<String> {
        let member = match &self.step {
            Step::Search(Some(d)) => ("request", d.search().to_json()),
            Step::Search(None) => return Err(ApiError::new("API_INTERNAL", "")),
            Step::Send(r, _) => ("request", r.to_json()),
            Step::Done(r) => ("receipt", r.to_json()),
        };
        Ok(text(&obj(vec![member])))
    }

    /// Reads the response to the current request and returns the next [`Plan::step`]. For an
    /// `OPEN` request, call it with any status and body once the browser was opened.
    ///
    /// # Errors
    /// `RESPONSE_STATUS` or `RESPONSE_SHAPE`: the step stays, so the host may execute the same
    /// request again (after a failure that may have reached the server, that can post twice).
    /// `API_STATE` when the report is already sent.
    pub fn respond(&mut self, status: u16, body: &str) -> Result<String> {
        match &mut self.step {
            Step::Search(d) => {
                let d = d.take().ok_or_else(|| ApiError::new("API_INTERNAL", ""))?;
                let (request, route) = d.resolve(status, body);
                self.step = Step::Send(request, route);
            }
            Step::Send(_, route) => {
                let receipt = self
                    .connector
                    .receipt(&self.decision.receipt_id, *route, status, body)
                    .map_err(|e| {
                        ApiError::new(
                            match e {
                                icereport_connectors::ResponseError::Status(_) => "RESPONSE_STATUS",
                                icereport_connectors::ResponseError::Shape => "RESPONSE_SHAPE",
                            },
                            "",
                        )
                    })?;
                self.step = Step::Done(receipt);
            }
            Step::Done(_) => return Err(ApiError::new("API_STATE", "")),
        }
        self.step()
    }
}
