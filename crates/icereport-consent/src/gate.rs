// SPDX-License-Identifier: MIT OR Apache-2.0
//! The consent gate and `submit()` (spec/consent.md#gate): shape, then signature, then every
//! rule. Nothing reaches a connector unless all of them pass.

use crate::GateError;
use crate::destination::Destination;
use crate::ledger::{Entry, Event, Ledger};
use crate::pack::{ConsentLevel, Effect, PackSet, Resolved, Signal};
use crate::token::{self, Keys, Parsed, Scope};
use crate::util::{digest, obj, strings};
use icereport_core::Catalog;
use icereport_core::Draft;
use icereport_core::catalog::Class;
use icereport_core::json::Value;

/// The decision schema id.
pub const DECISION_SCHEMA_ID: &str = "icereport.consent/1";

/// What a connector declares about its destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorCaps {
    /// Only invited people can read reports there.
    pub private: bool,
    /// The destination is run by the app owner.
    pub self_hosted: bool,
    /// The destination's country (ISO 3166-1 alpha-2), if known.
    pub country: Option<String>,
}

/// Everything the gate needs besides the draft, the token and the ledger.
#[derive(Debug)]
pub struct Context<'a> {
    /// Verification keys by `kid`.
    pub keys: &'a Keys,
    /// The configured rule packs.
    pub packs: &'a PackSet,
    /// The user's region (`unknown` when the host doesn't know it).
    pub region: &'a str,
    /// The privacy signals the host read.
    pub signals: &'a [Signal],
    /// The digest of the notice the host showed, if it wants it checked.
    pub notice: Option<&'a str>,
    /// Now, ms since the epoch.
    pub now: i64,
    /// A fresh random receipt id (26 of `0-9a-z`).
    pub receipt_id: &'a str,
    /// The field catalog (children mode needs field types).
    pub catalog: &'a Catalog,
}

/// The gate's answer when everything passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Receipt id.
    pub receipt_id: String,
    /// The token's nonce.
    pub nonce: String,
    /// The token's scope.
    pub scope: Scope,
    /// Category.
    pub category: String,
    /// Granted classes.
    pub classes: Vec<Class>,
    /// The fields that will be sent, in draft order.
    pub fields: Vec<String>,
    /// Where the user agreed to send them, which is where the connector sends them.
    pub destination: Destination,
    /// Resolved packs and region.
    pub profile: (Vec<String>, String),
    /// The `use` entry the host appends to its ledger.
    pub ledger_entry: Entry,
}

impl Decision {
    /// The decision as `icereport.consent/1` JSON.
    #[must_use]
    pub fn to_json(&self) -> Value {
        obj(vec![
            ("schema", Value::string(DECISION_SCHEMA_ID)),
            ("receipt_id", Value::string(&self.receipt_id)),
            ("nonce", Value::string(&self.nonce)),
            ("scope", Value::string(self.scope.as_str())),
            ("category", Value::string(&self.category)),
            (
                "classes",
                Value::Array(
                    self.classes
                        .iter()
                        .map(|c| Value::string(c.as_str()))
                        .collect(),
                ),
            ),
            ("fields", strings(&self.fields)),
            ("destination", self.destination.to_json()),
            (
                "profile",
                obj(vec![
                    ("packs", strings(&self.profile.0)),
                    ("region", Value::string(&self.profile.1)),
                ]),
            ),
            ("ledger_entry", self.ledger_entry.to_json()),
        ])
    }
}

/// A draft that passed the gate. Only the gate makes one; connectors take nothing else.
#[derive(Debug)]
pub struct Consented<'a> {
    draft: &'a Draft,
    decision: Decision,
}

impl Consented<'_> {
    /// The scrubbed draft.
    #[must_use]
    pub fn draft(&self) -> &Draft {
        self.draft
    }

    /// The decision.
    #[must_use]
    pub fn decision(&self) -> &Decision {
        &self.decision
    }
}

/// A destination. Phase 3's connectors are sans-I/O: `render` returns a request description the
/// host executes.
pub trait Connector {
    /// What `render` produces.
    type Output;
    /// What the connector declares about its destination for a report of `category` (never
    /// taken from the request). The category matters because a connector may route some
    /// categories privately: a public GitHub repository sends `security` reports to its private
    /// vulnerability reporting.
    fn caps(&self, category: &str) -> ConnectorCaps;
    /// Where its reports go and through whom (never taken from the request or the host's words).
    /// The same place always gives the same bytes: the gate compares them with the token's.
    fn destination(&self) -> Destination;
    /// Turns a consented draft into the connector's output.
    fn render(&self, consented: &Consented<'_>) -> Self::Output;
}

/// Checks the token and, only if every check passes, records the `use` entry in the ledger and
/// then hands the consented draft to the connector. Because the use is recorded before the
/// connector runs, a second submission with the same report token (a retry, or a concurrent
/// call on the same ledger) is refused here, whatever the host does next. The host persists the
/// ledger afterwards; a use stays recorded even if the host's request then fails, and a new
/// report needs a new token.
///
/// # Errors
/// Every gate error (spec/consent.md#gate); the ledger is unchanged and the connector is not
/// called.
pub fn submit<C: Connector>(
    draft: &Draft,
    token: Option<&Value>,
    ledger: &mut Ledger,
    ctx: &Context<'_>,
    connector: &C,
) -> Result<(C::Output, Decision), Vec<GateError>> {
    let view = View::from_json(&draft.to_json());
    let decision = run(
        view,
        token,
        Ok(&*ledger),
        ctx,
        &connector.caps(draft.request.category.as_str()),
        &connector.destination(),
        Vec::new(),
    )?;
    ledger
        .record(&decision.ledger_entry)
        .map_err(|_| vec![GateError::new("LEDGER_SHAPE", "/ledger")])?;
    let consented = Consented { draft, decision };
    let out = connector.render(&consented);
    Ok((out, consented.decision))
}

/// The gate over a draft in its JSON form (conformance vectors and bindings).
///
/// # Errors
/// Every gate error.
pub fn decide(
    draft: &Value,
    token: Option<&Value>,
    ledger: Result<&Ledger, Vec<GateError>>,
    ctx: &Context<'_>,
    caps: &ConnectorCaps,
    destination: &Destination,
) -> Result<Decision, Vec<GateError>> {
    run_json(draft, token, ledger, ctx, caps, destination, Vec::new())
}

pub(crate) fn run_json(
    draft: &Value,
    token: Option<&Value>,
    ledger: Result<&Ledger, Vec<GateError>>,
    ctx: &Context<'_>,
    caps: &ConnectorCaps,
    destination: &Destination,
    errs: Vec<GateError>,
) -> Result<Decision, Vec<GateError>> {
    let view = View::from_json(draft);
    run(view, token, ledger, ctx, caps, destination, errs)
}

/// What the gate reads from a draft.
struct View {
    category: String,
    /// (id, class, kept), in draft order.
    fields: Vec<(String, Class, bool)>,
    /// Positions of blocking findings.
    blocking: Vec<usize>,
    digest: String,
}

impl View {
    fn from_json(v: &Value) -> Result<Self, Vec<GateError>> {
        let shape = || vec![GateError::new("CONSENT_DRAFT_SHAPE", "/draft")];
        if v.get("schema").and_then(Value::as_str) != Some("icereport.draft/1") {
            return Err(shape());
        }
        let category = v
            .get("category")
            .and_then(Value::as_str)
            .ok_or_else(shape)?;
        let mut fields = Vec::new();
        for f in v
            .get("fields")
            .and_then(Value::as_array)
            .ok_or_else(shape)?
        {
            let id = f.get("id").and_then(Value::as_str).ok_or_else(shape)?;
            let class = f
                .get("class")
                .and_then(Value::as_str)
                .and_then(Class::parse)
                .ok_or_else(shape)?;
            let kept = match f.get("status").and_then(Value::as_str) {
                Some("kept") => true,
                Some("dropped" | "absent") => false,
                _ => return Err(shape()),
            };
            fields.push((id.to_owned(), class, kept));
        }
        let mut blocking = Vec::new();
        for (i, f) in v
            .get("findings")
            .and_then(Value::as_array)
            .ok_or_else(shape)?
            .iter()
            .enumerate()
        {
            match f.get("blocking") {
                Some(Value::Bool(true)) => blocking.push(i),
                Some(Value::Bool(false)) => {}
                _ => return Err(shape()),
            }
        }
        Ok(Self {
            category: category.to_owned(),
            fields,
            blocking,
            digest: digest(v).ok_or_else(shape)?,
        })
    }
}

fn run(
    view: Result<View, Vec<GateError>>,
    token: Option<&Value>,
    ledger: Result<&Ledger, Vec<GateError>>,
    ctx: &Context<'_>,
    caps: &ConnectorCaps,
    destination: &Destination,
    mut errs: Vec<GateError>,
) -> Result<Decision, Vec<GateError>> {
    // 1. Shape.
    let parsed = match token {
        None => {
            errs.push(GateError::new("CONSENT_TOKEN_MISSING", "/token"));
            None
        }
        Some(t) => match token::parse(t) {
            Ok(p) => Some(p),
            Err(e) => {
                errs.extend(e);
                None
            }
        },
    };
    let view = view.map_err(|e| errs.extend(e)).ok();
    let ledger = ledger.map_err(|e| errs.extend(e)).ok();
    if let Some(l) = ledger {
        for (i, e) in l.entries().iter().enumerate() {
            if e.at > ctx.now {
                errs.push(GateError::new("LEDGER_SHAPE", format!("/ledger/{i}/at")));
            }
        }
    }
    let resolved = match ctx.packs.resolve(ctx.region) {
        Ok(r) => Some(r),
        Err(e) if e.reason == "region" => {
            errs.push(GateError::new("CONSENT_REGION", "/region"));
            None
        }
        Err(_) => {
            errs.push(GateError::new("CONSENT_PACKS", "/rule_packs"));
            None
        }
    };
    if !(crate::util::MIN_TIME..=crate::util::MAX_TIME).contains(&ctx.now) {
        errs.push(GateError::new("CONSENT_NOW", "/now"));
    }
    if !crate::is_receipt_id(ctx.receipt_id) {
        errs.push(GateError::new("CONSENT_RECEIPT", "/receipt_id"));
    }
    let (Some(Parsed { claims: t, sig }), Some(view), Some(ledger), Some(resolved), true) =
        (parsed, view, ledger, resolved, errs.is_empty())
    else {
        return Err(sorted(errs));
    };

    // 2. Signature.
    if !token::verify(token.expect("parsed"), &t.kid, &sig, ctx.keys) {
        return Err(vec![GateError::new("CONSENT_SIGNATURE", "/token/sig")]);
    }

    // 3. Rules.
    let Resolved {
        packs,
        region,
        rules: r,
    } = resolved;
    let mut fail = |code: &'static str, path: String| errs.push(GateError::new(code, path));
    let standing = t.scope == Scope::Standing;
    if t.packs != packs || t.region != region {
        fail("CONSENT_PROFILE", "/token/profile".into());
    }
    if ctx.now < t.issued_at {
        fail("CONSENT_NOT_YET_VALID", "/token/issued_at".into());
    }
    if ctx.now >= t.expires_at {
        fail("CONSENT_EXPIRED", "/token/expires_at".into());
    }
    let life = t.expires_at - t.issued_at;
    let too_long = match (t.scope, r.consent.standing_max_days) {
        (Scope::Report, _) => life > r.consent.max_token_ttl_seconds * 1000,
        (Scope::Standing, Some(d)) => life > d * 86_400_000,
        (Scope::Standing, None) => false, // CONSENT_SCOPE covers it
    };
    if too_long {
        fail("CONSENT_TTL", "/token/expires_at".into());
    }
    if standing
        && (r.consent.standing_max_days.is_none()
            || t.child
            || t.classes
                .iter()
                .any(|c| r.class(*c).consent == ConsentLevel::PerReport))
    {
        fail("CONSENT_SCOPE", "/token/scope".into());
    }
    if t.destination != *destination {
        fail("CONSENT_DESTINATION", "/token/destination".into());
    }
    if t.category != view.category {
        fail("CONSENT_CATEGORY", "/token/category".into());
    }
    if t.scope == Scope::Report && t.draft.as_deref() != Some(view.digest.as_str()) {
        fail("CONSENT_DRAFT", "/token/draft".into());
    }
    let mut kept_s3 = false;
    for (i, (id, class, kept)) in view.fields.iter().enumerate() {
        if !kept {
            continue;
        }
        kept_s3 |= *class == Class::S3;
        if !t.classes.contains(class) {
            fail("CONSENT_CLASS", format!("/draft/fields/{i}"));
        }
        let free_text = ctx
            .catalog
            .get(id)
            .is_none_or(|e| e.value_type.is_free_text());
        let child_blocked = t.child && (*class == Class::S3 || (*class == Class::S2 && free_text));
        if !r.class(*class).allowed || child_blocked {
            fail("CONSENT_CLASS_BLOCKED", format!("/draft/fields/{i}"));
        }
    }
    if t.classes
        .iter()
        .any(|c| !r.class(*c).bases.contains(&t.basis))
    {
        fail("CONSENT_BASIS", "/token/basis".into());
    }
    if r.consent.preview_required && !t.preview {
        fail("CONSENT_PREVIEW", "/token/capture".into());
    }
    if ctx.notice.is_some_and(|n| n != t.notice) {
        fail("CONSENT_NOTICE", "/token/notice".into());
    }
    let country = region.get(..2).filter(|_| region != "unknown");
    let abroad = match (country, caps.country.as_deref()) {
        (Some(a), Some(b)) => a != b,
        _ => true,
    };
    let needs = |what: &str| r.consent.separate_consent_for.contains(what);
    let missing = |what: &str| !t.separate.iter().any(|s| s == what);
    if (needs("public_destination") && !caps.private && missing("public_destination"))
        || (needs("cross_border") && r.cross_border.flag && abroad && missing("cross_border"))
        || (needs("sensitive_data") && kept_s3 && missing("sensitive_data"))
    {
        fail("CONSENT_SEPARATE", "/token/separate".into());
    }
    if t.child && r.age.is_some_and(|a| a.parental_consent) && !t.parental_consent {
        fail("CONSENT_CHILD", "/token/subject".into());
    }
    for (i, s) in ctx.signals.iter().enumerate() {
        match r.signals.get(s) {
            Some(Effect::BlockAll) => fail("CONSENT_SIGNAL", format!("/signals/{i}")),
            Some(Effect::BlockStanding | Effect::RequirePerReport) if standing => {
                fail("CONSENT_SIGNAL", format!("/signals/{i}"));
            }
            _ => {}
        }
    }
    if (r.restrictions.self_hosted_only && !caps.self_hosted)
        || (r
            .restrictions
            .private_only_categories
            .contains(&view.category)
            && !caps.private)
        || (r.cross_border.in_country_connector_required && abroad)
    {
        fail("CONSENT_CONNECTOR", "/connector_caps".into());
    }
    for i in &view.blocking {
        fail("CONSENT_FINDING", format!("/draft/findings/{i}"));
    }
    let st = ledger.status(&t.nonce);
    let grant_matches = matches!(st.grant, Some(Event::Grant { scope, category, classes, destination, expires_at })
        if *scope == t.scope && *category == t.category && *classes == t.classes
            && *destination == t.destination && *expires_at == t.expires_at);
    if !grant_matches {
        fail("CONSENT_NOT_RECORDED", "/token/nonce".into());
    }
    if st.withdrawn {
        fail("CONSENT_WITHDRAWN", "/token/nonce".into());
    }
    if t.scope == Scope::Report && st.used {
        fail("CONSENT_REPLAYED", "/token/nonce".into());
    }
    if !errs.is_empty() {
        return Err(sorted(errs));
    }
    Ok(Decision {
        receipt_id: ctx.receipt_id.to_owned(),
        ledger_entry: ledger.next_use(&t.nonce, ctx.receipt_id, ctx.now),
        nonce: t.nonce,
        scope: t.scope,
        category: t.category,
        classes: t.classes,
        destination: t.destination,
        fields: view
            .fields
            .into_iter()
            .filter(|f| f.2)
            .map(|f| f.0)
            .collect(),
        profile: (packs, region),
    })
}

fn sorted(mut errs: Vec<GateError>) -> Vec<GateError> {
    errs.sort();
    errs.dedup();
    errs
}
