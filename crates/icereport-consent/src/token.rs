// SPDX-License-Identifier: MIT OR Apache-2.0
//! Consent tokens (`icereport.token/1`, spec/consent.md#token): minting, strict parsing and the
//! HMAC-SHA-256 signature.

use crate::GateError;
use crate::destination::Destination;
use crate::pack::{BASES, valid_region};
use crate::util::{b64url, copy, is_digest, is_hex, obj, parse_time, ptr, strings, unb64url};
use hmac::{Hmac, KeyInit, Mac};
use icereport_core::catalog::Class;
use icereport_core::json::{self, Value};
use sha2::Sha256;
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// The token schema id.
pub const TOKEN_SCHEMA_ID: &str = "icereport.token/1";

/// A host-held signing key (at least 32 bytes), wiped on drop. Never `Clone`, never printed.
pub struct TokenKey(Vec<u8>);

impl TokenKey {
    /// Wraps key bytes.
    ///
    /// # Errors
    /// Fewer than 32 bytes (the bytes are wiped).
    pub fn new(mut bytes: Vec<u8>) -> Result<Self, KeyTooShort> {
        if bytes.len() < 32 {
            bytes.zeroize();
            return Err(KeyTooShort);
        }
        Ok(Self(bytes))
    }

    fn mac(&self) -> Hmac<Sha256> {
        Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC accepts any key length")
    }
}

impl Drop for TokenKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for TokenKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("TokenKey(..)")
    }
}

/// A signing key shorter than 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyTooShort;

impl core::fmt::Display for KeyTooShort {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a token signing key must be at least 32 bytes")
    }
}

impl core::error::Error for KeyTooShort {}

/// Verification keys by `kid`.
#[derive(Debug, Default)]
pub struct Keys(BTreeMap<String, TokenKey>);

impl Keys {
    /// No keys.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds (or replaces) a key.
    pub fn insert(&mut self, kid: impl Into<String>, key: TokenKey) {
        self.0.insert(kid.into(), key);
    }

    fn get(&self, kid: &str) -> Option<&TokenKey> {
        self.0.get(kid)
    }
}

/// `report` or `standing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// This one draft, used once.
    Report,
    /// Any draft of the category until expiry or withdrawal.
    Standing,
}

impl Scope {
    /// The wire name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Report => "report",
            Self::Standing => "standing",
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "report" => Some(Self::Report),
            "standing" => Some(Self::Standing),
            _ => None,
        }
    }
}

/// What a token states. The host fills it in after the user consents, then calls [`mint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    /// Signing key id.
    pub kid: String,
    /// 16 random bytes, lower-case hex.
    pub nonce: String,
    /// Issue time, ms since the epoch.
    pub issued_at: i64,
    /// Expiry, ms since the epoch.
    pub expires_at: i64,
    /// Scope.
    pub scope: Scope,
    /// The draft digest (report scope only), from [`draft_digest`](crate::draft_digest).
    pub draft: Option<String>,
    /// Request category.
    pub category: String,
    /// Granted classes, sorted, unique.
    pub classes: Vec<Class>,
    /// Where the user agreed to send, from the notice they saw (its `destination_id`).
    pub destination: Destination,
    /// Lawful basis.
    pub basis: String,
    /// `user_action`, `standing_setting` or `parental`.
    pub capture_method: String,
    /// The user saw the scrubbed preview.
    pub preview: bool,
    /// Digest of the notice shown.
    pub notice: String,
    /// Resolved packs, `id@version`, sorted.
    pub packs: Vec<String>,
    /// Region.
    pub region: String,
    /// Separate consents given, sorted.
    pub separate: Vec<String>,
    /// The user is a child.
    pub child: bool,
    /// A parent consented.
    pub parental_consent: bool,
}

impl Claims {
    /// The token without `sig`.
    fn to_json(&self) -> Value {
        let mut m = vec![
            ("schema", Value::string(TOKEN_SCHEMA_ID)),
            ("kid", Value::string(&self.kid)),
            ("nonce", Value::string(&self.nonce)),
            (
                "issued_at",
                Value::string(crate::util::format_time(self.issued_at)),
            ),
            (
                "expires_at",
                Value::string(crate::util::format_time(self.expires_at)),
            ),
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
            ("destination", self.destination.to_json()),
            ("basis", Value::string(&self.basis)),
            (
                "capture",
                obj(vec![
                    ("method", Value::string(&self.capture_method)),
                    ("preview", Value::Bool(self.preview)),
                ]),
            ),
            ("notice", Value::string(&self.notice)),
            (
                "profile",
                obj(vec![
                    ("packs", strings(&self.packs)),
                    ("region", Value::string(&self.region)),
                ]),
            ),
            ("separate", strings(&self.separate)),
            (
                "subject",
                obj(vec![
                    ("child", Value::Bool(self.child)),
                    ("parental_consent", Value::Bool(self.parental_consent)),
                ]),
            ),
        ];
        if let Some(d) = &self.draft {
            m.push(("draft", Value::string(d)));
        }
        obj(m)
    }
}

/// Signs the claims into a token.
///
/// # Errors
/// The claims don't make a valid token (the same checks as the gate's shape stage).
pub fn mint(claims: &Claims, key: &TokenKey) -> Result<Value, Vec<GateError>> {
    let unsigned = claims.to_json();
    let mut token = copy(&unsigned);
    if let Value::Object(m) = &mut token {
        m.push((
            "sig".into(),
            Value::string("hmac-sha256:".to_owned() + &b64url(&[0; 32])),
        ));
    }
    parse(&token)?;
    let sig = sign(&unsigned, key);
    if let Value::Object(m) = &mut token
        && let Some((_, v)) = m.iter_mut().find(|(k, _)| k == "sig")
    {
        *v = Value::string(sig);
    }
    Ok(token)
}

/// Signs a token given as JSON without its `sig`, with the key its `kid` names. Returns the token
/// and its claims, for [`Ledger::grant`](crate::Ledger::grant).
///
/// # Errors
/// As [`mint`], with a `sig` member refused too; `CONSENT_SIGNATURE` at `/token/kid` when `keys`
/// has no such key.
pub fn mint_json(unsigned: &Value, keys: &Keys) -> Result<(Value, Claims), Vec<GateError>> {
    let mut token = copy(unsigned);
    if unsigned.get("sig").is_some() {
        return Err(vec![GateError::new("CONSENT_TOKEN_SHAPE", "/token/sig")]);
    }
    if let Value::Object(m) = &mut token {
        m.push((
            "sig".into(),
            Value::string("hmac-sha256:".to_owned() + &b64url(&[0; 32])),
        ));
    }
    let claims = parse(&token)?.claims;
    let key = keys
        .get(&claims.kid)
        .ok_or_else(|| vec![GateError::new("CONSENT_SIGNATURE", "/token/kid")])?;
    Ok((mint(&claims, key)?, claims))
}

fn sign(unsigned: &Value, key: &TokenKey) -> String {
    let text = json::to_canonical(unsigned).expect("token members are strings and booleans");
    let mut mac = key.mac();
    mac.update(text.as_bytes());
    format!("hmac-sha256:{}", b64url(&mac.finalize().into_bytes()))
}

/// Whether the token's `sig` is a valid HMAC under the key its `kid` names (constant-time).
pub(crate) fn verify(token: &Value, kid: &str, sig: &str, keys: &Keys) -> bool {
    let (Some(key), Some(bytes)) = (
        keys.get(kid),
        sig.strip_prefix("hmac-sha256:").and_then(unb64url),
    ) else {
        return false;
    };
    let Value::Object(m) = token else {
        return false;
    };
    let unsigned = Value::Object(
        m.iter()
            .filter(|(k, _)| k != "sig")
            .map(|(k, v)| (k.clone(), copy(v)))
            .collect(),
    );
    let Ok(text) = json::to_canonical(&unsigned) else {
        return false;
    };
    let mut mac = key.mac();
    mac.update(text.as_bytes());
    mac.verify_slice(&bytes).is_ok()
}

/// A token that passed the shape stage (not yet the signature).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Parsed {
    pub claims: Claims,
    pub sig: String,
}

const MEMBERS: &[&str] = &[
    "schema",
    "kid",
    "nonce",
    "issued_at",
    "expires_at",
    "scope",
    "draft",
    "category",
    "classes",
    "destination",
    "basis",
    "capture",
    "notice",
    "profile",
    "separate",
    "subject",
    "sig",
];

/// Strict parse: every member present, well formed and known. Errors are under `/token`.
pub(crate) fn parse(v: &Value) -> Result<Parsed, Vec<GateError>> {
    let mut errs = Vec::new();
    let Some(m) = v.as_object() else {
        return Err(vec![GateError::new("CONSENT_TOKEN_SHAPE", "/token")]);
    };
    let mut bad = |p: &str| errs.push(GateError::new("CONSENT_TOKEN_SHAPE", format!("/token{p}")));
    for (k, _) in m {
        if !MEMBERS.contains(&k.as_str()) {
            bad(&format!("/{}", ptr(k)));
        }
    }
    let s = |k: &str| v.get(k).and_then(Value::as_str);
    let b = |o: Option<&Value>, k: &str| match o.and_then(|o| o.get(k)) {
        Some(Value::Bool(x)) => Some(*x),
        _ => None,
    };
    if s("schema") != Some(TOKEN_SCHEMA_ID) {
        bad("/schema");
    }
    let kid = s("kid").filter(|k| {
        (1..=64).contains(&k.len())
            && k.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
    });
    if kid.is_none() {
        bad("/kid");
    }
    let nonce = s("nonce").filter(|n| is_hex(n, 32));
    if nonce.is_none() {
        bad("/nonce");
    }
    let issued = s("issued_at").and_then(parse_time);
    if issued.is_none() {
        bad("/issued_at");
    }
    let expires = s("expires_at")
        .and_then(parse_time)
        .filter(|e| issued.is_none_or(|i| *e > i));
    if expires.is_none() {
        bad("/expires_at");
    }
    let scope = s("scope").and_then(Scope::parse);
    if scope.is_none() {
        bad("/scope");
    }
    let draft = s("draft");
    match (scope, v.get("draft")) {
        (Some(Scope::Report), _) if !draft.is_some_and(is_digest) => bad("/draft"),
        (Some(Scope::Standing), Some(_)) => bad("/draft"),
        _ => {}
    }
    let category = s("category").filter(|c| is_category(c));
    if category.is_none() {
        bad("/category");
    }
    let classes = v.get("classes").and_then(Value::as_array).and_then(|a| {
        let cs: Option<Vec<Class>> = a
            .iter()
            .map(|c| c.as_str().and_then(Class::parse))
            .collect();
        cs.filter(|cs| !cs.is_empty() && cs.windows(2).all(|w| w[0] < w[1]))
    });
    if classes.is_none() {
        bad("/classes");
    }
    let destination = v.get("destination").and_then(Destination::from_json);
    if destination.is_none() {
        bad("/destination");
    }
    let basis = s("basis").filter(|x| BASES.contains(x));
    if basis.is_none() {
        bad("/basis");
    }
    let capture = v.get("capture");
    let method = capture
        .and_then(|c| c.get("method"))
        .and_then(Value::as_str)
        .filter(|x| matches!(*x, "user_action" | "standing_setting" | "parental"));
    let preview = b(capture, "preview");
    if !only(capture, &["method", "preview"]) || method.is_none() || preview.is_none() {
        bad("/capture");
    }
    let notice = s("notice").filter(|n| is_digest(n));
    if notice.is_none() {
        bad("/notice");
    }
    let profile = v.get("profile");
    let packs = profile
        .and_then(|p| p.get("packs"))
        .and_then(Value::as_array)
        .and_then(|a| {
            let ps: Option<Vec<String>> = a.iter().map(|x| x.as_str().map(str::to_owned)).collect();
            ps.filter(|ps| {
                !ps.is_empty()
                    && ps.windows(2).all(|w| w[0] < w[1])
                    && ps.iter().all(|p| p.contains('@'))
            })
        });
    let region = profile
        .and_then(|p| p.get("region"))
        .and_then(Value::as_str)
        .filter(|r| valid_region(r));
    if !only(profile, &["packs", "region"]) || packs.is_none() || region.is_none() {
        bad("/profile");
    }
    let separate = v.get("separate").and_then(Value::as_array).and_then(|a| {
        let ss: Option<Vec<String>> = a
            .iter()
            .map(|x| {
                x.as_str()
                    .filter(|s| {
                        matches!(*s, "cross_border" | "sensitive_data" | "public_destination")
                    })
                    .map(str::to_owned)
            })
            .collect();
        ss.filter(|ss| ss.windows(2).all(|w| w[0] < w[1]))
    });
    if separate.is_none() {
        bad("/separate");
    }
    let subject = v.get("subject");
    let child = b(subject, "child");
    let parental = b(subject, "parental_consent");
    if !only(subject, &["child", "parental_consent"]) || child.is_none() || parental.is_none() {
        bad("/subject");
    }
    let sig = s("sig").filter(|x| {
        x.strip_prefix("hmac-sha256:")
            .is_some_and(|b| b.len() == 43 && unb64url(b).is_some())
    });
    if sig.is_none() {
        bad("/sig");
    }
    if !errs.is_empty() {
        return Err(errs);
    }
    let (Some(kid), Some(nonce), Some(issued_at), Some(expires_at), Some(scope), Some(destination)) =
        (kid, nonce, issued, expires, scope, destination)
    else {
        unreachable!("checked above")
    };
    Ok(Parsed {
        claims: Claims {
            kid: kid.to_owned(),
            nonce: nonce.to_owned(),
            issued_at,
            expires_at,
            scope,
            draft: draft.map(str::to_owned),
            category: category.unwrap_or_default().to_owned(),
            classes: classes.unwrap_or_default(),
            destination,
            basis: basis.unwrap_or_default().to_owned(),
            capture_method: method.unwrap_or_default().to_owned(),
            preview: preview.unwrap_or_default(),
            notice: notice.unwrap_or_default().to_owned(),
            packs: packs.unwrap_or_default(),
            region: region.unwrap_or_default().to_owned(),
            separate: separate.unwrap_or_default(),
            child: child.unwrap_or_default(),
            parental_consent: parental.unwrap_or_default(),
        },
        sig: sig.unwrap_or_default().to_owned(),
    })
}

/// An object with exactly these members.
fn only(v: Option<&Value>, keys: &[&str]) -> bool {
    v.and_then(Value::as_object)
        .is_some_and(|m| m.len() == keys.len() && m.iter().all(|(k, _)| keys.contains(&k.as_str())))
}

/// A request category id: lower-case letters, digits, `_` and `-`, starting with a letter.
pub(crate) fn is_category(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}
