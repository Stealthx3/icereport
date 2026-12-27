// SPDX-License-Identifier: MIT OR Apache-2.0
//! Rule packs (`icereport.rulepack/1`, spec/rule-packs.md): parsing, `extends`, and resolution
//! for a region by taking the stricter value of every member.

use icereport_core::catalog::Class;
use icereport_core::json::{self, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The packs this build ships, as `(id@version, document)`.
const SHIPPED: &[(&str, &str)] = &[
    (
        "children-mode@0.1.0",
        include_str!("../../../rule-packs/children-mode-0.1.0.json"),
    ),
    (
        "coppa@0.1.0",
        include_str!("../../../rule-packs/coppa-0.1.0.json"),
    ),
    (
        "dpdp@0.1.0",
        include_str!("../../../rule-packs/dpdp-0.1.0.json"),
    ),
    (
        "gdpr@0.1.0",
        include_str!("../../../rule-packs/gdpr-0.1.0.json"),
    ),
    (
        "health-mode@0.1.0",
        include_str!("../../../rule-packs/health-mode-0.1.0.json"),
    ),
    (
        "pipl@0.1.0",
        include_str!("../../../rule-packs/pipl-0.1.0.json"),
    ),
    (
        "strategy-a@0.1.0",
        include_str!("../../../rule-packs/strategy-a-0.1.0.json"),
    ),
    (
        "us-states@0.1.0",
        include_str!("../../../rule-packs/us-states-0.1.0.json"),
    ),
];

/// What consent an allowed class needs, ordered from loosest to strictest. (A pack writes
/// `none` for a class it doesn't allow; that class has `allowed: false`.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConsentLevel {
    /// A notice and an opt-out, no consent step (legitimate interest only).
    NoticeOnly,
    /// Standing consent is enough.
    Standing,
    /// Consent for every report.
    PerReport,
}

/// The rule for one sensitivity class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassRule {
    /// Whether the class may be sent at all.
    pub allowed: bool,
    /// The lawful bases it may be sent on.
    pub bases: BTreeSet<String>,
    /// What consent it needs.
    pub consent: ConsentLevel,
}

/// The `consent` member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentRules {
    /// The user can grant classes separately.
    pub granular_by_class: bool,
    /// The user must have seen the scrubbed preview.
    pub preview_required: bool,
    /// Longest lifetime of a per-report token.
    pub max_token_ttl_seconds: i64,
    /// Longest a standing grant lasts; `None`: no standing consent.
    pub standing_max_days: Option<i64>,
    /// Events that need their own consent step.
    pub separate_consent_for: BTreeSet<String>,
}

/// The `age` member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Age {
    /// Age below which children mode applies.
    pub child_under: i64,
    /// Whether a parent must consent for a child.
    pub parental_consent: bool,
}

/// A privacy signal the host reads and passes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Signal {
    /// Global Privacy Control.
    Gpc,
    /// The OS diagnostics or analytics toggle is off.
    OsDiagnosticsOff,
    /// A managed-device policy turns reporting off.
    ManagedPolicyOff,
    /// An IAB GPP opt-out.
    GppOptOut,
}

impl Signal {
    /// Parses a signal name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "gpc" => Self::Gpc,
            "os_diagnostics_off" => Self::OsDiagnosticsOff,
            "managed_policy_off" => Self::ManagedPolicyOff,
            "gpp_opt_out" => Self::GppOptOut,
            _ => return None,
        })
    }
}

/// What a signal does, ordered from weakest to strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect {
    /// No standing consent.
    BlockStanding,
    /// Consent for every report.
    RequirePerReport,
    /// No report at all.
    BlockAll,
}

/// The `retention` member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Retention {
    /// Default days.
    pub default_days: i64,
    /// Maximum days, if any.
    pub max_days: Option<i64>,
}

/// The `cross_border` member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CrossBorder {
    /// Sending abroad is flagged.
    pub flag: bool,
    /// Only an in-country connector may be used (a known region only).
    pub in_country_connector_required: bool,
}

/// The `restrictions` member.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Restrictions {
    /// Categories that go to private destinations only.
    pub private_only_categories: BTreeSet<String>,
    /// Only self-hosted connectors.
    pub self_hosted_only: bool,
}

/// The rules that apply after resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rules {
    /// S0 to S3.
    pub classes: [ClassRule; 4],
    /// Consent rules.
    pub consent: ConsentRules,
    /// Children mode, if any.
    pub age: Option<Age>,
    /// Signal effects.
    pub signals: BTreeMap<Signal, Effect>,
    /// Required notice elements.
    pub notice: BTreeSet<String>,
    /// Retention.
    pub retention: Retention,
    /// Cross-border rules.
    pub cross_border: CrossBorder,
    /// Restrictions.
    pub restrictions: Restrictions,
}

impl Rules {
    /// The rule for a class.
    #[must_use]
    pub fn class(&self, c: Class) -> &ClassRule {
        &self.classes[c as usize]
    }

    /// The stricter of two rule sets, member by member (spec/rule-packs.md#resolution).
    #[must_use]
    pub fn stricter(&self, o: &Self) -> Self {
        let class = |i: usize| {
            let (a, b) = (&self.classes[i], &o.classes[i]);
            let bases: BTreeSet<String> = a.bases.intersection(&b.bases).cloned().collect();
            ClassRule {
                allowed: a.allowed && b.allowed && !bases.is_empty(),
                bases,
                consent: a.consent.max(b.consent),
            }
        };
        let mut signals = self.signals.clone();
        for (s, e) in &o.signals {
            let v = signals.entry(*s).or_insert(*e);
            *v = (*v).max(*e);
        }
        Self {
            classes: [class(0), class(1), class(2), class(3)],
            consent: ConsentRules {
                granular_by_class: self.consent.granular_by_class || o.consent.granular_by_class,
                preview_required: self.consent.preview_required || o.consent.preview_required,
                max_token_ttl_seconds: self
                    .consent
                    .max_token_ttl_seconds
                    .min(o.consent.max_token_ttl_seconds),
                standing_max_days: match (
                    self.consent.standing_max_days,
                    o.consent.standing_max_days,
                ) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    _ => None,
                },
                separate_consent_for: self
                    .consent
                    .separate_consent_for
                    .union(&o.consent.separate_consent_for)
                    .cloned()
                    .collect(),
            },
            age: match (self.age, o.age) {
                (Some(a), Some(b)) => Some(Age {
                    child_under: a.child_under.max(b.child_under),
                    parental_consent: a.parental_consent || b.parental_consent,
                }),
                (a, b) => a.or(b),
            },
            signals,
            notice: self.notice.union(&o.notice).cloned().collect(),
            retention: Retention {
                default_days: self.retention.default_days.min(o.retention.default_days),
                max_days: match (self.retention.max_days, o.retention.max_days) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                },
            },
            cross_border: CrossBorder {
                flag: self.cross_border.flag || o.cross_border.flag,
                in_country_connector_required: self.cross_border.in_country_connector_required
                    || o.cross_border.in_country_connector_required,
            },
            restrictions: Restrictions {
                private_only_categories: self
                    .restrictions
                    .private_only_categories
                    .union(&o.restrictions.private_only_categories)
                    .cloned()
                    .collect(),
                self_hosted_only: self.restrictions.self_hosted_only
                    || o.restrictions.self_hosted_only,
            },
        }
    }
}

/// Why a pack or a pack set was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackError {
    /// The pack (`id@version`, or its position when it has none yet).
    pub pack: String,
    /// The member at fault, or the reason.
    pub reason: String,
}

impl core::fmt::Display for PackError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "rule pack {}: {}", self.pack, self.reason)
    }
}

impl core::error::Error for PackError {}

/// One pack as written: its own members, before `extends`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pack {
    id: String,
    version: String,
    /// Strategy G (a restricted mode) always applies where its regions match.
    mode: bool,
    regions: Vec<String>,
    extends: Option<String>,
    classes: Option<[ClassRule; 4]>,
    consent: Option<ConsentRules>,
    age: Option<Age>,
    signals: Option<BTreeMap<Signal, Effect>>,
    notice: Option<BTreeSet<String>>,
    retention: Option<Retention>,
    cross_border: Option<CrossBorder>,
    restrictions: Option<Restrictions>,
}

impl Pack {
    fn name(&self) -> String {
        format!("{}@{}", self.id, self.version)
    }
}

/// A configured set of rule packs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PackSet {
    packs: Vec<Pack>,
}

/// The result of resolving a pack set for a region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The packs that apply, `id@version`, sorted.
    pub packs: Vec<String>,
    /// The region (`unknown` when the host doesn't know it).
    pub region: String,
    /// The combined rules.
    pub rules: Rules,
}

/// Whether `s` is a region code the host may pass: `XX`, `XX-YYY` or `unknown`.
#[must_use]
pub fn valid_region(s: &str) -> bool {
    if s == "unknown" {
        return true;
    }
    let b = s.as_bytes();
    let cc = b.len() >= 2 && b[..2].iter().all(u8::is_ascii_uppercase);
    cc && (b.len() == 2
        || (b[2] == b'-'
            && (4..=6).contains(&b.len())
            && b[3..]
                .iter()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())))
}

impl PackSet {
    /// Every pack this build ships.
    ///
    /// # Panics
    /// If a shipped pack doesn't parse (a build defect, caught by the tests).
    #[must_use]
    pub fn shipped() -> Self {
        Self {
            packs: SHIPPED
                .iter()
                .map(|(_, doc)| parse_pack(doc).expect("shipped rule pack parses"))
                .collect(),
        }
    }

    /// The shipped packs named by `refs` (`id@version`).
    ///
    /// # Errors
    /// The position of each name this build doesn't ship.
    pub fn select<S: AsRef<str>>(refs: &[S]) -> Result<Self, Vec<usize>> {
        let all = Self::shipped();
        let mut packs = Vec::new();
        let mut missing = Vec::new();
        for (i, r) in refs.iter().enumerate() {
            match all.packs.iter().find(|p| p.name() == r.as_ref()) {
                Some(p) if !packs.contains(p) => packs.push(p.clone()),
                Some(_) => {}
                None => missing.push(i),
            }
        }
        if missing.is_empty() {
            Ok(Self { packs })
        } else {
            Err(missing)
        }
    }

    /// Packs the host supplies as documents (rule packs update without a code release).
    ///
    /// # Errors
    /// The first pack that isn't a valid `icereport.rulepack/1` document.
    pub fn from_documents<S: AsRef<str>>(docs: &[S]) -> Result<Self, PackError> {
        let mut packs = Vec::new();
        for (i, d) in docs.iter().enumerate() {
            packs.push(parse_pack(d.as_ref()).map_err(|reason| PackError {
                pack: format!("#{i}"),
                reason,
            })?);
        }
        Ok(Self { packs })
    }

    /// Resolves the set for a region (spec/rule-packs.md#resolution). A pack applies when its
    /// regions hold the region or its country; a `*` pack applies only when no such pack does
    /// (it is the fallback), except a restricted mode (strategy G), which always applies. An
    /// unknown region takes every pack in the set, without in-country connector requirements.
    /// Each applying pack gets its `extends` chain, and they combine by the stricter value.
    ///
    /// # Errors
    /// A malformed region (`reason` = `region`), a missing, ambiguous or cyclic `extends` base, a
    /// pack that lacks a required member after `extends`, or no pack other than a restricted mode
    /// covering the region.
    pub fn resolve(&self, region: &str) -> Result<Resolved, PackError> {
        if !valid_region(region) {
            return Err(PackError {
                pack: String::new(),
                reason: "region".into(),
            });
        }
        let unknown = region == "unknown";
        let country = region.get(..2).unwrap_or("");
        let specific = |p: &Pack| p.regions.iter().any(|r| r == region || r == country);
        let wildcard = |p: &Pack| p.regions.iter().any(|r| r == "*");
        let has_specific = self.packs.iter().any(|p| !p.mode && specific(p));
        let mut names = Vec::new();
        let mut rules: Option<Rules> = None;
        // A mode only overlays; on its own its neutral values would be the whole rule set.
        let mut base_applies = false;
        for p in &self.packs {
            let applies = unknown || specific(p) || (wildcard(p) && (p.mode || !has_specific));
            if !applies {
                continue;
            }
            let mut r = self.effective(p)?;
            if unknown {
                r.cross_border.in_country_connector_required = false;
            }
            base_applies |= !p.mode;
            names.push(p.name());
            rules = Some(match rules {
                Some(acc) => acc.stricter(&r),
                None => r,
            });
        }
        let rules = rules.filter(|_| base_applies).ok_or_else(|| PackError {
            pack: String::new(),
            reason: "no pack covers the region".into(),
        })?;
        names.sort();
        Ok(Resolved {
            packs: names,
            region: region.to_owned(),
            rules,
        })
    }

    /// A pack's rules with its `extends` chain applied: each member comes from the nearest pack in
    /// the chain that has it.
    fn effective(&self, p: &Pack) -> Result<Rules, PackError> {
        let err = |reason: String| PackError {
            pack: p.name(),
            reason,
        };
        let mut chain = vec![p];
        let mut cur = p;
        while let Some(base) = &cur.extends {
            let found: Vec<&Pack> = self.packs.iter().filter(|q| &q.id == base).collect();
            let [b] = found[..] else {
                return Err(err(format!(
                    "extends {base}: not exactly one pack with that id"
                )));
            };
            if chain.iter().any(|c| c.id == b.id) {
                return Err(err(format!("extends {base}: cycle")));
            }
            chain.push(b);
            cur = b;
        }
        macro_rules! pick {
            ($m:ident) => {
                chain.iter().find_map(|c| c.$m.clone())
            };
        }
        Ok(Rules {
            classes: pick!(classes).ok_or_else(|| err("classes".into()))?,
            consent: pick!(consent).ok_or_else(|| err("consent".into()))?,
            age: pick!(age),
            signals: pick!(signals).unwrap_or_default(),
            notice: pick!(notice).ok_or_else(|| err("notice".into()))?,
            retention: pick!(retention).ok_or_else(|| err("retention".into()))?,
            cross_border: pick!(cross_border).unwrap_or_default(),
            restrictions: pick!(restrictions).unwrap_or_default(),
        })
    }
}

// ---- parsing ------------------------------------------------------------------------------

type R<T> = Result<T, String>;

fn members<'a>(v: &'a Value, at: &str, allowed: &[&str]) -> R<&'a [(String, Value)]> {
    let m = v.as_object().ok_or_else(|| at.to_owned())?;
    if let Some((k, _)) = m.iter().find(|(k, _)| !allowed.contains(&k.as_str())) {
        return Err(format!("{at}/{k}"));
    }
    Ok(m)
}

fn req<'a>(v: &'a Value, at: &str, k: &str) -> R<&'a Value> {
    v.get(k).ok_or_else(|| format!("{at}/{k}"))
}

fn boolean(v: &Value, at: &str) -> R<bool> {
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(at.to_owned()),
    }
}

fn int(v: &Value, at: &str, lo: i64, hi: i64) -> R<i64> {
    v.as_safe_integer()
        .filter(|n| (lo..=hi).contains(n))
        .ok_or_else(|| at.to_owned())
}

fn text_set(v: &Value, at: &str, allowed: Option<&[&str]>) -> R<BTreeSet<String>> {
    let a = v.as_array().ok_or_else(|| at.to_owned())?;
    let mut out = BTreeSet::new();
    for (i, x) in a.iter().enumerate() {
        let s = x
            .as_str()
            .filter(|s| allowed.is_none_or(|al| al.contains(s)))
            .ok_or_else(|| format!("{at}/{i}"))?;
        if !out.insert(s.to_owned()) {
            return Err(format!("{at}/{i}"));
        }
    }
    Ok(out)
}

/// The notice elements a pack can require (spec/schema/rulepack-1.schema.json).
pub const NOTICE_ELEMENTS: &[&str] = &[
    "fields",
    "purposes",
    "destination",
    "public_visibility",
    "recipients",
    "retention",
    "controller_contact",
    "lawful_basis",
    "rights",
    "withdrawal",
    "cross_border",
    "no_sale_or_share",
    "automated_decisions",
];

/// The lawful bases.
pub const BASES: &[&str] = &[
    "consent",
    "legitimate_interest",
    "contract",
    "legal_obligation",
];

fn parse_pack(doc: &str) -> R<Pack> {
    let v = json::parse(doc).map_err(|_| "not JSON".to_owned())?;
    members(
        &v,
        "",
        &[
            "schema",
            "id",
            "version",
            "title",
            "strategy",
            "regions",
            "extends",
            "status",
            "effective_from",
            "classes",
            "consent",
            "age",
            "signals",
            "notice",
            "retention",
            "cross_border",
            "restrictions",
            "sources",
        ],
    )?;
    if req(&v, "", "schema")?.as_str() != Some("icereport.rulepack/1") {
        return Err("/schema".into());
    }
    let id = req(&v, "", "id")?
        .as_str()
        .filter(|s| is_pack_id(s))
        .ok_or("/id")?
        .to_owned();
    let version = req(&v, "", "version")?
        .as_str()
        .filter(|s| is_semver(s))
        .ok_or("/version")?
        .to_owned();
    let regions: Vec<String> = text_set(req(&v, "", "regions")?, "/regions", None)?
        .into_iter()
        .collect();
    if regions.is_empty()
        || regions
            .iter()
            .any(|r| r != "*" && (r == "unknown" || !valid_region(r)))
    {
        return Err("/regions".into());
    }
    let extends = match v.get("extends") {
        None => None,
        Some(e) => Some(
            e.as_str()
                .filter(|s| is_pack_id(s))
                .ok_or("/extends")?
                .to_owned(),
        ),
    };
    if !matches!(req(&v, "", "status")?.as_str(), Some("draft" | "reviewed")) {
        return Err("/status".into());
    }
    let classes = v.get("classes").map(parse_classes).transpose()?;
    let consent = v.get("consent").map(parse_consent).transpose()?;
    let age = v.get("age").map(parse_age).transpose()?;
    let signals = v.get("signals").map(parse_signals).transpose()?;
    let notice = match v.get("notice") {
        None => None,
        Some(n) => {
            members(n, "/notice", &["required_elements"])?;
            let set = text_set(
                req(n, "/notice", "required_elements")?,
                "/notice/required_elements",
                Some(NOTICE_ELEMENTS),
            )?;
            if set.is_empty() {
                return Err("/notice/required_elements".into());
            }
            Some(set)
        }
    };
    let retention = match v.get("retention") {
        None => None,
        Some(r) => {
            members(r, "/retention", &["default_days", "max_days"])?;
            Some(Retention {
                default_days: int(
                    req(r, "/retention", "default_days")?,
                    "/retention/default_days",
                    1,
                    3650,
                )?,
                max_days: r
                    .get("max_days")
                    .map(|m| int(m, "/retention/max_days", 1, 3650))
                    .transpose()?,
            })
        }
    };
    let cross_border = match v.get("cross_border") {
        None => None,
        Some(c) => {
            members(
                c,
                "/cross_border",
                &["flag", "in_country_connector_required"],
            )?;
            Some(CrossBorder {
                flag: boolean(req(c, "/cross_border", "flag")?, "/cross_border/flag")?,
                in_country_connector_required: c
                    .get("in_country_connector_required")
                    .map(|b| boolean(b, "/cross_border/in_country_connector_required"))
                    .transpose()?
                    .unwrap_or(false),
            })
        }
    };
    let restrictions = match v.get("restrictions") {
        None => None,
        Some(r) => {
            members(
                r,
                "/restrictions",
                &["private_only_categories", "connectors"],
            )?;
            Some(Restrictions {
                private_only_categories: r
                    .get("private_only_categories")
                    .map(|c| text_set(c, "/restrictions/private_only_categories", None))
                    .transpose()?
                    .unwrap_or_default(),
                self_hosted_only: match r.get("connectors").map(Value::as_str) {
                    None | Some(Some("any")) => false,
                    Some(Some("self_hosted_only")) => true,
                    _ => return Err("/restrictions/connectors".into()),
                },
            })
        }
    };
    let mode = match req(&v, "", "strategy")?.as_str() {
        Some("G") => true,
        Some("A" | "B" | "C" | "D" | "E" | "F") => false,
        _ => return Err("/strategy".into()),
    };
    Ok(Pack {
        id,
        version,
        mode,
        regions,
        extends,
        classes,
        consent,
        age,
        signals,
        notice,
        retention,
        cross_border,
        restrictions,
    })
}

fn parse_classes(v: &Value) -> R<[ClassRule; 4]> {
    members(v, "/classes", &["S0", "S1", "S2", "S3"])?;
    let one = |k: &str| -> R<ClassRule> {
        let at = format!("/classes/{k}");
        let c = req(v, "/classes", k)?;
        members(c, &at, &["allowed", "bases", "consent"])?;
        let allowed = boolean(req(c, &at, "allowed")?, &format!("{at}/allowed"))?;
        let bases = text_set(req(c, &at, "bases")?, &format!("{at}/bases"), Some(BASES))?;
        let consent = match (allowed, req(c, &at, "consent")?.as_str()) {
            (true, Some("per_report")) => ConsentLevel::PerReport,
            (true, Some("standing")) => ConsentLevel::Standing,
            (true, Some("notice_only")) => ConsentLevel::NoticeOnly,
            (false, Some("none")) => ConsentLevel::PerReport, // not allowed: unused
            _ => return Err(format!("{at}/consent")),
        };
        if allowed == bases.is_empty() {
            return Err(format!("{at}/bases"));
        }
        Ok(ClassRule {
            allowed,
            bases,
            consent,
        })
    };
    Ok([one("S0")?, one("S1")?, one("S2")?, one("S3")?])
}

fn parse_consent(v: &Value) -> R<ConsentRules> {
    let at = "/consent";
    members(
        v,
        at,
        &[
            "granular_by_class",
            "preview_required",
            "max_token_ttl_seconds",
            "standing_max_days",
            "withdrawal",
            "separate_consent_for",
        ],
    )?;
    if req(v, at, "withdrawal")?.as_str() != Some("as_easy_as_grant") {
        return Err("/consent/withdrawal".into());
    }
    Ok(ConsentRules {
        granular_by_class: boolean(
            req(v, at, "granular_by_class")?,
            "/consent/granular_by_class",
        )?,
        preview_required: boolean(req(v, at, "preview_required")?, "/consent/preview_required")?,
        max_token_ttl_seconds: int(
            req(v, at, "max_token_ttl_seconds")?,
            "/consent/max_token_ttl_seconds",
            60,
            31_536_000,
        )?,
        standing_max_days: v
            .get("standing_max_days")
            .map(|d| int(d, "/consent/standing_max_days", 1, 400))
            .transpose()?,
        separate_consent_for: v
            .get("separate_consent_for")
            .map(|s| {
                text_set(
                    s,
                    "/consent/separate_consent_for",
                    Some(&["cross_border", "sensitive_data", "public_destination"]),
                )
            })
            .transpose()?
            .unwrap_or_default(),
    })
}

fn parse_age(v: &Value) -> R<Age> {
    members(
        v,
        "/age",
        &["child_under", "child_mode", "parental_consent"],
    )?;
    if req(v, "/age", "child_mode")?.as_str() != Some("restricted") {
        return Err("/age/child_mode".into());
    }
    Ok(Age {
        child_under: int(req(v, "/age", "child_under")?, "/age/child_under", 13, 18)?,
        parental_consent: v
            .get("parental_consent")
            .map(|b| boolean(b, "/age/parental_consent"))
            .transpose()?
            .unwrap_or(false),
    })
}

fn parse_signals(v: &Value) -> R<BTreeMap<Signal, Effect>> {
    let a = v.as_array().ok_or("/signals")?;
    let mut out = BTreeMap::new();
    for (i, s) in a.iter().enumerate() {
        let at = format!("/signals/{i}");
        members(s, &at, &["signal", "effect"])?;
        let sig = req(s, &at, "signal")?
            .as_str()
            .and_then(Signal::parse)
            .ok_or_else(|| format!("{at}/signal"))?;
        let eff = match req(s, &at, "effect")?.as_str() {
            Some("block_all") => Effect::BlockAll,
            Some("block_standing") => Effect::BlockStanding,
            Some("require_per_report") => Effect::RequirePerReport,
            _ => return Err(format!("{at}/effect")),
        };
        if out.insert(sig, eff).is_some() {
            return Err(format!("{at}/signal"));
        }
    }
    Ok(out)
}

fn is_pack_id(s: &str) -> bool {
    s.len() <= 48
        && s.split('-').enumerate().all(|(i, part)| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                && (i > 0 || part.as_bytes()[0].is_ascii_lowercase())
        })
}

fn is_semver(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes().all(|c| c.is_ascii_digit())
                && (p.len() == 1 || !p.starts_with('0'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_packs_parse_and_resolve() {
        let set = PackSet::shipped();
        let r = PackSet::select(&["strategy-a@0.1.0"])
            .unwrap()
            .resolve("DE")
            .unwrap();
        assert_eq!(r.packs, ["strategy-a@0.1.0"]);
        assert_eq!(r.rules.consent.max_token_ttl_seconds, 3600);
        assert!(r.rules.consent.standing_max_days.is_none());
        // An unknown region takes every pack, so it is at least as strict as any of them.
        let u = set.resolve("unknown").unwrap();
        assert_eq!(u.packs.len(), 8);
        assert!(u.rules.consent.standing_max_days.is_none());
        assert!(u.rules.restrictions.self_hosted_only);
        assert_eq!(u.rules.age.unwrap().child_under, 18);
        assert_eq!(set.resolve("de").unwrap_err().reason, "region");
    }

    #[test]
    fn wildcard_is_the_fallback_and_modes_always_apply() {
        let set = PackSet::select(&[
            "strategy-a@0.1.0",
            "us-states@0.1.0",
            "coppa@0.1.0",
            "children-mode@0.1.0",
        ])
        .unwrap();
        // A state with a comprehensive law: its pack, COPPA (US, a mode) and children mode (*, a mode).
        assert_eq!(
            set.resolve("US-CA").unwrap().packs,
            ["children-mode@0.1.0", "coppa@0.1.0", "us-states@0.1.0"]
        );
        // A state without one: Strategy A is the fallback.
        assert_eq!(
            set.resolve("US-NY").unwrap().packs,
            ["children-mode@0.1.0", "coppa@0.1.0", "strategy-a@0.1.0"]
        );
        // Elsewhere: the fallback and the * mode.
        assert_eq!(
            set.resolve("FR").unwrap().packs,
            ["children-mode@0.1.0", "strategy-a@0.1.0"]
        );
        // US-states relaxes S0 to notice-only where it applies; Strategy A doesn't.
        let ca = set.resolve("US-CA").unwrap().rules;
        assert_eq!(ca.class(Class::S0).consent, ConsentLevel::NoticeOnly);
        assert!(!ca.class(Class::S3).allowed, "children mode turns S3 off");
    }

    #[test]
    fn a_mode_alone_never_resolves() {
        // COPPA matches US-NY by name, but no non-mode pack covers New York.
        let set = PackSet::select(&["us-states@0.1.0", "coppa@0.1.0"]).unwrap();
        assert_eq!(
            set.resolve("US-NY").unwrap_err().reason,
            "no pack covers the region"
        );
        assert!(set.resolve("US-CA").is_ok());
        // A * mode with no non-mode pack for Japan.
        let set = PackSet::select(&["gdpr@0.1.0", "health-mode@0.1.0"]).unwrap();
        assert_eq!(
            set.resolve("JP").unwrap_err().reason,
            "no pack covers the region"
        );
        // A set of modes only fails even for an unknown region.
        let set = PackSet::select(&["coppa@0.1.0", "children-mode@0.1.0"]).unwrap();
        assert!(set.resolve("unknown").is_err());
    }

    #[test]
    fn stricter_takes_each_member_independently() {
        let set = PackSet::select(&["gdpr@0.1.0", "pipl@0.1.0"]).unwrap();
        let u = set.resolve("unknown").unwrap().rules;
        assert_eq!(u.class(Class::S0).consent, ConsentLevel::PerReport);
        assert_eq!(u.class(Class::S0).bases.len(), 1);
        assert_eq!(u.retention.default_days, 180);
        assert_eq!(u.retention.max_days, Some(730));
        assert_eq!(u.age.unwrap().child_under, 16);
        assert_eq!(u.consent.separate_consent_for.len(), 3);
        assert!(u.consent.standing_max_days.is_none());
    }

    #[test]
    fn extends_takes_whole_members_and_refuses_cycles() {
        let a = include_str!("../../../rule-packs/strategy-a-0.1.0.json");
        let child = a
            .replace(
                "\"id\": \"strategy-a\"",
                "\"id\": \"child\", \"extends\": \"strategy-a\"",
            )
            .replace("\"regions\": [\"*\"]", "\"regions\": [\"SE\"]")
            .replace(
                "\"retention\": { \"default_days\": 365 }",
                "\"retention\": { \"default_days\": 30 }",
            );
        let set = PackSet::from_documents(&[a, child.as_str()]).unwrap();
        assert_eq!(set.resolve("SE").unwrap().rules.retention.default_days, 30);
        let cyc = a.replace(
            "\"id\": \"strategy-a\"",
            "\"id\": \"strategy-a\", \"extends\": \"strategy-a\"",
        );
        let set = PackSet::from_documents(&[cyc]).unwrap();
        assert!(set.resolve("DE").unwrap_err().reason.contains("cycle"));
    }

    #[test]
    fn select_reports_unknown_refs() {
        assert!(PackSet::select(&["strategy-a@0.1.0"]).is_ok());
        assert_eq!(
            PackSet::select(&["strategy-a@0.1.0", "nope@1.0.0"]).unwrap_err(),
            [1]
        );
    }

    #[test]
    fn regions() {
        for ok in ["DE", "US-CA", "GB-ENG", "FR-75", "unknown"] {
            assert!(valid_region(ok), "{ok}");
        }
        for bad in ["", "D", "de", "DEU", "US-", "US-ABCD", "*"] {
            assert!(!valid_region(bad), "{bad}");
        }
    }
}
