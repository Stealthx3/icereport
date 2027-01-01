// SPDX-License-Identifier: MIT OR Apache-2.0
//! Minimization findings measured against the category profile, and the `auto-trim` policy
//! (spec/draft.md#findings, spec/profiles.md).
//!
//! Request-level findings (MIN-001, 002, 003 for lines and budget, 005, 006, 007) depend only on
//! what was asked for; value-level ones (MIN-003 for sizes and the payload, 004, 008) come from
//! `prepare`.

use crate::catalog::{Catalog, Class, Profile};
use crate::prepare::Finding;
use crate::request::{Request, is_custom_id};

/// A value an auto-trim action changed from or to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrimValue {
    /// A granularity level.
    Level(String),
    /// A line count or byte budget.
    Count(u32),
}

/// One change `auto-trim` made, logged in the draft.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trim {
    /// `coarsen`, `lines`, `budget`, `summary` or `drop`.
    pub action: &'static str,
    /// The field (empty for the budget).
    pub field: String,
    /// The value before, if the action has one.
    pub from: Option<TrimValue>,
    /// The value after, if the action has one.
    pub to: Option<TrimValue>,
}

/// Purposes too vague to tell a user why a field is needed (MIN-007), compared after trimming,
/// lower-casing and dropping trailing `.`, `!` and `?`.
pub const VAGUE_PURPOSES: [&str; 30] = [
    "analytics",
    "bug",
    "bugs",
    "data",
    "debug",
    "debugging",
    "diagnostic",
    "diagnostics",
    "fix",
    "general",
    "help",
    "improve",
    "improvement",
    "improvements",
    "info",
    "information",
    "logging",
    "misc",
    "n/a",
    "na",
    "needed",
    "none",
    "other",
    "quality",
    "required",
    "support",
    "tbd",
    "telemetry",
    "testing",
    "todo",
];

/// Whether a purpose is vague: under 8 characters once trimmed, or one of [`VAGUE_PURPOSES`].
#[must_use]
pub fn is_vague(purpose: &str) -> bool {
    let p = purpose
        .trim()
        .trim_end_matches(['.', '!', '?'])
        .trim()
        .to_lowercase();
    p.chars().count() < 8 || VAGUE_PURPOSES.contains(&p.as_str())
}

/// Fingerprint bits of one requested field at its current level: the level's bits for a laddered
/// S1 field, the entry's bits for an S1 field without a ladder, else 0 (custom fields included).
fn field_bits(catalog: &Catalog, id: &str, level: Option<&str>) -> u32 {
    let Some(e) = catalog.get(id) else { return 0 };
    if e.class != Class::S1 {
        return 0;
    }
    match (&e.granularity, level) {
        (Some(g), Some(l)) => g
            .position(l)
            .and_then(|i| g.levels[i].fingerprint_bits)
            .unwrap_or(0),
        (Some(_), None) => 0,
        (None, _) => e.fingerprint_bits.unwrap_or(0),
    }
}

/// Summed fingerprint bits of the request's S1 fields at their requested levels (MIN-005).
#[must_use]
pub fn fingerprint_bits(req: &Request, catalog: &Catalog) -> u32 {
    req.fields
        .iter()
        .map(|f| field_bits(catalog, &f.id, f.params.granularity.as_deref()))
        .sum()
}

/// The baseline level of a laddered field in the profile, if the field is in the baseline: the
/// baseline's own level, else the catalog default.
fn baseline_level<'a>(catalog: &'a Catalog, profile: &'a Profile, id: &str) -> Option<&'a str> {
    let b = profile.baseline_field(id)?;
    let g = catalog.get(id)?.granularity.as_ref()?;
    Some(
        b.granularity
            .as_deref()
            .unwrap_or(g.levels[g.default].id.as_str()),
    )
}

fn finding(code: &'static str, field: &str, reason: Option<&'static str>) -> Finding {
    Finding {
        code,
        field: field.to_owned(),
        reason,
    }
}

/// Request-level findings (draft.md#findings): MIN-001, 002, 003 (`lines`, `budget`), 005, 006
/// and 007, unsorted.
#[must_use]
pub fn request_findings(
    req: &Request,
    catalog: &Catalog,
    profile: Option<&Profile>,
) -> Vec<Finding> {
    let mut out = Vec::new();
    for f in &req.fields {
        let in_baseline = profile.and_then(|p| p.baseline_field(&f.id));
        if in_baseline.is_none() {
            out.push(finding("MIN-001", &f.id, None));
        }
        if let (Some(p), Some(e)) = (profile, catalog.get(&f.id)) {
            if let (Some(g), Some(base), Some(level)) = (
                &e.granularity,
                baseline_level(catalog, p, &f.id),
                f.params.granularity.as_deref(),
            ) && g.position(level) > g.position(base)
            {
                out.push(finding("MIN-002", &f.id, Some("granularity")));
            }
            if let (Some(b), Some(lines)) = (in_baseline.and_then(|b| b.lines), f.params.lines)
                && lines > b
            {
                out.push(finding("MIN-003", &f.id, Some("lines")));
            }
        }
        let class = if is_custom_id(&f.id) {
            req.custom_field(&f.id).map(|c| c.class)
        } else {
            catalog.get(&f.id).map(|e| e.class)
        };
        if class == Some(Class::S3) {
            out.push(finding("MIN-006", &f.id, Some("s3")));
        }
        match &f.purpose {
            None => out.push(finding("MIN-007", &f.id, Some("missing"))),
            Some(p) if is_vague(p) => out.push(finding("MIN-007", &f.id, Some("vague"))),
            Some(_) => {}
        }
    }
    if let Some(p) = profile {
        if req.budget_max_bytes > p.max_bytes {
            out.push(finding("MIN-003", "", Some("budget")));
        }
        if fingerprint_bits(req, catalog) > p.fingerprint_max_bits {
            out.push(finding("MIN-005", "", Some("fingerprint")));
        }
    }
    out
}

/// Applies `auto-trim`'s request-level fixes, in order: coarsen to the baseline level (MIN-002),
/// cut lines to the baseline's (MIN-003), lower the budget to the profile's (MIN-003), then
/// coarsen S1 fields one level at a time, the one with the most bits first (request order on a
/// tie), until the fingerprint clears the threshold (MIN-005). Returns what it changed.
pub fn auto_trim_request(
    req: &mut Request,
    catalog: &Catalog,
    profile: Option<&Profile>,
) -> Vec<Trim> {
    fn coarsen(trims: &mut Vec<Trim>, field: &str, from: &str, to: &str) {
        if let Some(t) = trims
            .iter_mut()
            .find(|t| t.action == "coarsen" && t.field == field)
        {
            t.to = Some(TrimValue::Level(to.to_owned()));
        } else {
            trims.push(Trim {
                action: "coarsen",
                field: field.to_owned(),
                from: Some(TrimValue::Level(from.to_owned())),
                to: Some(TrimValue::Level(to.to_owned())),
            });
        }
    }
    let mut trims: Vec<Trim> = Vec::new();
    let Some(p) = profile else { return trims };
    for f in &mut req.fields {
        let Some(e) = catalog.get(&f.id) else {
            continue;
        };
        if let (Some(g), Some(base)) = (&e.granularity, baseline_level(catalog, p, &f.id))
            && let Some(level) = f.params.granularity.clone()
            && g.position(&level) > g.position(base)
        {
            coarsen(&mut trims, &f.id, &level, base);
            f.params.granularity = Some(base.to_owned());
        }
        if let (Some(b), Some(lines)) = (
            p.baseline_field(&f.id).and_then(|b| b.lines),
            f.params.lines,
        ) && lines > b
        {
            trims.push(Trim {
                action: "lines",
                field: f.id.clone(),
                from: Some(TrimValue::Count(lines)),
                to: Some(TrimValue::Count(b)),
            });
            f.params.lines = Some(b);
        }
    }
    if req.budget_max_bytes > p.max_bytes {
        trims.push(Trim {
            action: "budget",
            field: String::new(),
            from: Some(TrimValue::Count(req.budget_max_bytes)),
            to: Some(TrimValue::Count(p.max_bytes)),
        });
        req.budget_max_bytes = p.max_bytes;
    }
    while fingerprint_bits(req, catalog) > p.fingerprint_max_bits {
        // The coarsenable S1 field with the most bits at its level; request order breaks ties.
        let mut best: Option<(usize, u32)> = None;
        for (i, f) in req.fields.iter().enumerate() {
            let Some(e) = catalog.get(&f.id) else {
                continue;
            };
            let (Some(g), Some(level)) = (&e.granularity, f.params.granularity.as_deref()) else {
                continue;
            };
            if e.class != Class::S1 || g.position(level).unwrap_or(0) == 0 {
                continue;
            }
            let bits = field_bits(catalog, &f.id, Some(level));
            if best.is_none_or(|(_, b)| bits > b) {
                best = Some((i, bits));
            }
        }
        let Some((i, _)) = best else { break };
        let f = &mut req.fields[i];
        let Some(g) = catalog.get(&f.id).and_then(|e| e.granularity.as_ref()) else {
            break;
        };
        let Some(level) = f.params.granularity.clone() else {
            break;
        };
        let Some(pos) = g.position(&level) else { break };
        let to = g.levels[pos - 1].id.clone();
        coarsen(&mut trims, &f.id, &level, &to);
        f.params.granularity = Some(to);
    }
    trims
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vague_purposes() {
        assert!(is_vague("debug"));
        assert!(is_vague("  Diagnostics. "));
        assert!(is_vague("layout"));
        assert!(!is_vague("locate the fault"));
        assert!(!is_vague("platform"));
    }

    #[test]
    fn auto_trim_coarsens_to_the_baseline_and_clears_the_fingerprint() {
        let catalog = Catalog::standard().expect("catalog");
        let doc = br#"{"schema":"icereport.request/1","category":"network","policy":"auto-trim","fields":[
            {"id":"os.version","purpose":"platform differences","params":{"granularity":"full"}},
            {"id":"hw.gpu","purpose":"graphics path","params":{"granularity":"model"}},
            {"id":"log.tail","purpose":"events before the fault"}]}"#;
        let mut req = Request::parse(doc, &catalog).expect("valid");
        let profile = catalog.profile("network");
        let trims = auto_trim_request(&mut req, &catalog, profile);
        // network's baseline has neither os.version nor hw.gpu, so only the fingerprint loop
        // coarsens them; log.tail is cut to the baseline's 100 lines; the 32 KiB budget drops
        // to network's 16 KiB.
        assert!(fingerprint_bits(&req, &catalog) <= 8);
        assert!(trims.iter().any(|t| t.action == "lines"));
        assert!(trims.iter().any(|t| t.action == "budget"));
        assert!(
            trims
                .iter()
                .any(|t| t.action == "coarsen" && t.field == "hw.gpu")
        );
    }
}
