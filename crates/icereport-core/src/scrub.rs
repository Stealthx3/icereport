// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runs the scrubber over one string (spec/draft.md#scrubber): normalize, collect every stage's
//! hits, apply the allowlist, resolve overlaps, and replace with placeholders. Pseudonym numbers
//! are shared across a whole report.

use crate::detect::{self, Hit, KnownMatcher, PiiType, Stage};
use crate::normalize::normalize;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::BTreeMap;
use zeroize::Zeroize;

/// The per-report pseudonym key (32 bytes), wiped on drop.
pub struct ReportKey([u8; 32]);

impl ReportKey {
    /// Wraps key bytes.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// HMAC-SHA-256(report key, kind ‖ 0x00 ‖ canonical value) — the pseudonym identity
/// (spec/draft.md#placeholders). RustCrypto `hmac` + `sha2`, the project's one SHA-2/HMAC
/// implementation (PLAN 2.6); their `zeroize` feature wipes the keyed state on drop.
fn pseudonym_digest(key: &ReportKey, kind: PiiType, canonical: &str) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(&key.0).expect("HMAC accepts any key length");
    mac.update(kind.as_str().as_bytes());
    mac.update(&[0]);
    mac.update(canonical.as_bytes());
    mac.finalize().into_bytes().into()
}

impl Drop for ReportKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// One replacement made in a scrubbed string: where its placeholder sits, never the original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replacement {
    /// Byte offset of the placeholder in the scrubbed string.
    pub offset: usize,
    /// Byte length of the placeholder.
    pub length: usize,
    /// What was replaced.
    pub kind: PiiType,
    /// Which detector found it.
    pub detector: &'static str,
    /// Its confidence.
    pub confidence: u8,
}

/// The scrubber's state for one report.
pub struct Scrubber<'a> {
    known: &'a [KnownMatcher],
    allowlist: &'a [String],
    key: &'a ReportKey,
    /// Per type, the digests seen so far; a digest's index + 1 is its pseudonym number.
    pseudonyms: BTreeMap<PiiType, Vec<[u8; 32]>>,
}

impl<'a> Scrubber<'a> {
    /// A scrubber for one report.
    #[must_use]
    pub fn new(known: &'a [KnownMatcher], allowlist: &'a [String], key: &'a ReportKey) -> Self {
        Self {
            known,
            allowlist,
            key,
            pseudonyms: BTreeMap::new(),
        }
    }

    /// The hits that would be replaced in `normalized` text, in offset order.
    #[must_use]
    pub fn hits(&self, normalized: &str) -> Vec<Hit> {
        let mut all = detect::known_values(normalized, self.known);
        all.extend(detect::paths(normalized));
        all.extend(detect::patterns(normalized));
        all.extend(detect::secrets(normalized));
        all.extend(self.base64_hits(normalized));
        if !self.allowlist.is_empty() {
            let spans: Vec<(usize, usize)> = self
                .allowlist
                .iter()
                .filter(|a| !a.is_empty())
                .flat_map(|a| {
                    normalized
                        .match_indices(a.as_str())
                        .map(|(s, m)| (s, s + m.len()))
                        .collect::<Vec<_>>()
                })
                .collect();
            all.retain(|h| {
                matches!(h.stage, Stage::Known | Stage::Secret)
                    || !spans.iter().any(|&(s, e)| s <= h.start && h.end <= e)
            });
        }
        all.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then((b.end - b.start).cmp(&(a.end - a.start)))
                .then(a.stage.cmp(&b.stage))
        });
        // Take hits by start; a hit overlapping the last one taken and running past it extends
        // that one, so no part of any detected value is left unreplaced.
        let mut taken: Vec<Hit> = Vec::new();
        for h in all {
            if h.end <= h.start {
                continue;
            }
            match taken.last_mut() {
                Some(last) if h.start < last.end => {
                    if h.end > last.end {
                        last.end = h.end;
                        last.canonical = None;
                    }
                }
                _ => taken.push(h),
            }
        }
        taken
    }

    /// Base64 tokens whose decoded text holds a hit: the whole token becomes one hit of the first
    /// inner hit's type (detector `decode.base64`, confidence 90). One level deep.
    fn base64_hits(&self, normalized: &str) -> Vec<Hit> {
        let mut out = Vec::new();
        for (s, e, mut decoded) in detect::base64_runs(normalized) {
            let mut inner_text = normalize(&decoded);
            decoded.zeroize();
            let mut inner = detect::known_values(&inner_text, self.known);
            inner.extend(detect::paths(&inner_text));
            inner.extend(detect::patterns(&inner_text));
            inner.extend(
                detect::secrets(&inner_text)
                    .into_iter()
                    .filter(|h| h.detector != "secret.entropy"),
            );
            if let Some(first) = inner
                .iter()
                .min_by_key(|h| (h.start, core::cmp::Reverse(h.end)))
            {
                let canonical = first.canonical.clone().unwrap_or_else(|| {
                    detect::canonical(first.kind, &inner_text[first.start..first.end])
                });
                out.push(Hit {
                    start: s,
                    end: e,
                    kind: first.kind,
                    detector: "decode.base64",
                    stage: first.stage,
                    confidence: 90,
                    canonical: Some(canonical),
                });
            }
            inner_text.zeroize();
        }
        out
    }

    /// Whether a value passed through validation would hit any detector (validated fields are
    /// dropped on any hit, never partly replaced).
    #[must_use]
    pub fn any_hit(&self, raw: &str) -> bool {
        let mut n = normalize(raw);
        let hit = !self.hits(&n).is_empty();
        n.zeroize();
        hit
    }

    fn number(&mut self, kind: PiiType, canonical: &str) -> usize {
        let digest = pseudonym_digest(self.key, kind, canonical);
        let seen = self.pseudonyms.entry(kind).or_default();
        match seen.iter().position(|d| *d == digest) {
            Some(i) => i + 1,
            None => {
                seen.push(digest);
                seen.len()
            }
        }
    }

    /// Scrubs one string: returns the scrubbed text and its replacements in offset order.
    pub fn scrub(&mut self, raw: &str) -> (String, Vec<Replacement>) {
        let mut normalized = normalize(raw);
        let hits = self.hits(&normalized);
        let mut out = String::with_capacity(normalized.len());
        let mut reps = Vec::with_capacity(hits.len());
        let mut at = 0;
        for h in hits {
            out.push_str(&normalized[at..h.start]);
            let placeholder = if h.kind.pseudonymized() {
                let mut c = match &h.canonical {
                    Some(c) => c.clone(),
                    None => detect::canonical(h.kind, &normalized[h.start..h.end]),
                };
                let n = self.number(h.kind, &c);
                c.zeroize();
                format!("<{}#{n}>", h.kind.as_str())
            } else {
                format!("<{}>", h.kind.as_str())
            };
            reps.push(Replacement {
                offset: out.len(),
                length: placeholder.len(),
                kind: h.kind,
                detector: h.detector,
                confidence: h.confidence,
            });
            out.push_str(&placeholder);
            at = h.end;
        }
        out.push_str(&normalized[at..]);
        normalized.zeroize();
        (out, reps)
    }

    /// The placeholder for an identifier found by position rather than by scanning (a Caps
    /// allowlist's identifier member): `<TYPE#n>`, numbered with every other value of that type
    /// in the report. `kind` must be a pseudonymized type.
    pub fn pseudonym(&mut self, kind: PiiType, raw: &str) -> String {
        debug_assert!(kind.pseudonymized());
        let mut normalized = normalize(raw);
        let mut c = detect::canonical(kind, &normalized);
        let n = self.number(kind, &c);
        c.zeroize();
        normalized.zeroize();
        format!("<{}#{n}>", kind.as_str())
    }

    /// Records a replacement made without scanning (a secret-keyed JSON member, a card-number
    /// integer): the placeholder for `kind`, which must be a redacted type.
    #[must_use]
    pub fn placeholder(kind: PiiType) -> String {
        format!("<{}>", kind.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::KnownKind;

    #[test]
    fn pseudonyms_are_stable_within_a_report() {
        let key = ReportKey::new([7; 32]);
        let known = [KnownMatcher::new(KnownKind::Username, "app").expect("matcher")];
        let mut s = Scrubber::new(&known, &[], &key);
        let (a, _) = s.scrub("by App wrote b@example.com and /home/app/x");
        assert_eq!(
            a,
            "by <USERNAME#1> wrote <EMAIL#1> and /home/<USERNAME#1>/x"
        );
        let (b, reps) = s.scrub("c@example.com, B@example.com");
        assert_eq!(b, "<EMAIL#2>, <EMAIL#1>");
        assert_eq!(reps[1].offset, 11);
        assert_eq!(reps[1].length, 9);
    }

    #[test]
    fn allowlist_spares_patterns_but_not_known_values() {
        let key = ReportKey::new([1; 32]);
        let known = [KnownMatcher::new(KnownKind::Hostname, "build-07").expect("matcher")];
        let allow = vec!["example.com".to_owned(), "build-07".to_owned()];
        let mut s = Scrubber::new(&known, &allow, &key);
        let (out, _) = s.scrub("ops@example.com from build-07 at 192.0.2.1");
        // The email is not wholly inside the allowlisted host, so it goes; the known host goes
        // despite the allowlist.
        assert_eq!(out, "<EMAIL#1> from <HOSTNAME#1> at <IP#1>");
        let allow_ip = ["192.0.2.1".to_owned()];
        let mut s2 = Scrubber::new(&[], &allow_ip, &key);
        assert_eq!(s2.scrub("at 192.0.2.1").0, "at 192.0.2.1");
    }

    #[test]
    fn longest_hit_wins_at_the_same_start() {
        let key = ReportKey::new([2; 32]);
        let known = [KnownMatcher::new(KnownKind::Username, "ops").expect("matcher")];
        let mut s = Scrubber::new(&known, &[], &key);
        assert_eq!(s.scrub("ops@example.com").0, "<EMAIL#1>");
    }
}
