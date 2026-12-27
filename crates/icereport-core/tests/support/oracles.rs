// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fuzz oracles (PLAN 1.7), shared by the cargo-fuzz targets in `fuzz/` (through `#[path]`) and
//! by `tests/fuzz_regressions.rs`, which replays every saved crash and the spec's own inputs on
//! the stable toolchain. Each oracle panics on a failure: a crash or a leak both count.

#![allow(dead_code)]

use icereport_core::detect::{KnownKind, KnownMatcher};
use icereport_core::json;
use icereport_core::normalize::normalize;
use icereport_core::scrub::{ReportKey, Scrubber};
use icereport_core::{Catalog, Request, prepare_input};
use std::sync::OnceLock;
use unicode_normalization::UnicodeNormalization;

fn catalog() -> &'static Catalog {
    static C: OnceLock<Catalog> = OnceLock::new();
    C.get_or_init(|| Catalog::standard().expect("embedded catalog"))
}

/// Canonical output parses back to the same canonical output.
pub fn json_roundtrip(data: &[u8]) {
    if let Ok(v) = json::parse_bytes(data)
        && let Ok(c) = json::to_canonical(&v)
    {
        let again = json::parse(&c).expect("canonical output is strict JSON");
        assert_eq!(
            json::to_canonical(&again).as_deref(),
            Ok(c.as_str()),
            "canonical form is not stable"
        );
    }
}

/// Validation is deterministic; a valid request's normalized form re-validates to itself, except
/// that it states every field's `max_bytes` (and defaults) even where a request may not set them
/// (REQ_PARAM_UNSUPPORTED on params only); errors are sorted with valid paths.
pub fn request(data: &[u8]) {
    match Request::parse(data, catalog()) {
        Ok(r) => {
            let c = json::to_canonical(&r.to_json()).expect("normalized form holds only integers");
            let twice = Request::parse(data, catalog()).expect("deterministic");
            assert_eq!(
                json::to_canonical(&twice.to_json()).as_deref(),
                Ok(c.as_str())
            );
            match Request::parse(c.as_bytes(), catalog()) {
                Ok(again) => assert_eq!(r, again, "normalization is not idempotent"),
                Err(errors) => assert!(
                    errors
                        .iter()
                        .all(|e| e.code.as_str() == "REQ_PARAM_UNSUPPORTED"
                            && e.path.contains("/params/")),
                    "normalized form fails beyond stated defaults: {errors:?}"
                ),
            }
        }
        Err(errors) => {
            assert!(!errors.is_empty());
            assert!(
                errors
                    .iter()
                    .all(|e| e.path.is_empty() || e.path.starts_with('/'))
            );
            assert!(
                errors
                    .windows(2)
                    .all(|w| (w[0].path.as_bytes(), w[0].code.as_str())
                        <= (w[1].path.as_bytes(), w[1].code.as_str())),
                "errors not sorted"
            );
        }
    }
}

/// `prepare()` never panics, and every draft serializes canonically (integers only).
pub fn prepare(data: &[u8]) {
    let Ok(v) = json::parse_bytes(data) else {
        return;
    };
    let key = ReportKey::new([7; 32]);
    if let Ok(d) = prepare_input(v, &key, catalog()) {
        json::to_canonical(&d.to_json()).expect("drafts hold only integers");
    }
}

/// Planted canaries: (written form, the text that must not survive, the known value to pass).
/// (written form, what must not survive, the known value to pass).
type Canary = (
    &'static str,
    &'static str,
    Option<(KnownKind, &'static str)>,
);

const CANARIES: [Canary; 12] = [
    ("rowan.fuzz@example.org", "rowan.fuzz@example.org", None),
    ("192.0.2.77", "192.0.2.77", None),
    ("2001:db8::77:1", "2001:db8::77:1", None),
    ("00:00:5e:00:53:77", "00:00:5e:00:53:77", None),
    (
        "7d1f0c2e-3b4a-4c5d-9e6f-a0b1c2d3e4f5",
        "7d1f0c2e-3b4a-4c5d-9e6f-a0b1c2d3e4f5",
        None,
    ),
    ("4111 1111 1111 1111", "4111 1111 1111 1111", None),
    (
        "GB82 WEST 1234 5698 7654 32",
        "GB82 WEST 1234 5698 7654 32",
        None,
    ),
    ("/home/codespace/app", "codespace", None),
    (
        "kestrel_fuzz",
        "kestrel_fuzz",
        Some((KnownKind::Username, "kestrel_fuzz")),
    ),
    (
        "Avery Quinn",
        "Avery Quinn",
        Some((KnownKind::DisplayName, "Avery Quinn")),
    ),
    ("password=Fz9hunter2", "Fz9hunter2", None),
    ("AKIAFUZZ0000EXAMPLE7", "AKIAFUZZ0000EXAMPLE7", None),
];

fn fold(s: &str) -> String {
    s.nfkc().collect::<String>().to_lowercase()
}

/// The canary oracle: a canary planted between spaces in arbitrary text never survives the
/// scrubber. The filler's own copies of a canary may or may not be found (they can be glued to
/// other characters), so the output may hold no more copies than the raw filler did.
pub fn scrub_canary(data: &[u8]) {
    if data.len() < 2 {
        return;
    }
    let (written, secret, known) = CANARIES[usize::from(data[0]) % CANARIES.len()];
    let filler = String::from_utf8_lossy(&data[2..]);
    let mut cut = usize::from(data[1]) * filler.len() / 256;
    while !filler.is_char_boundary(cut) {
        cut -= 1;
    }
    let text = format!("{} {written} {}", &filler[..cut], &filler[cut..]);
    let matchers: Vec<KnownMatcher> = known
        .iter()
        .filter_map(|(k, v)| KnownMatcher::new(*k, &normalize(v)))
        .collect();
    let key = ReportKey::new([3; 32]);
    let mut s = Scrubber::new(&matchers, &[], &key);
    let (out, _) = s.scrub(&text);
    let needle = fold(secret);
    let count = |h: &str| h.matches(needle.as_str()).count();
    assert!(
        count(&fold(&out)) <= count(&fold(&filler)),
        "canary {secret:?} survived: {text:?} -> {out:?}"
    );
}
