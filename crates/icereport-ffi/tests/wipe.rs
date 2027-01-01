// SPDX-License-Identifier: MIT OR Apache-2.0
//! Raw text never stays behind in freed memory when an input is refused (threat T17). Every buffer
//! this test binary frees is searched for a canary first. An allocator needs `unsafe`, so the test
//! lives in the one crate that may use it.
//!
//! Not under Miri: looking at a buffer as bytes reads padding, which Miri refuses.
#![cfg(not(miri))]
#![allow(unsafe_code)]

use icereport_core::json::{self, Value};
use icereport_core::{Catalog, ReportKey, prepare::wipe, prepare_input};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// What the raw text in every document here contains.
const CANARY: &[u8] = b"CANARY";

thread_local! {
    /// Buffers freed on this thread with the canary inside; `None` while nobody is looking.
    static FREED: Cell<Option<usize>> = const { Cell::new(None) };
}

struct Searching;

// SAFETY: every call goes to the system allocator with the same layout. `realloc` is the trait's
// own, which allocates, copies and frees through the two functions here.
unsafe impl GlobalAlloc for Searching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's guarantee. Zeroed, so the whole buffer can be read later.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        if let Ok(Some(n)) = FREED.try_with(Cell::get) {
            // SAFETY: `p` is a live buffer of this size, zeroed when it was allocated.
            let buffer = unsafe { std::slice::from_raw_parts(p, layout.size()) };
            if buffer.windows(CANARY.len()).any(|w| w == CANARY) {
                FREED.set(Some(n + 1));
            }
        }
        // SAFETY: the caller's guarantee.
        unsafe { System.dealloc(p, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Searching = Searching;

/// How many buffers `f` freed with the canary inside.
fn freed_with_canary(f: impl FnOnce()) -> usize {
    FREED.set(Some(0));
    f();
    FREED.take().expect("set above")
}

#[test]
fn the_search_finds_an_unwiped_buffer() {
    let text = String::from("x CANARY x");
    assert_eq!(freed_with_canary(|| drop(text)), 1);
}

#[test]
fn a_malformed_document_leaves_no_parsed_text() {
    let long = format!(r#""CANARY\n{}\n"#, "x".repeat(200));
    let documents = [
        // Cut off or broken inside a string, before and after it had to grow.
        r#""CANARY\n"#.to_owned(),
        r#""CANARY\q""#.to_owned(),
        r#""CANARY\ud800""#.to_owned(),
        "\"CANARY\\n\u{1}\"".to_owned(),
        long.clone(),
        // After a whole value, at every level.
        r#""CANARY" x"#.to_owned(),
        r#"["CANARY"#.to_owned(),
        r#"["CANARY","#.to_owned(),
        r#"["CANARY",]"#.to_owned(),
        r#"["CANARY" 1]"#.to_owned(),
        r#"[["CANARY"],{"a":"CANARY"},tru]"#.to_owned(),
        r#"{"a":"CANARY""#.to_owned(),
        r#"{"a":"CANARY",}"#.to_owned(),
        r#"{"a":"CANARY","b":{"c":["CANARY",01]}}"#.to_owned(),
        // Keys: no colon, no value, twice.
        r#"{"CANARY""#.to_owned(),
        r#"{"CANARY" 1}"#.to_owned(),
        r#"{"CANARY":}"#.to_owned(),
        r#"{"CANARY":1,"CANARY":2}"#.to_owned(),
        // Too deep, below a value.
        format!(r#"["CANARY",{}"#, "[".repeat(json::MAX_DEPTH)),
    ];
    for d in &documents {
        let n = freed_with_canary(|| assert!(json::parse(d).is_err()));
        assert_eq!(n, 0, "{d}");
    }
}

/// A string with escapes is built piece by piece; no outgrown buffer may stay behind.
#[test]
fn a_parsed_document_is_gone_once_wiped() {
    let d = format!(
        r#"{{"CANARY\n{0}\n":["CANARY\n{0}\n{0}"]}}"#,
        "x".repeat(200)
    );
    let n = freed_with_canary(|| {
        let mut v = json::parse(&d).expect("valid");
        wipe(&mut v);
    });
    assert_eq!(n, 0);
}

#[test]
fn a_refused_input_leaves_no_raw_values() {
    let catalog = Catalog::standard().expect("catalog");
    let good = r#"{"schema":"icereport.request/1","category":"crash","fields":[{"id":"user.description","purpose":"what the user saw"}]}"#;
    let raw = r#""values":{"user.description":"CANARY"},"known_values":[{"kind":"username","value":"CANARY"}]"#;
    let inputs = [
        r#""CANARY""#.to_owned(),
        r#"["CANARY"]"#.to_owned(),
        // No request, or a refused one.
        format!("{{{raw}}}"),
        format!(r#"{{"request":{{}},{raw}}}"#),
        // A refused member beside a good request.
        format!(r#"{{"request":{good},"values":["CANARY"]}}"#),
        // (An unknown member alone is no error, so this one has no values either.)
        format!(r#"{{"request":{good},"CANARY":"CANARY"}}"#),
        format!(r#"{{"request":{good},{raw},"allowlist":"CANARY"}}"#),
        format!(r#"{{"request":{good},{raw},"allowlist":["CANARY",1]}}"#),
        format!(
            r#"{{"request":{good},"values":{{"user.description":"CANARY"}},"known_values":"CANARY"}}"#
        ),
        format!(
            r#"{{"request":{good},"values":{{"user.description":"CANARY"}},"known_values":[{{"kind":"CANARY","value":"CANARY"}}]}}"#
        ),
    ];
    let mut left = Vec::new();
    for d in &inputs {
        let input: Value = json::parse(d).expect("valid");
        let n = freed_with_canary(|| {
            let r = prepare_input(input, &ReportKey::new([7; 32]), &catalog);
            assert!(r.is_err());
            FREED.with(|f| {
                // The errors name paths; what they hold isn't a raw value.
                let n = f.take();
                drop(r);
                f.set(n);
            });
        });
        if n > 0 {
            left.push(format!("{n} in {d}"));
        }
    }
    assert!(left.is_empty(), "{left:#?}");
}
