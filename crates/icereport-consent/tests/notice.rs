// SPDX-License-Identifier: MIT OR Apache-2.0
//! Notice golden tests (spec/notice.md): one notice per rule pack, compared byte for byte in
//! RFC 8785 form with `tests/golden/notice-<case>.json`. After a reviewed change to the notice
//! text, regenerate with `UPDATE_GOLDEN=1 cargo test -p icereport-consent --test notice` and
//! review the diff.

use icereport_consent::notice::{self, NoticeInfo, Strings};
use icereport_consent::{ConnectorCaps, Destination, PackSet};
use icereport_core::catalog::Class;
use icereport_core::json::{self, Value};
use icereport_core::prepare::{DraftField, FieldStatus};
use icereport_core::{Catalog, Request};
use std::path::Path;

fn root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
}

fn request(catalog: &Catalog) -> Request {
    let doc =
        std::fs::read(root().join("spec/examples/requests/icebreaker-controller-ui.json")).unwrap();
    Request::parse(&doc, catalog).expect("example request")
}

fn info(private: bool, self_hosted: bool, country: &str) -> NoticeInfo {
    NoticeInfo {
        app: "Example App".into(),
        destination: "the Example App issue tracker".into(),
        destination_id: Destination {
            id: "github:example-org/example-app".into(),
            via: "direct".into(),
        },
        caps: ConnectorCaps {
            private,
            self_hosted,
            country: Some(country.into()),
        },
        controller: "Example Org".into(),
        contact: "privacy@example.com".into(),
        recipients: None,
        retention_days: None,
        basis: "consent".into(),
    }
}

/// (golden name, configured packs, region, private, self-hosted, destination country)
type Case = (
    &'static str,
    &'static [&'static str],
    &'static str,
    bool,
    bool,
    &'static str,
);

const CASES: &[Case] = &[
    (
        "strategy-a-public",
        &["strategy-a@0.1.0"],
        "DE",
        false,
        false,
        "US",
    ),
    ("gdpr", &["gdpr@0.1.0"], "DE", true, false, "DE"),
    (
        "us-states",
        &["strategy-a@0.1.0", "us-states@0.1.0"],
        "US-CA",
        false,
        false,
        "US",
    ),
    (
        "coppa",
        &["strategy-a@0.1.0", "coppa@0.1.0"],
        "US-NY",
        true,
        false,
        "US",
    ),
    ("dpdp", &["dpdp@0.1.0"], "IN", true, false, "IN"),
    ("pipl", &["pipl@0.1.0"], "CN", true, false, "SG"),
    (
        "children-mode",
        &["strategy-a@0.1.0", "children-mode@0.1.0"],
        "DE",
        true,
        false,
        "DE",
    ),
    (
        "health-mode",
        &["strategy-a@0.1.0", "health-mode@0.1.0"],
        "DE",
        true,
        true,
        "DE",
    ),
    (
        "unknown-region",
        &["strategy-a@0.1.0", "gdpr@0.1.0", "us-states@0.1.0"],
        "unknown",
        true,
        false,
        "DE",
    ),
];

#[test]
fn golden_notices() {
    let catalog = Catalog::standard().unwrap();
    let req = request(&catalog);
    let strings = Strings::english();
    let update = std::env::var_os("UPDATE_GOLDEN").is_some();
    let mut failures = Vec::new();
    for (name, packs, region, private, self_hosted, country) in CASES {
        let resolved = PackSet::select(packs).unwrap().resolve(region).unwrap();
        let mut info = info(*private, *self_hosted, country);
        // Rules with a maximum need a host that states, and keeps, a number of days.
        info.retention_days = resolved.rules.retention.max_days.map(|_| 365);
        let n = notice::generate(&req, &catalog, &resolved, &info, &strings).expect("notice");
        let got = Value::Object(vec![
            ("digest".into(), Value::string(&n.digest)),
            ("notice".into(), n.json),
        ]);
        let path = root().join(format!(
            "crates/icereport-consent/tests/golden/notice-{name}.json"
        ));
        if update {
            std::fs::write(&path, pretty(&got)).unwrap();
            continue;
        }
        let want = json::parse(&std::fs::read_to_string(&path).unwrap_or_default());
        let same = want
            .is_ok_and(|w| json::to_canonical(&w).unwrap() == json::to_canonical(&got).unwrap());
        if !same {
            failures.push(format!("{name}:\n{}", pretty(&got)));
        }
        // Every required element is in the notice (the generator refuses otherwise).
        for e in &resolved.rules.notice {
            assert!(
                json::to_canonical(&got)
                    .unwrap()
                    .contains(&format!("\"element\":\"{e}\"")),
                "{name}: missing {e}"
            );
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn refuses_a_notice_that_lacks_an_element() {
    let catalog = Catalog::standard().unwrap();
    let req = request(&catalog);
    let resolved = PackSet::select(&["gdpr@0.1.0"])
        .unwrap()
        .resolve("DE")
        .unwrap();
    let mut i = info(true, false, "DE");
    i.contact = " ".into();
    i.destination = " ".into();
    i.retention_days = Some(1000);
    let errs = notice::generate(&req, &catalog, &resolved, &i, &Strings::english()).unwrap_err();
    let got: Vec<(&str, &str)> = errs.iter().map(|e| (e.code, e.path.as_str())).collect();
    assert_eq!(
        got,
        [
            ("NOTICE_ELEMENT", "/controller_contact"),
            ("NOTICE_ELEMENT", "/destination"),
            ("NOTICE_RETENTION", "/retention_days")
        ]
    );
}

/// Whatever name the host gives it, the notice shows the real address and who carries the report.
#[test]
fn the_notice_shows_where_the_report_really_goes() {
    let catalog = Catalog::standard().unwrap();
    let req = request(&catalog);
    let resolved = PackSet::select(&["strategy-a@0.1.0"])
        .unwrap()
        .resolve("DE")
        .unwrap();
    let relay = "https://relay.example.com:8443/v1/report";
    let mut digests = Vec::new();
    for (via, line) in [
        ("browser", "You post it there yourself, in your browser"),
        ("direct", "The app sends it there directly."),
        (
            relay,
            "The app sends it through relay.example.com:8443/v1/report, whose",
        ),
        (
            "https://relay.example.com:8443/v1/other",
            "The app sends it through relay.example.com:8443/v1/other, whose",
        ),
        (
            "https://relay.example.com/",
            "The app sends it through relay.example.com, whose",
        ),
    ] {
        let mut i = info(true, false, "DE");
        i.destination_id.via = via.into();
        let n = notice::generate(&req, &catalog, &resolved, &i, &Strings::english()).unwrap();
        let text = json::to_canonical(&n.json).unwrap();
        let want = format!("The address is github.com/example-org/example-app. {line}");
        assert!(text.contains(&want), "{text}");
        let id = Destination::from_json(n.json.get("destination_id").unwrap());
        assert_eq!(id, Some(i.destination_id));
        digests.push(n.digest);
    }
    digests.sort();
    digests.dedup();
    assert_eq!(digests.len(), 5, "the digest covers the destination");
}

/// GitHub keeps an issue until someone deletes it. So the notice gives a number of days only when
/// the host states one, and never for a public issue that no relay stands behind.
#[test]
fn a_number_of_days_is_promised_only_where_someone_keeps_it() {
    const DAYS: &str = "It is kept for up to 30 days.";
    const STAYS: &str =
        "It stays there until the people who maintain the Example App issue tracker delete it.";
    const YOURS: &str = "You can edit or close it yourself, but you can't delete it. Earlier versions may stay visible.";
    const ASK: &str = "To have it deleted, ask here: privacy@example.com.";
    let relay = "https://relay.example.com/v1/report";
    let catalog = Catalog::standard().unwrap();
    let req = request(&catalog);
    let text = |pack: &str, via: &str, private, days| {
        let resolved = PackSet::select(&[pack]).unwrap().resolve("DE").unwrap();
        let mut i = info(private, false, "US");
        i.destination_id.via = via.into();
        i.retention_days = days;
        match notice::generate(&req, &catalog, &resolved, &i, &Strings::english()) {
            Ok(n) => {
                let sections = n.json.get("sections").and_then(Value::as_array).unwrap();
                let element = |s: &&Value| s.get("element").unwrap().as_str() == Some("retention");
                let section = sections.iter().find(element).unwrap();
                let lines = section.get("text").and_then(Value::as_array).unwrap();
                let lines: Vec<&str> = lines.iter().filter_map(Value::as_str).collect();
                lines.join("|")
            }
            Err(errs) => errs.iter().map(ToString::to_string).collect(),
        }
    };
    let refused = "NOTICE_RETENTION at /retention_days";
    let a = "strategy-a@0.1.0";
    for (pack, via, private, days, want) in [
        (a, "browser", false, None, [STAYS, YOURS, ASK].join("|")),
        (a, "direct", false, None, [STAYS, ASK].join("|")),
        (a, relay, false, None, [STAYS, ASK].join("|")),
        // A private advisory or repository: whether the user can edit it isn't known.
        (a, "browser", true, None, [STAYS, ASK].join("|")),
        (a, "browser", false, Some(30), refused.into()),
        (a, "direct", false, Some(30), refused.into()),
        (a, relay, false, Some(30), DAYS.into()),
        (a, "direct", true, Some(30), DAYS.into()),
        // GDPR's pack has a maximum, which "until someone deletes it" doesn't meet.
        ("gdpr@0.1.0", "browser", false, None, refused.into()),
        ("gdpr@0.1.0", "direct", true, None, refused.into()),
        ("gdpr@0.1.0", relay, false, Some(30), DAYS.into()),
    ] {
        let got = text(pack, via, private, days);
        assert_eq!(got, want, "{pack} {via} private={private} {days:?}");
    }
}

/// "Ask here" needs an address, also where no rule asks for a contact.
#[test]
fn asking_for_deletion_needs_a_contact() {
    let catalog = Catalog::standard().unwrap();
    let req = request(&catalog);
    let mut resolved = PackSet::select(&["strategy-a@0.1.0"])
        .unwrap()
        .resolve("DE")
        .unwrap();
    assert!(resolved.rules.notice.remove("controller_contact"));
    let mut i = info(true, false, "DE");
    i.contact = " ".into();
    let errs = notice::generate(&req, &catalog, &resolved, &i, &Strings::english()).unwrap_err();
    assert_eq!(errs[0].to_string(), "NOTICE_ELEMENT at /controller_contact");
    i.retention_days = Some(30);
    assert!(notice::generate(&req, &catalog, &resolved, &i, &Strings::english()).is_ok());
}

/// The token records where the report goes, so the notice says it even when no rule pack asks.
#[test]
fn where_it_goes_is_shown_without_a_rule_for_it() {
    let catalog = Catalog::standard().unwrap();
    let req = request(&catalog);
    let mut resolved = PackSet::select(&["strategy-a@0.1.0"])
        .unwrap()
        .resolve("DE")
        .unwrap();
    assert!(resolved.rules.notice.remove("destination"));
    let i = info(true, false, "DE");
    let n = notice::generate(&req, &catalog, &resolved, &i, &Strings::english()).unwrap();
    let text = json::to_canonical(&n.json).unwrap();
    assert!(text.contains(r#""element":"destination""#), "{text}");
}

#[test]
fn a_preview_says_what_an_attachment_left_out() {
    let field = |value: &str, omitted| DraftField {
        id: "attach.inputcaps".into(),
        class: Class::S2,
        status: FieldStatus::Kept(json::parse(value).unwrap()),
        level: None,
        omitted,
    };
    let en = Strings::english();
    let whole = r#"{"format":"inputcaps-report-v1","snapshot":{},"truncated":false}"#;
    let cut = r#"{"format":"inputcaps-report-v1","snapshot":null,"truncated":true}"#;
    assert!(en.attachment_notes(&field(whole, 0)).is_empty());
    assert_eq!(
        en.attachment_notes(&field(whole, 4)),
        ["Details left out: at least 4."]
    );
    assert_eq!(
        en.attachment_notes(&field(cut, 1)),
        [
            "Details left out: at least 1.",
            "The full report was too large, so only its summary is included."
        ]
    );
}

#[test]
fn translations_must_be_complete_and_keep_placeholders() {
    let en = std::fs::read_to_string(root().join("spec/strings/en.json")).unwrap();
    let de = en
        .replace("\"locale\": \"en\"", "\"locale\": \"de\"")
        .replace(
            "It is kept for up to {days} days.",
            "Wird höchstens Tage lang aufbewahrt.",
        )
        .replace("  \"withdrawal\": ", "  \"x-withdrawal\": ");
    let errs = Strings::from_json(&de).unwrap_err();
    let paths: Vec<&str> = errs.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["/strings/retention", "/strings/withdrawal"]);
}

/// Two-space JSON for golden files (comparison is canonical, so formatting doesn't matter).
fn pretty(v: &Value) -> String {
    fn go(v: &Value, ind: usize, out: &mut String) {
        let pad = "  ".repeat(ind + 1);
        match v {
            Value::Array(a) if !a.is_empty() => {
                out.push_str("[\n");
                for (i, x) in a.iter().enumerate() {
                    out.push_str(&pad);
                    go(x, ind + 1, out);
                    out.push_str(if i + 1 < a.len() { ",\n" } else { "\n" });
                }
                out.push_str(&"  ".repeat(ind));
                out.push(']');
            }
            Value::Object(m) if !m.is_empty() => {
                out.push_str("{\n");
                for (i, (k, x)) in m.iter().enumerate() {
                    out.push_str(&pad);
                    out.push_str(&json::to_canonical(&Value::string(k)).unwrap());
                    out.push_str(": ");
                    go(x, ind + 1, out);
                    out.push_str(if i + 1 < m.len() { ",\n" } else { "\n" });
                }
                out.push_str(&"  ".repeat(ind));
                out.push('}');
            }
            other => out.push_str(&json::to_canonical(other).unwrap()),
        }
    }
    let mut s = String::new();
    go(v, 0, &mut s);
    s.push('\n');
    s
}

#[test]
fn substituted_values_are_not_expanded_again() {
    let catalog = Catalog::standard().unwrap();
    let req = request(&catalog);
    let resolved = PackSet::select(&["strategy-a@0.1.0"])
        .unwrap()
        .resolve("DE")
        .unwrap();
    let mut i = info(true, false, "DE");
    i.controller = "Example Org {contact} {days}".into();
    let n = notice::generate(&req, &catalog, &resolved, &i, &Strings::english()).unwrap();
    let text = json::to_canonical(&n.json).unwrap();
    assert!(text.contains("Example Org {contact} {days}. Contact: privacy@example.com."));
    assert!(!text.contains("Example Org privacy@example.com"));
}
