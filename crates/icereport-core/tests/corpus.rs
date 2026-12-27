// SPDX-License-Identifier: MIT OR Apache-2.0
//! The scrubber corpus (PLAN 1.6, development plan "Testing strategy"): a labeled synthetic
//! corpus measured against the recall targets, an over-redaction check on PII-free text, an
//! evasion suite and an injection property test. Every planted value is a canary: it must not
//! appear in any output, case-insensitively after NFKC.
//!
//! All data is synthetic and generated at run time from a fixed seed (PII Redaction Standard):
//! reserved domains and documentation address ranges, fictional 555-01xx numbers, generated
//! checksummed ids, common given and family names from 25 locales.

use icereport_core::detect::{KnownKind, KnownMatcher};
use icereport_core::normalize::normalize;
use icereport_core::scrub::{ReportKey, Scrubber};
use proptest::prelude::*;
use unicode_normalization::UnicodeNormalization;

// ---------------------------------------------------------------------------------------------
// Deterministic generator.

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        ((self.next() >> 32) % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
    fn digits(&mut self, n: usize) -> String {
        (0..n)
            .map(|_| char::from(b'0' + self.below(10) as u8))
            .collect()
    }
    fn alnum(&mut self, n: usize) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        (0..n).map(|_| char::from(*self.pick(A))).collect()
    }
    fn hex(&mut self, n: usize) -> String {
        (0..n)
            .map(|_| char::from(*self.pick(b"0123456789abcdef")))
            .collect()
    }
}

/// (locale, given names, family names): common names, used only as synthetic known values.
const NAMES: [(&str, [&str; 2], [&str; 2]); 25] = [
    ("en", ["Avery", "Jordan"], ["Quinn", "Ellis"]),
    ("de", ["Lukas", "Greta"], ["Hoffmann", "Becker"]),
    ("fr", ["Camille", "Théo"], ["Lefèvre", "Moreau"]),
    ("es", ["Lucía", "Mateo"], ["García", "Núñez"]),
    ("it", ["Giulia", "Marco"], ["Russo", "Esposito"]),
    ("pt", ["João", "Beatriz"], ["Gonçalves", "Pereira"]),
    ("nl", ["Daan", "Sanne"], ["de Vries", "Jansen"]),
    ("sv", ["Elsa", "Björn"], ["Lindqvist", "Ström"]),
    ("fi", ["Aino", "Eero"], ["Mäkinen", "Virtanen"]),
    ("pl", ["Zofia", "Kacper"], ["Wiśniewska", "Kowalski"]),
    ("cs", ["Tereza", "Jiří"], ["Dvořák", "Novotná"]),
    ("hu", ["Réka", "Bence"], ["Kovács", "Szabó"]),
    ("ro", ["Ioana", "Andrei"], ["Popescu", "Ionescu"]),
    ("tr", ["Elif", "Mert"], ["Yılmaz", "Öztürk"]),
    ("ru", ["Анна", "Дмитрий"], ["Смирнова", "Волков"]),
    ("uk", ["Олена", "Тарас"], ["Шевченко", "Коваленко"]),
    ("el", ["Ελένη", "Νίκος"], ["Παπαδοπούλου", "Γεωργίου"]),
    ("ar", ["ليلى", "عمر"], ["حداد", "منصور"]),
    ("he", ["נועה", "איתי"], ["כהן", "לוי"]),
    ("hi", ["अनन्या", "आरव"], ["शर्मा", "वर्मा"]),
    ("zh", ["伟", "静"], ["王", "李"]),
    ("ja", ["さくら", "翔"], ["佐藤", "鈴木"]),
    ("ko", ["지우", "민준"], ["김", "박"]),
    ("vi", ["Linh", "Minh"], ["Nguyễn", "Trần"]),
    ("th", ["สมชาย", "มาลี"], ["ศรีสุข", "วงศ์ไทย"]),
];

/// Scripts written without spaces between words: a name there is one run, given after family.
fn unspaced(locale: &str) -> bool {
    matches!(locale, "zh" | "ja" | "th")
}

const DOMAINS: [&str; 3] = ["example.com", "example.org", "example.net"];

fn luhn_digit(body: &[u8]) -> u8 {
    let mut sum = 0u32;
    for (k, d) in body.iter().rev().enumerate() {
        let mut v = u32::from(*d);
        if k % 2 == 0 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    ((10 - sum % 10) % 10) as u8
}

fn mod97(s: &str) -> u32 {
    s.bytes().fold(0u32, |rem, c| {
        let v = if c.is_ascii_digit() {
            u32::from(c - b'0')
        } else {
            u32::from(c - b'A') + 10
        };
        if v >= 10 {
            (rem * 100 + v) % 97
        } else {
            (rem * 10 + v) % 97
        }
    })
}

const VD: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VP: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];
const VINV: [u8; 10] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

fn verhoeff_digit(body: &[u8]) -> u8 {
    let mut c = 0u8;
    for (i, d) in body.iter().rev().enumerate() {
        c = VD[usize::from(c)][usize::from(VP[(i + 1) % 8][usize::from(*d)])];
    }
    VINV[usize::from(c)]
}

/// The detector classes of the recall table, with their targets (per mille).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    Known,
    Structured,  // paths, emails, IPs, MACs, UUIDs, prefixed secrets
    Checksummed, // cards, IBAN, checksummed national ids
    Fuzzy,       // phones, unprefixed high-entropy secrets
}

impl Class {
    fn target_per_mille(self) -> u32 {
        match self {
            Class::Known => 1000,
            Class::Structured | Class::Checksummed => 999,
            Class::Fuzzy => 990,
        }
    }
}

/// One planted identifier.
struct Plant {
    text: String,
    label: &'static str,
    class: Class,
}

fn plant(text: impl Into<String>, label: &'static str, class: Class) -> Plant {
    Plant {
        text: text.into(),
        label,
        class,
    }
}

/// A synthetic person: the known values a host would pass, and their written forms.
struct Person {
    locale: &'static str,
    given: &'static str,
    family: &'static str,
    username: String,
}

fn person(r: &mut Rng) -> Person {
    let (locale, g, f) = *r.pick(&NAMES);
    let given = *r.pick(&g);
    let family = *r.pick(&f);
    let ascii = |s: &str| -> String {
        s.nfkd()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_lowercase()
    };
    let (ag, af) = (ascii(given), ascii(family));
    let username = if ag.is_empty() || af.is_empty() {
        format!("user{}", r.digits(5))
    } else {
        match r.below(3) {
            0 => format!("{ag}.{af}"),
            1 => format!("{ag}_{af}{}", r.digits(2)),
            _ => format!("{}{af}", &ag[..1]),
        }
    };
    Person {
        locale,
        given,
        family,
        username,
    }
}

fn display(p: &Person) -> String {
    if unspaced(p.locale) {
        format!("{}{}", p.family, p.given)
    } else {
        format!("{} {}", p.given, p.family)
    }
}

/// A written form of the person's display name, as logs and users write it.
fn name_form(r: &mut Rng, p: &Person) -> String {
    if unspaced(p.locale) {
        return display(p);
    }
    match r.below(5) {
        0 => format!("{} {}", p.given, p.family),
        1 => format!("{} {}", p.given, p.family).to_uppercase(),
        2 => format!("{}, {}", p.family, p.given),
        3 => format!("{}\n{}", p.given, p.family),
        _ => format!("{}{}", p.given, p.family.replace(' ', "")),
    }
}

fn ipv4(r: &mut Rng) -> String {
    let prefix = *r.pick(&["192.0.2", "198.51.100", "203.0.113"]);
    format!("{prefix}.{}", 1 + r.below(254))
}

fn ipv6(r: &mut Rng) -> String {
    match r.below(2) {
        0 => {
            let (a, b) = (1 + r.below(4), 1 + r.below(4));
            format!("2001:db8::{}:{}", r.hex(a), r.hex(b))
        }
        _ => format!(
            "2001:db8:{}:{}:{}:{}:{}:{}",
            r.hex(4),
            r.hex(4),
            r.hex(3),
            r.hex(4),
            r.hex(2),
            r.hex(4)
        ),
    }
}

fn mac(r: &mut Rng) -> String {
    let sep = if r.below(2) == 0 { ':' } else { '-' };
    format!("00{sep}00{sep}5e{sep}00{sep}53{sep}{}", r.hex(2))
}

fn uuid(r: &mut Rng) -> String {
    format!(
        "{}-{}-4{}-a{}-{}",
        r.hex(8),
        r.hex(4),
        r.hex(3),
        r.hex(3),
        r.hex(12)
    )
}

fn card(r: &mut Rng) -> String {
    let (prefix, len) = *r.pick(&[
        ("4", 16),
        ("51", 16),
        ("55", 16),
        ("34", 15),
        ("37", 15),
        ("6011", 16),
        ("35", 16),
    ]);
    let mut d: Vec<u8> = prefix.bytes().map(|c| c - b'0').collect();
    while d.len() < len - 1 {
        d.push(r.below(10) as u8);
    }
    d.push(luhn_digit(&d));
    let s: String = d.iter().map(|x| char::from(b'0' + x)).collect();
    match r.below(3) {
        0 => s,
        1 => s
            .as_bytes()
            .chunks(4)
            .map(|c| core::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" "),
        _ => s
            .as_bytes()
            .chunks(4)
            .map(|c| core::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join("-"),
    }
}

fn iban(r: &mut Rng) -> String {
    let (cc, bban) = match r.below(5) {
        0 => ("DE", r.digits(18)),
        1 => (
            "GB",
            format!("{}{}", *r.pick(&["WEST", "NWBK", "BARC"]), r.digits(14)),
        ),
        2 => ("FR", r.digits(23)),
        3 => ("ES", r.digits(20)),
        _ => (
            "NL",
            format!("{}{}", *r.pick(&["ABNA", "RABO", "INGB"]), r.digits(10)),
        ),
    };
    let check = 98 - mod97(&format!("{bban}{cc}00"));
    let raw = format!("{cc}{check:02}{bban}");
    if r.below(2) == 0 {
        raw
    } else {
        raw.as_bytes()
            .chunks(4)
            .map(|c| core::str::from_utf8(c).unwrap_or(""))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

fn national_id(r: &mut Rng) -> String {
    match r.below(6) {
        0 => {
            let area = loop {
                let a = 1 + r.below(899);
                if a != 666 {
                    break a;
                }
            };
            format!("{area:03}-{:02}-{:04}", 1 + r.below(99), 1 + r.below(9999))
        }
        1 => {
            let n = r.below(100_000_000) as u32;
            format!(
                "{n:08}{}",
                char::from(b"TRWAGMYFPDXBNJZSQVHLCKE"[(n % 23) as usize])
            )
        }
        2 => {
            let (first, second) = loop {
                let f = *r.pick(b"ABCEGHJKLMNPRSTWXYZ");
                let s = *r.pick(b"ABCEGHJKLMNPRSTWXYZ");
                if ![*b"BG", *b"GB", *b"NK", *b"KN", *b"TN", *b"NT", *b"ZZ"].contains(&[f, s]) {
                    break (f, s);
                }
            };
            let d = r.digits(6);
            let suffix = *r.pick(b"ABCD");
            if r.below(2) == 0 {
                format!(
                    "{}{}{d}{}",
                    char::from(first),
                    char::from(second),
                    char::from(suffix)
                )
            } else {
                format!(
                    "{}{} {} {} {} {}",
                    char::from(first),
                    char::from(second),
                    &d[..2],
                    &d[2..4],
                    &d[4..],
                    char::from(suffix)
                )
            }
        }
        3 => {
            let date = format!(
                "{:02}{:02}{:02}",
                r.below(100),
                1 + r.below(12),
                1 + r.below(28)
            );
            let serial = r.digits(3);
            let body: Vec<u8> = format!("{date}{serial}")
                .bytes()
                .map(|c| c - b'0')
                .collect();
            format!("{date}-{serial}{}", luhn_digit(&body))
        }
        4 => {
            let mut d: Vec<u8> = vec![2 + r.below(8) as u8];
            for _ in 0..10 {
                d.push(r.below(10) as u8);
            }
            d.push(verhoeff_digit(&d));
            let s: String = d.iter().map(|x| char::from(b'0' + x)).collect();
            format!("{} {} {}", &s[..4], &s[4..8], &s[8..])
        }
        _ => {
            let body = format!(
                "{}{:02}{:02}{:02}{}",
                1 + r.below(2),
                r.below(100),
                1 + r.below(12),
                1 + r.below(95),
                r.digits(6)
            );
            let n: u64 = body.parse().unwrap_or(0);
            let key = 97 - n % 97;
            format!(
                "{} {} {} {} {} {} {key:02}",
                &body[..1],
                &body[1..3],
                &body[3..5],
                &body[5..7],
                &body[7..10],
                &body[10..13]
            )
        }
    }
}

fn phone(r: &mut Rng) -> String {
    match r.below(8) {
        0 => format!("+1 202 555 01{}", r.digits(2)),
        1 => format!("(202) 555-01{}", r.digits(2)),
        2 => format!("+44 20 7946 0{}", r.digits(3)),
        3 => format!("+49 30 {} {}", r.digits(4), r.digits(4)),
        4 => format!(
            "+33 1 {} {} {} {}",
            r.digits(2),
            r.digits(2),
            r.digits(2),
            r.digits(2)
        ),
        5 => format!("+81 3-{}-{}", r.digits(4), r.digits(4)),
        6 => format!("+61 2 {} {}", r.digits(4), r.digits(4)),
        _ => format!("+91 {} {}", r.digits(5), r.digits(5)),
    }
}

fn prefixed_secret(r: &mut Rng) -> String {
    match r.below(7) {
        0 => format!("ghp_{}", r.alnum(36)),
        1 => format!("github_pat_{}_{}", r.alnum(22), r.alnum(30)),
        2 => format!("AKIA{}", r.alnum(16).to_uppercase()),
        3 => format!("xoxb-{}-{}", r.digits(12), r.alnum(24)),
        4 => format!("sk_live_{}", r.alnum(24)),
        5 => format!("glpat-{}", r.alnum(20)),
        _ => format!("npm_{}", r.alnum(36)),
    }
}

fn entropy_secret(r: &mut Rng) -> String {
    loop {
        let s = r.alnum(40);
        if s.bytes().any(|c| c.is_ascii_uppercase())
            && s.bytes().any(|c| c.is_ascii_lowercase())
            && s.bytes().any(|c| c.is_ascii_digit())
        {
            return s;
        }
    }
}

/// One labeled sample: text with planted identifiers, and the known values the host passes.
struct Sample {
    text: String,
    plants: Vec<Plant>,
    known: Vec<(KnownKind, String)>,
}

/// Wraps a planted value in a realistic line.
fn line(r: &mut Rng, value: &str) -> String {
    let ts = format!(
        "2026-12-{:02}T{:02}:{:02}:{:02}.{}Z",
        1 + r.below(28),
        r.below(24),
        r.below(60),
        r.below(60),
        r.digits(3)
    );
    match r.below(10) {
        0 => format!(
            "{ts} INFO  sync: account {value} refreshed in {}ms",
            r.below(900)
        ),
        1 => format!("{ts} WARN  [net] retry #{} for {value}", r.below(5)),
        2 => format!(
            "{{\"ts\":\"{ts}\",\"level\":\"error\",\"msg\":\"upload failed\",\"user\":\"{value}\"}}"
        ),
        3 => format!(
            "    at com.example.app.Session.open(Session.java:{}) // {value}",
            r.below(400)
        ),
        4 => format!(
            "thread 'main' panicked at src/net.rs:{}:{}: lookup {value} failed",
            r.below(300),
            r.below(80)
        ),
        5 => format!(
            "  File \"/opt/app/client.py\", line {}, in connect  # peer={value}",
            r.below(500)
        ),
        6 => format!(
            "{ts} debug player: stream opened by {value} (bitrate {} kbps)",
            500 + r.below(9000)
        ),
        7 => format!(
            "E/AndroidRuntime({}): Caused by: java.io.IOException: {value}",
            r.below(30000)
        ),
        8 => format!(
            "[{ts}] qt.network.ssl: handshake with {value} took {}.{}s",
            r.below(5),
            r.digits(2)
        ),
        _ => value.to_owned(),
    }
}

fn sample(r: &mut Rng) -> Sample {
    let p = person(r);
    let mut plants = Vec::new();
    let mut known = Vec::new();
    let mut lines = Vec::new();
    for _ in 0..(1 + r.below(3)) {
        let (value, label, class) = match r.below(16) {
            0 => {
                known.push((KnownKind::DisplayName, display(&p)));
                (name_form(r, &p), "known.display_name", Class::Known)
            }
            1 => {
                known.push((KnownKind::Username, p.username.clone()));
                let u = if r.below(2) == 0 {
                    p.username.clone()
                } else {
                    p.username.to_uppercase()
                };
                (u, "known.username", Class::Known)
            }
            2 => {
                let u = p.username.clone();
                let path = match r.below(4) {
                    0 => format!("/home/{u}/.config/app/settings.toml"),
                    1 => format!("/Users/{u}/Library/Logs/app.log"),
                    2 => format!("C:\\Users\\{u}\\AppData\\Roaming\\app\\cache.db"),
                    _ => format!("C:\\\\Users\\\\{u}\\\\Documents\\\\report.txt"),
                };
                plants.push(plant(u, "path.home", Class::Structured));
                lines.push(line(r, &path));
                continue;
            }
            3 => (
                format!("{}@{}", p.username, r.pick(&DOMAINS)),
                "pattern.email",
                Class::Structured,
            ),
            4 => (ipv4(r), "pattern.ipv4", Class::Structured),
            5 => (ipv6(r), "pattern.ipv6", Class::Structured),
            6 => (mac(r), "pattern.mac", Class::Structured),
            7 => (uuid(r), "pattern.uuid", Class::Structured),
            8 => (prefixed_secret(r), "secret.prefix", Class::Structured),
            9 => (card(r), "pattern.card", Class::Checksummed),
            10 => (iban(r), "pattern.iban", Class::Checksummed),
            11 => (national_id(r), "pattern.national_id", Class::Checksummed),
            12 => (phone(r), "pattern.phone", Class::Fuzzy),
            13 => (entropy_secret(r), "secret.entropy", Class::Fuzzy),
            14 => {
                known.push((
                    KnownKind::Hostname,
                    format!("ws-{}-{}", p.username.replace(['.', '_'], ""), r.digits(2)),
                ));
                let h = known.last().map(|k| k.1.clone()).unwrap_or_default();
                (h, "known.hostname", Class::Known)
            }
            _ => {
                let pw = r.alnum(12);
                let host = *r.pick(&DOMAINS);
                let token = r.alnum(10);
                let url = format!("https://svc:{pw}@{host}/v1/items?token={token}");
                lines.push(line(r, &url));
                plants.push(plant(pw, "pattern.url_userinfo", Class::Structured));
                continue;
            }
        };
        lines.push(line(r, &value));
        plants.push(plant(value, label, class));
    }
    Sample {
        text: lines.join("\n"),
        plants,
        known,
    }
}

fn fold(s: &str) -> String {
    s.nfkc().collect::<String>().to_lowercase()
}

fn scrub_with(text: &str, known: &[(KnownKind, String)], allow: &[String]) -> String {
    let key = ReportKey::new([9; 32]);
    let matchers: Vec<KnownMatcher> = known
        .iter()
        .filter_map(|(k, v)| KnownMatcher::new(*k, &normalize(v)))
        .collect();
    let mut s = Scrubber::new(&matchers, allow, &key);
    s.scrub(text).0
}

#[test]
fn corpus_recall_meets_the_targets_with_zero_leaks() {
    let mut r = Rng(0x1ce_4e90_47c0_2026);
    let mut stats: std::collections::BTreeMap<(Class, &str), (u32, u32)> = Default::default();
    let mut leaks = Vec::new();
    for n in 0..4000 {
        let s = sample(&mut r);
        let out = fold(&scrub_with(&s.text, &s.known, &[]));
        for p in &s.plants {
            let e = stats.entry((p.class, p.label)).or_default();
            e.0 += 1;
            if out.contains(&fold(&p.text)) {
                e.1 += 1;
                if leaks.len() < 25 {
                    leaks.push(format!("#{n} {}: {:?} in {:?}", p.label, p.text, s.text));
                }
            }
        }
    }
    let mut report = String::new();
    let mut by_class: std::collections::BTreeMap<Class, (u32, u32)> = Default::default();
    for ((class, label), (planted, leaked)) in &stats {
        report.push_str(&format!(
            "{class:?} {label}: {planted} planted, {leaked} leaked\n"
        ));
        let c = by_class.entry(*class).or_default();
        c.0 += planted;
        c.1 += leaked;
    }
    for (class, (planted, leaked)) in &by_class {
        let recall = 1000 * (planted - leaked) / planted;
        assert!(
            recall >= class.target_per_mille(),
            "{class:?} recall {recall}‰ under target {}‰\n{report}{}",
            class.target_per_mille(),
            leaks.join("\n")
        );
    }
    // The Phase 1 gate: zero canary leaks, whatever the per-class target allows.
    assert!(
        leaks.is_empty(),
        "canary leaks:\n{}\n{report}",
        leaks.join("\n")
    );
    eprintln!("{report}");
}

/// Lines with no PII, of the shapes the corpus embeds identifiers in.
fn clean_line(r: &mut Rng) -> String {
    let ts = format!(
        "2026-12-{:02}T{:02}:{:02}:{:02}.{}Z",
        1 + r.below(28),
        r.below(24),
        r.below(60),
        r.below(60),
        r.digits(3)
    );
    match r.below(19) {
        16 => format!(
            "#{} 0x{} in _ZN5QtGui7QWidget10paintEventEP11QPaintEvent+0x{}",
            r.below(40),
            r.hex(12),
            r.hex(3)
        ),
        17 => format!(
            "   {}: _RNvMs1_NtCs7kXq2mZ9vQe_4core3fmtNtB5_9Formatter3pad+0x{}",
            r.below(40),
            r.hex(2)
        ),
        18 => format!(
            "{ts} DEBUG ui: getUserPreferencesForAccountSettingsPage rendered in {}ms",
            r.below(90)
        ),
        0 => format!(
            "{ts} INFO  cache: {} entries, {} hits, {}% ratio",
            r.below(9999),
            r.below(99999),
            r.below(100)
        ),
        1 => format!(
            "    at com.example.app.Session.open(Session.java:{})",
            r.below(400)
        ),
        2 => format!(
            "thread 'main' panicked at src/net.rs:{}:{}: called `Option::unwrap()` on a `None` value",
            r.below(300),
            r.below(80)
        ),
        3 => format!(
            "  File \"/usr/lib/python3.12/asyncio/events.py\", line {}, in _run",
            r.below(900)
        ),
        4 => format!(
            "#{} 0x{} in QWidget::paintEvent(QPaintEvent*) () at /usr/lib/x86_64-linux-gnu/libQt6Widgets.so.6",
            r.below(40),
            r.hex(12)
        ),
        5 => format!(
            "{ts} debug player: demuxer lavf, codec hevc {}x{} @ {}.{} fps",
            1280 + 640 * r.below(3),
            720 + 360 * r.below(3),
            23 + r.below(38),
            r.digits(3)
        ),
        6 => format!("commit {} (HEAD -> main)", r.hex(40)),
        7 => format!(
            "loaded libmpv.so.2 version 0.{}.{} (build {})",
            30 + r.below(10),
            r.below(5),
            r.hex(7)
        ),
        8 => format!(
            "{ts} WARN  [gc] pause {}.{}ms heap {}MiB/{}MiB",
            r.below(90),
            r.digits(2),
            r.below(900),
            1024
        ),
        9 => format!(
            "GET https://example.com/api/v1/items/{} 200 {}ms",
            r.below(99999),
            r.below(800)
        ),
        10 => format!(
            "E/AndroidRuntime({}): at android.os.Handler.dispatchMessage(Handler.java:{})",
            r.below(30000),
            r.below(200)
        ),
        11 => format!(
            "Kernel 6.{}.{}-arch1-1, Mesa 24.{}.{}, Vulkan 1.3.{}",
            r.below(13),
            r.below(20),
            r.below(3),
            r.below(8),
            r.below(300)
        ),
        12 => format!(
            "assertion failed: left == right at crates/core/src/lib.rs:{}",
            r.below(999)
        ),
        13 => format!(
            "{ts} ERROR db: query took {}ms (rows={}, plan=seq_scan)",
            r.below(5000),
            r.below(100000)
        ),
        14 => format!("sha256 {}  dist/app-2.0.{}.tar.gz", r.hex(64), r.below(20)),
        _ => format!(
            "[{ts}] qt.qpa.wayland: wl_surface@{} committed, scale {}",
            r.below(500),
            1 + r.below(2)
        ),
    }
}

#[test]
fn pii_free_text_is_at_least_97_percent_byte_identical() {
    let mut r = Rng(0x5eed_c1ea_2026);
    let total = 4000;
    let mut changed = Vec::new();
    for _ in 0..total {
        let l = clean_line(&mut r);
        let out = scrub_with(&l, &[], &[]);
        if out != l {
            changed.push(format!("{l}\n  -> {out}"));
        }
    }
    let identical = 1000 * (total - changed.len()) / total;
    assert!(
        identical >= 970,
        "only {identical}‰ of PII-free lines unchanged; first changes:\n{}",
        changed
            .iter()
            .take(15)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    eprintln!(
        "over-redaction: {identical}‰ unchanged; {} changed",
        changed.len()
    );
}

/// The evasion suite (development plan, layer 3): each case's secret must not survive.
#[test]
fn evasion_suite() {
    let known = vec![
        (KnownKind::Username, "marlowe".to_owned()),
        (KnownKind::DisplayName, "Avery Quinn".to_owned()),
        (KnownKind::DisplayName, "王伟".to_owned()),
    ];
    let cases: [(&str, &str); 22] = [
        ("homoglyph (Cyrillic а)", "login m\u{430}rlowe"),
        ("homoglyph (Greek ο) and upper case", "LOGIN MARL\u{39F}WE"),
        ("full-width", "user ｍａｒｌｏｗｅ"),
        ("zero-width inside", "user mar\u{200B}lowe"),
        ("soft hyphen inside", "user mar\u{AD}lowe"),
        ("unicode escape", "user m\\u0061rlowe"),
        ("hex escape", "user m\\x61rlowe"),
        ("percent-encoded", "user=m%61rlowe"),
        ("double percent-encoded email", "to rowan%2540example.org"),
        ("base64 email", "blob cm93YW5AZXhhbXBsZS5vcmc= end"),
        ("name split across lines", "by Avery\nQuinn"),
        ("surname first", "by Quinn, Avery"),
        ("joined, mixed case", "by AVERYquinn"),
        ("name in unspaced script", "用户王伟登录失败"),
        (
            "JSON-escaped Windows path",
            "\"path\":\"C:\\\\Users\\\\marlowe\\\\x\"",
        ),
        ("forward slashes on Windows", "C:/Users/marlowe/AppData"), // pii-scan: allow (synthetic)
        (
            "JSON-escaped URL credentials",
            "https:\\/\\/svc:hunter9x@example.com\\/v1",
        ),
        (
            "username in a URL path",
            "GET https://example.com/u/marlowe/profile",
        ),
        ("email in a query", "GET /reset?email=rowan@example.org"),
        ("email with plus tag", "to Rowan+Bugs@Example.org"),
        ("IPv6 with zone-like suffix", "peer [2001:db8::42]:443"),
        ("card with dashes", "paid 4111-1111-1111-1111"),
    ];
    let secrets = [
        "marlowe",
        "marlowe",
        "marlowe",
        "marlowe",
        "marlowe",
        "marlowe",
        "marlowe",
        "marlowe",
        "rowan@example.org",
        "rowan@example.org",
        "avery\nquinn",
        "quinn, avery",
        "averyquinn",
        "王伟",
        "marlowe",
        "marlowe",
        "hunter9x",
        "marlowe",
        "rowan@example.org",
        "rowan+bugs@example.org",
        "2001:db8::42",
        "4111-1111-1111-1111",
    ];
    let mut failures = Vec::new();
    for ((name, text), secret) in cases.iter().zip(secrets) {
        let out = scrub_with(text, &known, &[]);
        let folded = fold(&out);
        // Neither the secret nor its normalized form may survive.
        if folded.contains(&fold(secret)) || folded.contains(&fold(&normalize(secret))) {
            failures.push(format!("{name}: {text:?} -> {out:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "evasion leaks:\n{}",
        failures.join("\n")
    );
}

/// Injects one identifier into PII-free text; the identifier never survives, and the text around
/// it survives unchanged (development plan, layer 2).
fn injected(kind: u8, seed: u64) -> (String, Vec<(KnownKind, String)>) {
    let mut r = Rng(seed | 1);
    let p = person(&mut r);
    match kind % 10 {
        0 => (p.username.clone(), vec![(KnownKind::Username, p.username)]),
        1 => {
            let d = display(&p);
            (d.clone(), vec![(KnownKind::DisplayName, d)])
        }
        2 => (format!("{}@{}", p.username, r.pick(&DOMAINS)), vec![]),
        3 => (ipv4(&mut r), vec![]),
        4 => (ipv6(&mut r), vec![]),
        5 => (mac(&mut r), vec![]),
        6 => (uuid(&mut r), vec![]),
        7 => (card(&mut r), vec![]),
        8 => (iban(&mut r), vec![]),
        _ => (prefixed_secret(&mut r), vec![]),
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn injected_identifiers_never_survive_and_context_does(kind in 0u8..10, seed in any::<u64>(), at in 0usize..1000, line_seed in any::<u64>()) {
        let mut r = Rng(line_seed | 1);
        let context = clean_line(&mut r);
        // Split at a space so the identifier stands as its own word.
        let spaces: Vec<usize> = context.match_indices(' ').map(|(i, _)| i).collect();
        let cut = spaces[at % spaces.len()];
        let (before, after) = context.split_at(cut);
        let (id, known) = injected(kind, seed);
        let text = format!("{before} {id}{after}");
        let out = scrub_with(&text, &known, &[]);
        prop_assert!(!fold(&out).contains(&fold(&id)), "{id:?} survived in {out:?}");
        // The surrounding text is unchanged, unless it held a false positive of its own, or a
        // digit group touches a card or IBAN (it can't be told apart, so it goes too).
        let digit_touch = matches!(kind % 10, 7 | 8)
            && (before.ends_with(|c: char| c.is_ascii_digit())
                || after.trim_start_matches(' ').starts_with(|c: char| c.is_ascii_digit()));
        let clean_before = !digit_touch && scrub_with(before, &[], &[]) == before;
        let clean_after = !digit_touch && scrub_with(after, &[], &[]) == after;
        if clean_before {
            prop_assert!(out.starts_with(before), "prefix changed: {text:?} -> {out:?}");
        }
        if clean_after {
            prop_assert!(out.ends_with(after), "suffix changed: {text:?} -> {out:?}");
        }
    }
}
