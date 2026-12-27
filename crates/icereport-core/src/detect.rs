// SPDX-License-Identifier: MIT OR Apache-2.0
//! Scrubber stages 3 to 6 (spec/draft.md#scrubber): known values, paths, patterns, secrets.
//!
//! Every detector is a hand-written scanner over the normalized text, linear in its length (no
//! backtracking regex), and reports byte spans. Choosing among overlapping hits, the allowlist
//! and replacement live in `scrub`.

use core::net::Ipv6Addr;

/// What a hit is, which decides its placeholder and replacement mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PiiType {
    /// A user name.
    Username,
    /// An email address.
    Email,
    /// A person's name.
    Name,
    /// A device name.
    Device,
    /// A host name.
    Hostname,
    /// An account id.
    Account,
    /// Another identifier the host knows (`other`).
    Identifier,
    /// An IP address.
    Ip,
    /// A MAC address.
    Mac,
    /// A UUID or similar id.
    Id,
    /// A phone number.
    Phone,
    /// A payment card number.
    Card,
    /// An IBAN.
    Iban,
    /// A national id number.
    NationalId,
    /// A precise location.
    Location,
    /// A credential or key.
    Secret,
    /// URL userinfo.
    Credentials,
    /// A URL query value.
    UrlQuery,
}

impl PiiType {
    /// The placeholder name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Username => "USERNAME",
            Self::Email => "EMAIL",
            Self::Name => "NAME",
            Self::Device => "DEVICE",
            Self::Hostname => "HOSTNAME",
            Self::Account => "ACCOUNT",
            Self::Identifier => "IDENTIFIER",
            Self::Ip => "IP",
            Self::Mac => "MAC",
            Self::Id => "ID",
            Self::Phone => "PHONE",
            Self::Card => "CARD",
            Self::Iban => "IBAN",
            Self::NationalId => "NATIONAL_ID",
            Self::Location => "LOCATION",
            Self::Secret => "SECRET",
            Self::Credentials => "CREDENTIALS",
            Self::UrlQuery => "URL_QUERY",
        }
    }

    /// Pseudonymized (`<TYPE#n>`) rather than redacted (`<TYPE>`).
    #[must_use]
    pub fn pseudonymized(self) -> bool {
        matches!(
            self,
            Self::Username
                | Self::Email
                | Self::Name
                | Self::Device
                | Self::Hostname
                | Self::Account
                | Self::Identifier
                | Self::Ip
                | Self::Mac
                | Self::Id
                | Self::Phone
        )
    }

    /// Whether separators are dropped from the canonical form, so `john.smith` and `JohnSmith`
    /// are one pseudonym.
    #[must_use]
    pub fn folds_separators(self) -> bool {
        matches!(
            self,
            Self::Username
                | Self::Name
                | Self::Device
                | Self::Hostname
                | Self::Account
                | Self::Identifier
        )
    }
}

/// Which stage found a hit; also the tie-break order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    /// Stage 3.
    Known,
    /// Stage 4.
    Path,
    /// Stage 5.
    Pattern,
    /// Stage 6.
    Secret,
}

/// One detector hit: a byte span of the normalized text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Start byte.
    pub start: usize,
    /// End byte (exclusive).
    pub end: usize,
    /// What it is.
    pub kind: PiiType,
    /// Detector id (`pattern.email`).
    pub detector: &'static str,
    /// The stage.
    pub stage: Stage,
    /// Confidence, 0–100.
    pub confidence: u8,
    /// For known values: the canonical form of the known value, so every variant is one
    /// pseudonym. `None`: the canonical form comes from the matched text.
    pub canonical: Option<String>,
}

impl Hit {
    fn new(
        start: usize,
        end: usize,
        kind: PiiType,
        detector: &'static str,
        stage: Stage,
        confidence: u8,
    ) -> Self {
        Self {
            start,
            end,
            kind,
            detector,
            stage,
            confidence,
            canonical: None,
        }
    }
}

/// The kinds of known value (spec/draft.md#input).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnownKind {
    /// `username`
    Username,
    /// `email`
    Email,
    /// `display_name`
    DisplayName,
    /// `device_name`
    DeviceName,
    /// `hostname`
    Hostname,
    /// `account_id`
    AccountId,
    /// `other`
    Other,
}

impl KnownKind {
    /// Parses a wire name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "username" => Self::Username,
            "email" => Self::Email,
            "display_name" => Self::DisplayName,
            "device_name" => Self::DeviceName,
            "hostname" => Self::Hostname,
            "account_id" => Self::AccountId,
            "other" => Self::Other,
            _ => return None,
        })
    }

    fn pii(self) -> PiiType {
        match self {
            Self::Username => PiiType::Username,
            Self::Email => PiiType::Email,
            Self::DisplayName => PiiType::Name,
            Self::DeviceName => PiiType::Device,
            Self::Hostname => PiiType::Hostname,
            Self::AccountId => PiiType::Account,
            Self::Other => PiiType::Identifier,
        }
    }

    fn detector(self) -> &'static str {
        match self {
            Self::Username => "known.username",
            Self::Email => "known.email",
            Self::DisplayName => "known.display_name",
            Self::DeviceName => "known.device_name",
            Self::Hostname => "known.hostname",
            Self::AccountId => "known.account_id",
            Self::Other => "known.other",
        }
    }
}

/// A known value prepared for matching: lower-case words, never the original string.
pub struct KnownMatcher {
    kind: KnownKind,
    words: Vec<Vec<char>>,
    rotations: Vec<Vec<Vec<char>>>,
    canonical: String,
}

impl Drop for KnownMatcher {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for w in self
            .words
            .iter_mut()
            .chain(self.rotations.iter_mut().flatten())
        {
            for c in w.iter_mut() {
                *c = '\0';
            }
        }
        self.canonical.zeroize();
    }
}

fn lower(c: char) -> char {
    c.to_lowercase().next().unwrap_or(c)
}

/// Lower case, then Cyrillic and Greek letters that look like Latin ones folded to them, so a
/// homoglyph can't hide a known value (NFKC already folds full-width and compatibility forms).
#[must_use]
pub fn fold(c: char) -> char {
    match lower(c) {
        'а' | 'α' => 'a',
        'ԁ' => 'd',
        'е' | 'ε' => 'e',
        'һ' => 'h',
        'і' | 'ι' | 'ı' => 'i',
        'ј' => 'j',
        'к' | 'κ' => 'k',
        'ӏ' => 'l',
        'о' | 'ο' => 'o',
        'р' | 'ρ' => 'p',
        'ԛ' => 'q',
        'ѕ' => 's',
        'с' => 'c',
        'υ' => 'u',
        'ν' => 'v',
        'ԝ' => 'w',
        'х' | 'χ' => 'x',
        'у' => 'y',
        'ς' => 'σ',
        other => other,
    }
}

fn is_sep(c: char) -> bool {
    matches!(c, '.' | '_' | '-' | ' ')
}

impl KnownMatcher {
    /// Builds a matcher from a normalized known value; `None` when it has under 2 characters.
    #[must_use]
    pub fn new(kind: KnownKind, normalized: &str) -> Option<Self> {
        if normalized.chars().count() < 2 {
            return None;
        }
        let words: Vec<Vec<char>> = if kind == KnownKind::Email {
            vec![normalized.chars().map(fold).collect()]
        } else {
            split_words(normalized)
        };
        if words.is_empty() {
            return None;
        }
        // A name may also be written surname first, and a surname may be several words
        // (`de Vries, Daan`): every rotation of the words.
        let rotations = if kind == KnownKind::DisplayName {
            (1..words.len())
                .map(|k| words[k..].iter().chain(&words[..k]).cloned().collect())
                .collect()
        } else {
            Vec::new()
        };
        let canonical = canonical(kind.pii(), normalized);
        Some(Self {
            kind,
            words,
            rotations,
            canonical,
        })
    }
}

/// Splits at separators and lower-to-upper case changes, lower-casing the words.
fn split_words(s: &str) -> Vec<Vec<char>> {
    let mut words = Vec::new();
    let mut cur: Vec<char> = Vec::new();
    let mut prev_lower = false;
    for c in s.chars() {
        if is_sep(c) {
            if !cur.is_empty() {
                words.push(core::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if c.is_uppercase() && prev_lower && !cur.is_empty() {
            words.push(core::mem::take(&mut cur));
        }
        prev_lower = c.is_lowercase() || c.is_ascii_digit();
        cur.push(fold(c));
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// The canonical form two hits must share to be one pseudonym (draft.md#scrubber).
#[must_use]
pub fn canonical(kind: PiiType, text: &str) -> String {
    text.chars()
        .filter(|c| !(kind.folds_separators() && is_sep(*c)))
        .map(lower)
        .collect()
}

/// The text as `(byte offset, char)` pairs, for char-level scanning.
fn chars_of(text: &str) -> Vec<(usize, char)> {
    text.char_indices().collect()
}

fn alnum_char(c: char) -> bool {
    c.is_alphanumeric()
}

/// Scripts usually written without spaces between words: Han, Hiragana, Katakana, Thai, Lao,
/// Khmer, Myanmar.
fn unspaced(c: char) -> bool {
    matches!(c,
        '\u{3040}'..='\u{30FF}' | '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}'
        | '\u{F900}'..='\u{FAFF}' | '\u{0E00}'..='\u{0EFF}' | '\u{1000}'..='\u{109F}'
        | '\u{1780}'..='\u{17FF}')
}

/// Stage 3: every match of every known value.
#[must_use]
pub fn known_values(text: &str, matchers: &[KnownMatcher]) -> Vec<Hit> {
    let mut hits = Vec::new();
    if matchers.is_empty() {
        return hits;
    }
    let cs = chars_of(text);
    let n = cs.len();
    for m in matchers {
        for p in 0..n {
            let c = fold(cs[p].1);
            // Scripts written without spaces need no word boundary on that side.
            if p > 0 && alnum_char(cs[p - 1].1) && !(unspaced(c) && unspaced(cs[p - 1].1)) {
                continue;
            }
            let end = core::iter::once(&m.words)
                .chain(&m.rotations)
                .filter(|w| w[0][0] == c)
                .find_map(|w| {
                    match_words(&cs, p, w).filter(|&e| {
                        e == n
                            || !alnum_char(cs[e].1)
                            || (unspaced(cs[e - 1].1) && unspaced(cs[e].1))
                    })
                });
            if let Some(end) = end {
                let end_byte = if end == n { text.len() } else { cs[end].0 };
                let mut h = Hit::new(
                    cs[p].0,
                    end_byte,
                    m.kind.pii(),
                    m.kind.detector(),
                    Stage::Known,
                    100,
                );
                h.canonical = Some(m.canonical.clone());
                hits.push(h);
            }
        }
    }
    hits
}

/// Matches `words` from char index `p`, with at most one separator between words (`.`, `_`,
/// `-`, any whitespace, or `,` and an optional space); returns the char index after the match.
fn match_words(cs: &[(usize, char)], p: usize, words: &[Vec<char>]) -> Option<usize> {
    let mut i = p;
    for (k, w) in words.iter().enumerate() {
        if k > 0 && i < cs.len() {
            let c = cs[i].1;
            if c == ',' {
                i += 1;
                if i < cs.len() && cs[i].1 == ' ' {
                    i += 1;
                }
            } else if is_sep(c) || c.is_whitespace() {
                i += 1;
            }
        }
        for &wc in w {
            if i >= cs.len() || fold(cs[i].1) != wc {
                return None;
            }
            i += 1;
        }
    }
    Some(i)
}

// ---------------------------------------------------------------------------------------------
// Stage 4: paths.

fn is_path_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

fn starts_with_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.len() >= needle.len() && hay[..needle.len()].eq_ignore_ascii_case(needle)
}

/// The user segment starting at `i`: up to the next separator if one comes before a line end or
/// quote (so `C:\Users\Test User\` takes both words), else up to the first whitespace.
fn path_segment(b: &[u8], i: usize) -> usize {
    let mut j = i;
    while j < b.len()
        && !matches!(
            b[j],
            b'/' | b'\\'
                | b'\n'
                | b'\r'
                | b'\t'
                | b'"'
                | b'\''
                | b'<'
                | b'>'
                | b'|'
                | b'*'
                | b'?'
                | b':'
                | b','
                | b';'
                | b')'
                | b'('
                | b'['
                | b']'
                | b'{'
                | b'}'
        )
    {
        j += 1;
    }
    // Spaces are taken only when the segment ends at a separator right after a non-space and
    // that separator doesn't open a UNC path (`carol \\server` is two things).
    let spaced_ok = j > i
        && j < b.len()
        && is_path_sep(b[j])
        && !b[j - 1].is_ascii_whitespace()
        && !(b[j] == b'\\' && b.get(j + 1) == Some(&b'\\'))
        && !b[i..j].windows(2).any(|w| w[0] == b' ' && w[1] == b' ');
    if spaced_ok {
        return j;
    }
    let mut k = i;
    while k < j && !b[k].is_ascii_whitespace() {
        k += 1;
    }
    k
}

const NOT_USERS: [&str; 6] = [
    "public",
    "shared",
    "default",
    "guest",
    "all users",
    "default user",
];

/// Stage 4: user segments of home paths, and UNC servers.
#[must_use]
pub fn paths(text: &str) -> Vec<Hit> {
    let b = text.as_bytes();
    let mut hits = Vec::new();
    let mut i = 0;
    while i < b.len() {
        // Where a user segment starts, if a home prefix ends here.
        let mut seg_start = None;
        if b[i] == b'/'
            && (starts_with_ci(&b[i..], b"/home/") || starts_with_ci(&b[i..], b"/users/"))
        {
            seg_start = Some(
                i + if starts_with_ci(&b[i..], b"/home/") {
                    6
                } else {
                    7
                },
            );
        } else if b[i].is_ascii_alphabetic()
            && b.get(i + 1) == Some(&b':')
            && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
        {
            let mut j = i + 2;
            let s0 = j;
            while j < b.len() && is_path_sep(b[j]) {
                j += 1;
            }
            if j > s0 && starts_with_ci(&b[j..], b"users") {
                let mut k = j + 5;
                let s1 = k;
                while k < b.len() && is_path_sep(b[k]) {
                    k += 1;
                }
                if k > s1 {
                    seg_start = Some(k);
                }
            }
        } else if b[i] == b'\\'
            && (i == 0
                || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b':' || b[i - 1] == b'\\'))
        {
            let mut j = i;
            while j < b.len() && b[j] == b'\\' {
                j += 1;
            }
            if j - i >= 2 {
                let h0 = j;
                while j < b.len()
                    && (b[j].is_ascii_alphanumeric() || matches!(b[j], b'.' | b'_' | b'-'))
                {
                    j += 1;
                }
                if j > h0 && j < b.len() && b[j] == b'\\' {
                    hits.push(Hit::new(
                        h0,
                        j,
                        PiiType::Hostname,
                        "path.unc",
                        Stage::Path,
                        90,
                    ));
                }
                i = j.max(i + 1);
                continue;
            }
        }
        if let Some(s) = seg_start {
            let e = path_segment(b, s);
            let seg = &text[s..e];
            let lower_seg = seg.to_ascii_lowercase();
            if e > s && !NOT_USERS.contains(&lower_seg.as_str()) {
                hits.push(Hit::new(
                    s,
                    e,
                    PiiType::Username,
                    "path.home",
                    Stage::Path,
                    90,
                ));
            }
            i = e.max(i + 1);
            continue;
        }
        i += 1;
    }
    hits
}

// ---------------------------------------------------------------------------------------------
// Stage 5: patterns.

fn email_local(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-')
}

fn email_domain(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '.' | '-')
}

/// Email addresses.
fn emails(text: &str, hits: &mut Vec<Hit>) {
    let mut search = 0;
    while let Some(rel) = text[search..].find('@') {
        let at = search + rel;
        search = at + 1;
        // Local part, leftwards, at most 64 characters.
        let mut start = at;
        for (i, c) in text[..at].char_indices().rev().take(64) {
            if !email_local(c) {
                break;
            }
            start = i;
        }
        while start < at && text[start..].starts_with('.') {
            start += 1;
        }
        if start == at {
            continue;
        }
        // Inside a URL's authority (`scheme://user:pass@host`) the userinfo detector covers it.
        if let Some(slashes) = text[..start].rfind("//")
            && !text[slashes + 2..start]
                .contains(|c: char| c == '/' || c == '@' || c.is_whitespace())
            && text[..slashes].ends_with(':')
        {
            continue;
        }
        // Domain, rightwards, at most 255 characters.
        let mut end = at + 1;
        for (i, c) in text[at + 1..].char_indices().take(255) {
            if !email_domain(c) {
                break;
            }
            end = at + 1 + i + c.len_utf8();
        }
        while end > at + 1 && matches!(text.as_bytes()[end - 1], b'.' | b'-') {
            end -= 1;
        }
        let domain = &text[at + 1..end];
        let labels: Vec<&str> = domain.split('.').collect();
        let ok = labels.len() >= 2
            && labels
                .iter()
                .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-'))
            && labels
                .last()
                .is_some_and(|t| t.chars().count() >= 2 && t.chars().all(char::is_alphabetic));
        if ok {
            hits.push(Hit::new(
                start,
                end,
                PiiType::Email,
                "pattern.email",
                Stage::Pattern,
                95,
            ));
            search = end;
        }
    }
}

fn digits_at(b: &[u8], i: usize, max: usize) -> usize {
    let mut j = i;
    while j < b.len() && j - i < max && b[j].is_ascii_digit() {
        j += 1;
    }
    j - i
}

/// IPv4 addresses (not loopback or 0.0.0.0).
fn ipv4(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_digit() || (i > 0 && (b[i - 1].is_ascii_digit() || b[i - 1] == b'.')) {
            i += 1;
            continue;
        }
        let mut j = i;
        let mut octets = [0u32; 4];
        let mut ok = true;
        for (k, o) in octets.iter_mut().enumerate() {
            let n = digits_at(b, j, 4);
            if n == 0 || n > 3 {
                ok = false;
                break;
            }
            *o = text[j..j + n].parse().unwrap_or(256);
            j += n;
            if *o > 255 {
                ok = false;
                break;
            }
            if k < 3 {
                if b.get(j) != Some(&b'.') {
                    ok = false;
                    break;
                }
                j += 1;
            }
        }
        let trailing = b.get(j).is_some_and(u8::is_ascii_digit)
            || (b.get(j) == Some(&b'.') && b.get(j + 1).is_some_and(u8::is_ascii_digit));
        if ok && !trailing {
            let loopback = octets[0] == 127 || octets == [0, 0, 0, 0];
            if !loopback {
                hits.push(Hit::new(
                    i,
                    j,
                    PiiType::Ip,
                    "pattern.ipv4",
                    Stage::Pattern,
                    90,
                ));
            }
            i = j;
        } else {
            i += 1;
        }
    }
}

/// IPv6 addresses (`::` or eight groups; not `::` or `::1`).
fn ipv6(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let in_run = |c: u8| c.is_ascii_hexdigit() || c == b':' || c == b'.';
    let mut i = 0;
    while i < b.len() {
        if !in_run(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && in_run(b[i]) {
            i += 1;
        }
        let before_ok =
            start == 0 || !(b[start - 1].is_ascii_alphanumeric() || b[start - 1] == b'_');
        let after_ok = i == b.len() || !(b[i].is_ascii_alphanumeric() || b[i] == b'_');
        if !before_ok || !after_ok {
            continue;
        }
        let mut end = i;
        while end > start && b[end - 1] == b'.' {
            end -= 1;
        }
        let mut cand = &text[start..end];
        let colons = cand.bytes().filter(|&c| c == b':').count();
        if !(cand.contains("::") || colons >= 7) {
            continue;
        }
        if cand.parse::<Ipv6Addr>().is_err() && cand.ends_with(':') && !cand.ends_with("::") {
            end -= 1;
            cand = &text[start..end];
        }
        if let Ok(addr) = cand.parse::<Ipv6Addr>()
            && !addr.is_unspecified()
            && !addr.is_loopback()
        {
            hits.push(Hit::new(
                start,
                end,
                PiiType::Ip,
                "pattern.ipv6",
                Stage::Pattern,
                85,
            ));
        }
    }
}

fn hex_run(b: &[u8], i: usize, n: usize) -> bool {
    i + n <= b.len() && b[i..i + n].iter().all(u8::is_ascii_hexdigit)
}

/// MAC addresses (six colon- or dash-separated hex pairs).
fn macs(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i + 17 <= b.len() {
        let boundary =
            i == 0 || !(b[i - 1].is_ascii_alphanumeric() || matches!(b[i - 1], b':' | b'-'));
        let sep = b[i + 2];
        if boundary
            && (sep == b':' || sep == b'-')
            && (0..6).all(|k| hex_run(b, i + 3 * k, 2) && (k == 5 || b[i + 3 * k + 2] == sep))
            && (i + 17 == b.len() || !(b[i + 17].is_ascii_alphanumeric() || b[i + 17] == sep))
        {
            hits.push(Hit::new(
                i,
                i + 17,
                PiiType::Mac,
                "pattern.mac",
                Stage::Pattern,
                90,
            ));
            i += 17;
        } else {
            i += 1;
        }
    }
}

/// UUIDs (`8-4-4-4-12` hex), not the nil UUID.
fn uuids(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let groups = [8, 4, 4, 4, 12];
    let mut i = 0;
    while i + 36 <= b.len() {
        let boundary = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'-');
        let mut j = i;
        let mut ok = boundary;
        for (k, g) in groups.iter().enumerate() {
            if !ok {
                break;
            }
            ok = hex_run(b, j, *g);
            j += g;
            if ok && k < 4 {
                ok = b.get(j) == Some(&b'-');
                j += 1;
            }
        }
        ok = ok && (j == b.len() || !(b[j].is_ascii_alphanumeric() || b[j] == b'-'));
        if ok {
            if !b[i..j].iter().all(|&c| c == b'0' || c == b'-') {
                hits.push(Hit::new(
                    i,
                    j,
                    PiiType::Id,
                    "pattern.uuid",
                    Stage::Pattern,
                    80,
                ));
            }
            i = j;
        } else {
            i += 1;
        }
    }
}

/// Phone numbers: `+` and 8–15 digits with separators, or North American forms.
fn phones(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+'
            && b.get(i + 1).is_some_and(u8::is_ascii_digit)
            && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'+'))
        {
            let mut j = i + 1;
            let mut digits = 0;
            let mut seps = 0;
            let mut last_digit = j;
            while j < b.len() {
                if b[j].is_ascii_digit() {
                    digits += 1;
                    seps = 0;
                    last_digit = j + 1;
                } else if matches!(b[j], b' ' | b'-' | b'.' | b'(' | b')') && seps < 2 {
                    seps += 1;
                } else {
                    break;
                }
                j += 1;
            }
            let end = last_digit;
            let after_ok = end == b.len() || !b[end].is_ascii_alphanumeric();
            if (8..=15).contains(&digits) && after_ok {
                hits.push(Hit::new(
                    i,
                    end,
                    PiiType::Phone,
                    "pattern.phone",
                    Stage::Pattern,
                    75,
                ));
                i = end;
                continue;
            }
        }
        if let Some(end) = nanp(b, i) {
            hits.push(Hit::new(
                i,
                end,
                PiiType::Phone,
                "pattern.phone",
                Stage::Pattern,
                75,
            ));
            i = end;
            continue;
        }
        i += 1;
    }
}

/// `(ddd) ddd-dddd`, `(ddd)ddd-dddd`, `ddd-ddd-dddd`, `ddd.ddd.dddd`; area and exchange start
/// with 2–9.
fn nanp(b: &[u8], i: usize) -> Option<usize> {
    if i > 0 && (b[i - 1].is_ascii_alphanumeric() || matches!(b[i - 1], b'-' | b'.' | b'+')) {
        return None;
    }
    let d = |k: usize, n: usize| k + n <= b.len() && b[k..k + n].iter().all(u8::is_ascii_digit);
    let lead = |k: usize| b.get(k).is_some_and(|c| (b'2'..=b'9').contains(c));
    let (ex, sep) = if b.get(i) == Some(&b'(') {
        if !(d(i + 1, 3) && lead(i + 1) && b.get(i + 4) == Some(&b')')) {
            return None;
        }
        let k = if b.get(i + 5) == Some(&b' ') {
            i + 6
        } else {
            i + 5
        };
        (k, b'-')
    } else {
        if !(d(i, 3) && lead(i)) {
            return None;
        }
        let s = *b.get(i + 3)?;
        if s != b'-' && s != b'.' {
            return None;
        }
        (i + 4, s)
    };
    if !(d(ex, 3) && lead(ex) && b.get(ex + 3) == Some(&sep) && d(ex + 4, 4)) {
        return None;
    }
    let end = ex + 8;
    if end < b.len()
        && (b[end].is_ascii_alphanumeric()
            || (matches!(b[end], b'-' | b'.') && b.get(end + 1).is_some_and(u8::is_ascii_digit)))
    {
        return None;
    }
    Some(end)
}

fn luhn(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    for (k, d) in digits.iter().rev().enumerate() {
        let mut v = u32::from(*d);
        if k % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

fn card_issuer(d: &[u8]) -> bool {
    let n = |k: usize| d[..k].iter().fold(0u32, |a, x| a * 10 + u32::from(*x));
    let p2 = n(2);
    let p3 = n(3);
    let p4 = n(4);
    d[0] == 4
        || (51..=55).contains(&p2)
        || (2221..=2720).contains(&p4)
        || p2 == 34
        || p2 == 37
        || p4 == 6011
        || (644..=649).contains(&p3)
        || p2 == 65
        || p2 == 35
        || p2 == 36
        || p2 == 38
        || (300..=305).contains(&p3)
        || p2 == 62
}

/// Payment cards: 13–19 digits, single spaces or dashes allowed, a known issuer prefix, Luhn.
pub(crate) fn cards(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if !b[i].is_ascii_digit()
            || (i > 0
                && (b[i - 1].is_ascii_alphanumeric() || matches!(b[i - 1], b'.' | b'-' | b',')))
        {
            i += 1;
            continue;
        }
        // Collect digit groups joined by single spaces or dashes; a card may end at any group
        // end, so `5503890455915491 0x07…` still finds the card. Only card layouts count (one
        // run, groups of four with a shorter last group, 4-6-5, 4-6-4; one separator throughout),
        // so a number before the
        // card can't start it; the shortest valid candidate wins, so a number after it isn't
        // swallowed.
        let mut j = i;
        let mut digits: Vec<u8> = Vec::new();
        let mut group_ends: Vec<(usize, usize)> = Vec::new(); // (digits so far, byte end)
        let mut seps: Vec<u8> = Vec::new(); // the separator after each group but the last
        let mut end = i;
        while j < b.len() && digits.len() < 40 {
            if b[j].is_ascii_digit() {
                digits.push(b[j] - b'0');
                j += 1;
                end = j;
                if !b.get(j).is_some_and(u8::is_ascii_digit) {
                    group_ends.push((digits.len(), j));
                }
            } else if matches!(b[j], b' ' | b'-') && b.get(j + 1).is_some_and(u8::is_ascii_digit) {
                seps.push(b[j]);
                j += 1;
            } else {
                break;
            }
        }
        let found = group_ends.iter().enumerate().find(|&(k, &(n, e))| {
            let sizes: Vec<usize> = (0..=k)
                .map(|g| group_ends[g].0 - if g == 0 { 0 } else { group_ends[g - 1].0 })
                .collect();
            let one_sep = seps[..k].windows(2).all(|w| w[0] == w[1]);
            let layout_ok = one_sep
                && (sizes.len() == 1
                    || (sizes[..sizes.len() - 1].iter().all(|&s| s == 4)
                        && (1..=4).contains(&sizes[sizes.len() - 1]))
                    || sizes == [4, 6, 5]
                    || sizes == [4, 6, 4]);
            let after_ok = e == b.len()
                || matches!(b[e], b' ' | b'-')
                || !(b[e].is_ascii_alphanumeric()
                    || (b[e] == b'.' && b.get(e + 1).is_some_and(u8::is_ascii_digit)));
            layout_ok
                && (13..=19).contains(&n)
                && after_ok
                && card_issuer(&digits[..n])
                && luhn(&digits[..n])
        });
        if let Some((_, &(_, e))) = found {
            hits.push(Hit::new(
                i,
                e,
                PiiType::Card,
                "pattern.card",
                Stage::Pattern,
                95,
            ));
        }
        // Another card may start at the next group (`27 3523 0199 …`), or overlap this one;
        // overlapping hits merge when they are resolved.
        i = group_ends.first().map_or(end, |g| g.1).max(i + 1);
    }
}

/// Registered IBAN lengths (SWIFT IBAN registry) for the countries most reports come from.
fn iban_length(cc: &[u8]) -> Option<usize> {
    const LENGTHS: [(&[u8; 2], usize); 45] = [
        (b"AD", 24),
        (b"AE", 23),
        (b"AT", 20),
        (b"BE", 16),
        (b"BG", 22),
        (b"BR", 29),
        (b"CH", 21),
        (b"CY", 28),
        (b"CZ", 24),
        (b"DE", 22),
        (b"DK", 18),
        (b"EE", 20),
        (b"ES", 24),
        (b"FI", 18),
        (b"FR", 27),
        (b"GB", 22),
        (b"GR", 27),
        (b"HR", 21),
        (b"HU", 28),
        (b"IE", 22),
        (b"IL", 23),
        (b"IS", 26),
        (b"IT", 27),
        (b"JO", 30),
        (b"KW", 30),
        (b"LI", 21),
        (b"LT", 20),
        (b"LU", 20),
        (b"LV", 21),
        (b"MC", 27),
        (b"MT", 31),
        (b"NL", 18),
        (b"NO", 15),
        (b"PL", 28),
        (b"PT", 25),
        (b"QA", 29),
        (b"RO", 24),
        (b"SA", 24),
        (b"SE", 24),
        (b"SI", 19),
        (b"SK", 24),
        (b"SM", 27),
        (b"TR", 26),
        (b"UA", 29),
        (b"VA", 22),
    ];
    LENGTHS
        .iter()
        .find(|(c, _)| c.as_slice() == cc)
        .map(|(_, n)| *n)
}

fn iban_valid(chars: &[u8]) -> bool {
    // Move the first four characters to the end; letters become 10..35; mod 97 must be 1.
    let mut rem = 0u32;
    for &c in chars[4..].iter().chain(&chars[..4]) {
        let v = if c.is_ascii_digit() {
            u32::from(c - b'0')
        } else {
            u32::from(c - b'A') + 10
        };
        rem = if v >= 10 {
            (rem * 100 + v) % 97
        } else {
            (rem * 10 + v) % 97
        };
    }
    rem == 1
}

/// IBANs, with or without single spaces between groups.
fn ibans(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i + 15 <= b.len() {
        let ok_start = (i == 0 || !b[i - 1].is_ascii_alphanumeric())
            && b[i].is_ascii_uppercase()
            && b[i + 1].is_ascii_uppercase()
            && b[i + 2].is_ascii_digit()
            && b[i + 3].is_ascii_digit();
        if !ok_start {
            i += 1;
            continue;
        }
        // Collect up to 34 characters, remembering where each group ends.
        let mut chars: Vec<u8> = Vec::new();
        let mut ends: Vec<(usize, usize)> = Vec::new(); // (chars so far, byte end)
        let mut j = i;
        while j < b.len() && chars.len() < 34 {
            let c = b[j];
            if c.is_ascii_uppercase() || c.is_ascii_digit() {
                chars.push(c);
                j += 1;
                ends.push((chars.len(), j));
            } else if c == b' '
                && b.get(j + 1)
                    .is_some_and(|n| n.is_ascii_uppercase() || n.is_ascii_digit())
            {
                j += 1;
            } else {
                break;
            }
        }
        // The country's registered length when known, else the shortest valid candidate, so a
        // number after the IBAN isn't swallowed with it.
        let want = iban_length(&chars[..2]);
        let found = ends
            .iter()
            .filter(|&&(n, _)| n >= 15 && want.is_none_or(|w| n == w))
            .find(|&&(n, e)| {
                (e == b.len() || !b[e].is_ascii_alphanumeric()) && iban_valid(&chars[..n])
            })
            .map(|&(_, e)| e);
        if let Some(e) = found {
            hits.push(Hit::new(
                i,
                e,
                PiiType::Iban,
                "pattern.iban",
                Stage::Pattern,
                95,
            ));
            i = e;
        } else {
            i += 1;
        }
    }
}

/// US Social Security numbers, `ddd-dd-dddd`, with the SSA's never-issued ranges excluded.
fn ssns(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i + 11 <= b.len() {
        let d = |k: usize, n: usize| b[k..k + n].iter().all(u8::is_ascii_digit);
        let boundary = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'-');
        let after = i + 11 == b.len() || !(b[i + 11].is_ascii_alphanumeric() || b[i + 11] == b'-');
        if boundary
            && after
            && d(i, 3)
            && b[i + 3] == b'-'
            && d(i + 4, 2)
            && b[i + 6] == b'-'
            && d(i + 7, 4)
        {
            let area = &text[i..i + 3];
            let ok = area != "000"
                && area != "666"
                && !area.starts_with('9')
                && &text[i + 4..i + 6] != "00"
                && &text[i + 7..i + 11] != "0000";
            if ok {
                hits.push(Hit::new(
                    i,
                    i + 11,
                    PiiType::NationalId,
                    "pattern.ssn",
                    Stage::Pattern,
                    80,
                ));
                i += 11;
                continue;
            }
        }
        i += 1;
    }
}

/// A decimal with 1–3 integer digits and at least 4 decimals, from `i`; returns (end, value).
fn coord(text: &str, i: usize) -> Option<(usize, f64)> {
    let b = text.as_bytes();
    let mut j = i;
    if b.get(j) == Some(&b'-') {
        j += 1;
    }
    let n = digits_at(b, j, 4);
    if n == 0 || n > 3 {
        return None;
    }
    j += n;
    if b.get(j) != Some(&b'.') {
        return None;
    }
    j += 1;
    let f = digits_at(b, j, usize::MAX);
    if f < 4 {
        return None;
    }
    j += f;
    text[i..j].parse::<f64>().ok().map(|v| (j, v))
}

/// GPS coordinate pairs: `lat, lon` with four or more decimals each.
fn gps(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let starts =
            b[i].is_ascii_digit() || (b[i] == b'-' && b.get(i + 1).is_some_and(u8::is_ascii_digit));
        if !starts || (i > 0 && (b[i - 1].is_ascii_digit() || b[i - 1] == b'.' || b[i - 1] == b'-'))
        {
            i += 1;
            continue;
        }
        if let Some((e1, lat)) = coord(text, i)
            && b.get(e1) == Some(&b',')
        {
            let mut k = e1 + 1;
            while b.get(k) == Some(&b' ') {
                k += 1;
            }
            if let Some((e2, lon)) = coord(text, k)
                && lat.abs() <= 90.0
                && lon.abs() <= 180.0
                && (e2 == b.len() || !b[e2].is_ascii_digit())
            {
                hits.push(Hit::new(
                    i,
                    e2,
                    PiiType::Location,
                    "pattern.gps",
                    Stage::Pattern,
                    85,
                ));
                i = e2;
                continue;
            }
        }
        i += 1;
    }
}

fn url_end(c: u8) -> bool {
    c.is_ascii_whitespace() || matches!(c, b'"' | b'\'' | b'<' | b'>' | b')' | b'`')
}

/// URL userinfo and query values.
fn urls(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let mut search = 0;
    while let Some(rel) = text[search..].find("://") {
        let colon = search + rel;
        search = colon + 3;
        // The scheme must be a word right before "://".
        let mut s = colon;
        while s > 0 && (b[s - 1].is_ascii_alphanumeric() || matches!(b[s - 1], b'+' | b'.' | b'-'))
        {
            s -= 1;
        }
        if s == colon || !b[s].is_ascii_alphabetic() {
            continue;
        }
        let auth_start = colon + 3;
        let mut j = auth_start;
        while j < b.len() && !url_end(b[j]) && !matches!(b[j], b'/' | b'?' | b'#') {
            j += 1;
        }
        if let Some(at) = text[auth_start..j].rfind('@')
            && at > 0
        {
            hits.push(Hit::new(
                auth_start,
                auth_start + at,
                PiiType::Credentials,
                "pattern.url_userinfo",
                Stage::Pattern,
                95,
            ));
        }
        // Path, then the query.
        while j < b.len() && !url_end(b[j]) && !matches!(b[j], b'?' | b'#') {
            j += 1;
        }
        if b.get(j) == Some(&b'?') {
            let q0 = j + 1;
            let mut q1 = q0;
            while q1 < b.len() && !url_end(b[q1]) && b[q1] != b'#' {
                q1 += 1;
            }
            let mut p = q0;
            for part in text[q0..q1].split(['&', ';']) {
                let ps = p;
                let pe = p + part.len();
                p = pe + 1;
                if part.is_empty() {
                    continue;
                }
                let vs = match part.find('=') {
                    Some(eq) => ps + eq + 1,
                    None => ps,
                };
                if pe > vs {
                    hits.push(Hit::new(
                        vs,
                        pe,
                        PiiType::UrlQuery,
                        "pattern.url_query",
                        Stage::Pattern,
                        70,
                    ));
                }
            }
            j = q1;
        }
        search = search.max(j);
    }
}

/// Base64 (standard or URL-safe) runs of 16 or more characters that decode to printable UTF-8 of
/// at least 8 characters: `(start, end, decoded)`. Stage 5 scans the decoded text.
#[must_use]
pub fn base64_runs(text: &str) -> Vec<(usize, usize, String)> {
    let b = text.as_bytes();
    let is_b64 = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'-' | b'_');
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !is_b64(b[i]) || (i > 0 && (is_b64(b[i - 1]) || b[i - 1] == b'=')) {
            i += 1;
            continue;
        }
        let s = i;
        while i < b.len() && is_b64(b[i]) {
            i += 1;
        }
        let body = i;
        while i < b.len() && b[i] == b'=' && i - body < 2 {
            i += 1;
        }
        if body - s >= 16
            && (i == b.len() || !(b[i].is_ascii_alphanumeric() || b[i] == b'='))
            && let Some(d) = decode_b64(&b[s..body])
            && d.chars().count() >= 8
            && d.chars()
                .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
        {
            out.push((s, i, d));
        }
    }
    out
}

fn decode_b64(chars: &[u8]) -> Option<String> {
    if chars.len() % 4 == 1 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        })
    };
    let mut out = Vec::with_capacity(chars.len() * 3 / 4);
    for chunk in chars.chunks(4) {
        let mut n = 0u32;
        for (k, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * k);
        }
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    String::from_utf8(out).ok()
}

fn ascii_digits(b: &[u8]) -> bool {
    b.iter().all(u8::is_ascii_digit)
}

fn word_boundary(b: &[u8], s: usize, e: usize) -> bool {
    (s == 0 || !b[s - 1].is_ascii_alphanumeric()) && (e == b.len() || !b[e].is_ascii_alphanumeric())
}

/// Spanish DNI (8 digits and a check letter) and NIE (X/Y/Z, 7 digits, check letter).
fn es_dni(text: &str, hits: &mut Vec<Hit>) {
    const LETTERS: &[u8; 23] = b"TRWAGMYFPDXBNJZSQVHLCKE";
    let b = text.as_bytes();
    for s in 0..b.len().saturating_sub(8) {
        let e = s + 9;
        if !word_boundary(b, s, e) || !b[8 + s].is_ascii_uppercase() {
            continue;
        }
        let num = if ascii_digits(&b[s..s + 8]) {
            text[s..s + 8].parse::<u32>().ok()
        } else if matches!(b[s], b'X' | b'Y' | b'Z') && ascii_digits(&b[s + 1..s + 8]) {
            let lead = u32::from(b[s] - b'X');
            text[s + 1..s + 8]
                .parse::<u32>()
                .ok()
                .map(|n| lead * 10_000_000 + n)
        } else {
            None
        };
        if num.is_some_and(|n| LETTERS[(n % 23) as usize] == b[s + 8]) {
            hits.push(Hit::new(
                s,
                e,
                PiiType::NationalId,
                "pattern.es_dni",
                Stage::Pattern,
                90,
            ));
        }
    }
}

/// UK National Insurance numbers: two letters, six digits, A–D, optionally spaced in pairs.
fn uk_nino(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    for s in 0..b.len() {
        if !(b[s].is_ascii_uppercase() && b.get(s + 1).is_some_and(u8::is_ascii_uppercase)) {
            continue;
        }
        // Collect: 2 letters, then 3 digit pairs, then a letter, with optional single spaces.
        let mut j = s + 2;
        let mut digits = Vec::new();
        for _ in 0..3 {
            if b.get(j) == Some(&b' ') {
                j += 1;
            }
            if j + 2 <= b.len() && ascii_digits(&b[j..j + 2]) {
                digits.extend_from_slice(&b[j..j + 2]);
                j += 2;
            }
        }
        if b.get(j) == Some(&b' ') {
            j += 1;
        }
        if digits.len() != 6 || !b.get(j).is_some_and(|c| (b'A'..=b'D').contains(c)) {
            continue;
        }
        let e = j + 1;
        let (p0, p1) = (b[s], b[s + 1]);
        let prefix = [p0, p1];
        let bad = b"DFIQUV".contains(&p0)
            || b"DFIOQUV".contains(&p1)
            || [b"BG", b"GB", b"NK", b"KN", b"TN", b"NT", b"ZZ"]
                .iter()
                .any(|x| **x == prefix);
        if !bad && word_boundary(b, s, e) {
            hits.push(Hit::new(
                s,
                e,
                PiiType::NationalId,
                "pattern.uk_nino",
                Stage::Pattern,
                80,
            ));
        }
    }
}

/// Swedish personnummer: `YYMMDD-XXXX`, `YYMMDD+XXXX` or `YYYYMMDD-XXXX`, Luhn over ten digits.
fn se_personnummer(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    for s in 0..b.len() {
        for long in [false, true] {
            let date = if long { 8 } else { 6 };
            let e = s + date + 5;
            if e > b.len() || !word_boundary(b, s, e) {
                continue;
            }
            if !ascii_digits(&b[s..s + date])
                || !matches!(b[s + date], b'-' | b'+')
                || !ascii_digits(&b[s + date + 1..e])
            {
                continue;
            }
            let d = &b[s + date - 6..s + date];
            let month = u32::from(d[2] - b'0') * 10 + u32::from(d[3] - b'0');
            let day = u32::from(d[4] - b'0') * 10 + u32::from(d[5] - b'0');
            let ten: Vec<u8> = d
                .iter()
                .chain(&b[s + date + 1..e])
                .map(|c| c - b'0')
                .collect();
            if (1..=12).contains(&month)
                && ((1..=31).contains(&day) || (61..=91).contains(&day))
                && luhn(&ten)
            {
                hits.push(Hit::new(
                    s,
                    e,
                    PiiType::NationalId,
                    "pattern.se_personnummer",
                    Stage::Pattern,
                    90,
                ));
            }
        }
    }
}

const VERHOEFF_D: [[u8; 10]; 10] = [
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
const VERHOEFF_P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

fn verhoeff(digits: &[u8]) -> bool {
    let mut c = 0u8;
    for (i, d) in digits.iter().rev().enumerate() {
        c = VERHOEFF_D[usize::from(c)][usize::from(VERHOEFF_P[i % 8][usize::from(*d)])];
    }
    c == 0
}

/// Indian Aadhaar numbers written `dddd dddd dddd` (spaces or dashes), first digit 2–9, Verhoeff.
fn in_aadhaar(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    for s in 0..b.len().saturating_sub(13) {
        let e = s + 14;
        let sep = b[s + 4];
        if !matches!(sep, b' ' | b'-') || b[s + 9] != sep || !word_boundary(b, s, e) {
            continue;
        }
        // Not part of a longer run of digit groups (a card, a list of numbers).
        let more_before = s >= 2 && b[s - 1] == sep && b[s - 2].is_ascii_digit();
        let more_after = b.get(e) == Some(&sep) && b.get(e + 1).is_some_and(u8::is_ascii_digit);
        if more_before || more_after {
            continue;
        }
        let groups = [&b[s..s + 4], &b[s + 5..s + 9], &b[s + 10..e]];
        if !groups.iter().all(|g| ascii_digits(g)) || !(b'2'..=b'9').contains(&b[s]) {
            continue;
        }
        let digits: Vec<u8> = groups
            .iter()
            .flat_map(|g| g.iter().map(|c| c - b'0'))
            .collect();
        if verhoeff(&digits) {
            hits.push(Hit::new(
                s,
                e,
                PiiType::NationalId,
                "pattern.in_aadhaar",
                Stage::Pattern,
                90,
            ));
        }
    }
}

/// French NIR (sécurité sociale): 13 digits and a 2-digit key, `97 − (n mod 97)`, optionally
/// spaced `1 84 12 76 451 089 46`; Corsica's 2A/2B departments count as 19/18.
fn fr_nir(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    // Group sizes of the spaced form; the unspaced form is the same without spaces.
    const GROUPS: [usize; 7] = [1, 2, 2, 2, 3, 3, 2];
    for s in 0..b.len() {
        if !matches!(b.get(s), Some(b'1' | b'2' | b'3' | b'4' | b'7' | b'8'))
            || (s > 0 && b[s - 1].is_ascii_alphanumeric())
        {
            continue;
        }
        for spaced in [false, true] {
            let mut j = s;
            let mut chars: Vec<u8> = Vec::with_capacity(15);
            let mut ok = true;
            for (k, g) in GROUPS.iter().enumerate() {
                if spaced && k > 0 {
                    if b.get(j) != Some(&b' ') {
                        ok = false;
                        break;
                    }
                    j += 1;
                }
                if j + g > b.len() {
                    ok = false;
                    break;
                }
                let part = &b[j..j + g];
                let corsica = k == 3 && (part == b"2A" || part == b"2B");
                if !(ascii_digits(part) || corsica) {
                    ok = false;
                    break;
                }
                chars.extend_from_slice(part);
                j += g;
            }
            if !ok || (j < b.len() && b[j].is_ascii_alphanumeric()) {
                continue;
            }
            let mut n: u64 = 0;
            for &c in &chars[..13] {
                let v = match c {
                    b'A' => 1, // 2A → 19: the 2 before it is already in n
                    b'B' => 0, // 2B → 18
                    _ => u64::from(c - b'0'),
                };
                n = n * 10 + v;
            }
            if chars[5..7] == *b"2A" || chars[5..7] == *b"2B" {
                // The department went in as 21 or 20; it counts as 19 or 18 (10^6 place).
                n -= 2_000_000;
            }
            let key = u64::from(chars[13] - b'0') * 10 + u64::from(chars[14] - b'0');
            if key == 97 - n % 97 {
                hits.push(Hit::new(
                    s,
                    j,
                    PiiType::NationalId,
                    "pattern.fr_nir",
                    Stage::Pattern,
                    90,
                ));
                break;
            }
        }
    }
}

/// Phone numbers after a keyword (`tel`, `phone`, `mobile`, `cell`, `fax`, `call`, `telefon`,
/// `telefono`): 7–15 digits with spaces, dashes, dots or parentheses, in national form.
fn keyword_phones(text: &str, hits: &mut Vec<Hit>) {
    const WORDS: [&str; 8] = [
        "telefono", "telefon", "mobile", "phone", "cell", "call", "fax", "tel",
    ];
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let Some(w) = WORDS.iter().find(|w| starts_with_ci(&b[i..], w.as_bytes())) else {
            i += 1;
            continue;
        };
        if i > 0 && b[i - 1].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let mut j = i + w.len();
        // Optional "s", "e", punctuation and spaces after the word ("Tel.:", "phones", "Telefon:").
        while j < b.len()
            && j - i - w.len() < 4
            && matches!(b[j], b'.' | b':' | b'#' | b' ' | b's' | b'e' | b'=')
        {
            j += 1;
        }
        let start = j;
        let mut digits = 0;
        let mut end = j;
        while j < b.len()
            && (b[j].is_ascii_digit()
                || matches!(b[j], b' ' | b'-' | b'.' | b'(' | b')' | b'+' | b'/'))
        {
            if b[j].is_ascii_digit() {
                digits += 1;
                end = j + 1;
            }
            j += 1;
        }
        if (7..=15).contains(&digits)
            && b.get(start)
                .is_some_and(|c| c.is_ascii_digit() || matches!(c, b'+' | b'('))
            && (end == b.len() || !b[end].is_ascii_alphanumeric())
        {
            hits.push(Hit::new(
                start,
                end,
                PiiType::Phone,
                "pattern.phone",
                Stage::Pattern,
                75,
            ));
            i = end;
        } else {
            i += w.len();
        }
    }
}

/// Stage 5: every pattern detector.
#[must_use]
pub fn patterns(text: &str) -> Vec<Hit> {
    let mut hits = Vec::new();
    emails(text, &mut hits);
    ipv4(text, &mut hits);
    ipv6(text, &mut hits);
    macs(text, &mut hits);
    uuids(text, &mut hits);
    phones(text, &mut hits);
    cards(text, &mut hits);
    ibans(text, &mut hits);
    ssns(text, &mut hits);
    gps(text, &mut hits);
    urls(text, &mut hits);
    es_dni(text, &mut hits);
    uk_nino(text, &mut hits);
    se_personnummer(text, &mut hits);
    in_aadhaar(text, &mut hits);
    fr_nir(text, &mut hits);
    keyword_phones(text, &mut hits);
    hits
}

// ---------------------------------------------------------------------------------------------
// Stage 6: secrets.

const SECRET_KEYS: [&str; 22] = [
    "password",
    "passwd",
    "pwd",
    "pass",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "access_key",
    "accesskey",
    "auth",
    "authorization",
    "session",
    "sessionid",
    "session_id",
    "cookie",
    "credential",
    "credentials",
    "private_key",
    "client_secret",
];

/// Whether a key names a secret: one of the names, or ending in `_name`, `-name` or `.name`
/// (case-insensitive).
#[must_use]
pub fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    SECRET_KEYS.iter().any(|n| {
        k == *n
            || (k.len() > n.len()
                && k.ends_with(n)
                && matches!(k.as_bytes()[k.len() - n.len() - 1], b'_' | b'-' | b'.'))
    })
}

fn token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

/// (prefix, minimum tail length, tail character class)
const PREFIXES: [(&str, usize, u8); 23] = [
    ("github_pat_", 20, 1),
    ("ghp_", 30, 0),
    ("gho_", 30, 0),
    ("ghu_", 30, 0),
    ("ghs_", 30, 0),
    ("ghr_", 30, 0),
    ("glpat-", 20, 2),
    ("AKIA", 16, 3),
    ("ASIA", 16, 3),
    ("xoxb-", 10, 2),
    ("xoxp-", 10, 2),
    ("xoxa-", 10, 2),
    ("xoxo-", 10, 2),
    ("xoxr-", 10, 2),
    ("xoxs-", 10, 2),
    ("sk_live_", 16, 0),
    ("sk_test_", 16, 0),
    ("rk_live_", 16, 0),
    ("rk_test_", 16, 0),
    ("sk-ant-", 20, 2),
    ("sk-", 20, 2),
    ("AIza", 35, 2),
    ("npm_", 36, 0),
];

fn tail_class(class: u8, c: u8) -> bool {
    match class {
        0 => c.is_ascii_alphanumeric(),
        1 => c.is_ascii_alphanumeric() || c == b'_',
        2 => token_char(c),
        _ => c.is_ascii_uppercase() || c.is_ascii_digit(),
    }
}

fn prefixed_tokens(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if i > 0 && token_char(b[i - 1]) {
            i += 1;
            continue;
        }
        let mut matched = None;
        for (p, min, class) in PREFIXES {
            if b[i..].starts_with(p.as_bytes()) {
                let mut j = i + p.len();
                while j < b.len() && tail_class(class, b[j]) {
                    j += 1;
                }
                if j - i - p.len() >= min && (j == b.len() || !token_char(b[j])) {
                    matched = Some(j);
                    break;
                }
            }
        }
        if let Some(j) = matched {
            hits.push(Hit::new(
                i,
                j,
                PiiType::Secret,
                "secret.prefix",
                Stage::Secret,
                95,
            ));
            i = j;
        } else {
            i += 1;
        }
    }
}

fn b64url(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

fn jwts(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let mut search = 0;
    while let Some(rel) = text[search..].find("eyJ") {
        let i = search + rel;
        search = i + 3;
        if i > 0 && b64url(b[i - 1]) {
            continue;
        }
        let run = |mut k: usize| {
            let s = k;
            while k < b.len() && b64url(b[k]) {
                k += 1;
            }
            (k, k - s)
        };
        let (h_end, h_len) = run(i);
        if h_len < 10 || b.get(h_end) != Some(&b'.') {
            continue;
        }
        let (p_end, p_len) = run(h_end + 1);
        if p_len < 10 || b.get(p_end) != Some(&b'.') {
            continue;
        }
        let (s_end, _) = run(p_end + 1);
        hits.push(Hit::new(
            i,
            s_end,
            PiiType::Secret,
            "secret.jwt",
            Stage::Secret,
            95,
        ));
        search = s_end;
    }
}

fn private_keys(text: &str, hits: &mut Vec<Hit>) {
    let mut search = 0;
    while let Some(rel) = text[search..].find("-----BEGIN ") {
        let i = search + rel;
        let after = i + 11;
        let Some(close) = text[after..].find("-----") else {
            break;
        };
        let label = &text[after..after + close];
        search = after + close + 5;
        if !label.contains("PRIVATE KEY") || label.contains('\n') {
            continue;
        }
        let end = match text[search..].find("-----END ") {
            Some(e) => {
                let e0 = search + e + 9;
                match text[e0..].find("-----") {
                    Some(c) => e0 + c + 5,
                    None => text.len(),
                }
            }
            None => text.len(),
        };
        hits.push(Hit::new(
            i,
            end,
            PiiType::Secret,
            "secret.private_key",
            Stage::Secret,
            95,
        ));
        search = end;
    }
}

fn bearer(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    for (word, len) in [("bearer ", 7usize), ("basic ", 6)] {
        let mut i = 0;
        while i + len <= b.len() {
            if starts_with_ci(&b[i..], word.as_bytes())
                && (i == 0 || !b[i - 1].is_ascii_alphanumeric())
            {
                let mut s = i + len;
                while b.get(s) == Some(&b' ') {
                    s += 1;
                }
                let mut e = s;
                while e < b.len()
                    && (b[e].is_ascii_alphanumeric()
                        || matches!(b[e], b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-'))
                {
                    e += 1;
                }
                if e - s >= 8 {
                    hits.push(Hit::new(
                        s,
                        e,
                        PiiType::Secret,
                        "secret.bearer",
                        Stage::Secret,
                        95,
                    ));
                    i = e;
                    continue;
                }
            }
            i += 1;
        }
    }
}

/// `key=value` and `key: value` with a secret key.
fn key_values(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    for (s, &c) in b.iter().enumerate() {
        if c != b'=' && c != b':' {
            continue;
        }
        // The key, leftwards: spaces, an optional quote, then key characters.
        let mut k = s;
        while k > 0 && b[k - 1] == b' ' {
            k -= 1;
        }
        if k > 0 && matches!(b[k - 1], b'"' | b'\'') {
            k -= 1;
        }
        let key_end = k;
        while k > 0 && (b[k - 1].is_ascii_alphanumeric() || matches!(b[k - 1], b'_' | b'-' | b'.'))
        {
            k -= 1;
        }
        if k == key_end || !is_secret_key(&text[k..key_end]) {
            continue;
        }
        // The value, rightwards.
        let mut v = s + 1;
        if c == b':' && b.get(v) == Some(&b'/') {
            continue; // a URL scheme, not a pair
        }
        while b.get(v) == Some(&b' ') {
            v += 1;
        }
        let (vs, ve) = if let Some(&q) = b.get(v).filter(|q| matches!(q, b'"' | b'\'')) {
            let vs = v + 1;
            let mut e = vs;
            while e < b.len() && b[e] != q && b[e] != b'\n' {
                e += 1;
            }
            (vs, e)
        } else {
            let mut e = v;
            while e < b.len()
                && !b[e].is_ascii_whitespace()
                && !matches!(
                    b[e],
                    b',' | b';' | b'&' | b'"' | b'\'' | b'}' | b']' | b')' | b'<' | b'>'
                )
            {
                e += 1;
            }
            (v, e)
        };
        if ve > vs {
            hits.push(Hit::new(
                vs,
                ve,
                PiiType::Secret,
                "secret.kv",
                Stage::Secret,
                95,
            ));
        }
    }
}

/// Shannon entropy of `s`, in bits per byte.
#[must_use]
pub fn entropy(s: &[u8]) -> f64 {
    let mut counts = [0u32; 256];
    for &c in s {
        counts[usize::from(c)] += 1;
    }
    #[allow(clippy::cast_precision_loss)]
    let n = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum()
}

/// Bits per character an unprefixed token needs to count as a secret (draft.md stage 6).
pub const ENTROPY_MIN: f64 = 4.25;

fn high_entropy(text: &str, hits: &mut Vec<Hit>) {
    let b = text.as_bytes();
    let class = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'=' | b'-');
    let mut i = 0;
    while i < b.len() {
        if !class(b[i]) {
            i += 1;
            continue;
        }
        let s = i;
        while i < b.len() && class(b[i]) {
            i += 1;
        }
        let run = &b[s..i];
        if run.len() >= 32
            && run.iter().any(u8::is_ascii_uppercase)
            && run.iter().any(u8::is_ascii_lowercase)
            && run.iter().any(u8::is_ascii_digit)
            && !run.starts_with(b"_Z")
            && !run.starts_with(b"_R")
            && entropy(run) >= ENTROPY_MIN
        {
            hits.push(Hit::new(
                s,
                i,
                PiiType::Secret,
                "secret.entropy",
                Stage::Secret,
                60,
            ));
        }
    }
}

/// Stage 6: every secret detector.
#[must_use]
pub fn secrets(text: &str) -> Vec<Hit> {
    let mut hits = Vec::new();
    private_keys(text, &mut hits);
    prefixed_tokens(text, &mut hits);
    jwts(text, &mut hits);
    bearer(text, &mut hits);
    key_values(text, &mut hits);
    high_entropy(text, &mut hits);
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(hits: &[Hit], text: &str) -> Vec<(String, &'static str)> {
        hits.iter()
            .map(|h| (text[h.start..h.end].to_owned(), h.detector))
            .collect()
    }

    fn pat(text: &str) -> Vec<(String, &'static str)> {
        found(&patterns(text), text)
    }

    fn sec(text: &str) -> Vec<(String, &'static str)> {
        found(&secrets(text), text)
    }

    #[test]
    fn known_value_variants() {
        let m = [KnownMatcher::new(KnownKind::DisplayName, "John Smith").expect("matcher")];
        let text = "by JohnSmith, john.smith and JOHN_SMITH; not johnsmithy or xjohn smith";
        let got: Vec<&str> = known_values(text, &m)
            .iter()
            .map(|h| &text[h.start..h.end])
            .collect();
        assert_eq!(got, vec!["JohnSmith", "john.smith", "JOHN_SMITH"]);
        assert!(KnownMatcher::new(KnownKind::Username, "a").is_none());
    }

    #[test]
    fn home_paths_and_unc() {
        let t = r"/home/user/x C:\Users\Test Account\AppData D:/users/build \\fileserver\share /Users/Shared/y";
        let got = found(&paths(t), t);
        assert_eq!(
            got,
            vec![
                ("user".into(), "path.home"),
                ("Test Account".into(), "path.home"),
                ("build".into(), "path.home"),
                ("fileserver".into(), "path.unc"),
            ]
        );
        // A double-escaped Windows path is not a UNC path.
        let t2 = r"C:\\Users\\app\\x";
        assert_eq!(found(&paths(t2), t2), vec![("app".into(), "path.home")]);
    }

    #[test]
    fn emails_and_ips() {
        assert_eq!(
            pat("mail a.b+c@example.com. ok"),
            vec![("a.b+c@example.com".into(), "pattern.email")]
        );
        assert!(pat("x@localhost and @user").is_empty());
        assert_eq!(
            pat("from 192.0.2.44:80"),
            vec![("192.0.2.44".into(), "pattern.ipv4")]
        );
        assert!(pat("127.0.0.1 0.0.0.0 1.2.3 256.1.1.1 1.2.3.4.5").is_empty());
        assert_eq!(
            pat("[2001:db8::7]"),
            vec![("2001:db8::7".into(), "pattern.ipv6")]
        );
        assert!(pat("std::vector ::1 12:30:45").is_empty());
    }

    #[test]
    fn device_ids_and_numbers() {
        assert_eq!(
            pat("mac 00:00:5e:00:53:2a"),
            vec![("00:00:5e:00:53:2a".into(), "pattern.mac")]
        );
        assert_eq!(
            pat("id 123e4567-e89b-12d3-a456-426614174000"),
            vec![(
                "123e4567-e89b-12d3-a456-426614174000".into(),
                "pattern.uuid"
            )]
        );
        assert!(pat("00000000-0000-0000-0000-000000000000").is_empty());
        assert_eq!(
            pat("card 4111 1111 1111 1111"),
            vec![("4111 1111 1111 1111".into(), "pattern.card")]
        );
        assert!(pat("ts 1700000000000 n 4111111111111112").is_empty());
        assert_eq!(
            pat("GB82 WEST 1234 5698 7654 32 end"),
            vec![("GB82 WEST 1234 5698 7654 32".into(), "pattern.iban")]
        );
        assert_eq!(
            pat("ssn 123-45-6789"),
            vec![("123-45-6789".into(), "pattern.ssn")]
        );
        assert!(pat("000-12-3456 666-12-3456").is_empty());
        assert_eq!(
            pat("dial +1 202 555 0143."),
            vec![("+1 202 555 0143".into(), "pattern.phone")]
        );
        assert_eq!(
            pat("(202) 555-0142"),
            vec![("(202) 555-0142".into(), "pattern.phone")]
        );
        assert_eq!(
            pat("at 47.6062, -122.3321"),
            vec![("47.6062, -122.3321".into(), "pattern.gps")]
        );
    }

    #[test]
    fn urls() {
        assert_eq!(
            pat("https://user:pw@example.com/a?q=find+me&x=1#f"),
            vec![
                ("user:pw".into(), "pattern.url_userinfo"),
                ("find+me".into(), "pattern.url_query"),
                ("1".into(), "pattern.url_query"),
            ]
        );
    }

    #[test]
    fn secrets_found() {
        let gh = format!("ghp_{}", "a1B2".repeat(9));
        assert_eq!(
            sec(&format!("t {gh} x")),
            vec![(gh.clone(), "secret.prefix")]
        );
        assert_eq!(
            sec("AKIAIOSFODNN7EXAMPLE"),
            vec![("AKIAIOSFODNN7EXAMPLE".into(), "secret.prefix")]
        );
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl";
        assert_eq!(sec(jwt)[0], (jwt.to_owned(), "secret.jwt"));
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----";
        assert_eq!(
            sec(&format!("k {pem} after")),
            vec![(pem.to_owned(), "secret.private_key")]
        );
        assert_eq!(
            sec("password=hunter2, ok"),
            vec![("hunter2".into(), "secret.kv")]
        );
        assert_eq!(
            sec("\"api_key\": \"abc def\""),
            vec![("abc def".into(), "secret.kv")]
        );
        assert_eq!(
            sec("Authorization: Bearer abcdef123456"),
            vec![
                ("abcdef123456".into(), "secret.bearer"),
                ("Bearer".into(), "secret.kv")
            ]
        );
        assert!(sec("tokens=5 bypass=1 https://example.com").is_empty());
        assert!(sec(&"0123456789abcdef".repeat(3)).is_empty()); // hex: too low entropy
        assert_eq!(
            sec("Zq8xV2mK9pL4wR7tY1uB6nC3eF5gH0jA")[0].1,
            "secret.entropy"
        );
    }

    #[test]
    fn national_ids_and_keyword_phones() {
        assert_eq!(
            pat("dni 12345678Z"),
            vec![("12345678Z".into(), "pattern.es_dni")]
        );
        assert_eq!(
            pat("nie X1234567L"),
            vec![("X1234567L".into(), "pattern.es_dni")]
        );
        assert!(pat("12345678A").is_empty());
        assert_eq!(
            pat("NI AB 12 34 56 C"),
            vec![("AB 12 34 56 C".into(), "pattern.uk_nino")]
        );
        assert!(pat("QQ123456C").is_empty());
        assert_eq!(
            pat("pnr 811228-9874"),
            vec![("811228-9874".into(), "pattern.se_personnummer")]
        );
        assert!(pat("811228-9875").is_empty());
        assert_eq!(
            pat("uid 2345 6789 0124"),
            vec![("2345 6789 0124".into(), "pattern.in_aadhaar")]
        );
        assert!(pat("2345 6789 0125").is_empty());
        assert_eq!(
            pat("nir 1 84 12 76 451 089 46"),
            vec![("1 84 12 76 451 089 46".into(), "pattern.fr_nir")]
        );
        assert_eq!(pat("1841276451089 46 x"), Vec::<(String, &str)>::new());
        assert_eq!(
            pat("Tel.: 030 1234567"),
            vec![("030 1234567".into(), "pattern.phone")]
        );
        assert!(pat("call 3 times").is_empty());
    }

    #[test]
    fn base64_runs_decode_printable_text_only() {
        let runs = base64_runs("x cm93YW5AZXhhbXBsZS5vcmc= getUserProfileById y");
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].2, "rowan@example.org");
    }

    #[test]
    fn homoglyphs_fold() {
        assert_eq!(fold('а'), 'a');
        assert_eq!(fold('Ο'), 'o');
        let m = [KnownMatcher::new(KnownKind::Username, "marlowe").expect("matcher")];
        assert_eq!(known_values("by mаrlоwe", &m).len(), 1);
    }

    #[test]
    fn secret_keys() {
        assert!(is_secret_key("password"));
        assert!(is_secret_key("GITHUB_TOKEN"));
        assert!(is_secret_key("x-auth"));
        assert!(!is_secret_key("tokens"));
        assert!(!is_secret_key("oauth"));
    }
}
