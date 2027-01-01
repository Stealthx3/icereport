// SPDX-License-Identifier: MIT OR Apache-2.0
//! Caps intake (spec/caps.md): the allowlists for attachments from the Caps libraries.
//!
//! Everything a Caps library returns is raw, its own redaction included (owner's rule, 30 Dec
//! 2026). An attachment is rebuilt from its allowlist: only members the allowlist names are
//! copied, at every depth, and what is left behind is counted. Identifiers (device ids, serials,
//! Bluetooth addresses, container ids, sink keys, and the libraries' own hashes of them) are
//! replaced by per-report pseudonyms. The full JSON scrub then runs over what is left.

use crate::detect::PiiType;
use crate::json::{self, Value};
use crate::prepare::{DropReason, wipe};
use crate::scrub::Scrubber;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// The allowlist document id.
pub const ALLOWLIST_SCHEMA_ID: &str = "icereport.caps-allowlist/1";

/// The ledger detector name for an identifier the allowlist replaced.
pub const DETECTOR: &str = "caps.id";

/// Largest raw attachment read, in bytes of JSON. The field's own `max_bytes` applies after the
/// rebuild: provenance is about a quarter of a report, and it is never kept.
pub const MAX_RAW_BYTES: usize = 1_048_576;

/// Longest `label`.
const LABEL_MAX: usize = 64;

/// A `token` or `label` with this many hex digits in a row is refused: it may be a serial, a
/// hash or raw bytes, never a capability.
const HEX_RUN_MAX: usize = 12;

/// Deepest nesting the interpreter follows, `ref` steps included (inputs are capped at 32).
const MAX_DEPTH: usize = 128;

/// Transports that can't be Bluetooth. `platform` is InputCaps' fallback for a bus it doesn't
/// recognize, so it counts only with a known bus type; anything else is unknown.
const WIRED: [&str; 5] = ["usb", "dongle", "i2c", "infrared", "cec"];

/// Member rules, by member name.
type Members = Vec<(String, Rule)>;

/// One allowlist rule (spec/caps.md#rules).
#[derive(Debug)]
enum Rule {
    Drop,
    Scalar,
    Fact,
    Token,
    Label,
    Text,
    Param,
    Kernel,
    Layout,
    CecAddress,
    ConnectorName,
    Name,
    Id(PiiType),
    Enum(Vec<String>),
    Phrases(Vec<String>),
    Object {
        members: Members,
        required: Vec<String>,
        device: bool,
    },
    Array(Box<Rule>),
    Value(Box<Rule>),
    Tagged {
        tag: String,
        /// `None`: a variant that is known and never kept.
        variants: Vec<(String, Option<Members>)>,
    },
    Either(Vec<Rule>),
    Ref(String),
}

/// A parsed allowlist for one attachment format.
#[derive(Debug)]
pub struct Allowlist {
    format: String,
    schema_major: String,
    /// Where the snapshot's devices are, for the Bluetooth verdicts (`["snapshot", "devices"]`).
    device_index: Vec<String>,
    /// Closed lists for a `value` wrapper's own members.
    confidence: Vec<String>,
    reason: Vec<String>,
    defs: BTreeMap<String, Rule>,
    root: Rule,
}

/// Why an allowlist document didn't parse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowlistError(pub String);

fn err<T>(msg: impl Into<String>) -> Result<T, AllowlistError> {
    Err(AllowlistError(msg.into()))
}

fn parse_strings(v: Option<&Value>, at: &str) -> Result<Vec<String>, AllowlistError> {
    let Some(items) = v.and_then(Value::as_array) else {
        return err(format!("{at}: a list of strings"));
    };
    items
        .iter()
        .map(|i| match i.as_str() {
            Some(s) if !s.is_empty() => Ok(s.to_owned()),
            _ => err(format!("{at}: a list of non-empty strings")),
        })
        .collect()
}

fn parse_members(v: &Value, at: &str) -> Result<Members, AllowlistError> {
    let Some(members) = v.as_object() else {
        return err(format!("{at}: members must be an object"));
    };
    members
        .iter()
        .map(|(k, r)| Ok((k.clone(), parse_rule(r, &format!("{at}/{k}"))?)))
        .collect()
}

fn parse_object(v: &Value, body: &Value, device: bool, at: &str) -> Result<Rule, AllowlistError> {
    let required = match v.get("required") {
        None => Vec::new(),
        r => parse_strings(r, at)?,
    };
    let members = parse_members(body, at)?;
    if let Some(m) = required
        .iter()
        .find(|r| !members.iter().any(|(k, _)| k == *r))
    {
        return err(format!("{at}: required member {m:?} has no rule"));
    }
    Ok(Rule::Object {
        members,
        required,
        device,
    })
}

fn parse_tagged(body: &Value, at: &str) -> Result<Rule, AllowlistError> {
    let Some(tag) = body.get("tag").and_then(Value::as_str) else {
        return err(format!("{at}: tagged needs a tag"));
    };
    let Some(vs) = body.get("variants").and_then(Value::as_object) else {
        return err(format!("{at}: tagged needs variants"));
    };
    let mut variants = Vec::with_capacity(vs.len());
    for (name, r) in vs {
        let members = if r.as_str() == Some("drop") {
            None
        } else {
            Some(parse_members(r, &format!("{at}/{name}"))?)
        };
        variants.push((name.clone(), members));
    }
    Ok(Rule::Tagged {
        tag: tag.to_owned(),
        variants,
    })
}

fn parse_rule(v: &Value, at: &str) -> Result<Rule, AllowlistError> {
    if let Some(s) = v.as_str() {
        return Ok(match s {
            "drop" => Rule::Drop,
            "scalar" => Rule::Scalar,
            "fact" => Rule::Fact,
            "token" => Rule::Token,
            "label" => Rule::Label,
            "text" => Rule::Text,
            "param" => Rule::Param,
            "kernel" => Rule::Kernel,
            "layout" => Rule::Layout,
            "cec_address" => Rule::CecAddress,
            "connector_name" => Rule::ConnectorName,
            "name" => Rule::Name,
            _ => return err(format!("{at}: unknown rule {s:?}")),
        });
    }
    let Some(obj) = v.as_object() else {
        return err(format!("{at}: a rule is a string or an object"));
    };
    let Some((main, body)) = obj
        .iter()
        .find(|(k, _)| k != "required")
        .map(|(k, b)| (k.as_str(), b))
    else {
        return err(format!("{at}: an empty rule"));
    };
    let is_object = matches!(main, "object" | "device");
    if obj
        .iter()
        .any(|(k, _)| k != main && !(is_object && k == "required"))
    {
        return err(format!("{at}: unexpected members beside {main:?}"));
    }
    match main {
        "object" | "device" => parse_object(v, body, main == "device", at),
        "array" => Ok(Rule::Array(Box::new(parse_rule(body, at)?))),
        "value" => Ok(Rule::Value(Box::new(parse_rule(body, at)?))),
        "enum" => Ok(Rule::Enum(parse_strings(Some(body), at)?)),
        "phrases" => Ok(Rule::Phrases(parse_strings(Some(body), at)?)),
        "tagged" => parse_tagged(body, at),
        "ref" => match body.as_str() {
            Some(name) => Ok(Rule::Ref(name.to_owned())),
            None => err(format!("{at}: ref names a definition")),
        },
        "id" => match body.as_str() {
            Some("ID") => Ok(Rule::Id(PiiType::Id)),
            Some("MAC") => Ok(Rule::Id(PiiType::Mac)),
            _ => err(format!("{at}: id is \"ID\" or \"MAC\"")),
        },
        "either" => {
            let alts = body.as_array().unwrap_or_default();
            if alts.len() < 2 {
                return err(format!("{at}: either needs two or more rules"));
            }
            alts.iter()
                .enumerate()
                .map(|(i, r)| parse_rule(r, &format!("{at}/{i}")))
                .collect::<Result<_, _>>()
                .map(Rule::Either)
        }
        _ => err(format!("{at}: unknown rule {main:?}")),
    }
}

fn is_device(r: &Rule) -> bool {
    matches!(r, Rule::Object { device: true, .. })
}

impl Rule {
    /// The rules directly inside this one (a `ref`'s target not included).
    fn children(&self) -> Vec<&Rule> {
        match self {
            Rule::Object { members, .. } => members.iter().map(|(_, r)| r).collect(),
            Rule::Array(r) | Rule::Value(r) => vec![r],
            Rule::Either(rs) => rs.iter().collect(),
            Rule::Tagged { variants, .. } => variants
                .iter()
                .filter_map(|(_, ms)| ms.as_ref())
                .flatten()
                .map(|(_, r)| r)
                .collect(),
            _ => Vec::new(),
        }
    }
}

impl Allowlist {
    /// Parses an allowlist document.
    ///
    /// # Errors
    /// When the document isn't a valid `icereport.caps-allowlist/1`, a `ref` names no
    /// definition, an `either` alternative holds an `id`, `name` or `device` rule at any depth (a
    /// failed alternative would use up a pseudonym number or count a name), or a `device` holds
    /// another.
    pub fn parse(text: &str) -> Result<Self, AllowlistError> {
        let doc = json::parse(text).map_err(|e| AllowlistError(format!("{e:?}")))?;
        if doc.get("schema").and_then(Value::as_str) != Some(ALLOWLIST_SCHEMA_ID) {
            return err("schema must be icereport.caps-allowlist/1");
        }
        let Some(format) = doc.get("format").and_then(Value::as_str) else {
            return err("format is missing");
        };
        let Some(major) = doc.get("schema_major").and_then(Value::as_safe_integer) else {
            return err("schema_major is missing");
        };
        let mut defs = BTreeMap::new();
        for (name, r) in doc.get("defs").and_then(Value::as_object).unwrap_or(&[]) {
            defs.insert(name.clone(), parse_rule(r, &format!("/defs/{name}"))?);
        }
        let Some(root) = doc.get("root") else {
            return err("root is missing");
        };
        let wrapper = doc.get("wrapper");
        let list = Self {
            format: format.to_owned(),
            schema_major: major.to_string(),
            device_index: match doc.get("device_index") {
                None => Vec::new(),
                v => parse_strings(v, "/device_index")?,
            },
            confidence: parse_strings(wrapper.and_then(|w| w.get("confidence")), "/wrapper")?,
            reason: parse_strings(wrapper.and_then(|w| w.get("reason")), "/wrapper")?,
            root: parse_rule(root, "/root")?,
            defs,
        };
        for r in std::iter::once(&list.root).chain(list.defs.values()) {
            list.check(r)?;
        }
        Ok(list)
    }

    fn check(&self, r: &Rule) -> Result<(), AllowlistError> {
        if let Rule::Ref(name) = r
            && !self.defs.contains_key(name)
        {
            return err(format!("ref {name:?} names no definition"));
        }
        if let Rule::Either(alts) = r
            && alts.iter().any(|a| {
                let counted = |r: &Rule| matches!(r, Rule::Id(_) | Rule::Name) || is_device(r);
                self.holds(a, &counted, &mut Vec::new())
            })
        {
            return err("an either alternative holds an id, name or device rule");
        }
        if is_device(r)
            && r.children()
                .into_iter()
                .any(|c| self.holds(c, &is_device, &mut Vec::new()))
        {
            return err("a device rule holds another device rule");
        }
        r.children().into_iter().try_for_each(|c| self.check(c))
    }

    /// Whether `r` or a rule inside it, through `ref`s too, is one `wanted` looks for.
    fn holds<'a>(
        &'a self,
        r: &'a Rule,
        wanted: &dyn Fn(&Rule) -> bool,
        seen: &mut Vec<&'a str>,
    ) -> bool {
        match r {
            _ if wanted(r) => true,
            Rule::Ref(name) if seen.contains(&name.as_str()) => false,
            Rule::Ref(name) => {
                seen.push(name);
                self.defs
                    .get(name)
                    .is_some_and(|d| self.holds(d, wanted, seen))
            }
            _ => r
                .children()
                .into_iter()
                .any(|c| self.holds(c, wanted, seen)),
        }
    }

    /// The attachment format this allowlist is for.
    #[must_use]
    pub fn format(&self) -> &str {
        &self.format
    }
}

/// The allowlist documents in the spec, by format.
const DOCUMENTS: [(&str, &str); 2] = [
    (
        "inputcaps-report-v1",
        icereport_spec::CAPS_INPUTCAPS_REPORT_V1,
    ),
    (
        "displaycaps-report-v1",
        icereport_spec::CAPS_DISPLAYCAPS_REPORT_V1,
    ),
];

/// The allowlist for `format`; `None` when the spec has none (or, never in a tested build, when
/// it didn't parse: the attachment is then dropped, never passed through).
#[must_use]
pub fn allowlist(format: &str) -> Option<&'static Allowlist> {
    static PARSED: OnceLock<Vec<Option<Allowlist>>> = OnceLock::new();
    let parsed = PARSED.get_or_init(|| {
        DOCUMENTS
            .iter()
            .map(|(f, text)| Allowlist::parse(text).ok().filter(|a| a.format == *f))
            .collect()
    });
    DOCUMENTS
        .iter()
        .position(|(f, _)| *f == format)
        .and_then(|i| parsed[i].as_ref())
}

/// One identifier the allowlist replaced: where its placeholder is, never the original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Replaced {
    /// JSON Pointer to the placeholder string in the rebuilt value.
    pub path: String,
    /// What it stood for.
    pub kind: PiiType,
    /// The placeholder's length in bytes.
    pub length: usize,
}

/// A report rebuilt from its allowlist.
#[derive(Debug)]
pub struct Rebuilt {
    /// The rebuilt value, still to be scrubbed.
    pub value: Value,
    /// The identifiers replaced in it.
    pub replaced: Vec<Replaced>,
    /// At least how many members and elements were left out because the allowlist doesn't know
    /// them or refused their value. A lower bound: an unknown subtree counts once whatever its
    /// size, and the summary's copy of a snapshot fact isn't counted again. Members it names as
    /// never kept (`drop`) don't count.
    pub omitted: usize,
}

/// What the snapshot says about one device id, and what became of the device's name.
struct Verdict {
    /// The snapshot shows the device isn't Bluetooth.
    not_bluetooth: bool,
    /// The rebuilt snapshot has its name.
    name_kept: bool,
    /// How many of its summary names were refused.
    summary_refused: usize,
}

/// What was left out of each half of a report.
#[derive(Default)]
struct Halves {
    summary: usize,
    snapshot: usize,
}

struct Cx<'s, 'k> {
    list: &'static Allowlist,
    scrubber: &'s mut Scrubber<'k>,
    /// The attachment's field id, mixed into identifiers that mean something only inside their
    /// own report.
    field: &'s str,
    /// Whether the report is a replayed capture ([`is_replayed`]).
    replayed: bool,
    replaced: Vec<Replaced>,
    omitted: usize,
    /// What was left out of the summary and of the snapshot, which say the same things twice.
    copies: Halves,
    /// Device names kept and refused so far.
    names_kept: usize,
    names_refused: usize,
    /// Per raw device id; `None` without a snapshot.
    verdicts: Option<BTreeMap<String, Verdict>>,
}

impl Cx<'_, '_> {
    /// Counts one refused member or element.
    fn refuse<T>(&mut self) -> Option<T> {
        self.omitted += 1;
        None
    }
}

/// Rebuilds `v`, the value of `field`, from `list`.
///
/// # Errors
/// [`DropReason::Unsupported`] when the report's (or its snapshot's) schema major version isn't
/// the one the allowlist was written for; [`DropReason::Type`] when the value doesn't fit the
/// allowlist's root.
pub fn intake(
    list: &'static Allowlist,
    v: &Value,
    field: &str,
    scrubber: &mut Scrubber<'_>,
) -> Result<Rebuilt, DropReason> {
    let major_ok = |o: &Value| {
        o.get("schema_version")
            .and_then(Value::as_str)
            .and_then(|s| s.split('.').next())
            == Some(list.schema_major.as_str())
    };
    let snapshot_ok = match v.get("snapshot") {
        None | Some(Value::Null) => true,
        Some(s) => major_ok(s),
    };
    if !major_ok(v) || !snapshot_ok {
        return Err(DropReason::Unsupported);
    }
    let mut cx = Cx {
        list,
        scrubber,
        field,
        replayed: is_replayed(v),
        replaced: Vec::new(),
        omitted: 0,
        copies: Halves::default(),
        names_kept: 0,
        names_refused: 0,
        verdicts: verdicts(list, v),
    };
    let out = apply(&list.root, v, "", false, 0, &mut cx);
    let Cx {
        replaced,
        omitted,
        copies,
        verdicts,
        ..
    } = cx;
    // A summary name the snapshot keeps isn't left out of the report.
    let mut elsewhere = 0;
    for (id, d) in verdicts.into_iter().flatten() {
        if d.name_kept {
            elsewhere += d.summary_refused;
        }
        wipe(&mut Value::String(id));
    }
    // Bounded by what the summary lost, whatever an allowlist's rules did with a refused name.
    let elsewhere = elsewhere.min(copies.summary);
    let twice = (copies.summary - elsewhere).min(copies.snapshot);
    let omitted = omitted.saturating_sub(elsewhere + twice);
    match out {
        Some(value) => Ok(Rebuilt {
            value,
            replaced,
            omitted,
        }),
        None => Err(DropReason::Type),
    }
}

/// Replaces an oversized report's snapshot with `null` and marks it truncated, as the libraries
/// do for their own size cap. `false` when there is no snapshot to give up.
pub fn drop_snapshot(report: &mut Value) -> bool {
    let Value::Object(members) = report else {
        return false;
    };
    let mut dropped = false;
    let mut marked = false;
    for (k, v) in members.iter_mut() {
        if k == "snapshot" && !matches!(v, Value::Null) {
            wipe(v);
            *v = Value::Null;
            dropped = true;
        } else if k == "truncated" {
            *v = Value::Bool(true);
            marked = true;
        }
    }
    if dropped && !marked {
        members.push(("truncated".to_owned(), Value::Bool(true)));
    }
    dropped
}

/// The longest run of ASCII hex digits in `s`.
fn hex_run(s: &str) -> usize {
    let (mut best, mut run) = (0, 0);
    for b in s.bytes() {
        run = if b.is_ascii_hexdigit() { run + 1 } else { 0 };
        best = best.max(run);
    }
    best
}

/// Whether `s` could be a library hash, a serial or raw bytes.
fn looks_hashed(s: &str) -> bool {
    hex_run(s) >= HEX_RUN_MAX || s.to_ascii_lowercase().contains("sha256:")
}

fn is_token(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=128).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'/' | b':' | b'+' | b'_' | b'-')
        })
        && !looks_hashed(s)
}

/// Short printable ASCII with no path separator: `--device=input`, `RANDR 1.6`, `us,de`.
fn is_label(s: &str) -> bool {
    (1..=LABEL_MAX).contains(&s.len())
        && s.bytes()
            .all(|b| (0x20..0x7F).contains(&b) && b != b'/' && b != b'\\')
        && !looks_hashed(s)
}

/// A module parameter's value: a decimal or hex number, `Y` or `N`. Anything else (a firmware
/// file name, say) can be the user's own text.
fn is_param(s: &str) -> bool {
    let n = s.strip_prefix('-').unwrap_or(s);
    let digits = |d: &str, hex: bool| {
        (1..=10).contains(&d.len())
            && d.bytes()
                .all(|b| b.is_ascii_digit() || (hex && b.is_ascii_hexdigit()))
    };
    matches!(s, "Y" | "N")
        || digits(n, false)
        || n.strip_prefix("0x").is_some_and(|h| digits(h, true))
}

/// The part of a kernel release that isn't the builder's own text: the version and a known
/// distribution suffix, up to the first part that is neither. `6.12.48+deb13-amd64` stays whole,
/// `6.12.48-my-pc` becomes `6.12.48`. `None` when it doesn't start with a number.
fn kernel_version(s: &str) -> Option<&str> {
    /// Words distributions put in a release, without their trailing number (`fc41`, `x86_64`).
    const WORDS: [&str; 46] = [
        "aarch",
        "amd",
        "amzn",
        "arch",
        "arm",
        "armv7l",
        "asahi",
        "aws",
        "azure",
        "bazzite",
        "bpo",
        "cachyos",
        "cloud",
        "deb",
        "default",
        "el",
        "fc",
        "gcp",
        "generic",
        "gentoo",
        "hardened",
        "hwe",
        "i",
        "kvm",
        "liquorix",
        "lowlatency",
        "lts",
        "manjaro",
        "microsoft",
        "neptune",
        "nvidia",
        "oem",
        "ppc64le",
        "pve",
        "raspi",
        "rc",
        "riscv",
        "rpi",
        "rt",
        "standard",
        "v",
        "valve",
        "wsl",
        "x",
        "xanmod",
        "zen",
    ];
    let digits =
        |t: &str, max| (1..=max).contains(&t.len()) && t.bytes().all(|b| b.is_ascii_digit());
    let word = |t: &str| {
        let t = t.to_ascii_lowercase();
        let bare = t.trim_end_matches(|c: char| c.is_ascii_digit());
        WORDS.contains(&t.as_str()) || (t.len() - bare.len() <= 3 && WORDS.contains(&bare))
    };
    let mut kept = 0;
    let mut start = 0;
    for part in s.split(['.', '-', '+', '_', '~']) {
        let known = if start == 0 {
            digits(part, 3)
        } else {
            digits(part, 5) || word(part)
        };
        if !known {
            break;
        }
        kept = start + part.len();
        start = kept + 1;
    }
    (kept > 0).then(|| &s[..kept])
}

/// Keyboard layouts as short codes: `us`, `us,de`, `latam`. A layout of the user's own can have
/// any name, a first name included, so the longer standard codes are a closed list.
fn is_layout(s: &str) -> bool {
    /// The standard codes of more than three letters (xkeyboard-config).
    const LONGER: [&str; 3] = ["brai", "custom", "latam"];
    s.len() <= LABEL_MAX
        && s.split(',').all(|c| {
            LONGER.contains(&c)
                || ((2..=3).contains(&c.len()) && c.bytes().all(|b| b.is_ascii_lowercase()))
        })
}

/// A connector name the kernel or display server generates: `card1-HDMI-A-1`, `eDP-1`, `DP-1-2`
/// (behind a hub), `Virtual-1`, `XWAYLAND0`, `DISPLAY1`. A virtual output's user-chosen name
/// isn't one.
fn is_connector_name(s: &str) -> bool {
    const TYPES: [&str; 24] = [
        "HDMI-A",
        "HDMI-B",
        "HDMI",
        "DP",
        "DisplayPort",
        "eDP",
        "DVI-I",
        "DVI-D",
        "DVI-A",
        "DVI",
        "VGA",
        "LVDS",
        "DSI",
        "DPI",
        "USB",
        "USB-C",
        "Virtual",
        "Writeback",
        "Composite",
        "SVIDEO",
        "TV",
        "SPI",
        "HEADLESS",
        "Unknown",
    ];
    let number = |n: &str| (1..=3).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit());
    let name = match s.strip_prefix("card").and_then(|r| r.split_once('-')) {
        Some((card, rest)) if number(card) => rest,
        _ => s,
    };
    if ["XWAYLAND", "DISPLAY"]
        .iter()
        .any(|p| name.strip_prefix(p).is_some_and(number))
    {
        return true;
    }
    let (mut kind, mut numbers) = (name, 0);
    while let Some((k, n)) = kind.rsplit_once('-')
        && number(n)
    {
        kind = k;
        numbers += 1;
    }
    (1..=3).contains(&numbers) && TYPES.contains(&kind)
}

/// Whether `s` is one of the libraries' fixed sentences. `{}` in a template stands for numbers,
/// units and format names only.
fn is_phrase(templates: &[String], s: &str) -> bool {
    const WORDS: [&str; 15] = [
        "RGB", "YCbCr", "Gbit/s", "MHz", "FRL", "yes", "no", "unknown", "Rbr", "Hbr", "Hbr2",
        "Hbr3", "Uhbr10", "Uhbr13_5", "Uhbr20",
    ];
    let filler = |f: &str| {
        !f.is_empty()
            && f.split(' ').all(|w| {
                WORDS.contains(&w)
                    || (w.chars().count() <= 8
                        && w.starts_with(|c: char| c.is_ascii_digit())
                        && w.chars()
                            .all(|c| c.is_ascii_digit() || matches!(c, '.' | ':' | '×')))
            })
    };
    templates.iter().any(|t| {
        let mut parts = t.split("{}");
        let Some(mut rest) = parts.next().and_then(|first| s.strip_prefix(first)) else {
            return false;
        };
        let mut parts = parts.peekable();
        while let Some(literal) = parts.next() {
            let cut = if parts.peek().is_none() {
                rest.len()
                    .checked_sub(literal.len())
                    .filter(|_| rest.ends_with(literal))
            } else {
                rest.find(literal)
            };
            let Some(cut) = cut else { return false };
            if !filler(&rest[..cut]) {
                return false;
            }
            rest = &rest[cut + literal.len()..];
        }
        rest.is_empty()
    })
}

fn pointer(path: &str, key: &str) -> String {
    format!("{path}/{}", key.replace('~', "~0").replace('/', "~1"))
}

/// A member read as a plain value or inside a known `Value` wrapper.
fn unwrapped(v: Option<&Value>) -> Option<&Value> {
    let v = v?;
    match v.get("state") {
        Some(_) => v.get("value"),
        None => Some(v),
    }
}

/// Whether a device object shows by itself that the device isn't Bluetooth (CAPS-4). It fails
/// closed: a virtual device (BlueZ makes Bluetooth LE devices through uhid, which InputCaps
/// calls virtual), an unknown transport or a missing fact is "may be Bluetooth".
fn shows_not_bluetooth(v: &Value) -> bool {
    if v.get("origin").and_then(Value::as_str) != Some("physical") {
        return false;
    }
    let bus = unwrapped(v.get("identity").and_then(|i| i.get("bustype")))
        .and_then(Value::as_safe_integer);
    // BUS_BLUETOOTH, BUS_VIRTUAL
    if matches!(bus, Some(5 | 6)) {
        return false;
    }
    match unwrapped(v.get("transport")).and_then(Value::as_str) {
        Some("platform") => bus.is_some(),
        Some(t) => WIRED.contains(&t),
        None => false,
    }
}

/// The snapshot's verdict per raw device id. Two devices with one id must both show it.
fn verdicts(list: &Allowlist, report: &Value) -> Option<BTreeMap<String, Verdict>> {
    let mut at = report;
    for step in &list.device_index {
        at = at.get(step)?;
    }
    let mut out = BTreeMap::new();
    for d in at.as_array()? {
        if let Some(id) = d.get("id").and_then(Value::as_str) {
            let ok = shows_not_bluetooth(d);
            out.entry(id.to_owned())
                .and_modify(|v: &mut Verdict| v.not_bluetooth &= ok)
                .or_insert(Verdict {
                    not_bluetooth: ok,
                    name_kept: false,
                    summary_refused: 0,
                });
        }
    }
    Some(out)
}

/// Whether a device's name may be kept: the device object shows it isn't Bluetooth, and so does
/// the snapshot's entry for the same id (summary entries carry no bus type).
fn may_name(v: &Value, cx: &Cx<'_, '_>) -> bool {
    let id = v.get("id").and_then(Value::as_str);
    let snapshot = match &cx.verdicts {
        None => true,
        Some(map) => id.and_then(|i| map.get(i)).is_some_and(|d| d.not_bluetooth),
    };
    snapshot && shows_not_bluetooth(v)
}

/// Notes for a device object's id what became of its names; `before` is the counts from before it.
fn note_names(v: &Value, path: &str, before: (usize, usize), cx: &mut Cx<'_, '_>) {
    let (kept, refused) = (cx.names_kept - before.0, cx.names_refused - before.1);
    let id = v.get("id").and_then(Value::as_str);
    let Some(d) = id.and_then(|i| cx.verdicts.as_mut()?.get_mut(i)) else {
        return;
    };
    if path.starts_with("/summary/") {
        d.summary_refused += refused;
    } else {
        d.name_kept |= kept > 0;
    }
}

/// A CEC physical address as a number: an integer, or the dotted form `a.b.c.d` of four hex
/// digits (CAPS-2), so no address detector mistakes it for an IP address.
fn cec_address(v: &Value) -> Option<Value> {
    if let Some(n) = v.as_safe_integer() {
        return (0..=0xFFFF).contains(&n).then(|| Value::integer(n));
    }
    let s = v.as_str()?;
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut n = 0i64;
    for p in parts {
        let mut chars = p.chars();
        let (Some(c), None) = (chars.next(), chars.next()) else {
            return None;
        };
        n = n * 16 + i64::from(c.to_digit(16)?);
    }
    Some(Value::integer(n))
}

/// A leaf rule's result; `None` refuses the value.
fn leaf(rule: &Rule, v: &Value, name_ok: bool) -> Option<Value> {
    let string = |ok: &dyn Fn(&str) -> bool| {
        v.as_str()
            .filter(|s| ok(s))
            .map(|s| Value::String(s.to_owned()))
    };
    match rule {
        // `Value` is deliberately not `Clone`: raw values are copied only where a rule keeps them.
        Rule::Scalar | Rule::Fact => match v {
            Value::Bool(b) => Some(Value::Bool(*b)),
            Value::Number(n) => Some(Value::Number(*n)),
            _ => None,
        },
        Rule::Token => string(&is_token),
        Rule::Label => string(&is_label),
        Rule::Text => string(&|_| true),
        Rule::Param => string(&is_param),
        Rule::Layout => string(&is_layout),
        // Windows' `\\.\DISPLAY1` without its device prefix, which reads as a network path.
        Rule::ConnectorName => v
            .as_str()
            .map(|s| s.strip_prefix(r"\\.\").unwrap_or(s))
            .filter(|s| is_connector_name(s))
            .map(Value::string),
        Rule::Enum(list) => string(&|s| list.iter().any(|e| e == s)),
        // The libraries join several reasons with "; ".
        Rule::Phrases(list) => string(&|s| s.split("; ").all(|p| is_phrase(list, p))),
        Rule::CecAddress => cec_address(v),
        Rule::Name if name_ok && v.get("personal").is_none() => {
            let name = v.get("plain")?.as_str().filter(|n| !looks_hashed(n))?;
            Some(Value::Object(vec![(
                "plain".to_owned(),
                Value::string(name),
            )]))
        }
        _ => None,
    }
}

/// Whether a library already masked `v`: nothing is left in it, so nothing is left out.
fn is_masked(v: &Value) -> bool {
    let v = v.get("personal").unwrap_or(v);
    v.get("redacted").and_then(Value::as_str) == Some("redacted")
}

/// Whether the report comes from a replayed capture, by the library's own marker. Its identifiers
/// are the capture's numbers, which some releases hash, so they can't be told from a device's.
fn is_replayed(report: &Value) -> bool {
    let source = report.get("snapshot").and_then(|s| s.get("source"));
    source.and_then(|s| s.get("kind")).and_then(Value::as_str) == Some("fixture")
}

/// A number a replayed capture has in place of an identifier (`redacted-serial-1`,
/// `container1`). It means something only inside its own report. This is for reports without a
/// snapshot, which don't say whether they were replayed.
fn is_numbered(s: &str) -> bool {
    ["redacted-serial-", "container"].iter().any(|p| {
        s.strip_prefix(p)
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// An identifier's type and raw text: a string, or a library's sensitive value, in the clear or
/// hashed. A masked value (`"redacted": "redacted"`) says nothing to re-key.
fn identifier(kind: PiiType, v: &Value) -> Option<(PiiType, &str)> {
    let (kind, raw) = match v {
        Value::String(s) => (kind, s.as_str()),
        Value::Object(_) => {
            let kind = match v.get("kind").and_then(Value::as_str) {
                Some("bluetooth_address") => PiiType::Mac,
                _ => kind,
            };
            match (v.get("clear"), v.get("redacted")) {
                (Some(Value::String(s)), None) => (kind, s.as_str()),
                (None, Some(Value::String(s))) if s != "redacted" => (kind, s.as_str()),
                _ => return None,
            }
        }
        _ => return None,
    };
    (!raw.is_empty()).then_some((kind, raw))
}

/// The listed members of an object, rebuilt; the rest is counted, its keys included.
fn object(
    members: &[(String, Rule)],
    input: &[(String, Value)],
    tag: Option<&str>,
    path: &str,
    name_ok: bool,
    depth: usize,
    cx: &mut Cx<'_, '_>,
) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    for (k, v) in input {
        if let (true, Value::String(name)) = (tag == Some(k.as_str()), v) {
            // Already matched against the variant names.
            out.push((k.clone(), Value::string(name.as_str())));
            continue;
        }
        let Some((_, rule)) = members.iter().find(|(m, _)| m == k) else {
            // An unknown member that is `null` held nothing.
            cx.omitted += usize::from(!matches!(v, Value::Null));
            continue;
        };
        let before = cx.omitted;
        if let Some(kept) = apply(rule, v, &pointer(path, k), name_ok, depth + 1, cx) {
            out.push((k.clone(), kept));
        }
        match k.as_str() {
            "summary" if path.is_empty() => cx.copies.summary += cx.omitted - before,
            "snapshot" if path.is_empty() => cx.copies.snapshot += cx.omitted - before,
            _ => {}
        }
    }
    out
}

/// A Caps `Value` wrapper: `state`, `confidence`, `reason`, and `value` through `inner`.
fn wrapper(
    inner: &Rule,
    v: &Value,
    path: &str,
    name_ok: bool,
    depth: usize,
    cx: &mut Cx<'_, '_>,
) -> Option<Value> {
    let list = cx.list;
    let Some(state) = v
        .get("state")
        .and_then(Value::as_str)
        .filter(|s| matches!(*s, "known" | "unknown"))
    else {
        return cx.refuse();
    };
    let mut out = vec![("state".to_owned(), Value::string(state))];
    for (k, val) in v.as_object()? {
        if matches!(val, Value::Null) && k != "value" {
            continue;
        }
        let closed = match k.as_str() {
            "state" | "provenance" | "detail" => continue,
            "confidence" => &list.confidence,
            "reason" => &list.reason,
            "value" => {
                let at = pointer(path, "value");
                out.push((k.clone(), apply(inner, val, &at, name_ok, depth + 1, cx)?));
                continue;
            }
            _ => {
                cx.omitted += 1;
                continue;
            }
        };
        match val.as_str().filter(|s| closed.iter().any(|c| c == s)) {
            Some(s) => out.push((k.clone(), Value::string(s))),
            None => cx.omitted += 1,
        }
    }
    Some(Value::Object(out))
}

/// Applies `rule`; `None` leaves the value out. Refusals are counted where they happen, so a
/// parent that falls with its child isn't counted twice.
fn apply(
    rule: &Rule,
    v: &Value,
    path: &str,
    name_ok: bool,
    depth: usize,
    cx: &mut Cx<'_, '_>,
) -> Option<Value> {
    let mark = cx.replaced.len();
    let out = apply_inner(rule, v, path, name_ok, depth, cx);
    if out.is_none() {
        // Nothing under `path` was kept, so no ledger entry may point into it.
        cx.replaced.truncate(mark);
    }
    out
}

fn apply_inner(
    rule: &Rule,
    v: &Value,
    path: &str,
    name_ok: bool,
    depth: usize,
    cx: &mut Cx<'_, '_>,
) -> Option<Value> {
    if matches!(rule, Rule::Drop) {
        return None;
    }
    if depth > MAX_DEPTH {
        return cx.refuse();
    }
    if matches!(v, Value::Null) {
        return Some(Value::Null);
    }
    match rule {
        Rule::Id(_) | Rule::Name if is_masked(v) => None,
        Rule::Id(kind) => {
            let Some((kind, raw)) = identifier(*kind, v) else {
                return cx.refuse();
            };
            let placeholder = if cx.replayed || is_numbered(raw) {
                cx.scrubber.pseudonym(kind, &format!("{} {raw}", cx.field))
            } else {
                cx.scrubber.pseudonym(kind, raw)
            };
            cx.replaced.push(Replaced {
                path: path.to_owned(),
                kind,
                length: placeholder.len(),
            });
            Some(Value::String(placeholder))
        }
        Rule::Object {
            members,
            required,
            device,
        } => {
            let Some(input) = v.as_object() else {
                return cx.refuse();
            };
            let name_ok = if *device { may_name(v, cx) } else { name_ok };
            let names = (cx.names_kept, cx.names_refused);
            let mut out = Value::Object(object(members, input, None, path, name_ok, depth, cx));
            if required.iter().all(|r| out.get(r).is_some()) {
                // Only now: a name that goes with its device is neither kept nor excused.
                if *device {
                    note_names(v, path, names, cx);
                }
                return Some(out);
            }
            wipe(&mut out);
            if required.iter().any(|r| v.get(r).is_none()) {
                cx.omitted += 1;
            }
            None
        }
        Rule::Array(item) => {
            let Some(items) = v.as_array() else {
                return cx.refuse();
            };
            let mut out = Vec::with_capacity(items.len());
            for i in items {
                let at = format!("{path}/{}", out.len());
                if let Some(kept) = apply(item, i, &at, name_ok, depth + 1, cx) {
                    out.push(kept);
                }
            }
            Some(Value::Array(out))
        }
        Rule::Value(inner) => wrapper(inner, v, path, name_ok, depth, cx),
        Rule::Tagged { tag, variants } => {
            let name = v.get(tag).and_then(Value::as_str);
            let variant = variants.iter().find(|(n, _)| Some(n.as_str()) == name);
            match (v.as_object(), variant) {
                (_, Some((_, None))) => None,
                (Some(input), Some((_, Some(ms)))) => Some(Value::Object(object(
                    ms,
                    input,
                    Some(tag),
                    path,
                    name_ok,
                    depth,
                    cx,
                ))),
                _ => cx.refuse(),
            }
        }
        Rule::Either(alts) => {
            let before = cx.omitted;
            for r in alts {
                cx.omitted = before;
                if let Some(kept) = apply(r, v, path, name_ok, depth + 1, cx) {
                    return Some(kept);
                }
            }
            cx.omitted = before;
            cx.refuse()
        }
        Rule::Ref(name) => {
            let list = cx.list;
            match list.defs.get(name) {
                Some(r) => apply(r, v, path, name_ok, depth + 1, cx),
                None => cx.refuse(),
            }
        }
        Rule::Kernel => {
            let raw = v.as_str().unwrap_or_default();
            let Some(kept) = kernel_version(raw) else {
                return cx.refuse();
            };
            if kept.len() < raw.len() {
                cx.omitted += 1;
            }
            Some(Value::string(kept))
        }
        Rule::Name => {
            let kept = leaf(rule, v, name_ok);
            if kept.is_none() {
                cx.names_refused += 1;
                return cx.refuse();
            }
            cx.names_kept += 1;
            kept
        }
        _ => match leaf(rule, v, name_ok) {
            Some(kept) => Some(kept),
            // Evidence that is text is known and never kept, like `drop`.
            None if matches!(rule, Rule::Fact) => None,
            None => cx.refuse(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_spec_allowlist_parses() {
        for (format, text) in DOCUMENTS {
            let list = Allowlist::parse(text).unwrap_or_else(|e| panic!("{format}: {e:?}"));
            assert_eq!(list.format(), format);
            assert!(allowlist(format).is_some());
        }
    }

    #[test]
    fn cec_addresses_become_numbers() {
        let ok = |v: &Value, n| assert_eq!(cec_address(v), Some(Value::integer(n)));
        ok(&Value::string("1.0.0.0"), 0x1000);
        ok(&Value::string("0.0.f.0"), 0xF0);
        ok(&Value::integer(4096), 4096);
        assert_eq!(cec_address(&Value::string("192.0.2.1")), None);
        assert_eq!(cec_address(&Value::integer(70_000)), None);
    }

    #[test]
    fn only_a_device_known_not_to_be_bluetooth_shows_it() {
        const PHYSICAL: &str = r#""physical""#;
        const UHID: &str = r#"{"virtual":{"via":"uhid","creator":null}}"#;
        let known = |v: &str| format!(r#"{{"state":"known","value":{v}}}"#);
        let unknown = || r#"{"state":"unknown","reason":"read_error"}"#.to_owned();
        for (origin, transport, bus, want) in [
            (PHYSICAL, known(r#""usb""#), known("3"), true),
            (PHYSICAL, known(r#""usb""#), unknown(), true),
            (PHYSICAL, known(r#""platform""#), known("17"), true),
            (PHYSICAL, known(r#""platform""#), unknown(), false),
            (PHYSICAL, known(r#""bluetooth""#), known("5"), false),
            (PHYSICAL, known(r#""usb""#), known("5"), false),
            (PHYSICAL, known(r#""usb""#), known("6"), false),
            (PHYSICAL, known(r#"{"other":"usb"}"#), known("3"), false),
            (PHYSICAL, known(r#""virtual""#), known("3"), false),
            (PHYSICAL, unknown(), known("3"), false),
            (UHID, known(r#""virtual""#), known("3"), false),
            // The origin alone is enough, whatever the transport says.
            (UHID, known(r#""usb""#), known("3"), false),
        ] {
            let text = format!(
                r#"{{"origin":{origin},"transport":{transport},"identity":{{"bustype":{bus}}}}}"#
            );
            let v = json::parse(&text).expect("json");
            assert_eq!(shows_not_bluetooth(&v), want, "{text}");
        }
        assert!(!shows_not_bluetooth(&Value::Object(Vec::new())));
    }

    #[test]
    fn labels_keep_useful_facts_and_refuse_paths_and_hashes() {
        for s in [
            "--device=input",
            "--device=dri",
            "wp_color_manager_v1@1",
            "RANDR 1.6",
            "Limited 16:235",
            "us,de",
            "Red Hat (virtio)",
        ] {
            assert!(is_label(s), "{s}");
        }
        for s in [
            "",
            "edid/canary.bin",
            "a\\b",
            "sha256:0123",
            "0123456789ab",
            "tab\there",
            &"x".repeat(65),
        ] {
            assert!(!is_label(s), "{s:?}");
        }
        assert!(!is_token("sha256:0123456789abcdef"));
        assert!(!is_token("SHA256:01"));
    }

    #[test]
    fn params_and_connector_names_are_closed_forms() {
        for s in ["1", "-1", "0xffff", "Y", "N"] {
            assert!(is_param(s), "{s}");
        }
        for s in ["HDMI-A-1:edid/canary.bin", "canary", "", "-", "0x"] {
            assert!(!is_param(s), "{s:?}");
        }
        for s in [
            "card1-HDMI-A-1",
            "HDMI-1",
            "eDP-1",
            "Virtual-1",
            "DP-2",
            "DP-1-2",
            "HDMI-1-0",
            "XWAYLAND0",
            "HEADLESS-1",
            "Unknown-1",
            "DISPLAY1",
        ] {
            assert!(is_connector_name(s), "{s}");
        }
        for s in [
            "Canary-1",
            "canary desk",
            "HDMI",
            "card1-Canary-1",
            "HDMI-A-1234",
            "DP-1-2-3-4",
            "DP-Canary-1",
            "XWAYLAND",
            "DISPLAY-canary",
        ] {
            assert!(!is_connector_name(s), "{s}");
        }
        assert_eq!(
            leaf(&Rule::ConnectorName, &Value::string(r"\\.\DISPLAY1"), false),
            Some(Value::string("DISPLAY1"))
        );
        assert_eq!(
            leaf(
                &Rule::ConnectorName,
                &Value::string(r"\\canary\DISPLAY1"),
                false
            ),
            None
        );
    }

    #[test]
    fn kernels_keep_the_version_and_known_suffixes_only() {
        for s in [
            "6.12.48+deb13-amd64",
            "6.12.48+deb13+1-amd64",
            "6.8.0-45-generic",
            "6.11.4-301.fc41.x86_64",
            "5.14.0-503.11.1.el9_5.x86_64",
            "6.11.5-arch1-1",
            "6.5.0-valve22-1-neptune-65",
            "5.15.167-microsoft-standard-WSL2",
            "6.12.0-rc3",
            "10.0.26100",
        ] {
            assert_eq!(kernel_version(s), Some(s));
        }
        for (s, want) in [
            ("6.12.48-canary-pc", Some("6.12.48")),
            ("6.12.48-amd64-canary", Some("6.12.48-amd64")),
            ("6.12.48canary", Some("6.12")),
            ("6.12.48-arch1987", Some("6.12.48")),
            ("6.12.48-5550100", Some("6.12.48")),
            ("6.12.48-gc0ffee", Some("6.12.48")),
            ("canary-6.12", None),
            ("5550100", None),
            ("", None),
        ] {
            assert_eq!(kernel_version(s), want, "{s}");
        }
    }

    #[test]
    fn layouts_are_short_codes() {
        for s in ["us", "us,de", "latam", "brai,us", "ara"] {
            assert!(is_layout(s), "{s}");
        }
        for s in [
            "",
            "us,",
            "jane",
            "us,jane",
            "canary-dvorak",
            "canarylayout",
            "Canary",
            "u5",
        ] {
            assert!(!is_layout(s), "{s:?}");
        }
    }

    #[test]
    fn only_a_captures_own_numbers_are_numbered() {
        for s in ["redacted-serial-1", "container12"] {
            assert!(is_numbered(s), "{s}");
        }
        for s in ["container", "container1a", "redacted-serial-", "1"] {
            assert!(!is_numbered(s), "{s:?}");
        }
    }

    #[test]
    fn phrases_take_only_numbers_units_and_formats() {
        let t = [
            "the sink doesn't take {} for this mode".to_owned(),
            "TMDS needs {} (limit {})".to_owned(),
            "the sink has no FRL".to_owned(),
        ];
        for s in [
            "the sink doesn't take YCbCr 4:2:0 for this mode",
            "TMDS needs 742.5 MHz (limit 600.0 MHz)",
            "the sink has no FRL",
        ] {
            assert!(is_phrase(&t, s), "{s}");
        }
        for s in [
            "the sink doesn't take Canary for this mode",
            "the sink has no FRL, says Canary",
            "TMDS needs 1 MHz (limit canary)",
            "the sink doesn't take 123456789 for this mode",
            "Canary",
        ] {
            assert!(!is_phrase(&t, s), "{s}");
        }
    }

    #[test]
    fn bad_documents_are_refused() {
        let doc = |defs: &str, root: &str| {
            format!(
                r#"{{"schema":"icereport.caps-allowlist/1","format":"f","schema_major":1,"wrapper":{{"confidence":["measured"],"reason":["busy"]}},"defs":{{{defs}}},"root":{root}}}"#
            )
        };
        assert!(Allowlist::parse(&doc("", r#""scalar""#)).is_ok());
        assert!(Allowlist::parse(r#"{"schema":"x","format":"f","root":"scalar"}"#).is_err());
        for (defs, root, why) in [
            ("", r#""nope""#, "unknown rule"),
            ("", r#""tech""#, "no rule keeps a subtree it doesn't list"),
            ("", r#"{"ref":"x"}"#, "dangling ref"),
            (
                "",
                r#"{"object":{"a":"scalar"},"required":["b"]}"#,
                "required",
            ),
            ("", r#"{"either":["scalar",{"id":"ID"}]}"#, "id in either"),
            (
                r#""x":{"array":{"ref":"y"}},"y":{"object":{"a":{"id":"MAC"}}}"#,
                r#"{"either":["scalar",{"ref":"x"}]}"#,
                "id in either, through refs",
            ),
            ("", r#"{"either":["name","scalar"]}"#, "name in either"),
            (
                "",
                r#"{"either":[{"device":{"a":"scalar"}},"scalar"]}"#,
                "device in either",
            ),
            (
                r#""x":{"device":{"a":"scalar"}}"#,
                r#"{"device":{"a":{"array":{"ref":"x"}}}}"#,
                "device in device, through a ref",
            ),
        ] {
            assert!(Allowlist::parse(&doc(defs, root)).is_err(), "{why}");
        }
    }

    /// A synthetic allowlist whose devices have the members `summary` and `snapshot` name, over a
    /// report of one USB device with the members `a` and `b` there. The result is its count.
    ///
    /// The rules are set after `parse`, so shapes it refuses can be tried too.
    fn count(summary: &str, snapshot: &str, a: &str, b: &str) -> usize {
        let mut list = Allowlist::parse(
            r#"{"schema":"icereport.caps-allowlist/1","format":"f","schema_major":1,"device_index":["snapshot","devices"],"wrapper":{"confidence":["measured"],"reason":["busy"]},"root":"scalar"}"#,
        )
        .expect("allowlist");
        let half = |device: &str| {
            format!(r#"{{"object":{{"schema_version":"token","devices":{{"array":{device}}}}}}}"#)
        };
        let root = format!(
            r#"{{"object":{{"schema_version":"token","summary":{},"snapshot":{}}}}}"#,
            half(summary),
            half(snapshot)
        );
        list.root = parse_rule(&json::parse(&root).expect("json"), "/root").expect("rule");
        let report = format!(
            r#"{{"schema_version":"1.0","summary":{{"devices":[{{"id":"dev-1",{a}}}]}},"snapshot":{{"schema_version":"1.0","devices":[{{"id":"dev-1","origin":"physical","transport":{{"state":"known","value":"usb"}},{b}}}]}}}}"#
        );
        let report = json::parse(&report).expect("report");
        let key = crate::ReportKey::new([7; 32]);
        let mut scrubber = Scrubber::new(&[], &[], &key);
        let list = Box::leak(Box::new(list));
        intake(list, &report, "attach.test", &mut scrubber)
            .expect("rebuilt")
            .omitted
    }

    const SNAPSHOT: &str =
        r#"{"device":{"id":{"id":"ID"},"origin":"drop","transport":"drop","name":"name"}}"#;
    const NAME: &str = r#""name":{"plain":"Example Pad"}"#;

    #[test]
    fn the_count_of_left_out_parts_never_goes_below_zero() {
        // The name is refused, but the alternative after it takes the value: nothing is left out,
        // and there is one refused name to excuse.
        let either = r#"{"device":{"id":{"id":"ID"},"name":{"either":["name",{"object":{"plain":"label"}}]}}}"#;
        assert_eq!(count(either, SNAPSHOT, NAME, NAME), 0);
    }

    #[test]
    fn a_name_lost_with_its_device_excuses_nothing() {
        let summary = r#"{"device":{"id":{"id":"ID"},"name":"name"}}"#;
        let a = format!(r#"{NAME},"unknown":1"#);
        // The snapshot keeps the device and its name: only the unknown member is left out.
        assert_eq!(count(summary, SNAPSHOT, &a, NAME), 1);
        // It loses the device, for want of `class`. Left out: the summary's name and unknown
        // member, and the snapshot's device, which may be one of the two again.
        let required = r#"{"device":{"id":{"id":"ID"},"origin":"drop","transport":"drop","name":"name","class":"label"},"required":["class"]}"#;
        assert_eq!(count(summary, required, &a, NAME), 2);
    }
}
