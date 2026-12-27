// SPDX-License-Identifier: MIT OR Apache-2.0
//! Generalization down a granularity ladder (spec/catalog.md#generalization).
//!
//! The host supplies a field's value at its finest level; `prepare()` moves it down to the level
//! the request asked for. Rules are per field, deterministic, and idempotent where the coarser
//! form is itself a valid input (`15` at `major` stays `15`). A value the rule can't read is
//! dropped (`type`), never passed through at a finer level than was asked for.

use crate::json::Value;
use crate::prepare::DropReason;

/// Generalizes `v`, already validated against the field's type, to `level`. Only called for a
/// level coarser than the finest.
///
/// # Errors
/// [`DropReason::Type`] when the value can't be read by the rule; [`DropReason::Unsupported`]
/// for a field or level this build has no rule for.
pub fn generalize(field: &str, level: &str, v: &Value) -> Result<Value, DropReason> {
    let s = || v.as_str().ok_or(DropReason::Type);
    let n = || {
        v.as_safe_integer()
            .filter(|i| *i >= 0)
            .ok_or(DropReason::Type)
    };
    let out = match (field, level) {
        ("app.uptime", "bucket") => band(
            n()?,
            &[
                (60, "<1m"),
                (600, "1m-10m"),
                (3600, "10m-1h"),
                (86_400, "1h-1d"),
            ],
            ">=1d",
        ),
        ("os.version", "major") => version_prefix(s()?, 1),
        ("os.version", "minor") => version_prefix(s()?, 2),
        ("device.model" | "hw.cpu" | "hw.gpu", "vendor") => words_prefix(s()?, false),
        ("device.model" | "hw.cpu" | "hw.gpu", "family") => words_prefix(s()?, true),
        ("hw.gpu_driver", "name") => driver(s()?, false),
        ("hw.gpu_driver", "major") => driver(s()?, true),
        ("hw.cpu_cores", "band") => {
            let c = n()?;
            if c == 0 {
                return Err(DropReason::Type);
            }
            band(
                c,
                &[(3, "1-2"), (5, "3-4"), (9, "5-8"), (17, "9-16")],
                ">=17",
            )
        }
        ("hw.ram", "band") => band(
            n()?,
            &[
                (4096, "<4GiB"),
                (8192, "4-8GiB"),
                (16_384, "8-16GiB"),
                (32_768, "16-32GiB"),
                (65_536, "32-64GiB"),
            ],
            ">=64GiB",
        ),
        ("display.refresh", "band") => {
            band(n()?, &[(60, "<60"), (61, "60"), (121, "61-120")], ">120")
        }
        ("display.resolution", "class") => resolution_class(s()?)?,
        ("locale.timezone", "offset") => {
            let z = s()?;
            if !is_utc_offset(z) {
                return Err(DropReason::Type);
            }
            z.to_owned()
        }
        ("time.occurred", "day") => timestamp(s()?, 10)?,
        ("time.occurred", "hour") => timestamp(s()?, 13)?,
        ("time.occurred", "minute") => timestamp(s()?, 16)?,
        _ => return Err(DropReason::Unsupported),
    };
    Ok(Value::String(out))
}

/// The label of the first bound `x` is under, else `top`.
fn band(x: i64, bounds: &[(i64, &str)], top: &str) -> String {
    bounds
        .iter()
        .find(|(b, _)| x < *b)
        .map_or(top, |(_, l)| *l)
        .to_owned()
}

/// The first `parts` dot-separated alphanumeric runs: `6.12.4-arch1` → `6` or `6.12`.
fn version_prefix(s: &str, parts: usize) -> String {
    let b = s.as_bytes();
    let mut end = 0;
    for k in 0..parts {
        if k > 0 {
            if b.get(end) != Some(&b'.') || !b.get(end + 1).is_some_and(u8::is_ascii_alphanumeric) {
                break;
            }
            end += 1;
        }
        while end < b.len() && b[end].is_ascii_alphanumeric() {
            end += 1;
        }
    }
    s[..end].to_owned()
}

/// `Vendor-Family-Model` words separated by `-` or `_`: the vendor is the first word; the family
/// runs up to the first word with a digit (at least the vendor).
fn words_prefix(s: &str, family: bool) -> String {
    let mut ends = Vec::new();
    let mut has_digit = Vec::new();
    let mut digit = false;
    for (i, c) in s.char_indices() {
        if c == '-' || c == '_' {
            ends.push(i);
            has_digit.push(digit);
            digit = false;
        } else if c.is_ascii_digit() {
            digit = true;
        }
    }
    ends.push(s.len());
    has_digit.push(digit);
    let words = if family {
        has_digit
            .iter()
            .position(|d| *d)
            .unwrap_or(ends.len())
            .max(1)
    } else {
        1
    };
    s[..ends[words - 1]].to_owned()
}

/// `name-1.2.3` (or `_`, `/`): the name is everything before the first separator followed by a
/// digit; `major` adds the version's first number.
fn driver(s: &str, major: bool) -> String {
    let b = s.as_bytes();
    let split =
        (1..b.len()).find(|&i| matches!(b[i - 1], b'-' | b'_' | b'/') && b[i].is_ascii_digit());
    match split {
        None => s.to_owned(),
        Some(i) if !major => s[..i - 1].to_owned(),
        Some(i) => {
            let mut e = i;
            while e < b.len() && b[e].is_ascii_digit() {
                e += 1;
            }
            s[..e].to_owned()
        }
    }
}

/// `WIDTHxHEIGHT` → `sd`, `hd`, `fhd`, `qhd`, `uhd` or `other`, by the shorter side.
fn resolution_class(s: &str) -> Result<String, DropReason> {
    let (w, h) = s.split_once('x').ok_or(DropReason::Type)?;
    let parse = |p: &str| {
        (!p.is_empty() && p.len() <= 5 && p.bytes().all(|c| c.is_ascii_digit()))
            .then(|| p.parse::<u32>().ok())
            .flatten()
            .filter(|n| *n > 0)
            .ok_or(DropReason::Type)
    };
    let short = parse(w)?.min(parse(h)?);
    Ok(match short {
        0..720 => "sd",
        720..1080 => "hd",
        1080..1440 => "fhd",
        1440..2160 => "qhd",
        2160..4320 => "uhd",
        _ => "other",
    }
    .to_owned())
}

/// `UTC±HH:MM`, HH 00–14.
fn is_utc_offset(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 9
        && s.starts_with("UTC")
        && matches!(b[3], b'+' | b'-')
        && b[4].is_ascii_digit()
        && b[5].is_ascii_digit()
        && b[6] == b':'
        && b[7].is_ascii_digit()
        && b[8].is_ascii_digit()
        && (b[4] - b'0') * 10 + (b[5] - b'0') <= 14
        && b[7] <= b'5'
}

/// A UTC timestamp `YYYY-MM-DDTHH:MM[:SS[.f…]]Z` (or a coarser form of it, `YYYY-MM-DD`,
/// `YYYY-MM-DDTHHZ`, `YYYY-MM-DDTHH:MMZ`) cut to `keep` characters: 10 → the date, 13 → the
/// hour (`…THHZ`), 16 → the minute (`…THH:MMZ`).
fn timestamp(s: &str, keep: usize) -> Result<String, DropReason> {
    let b = s.as_bytes();
    let d = |i: usize, n: usize| i + n <= b.len() && b[i..i + n].iter().all(u8::is_ascii_digit);
    let num = |i: usize, n: usize| s[i..i + n].parse::<u32>().unwrap_or(99);
    let date_ok = d(0, 4)
        && b.get(4) == Some(&b'-')
        && d(5, 2)
        && b.get(7) == Some(&b'-')
        && d(8, 2)
        && (1..=12).contains(&num(5, 2))
        && (1..=31).contains(&num(8, 2));
    if !date_ok {
        return Err(DropReason::Type);
    }
    // How much precision the value has: 10 (date), 13 (hour), 16 (minute) or 19+ (seconds).
    let precision = if b.len() == 10 {
        10
    } else {
        if b.get(10) != Some(&b'T') || !d(11, 2) || num(11, 2) > 23 || b.last() != Some(&b'Z') {
            return Err(DropReason::Type);
        }
        match b.len() {
            14 => 13,
            17 if b[13] == b':' && d(14, 2) && num(14, 2) <= 59 => 16,
            n if n >= 20
                && b[13] == b':'
                && d(14, 2)
                && num(14, 2) <= 59
                && b[16] == b':'
                && d(17, 2)
                && num(17, 2) <= 60
                && (n == 20 || (b[19] == b'.' && (22..=30).contains(&n) && d(20, n - 21))) =>
            {
                19
            }
            _ => return Err(DropReason::Type),
        }
    };
    if precision < keep {
        return Err(DropReason::Type);
    }
    Ok(if keep == 10 {
        s[..10].to_owned()
    } else {
        format!("{}Z", &s[..keep])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(field: &str, level: &str, v: Value) -> Result<String, DropReason> {
        generalize(field, level, &v).map(|x| x.as_str().expect("string").to_owned())
    }

    fn gs(field: &str, level: &str, s: &str) -> Result<String, DropReason> {
        g(field, level, Value::string(s))
    }

    #[test]
    fn bands() {
        assert_eq!(
            g("app.uptime", "bucket", Value::integer(59)),
            Ok("<1m".into())
        );
        assert_eq!(
            g("app.uptime", "bucket", Value::integer(86_400)),
            Ok(">=1d".into())
        );
        assert_eq!(
            g("hw.cpu_cores", "band", Value::integer(8)),
            Ok("5-8".into())
        );
        assert_eq!(
            g("hw.cpu_cores", "band", Value::integer(0)),
            Err(DropReason::Type)
        );
        assert_eq!(
            g("hw.ram", "band", Value::integer(16_384)),
            Ok("16-32GiB".into())
        );
        assert_eq!(
            g("hw.ram", "band", Value::integer(-1)),
            Err(DropReason::Type)
        );
        assert_eq!(
            g("display.refresh", "band", Value::integer(60)),
            Ok("60".into())
        );
        assert_eq!(
            g("display.refresh", "band", Value::integer(144)),
            Ok(">120".into())
        );
    }

    #[test]
    fn versions_and_words() {
        assert_eq!(gs("os.version", "major", "6.12.4-arch1"), Ok("6".into()));
        assert_eq!(gs("os.version", "minor", "6.12.4-arch1"), Ok("6.12".into()));
        assert_eq!(gs("os.version", "minor", "15"), Ok("15".into()));
        assert_eq!(
            gs("hw.gpu", "family", "ExampleCo-Vista-X100"),
            Ok("ExampleCo-Vista".into())
        );
        assert_eq!(
            gs("hw.gpu", "vendor", "ExampleCo-Vista-X100"),
            Ok("ExampleCo".into())
        );
        assert_eq!(
            gs("hw.cpu", "family", "ExampleCo-9000"),
            Ok("ExampleCo".into())
        );
        assert_eq!(
            gs("hw.cpu", "family", "ExampleCo-Vista"),
            Ok("ExampleCo-Vista".into())
        );
        assert_eq!(
            gs("hw.gpu_driver", "name", "exdrv-550.54.14"),
            Ok("exdrv".into())
        );
        assert_eq!(
            gs("hw.gpu_driver", "major", "exdrv-550.54.14"),
            Ok("exdrv-550".into())
        );
        assert_eq!(gs("hw.gpu_driver", "major", "exdrv"), Ok("exdrv".into()));
    }

    #[test]
    fn display_zone_time() {
        assert_eq!(
            gs("display.resolution", "class", "2560x1440"),
            Ok("qhd".into())
        );
        assert_eq!(
            gs("display.resolution", "class", "1080x2400"),
            Ok("fhd".into())
        );
        assert_eq!(
            gs("display.resolution", "class", "wide"),
            Err(DropReason::Type)
        );
        assert_eq!(
            gs("locale.timezone", "offset", "UTC-08:00"),
            Ok("UTC-08:00".into())
        );
        assert_eq!(
            gs("locale.timezone", "offset", "Europe/Example"),
            Err(DropReason::Type)
        );
        let t = "2026-12-26T09:41:07.123Z";
        assert_eq!(gs("time.occurred", "day", t), Ok("2026-12-26".into()));
        assert_eq!(gs("time.occurred", "hour", t), Ok("2026-12-26T09Z".into()));
        assert_eq!(
            gs("time.occurred", "minute", t),
            Ok("2026-12-26T09:41Z".into())
        );
        assert_eq!(
            gs("time.occurred", "hour", "2026-12-26T09Z"),
            Ok("2026-12-26T09Z".into())
        );
        assert_eq!(
            gs("time.occurred", "minute", "2026-12-26T09Z"),
            Err(DropReason::Type)
        );
        assert_eq!(
            gs("time.occurred", "hour", "2026-12-26T09:41:07+01:00"),
            Err(DropReason::Type)
        );
        assert_eq!(
            gs("time.occurred", "day", "2026-13-01"),
            Err(DropReason::Type)
        );
    }

    #[test]
    fn unknown_rule_is_unsupported() {
        assert_eq!(gs("hw.gpu", "galaxy", "x"), Err(DropReason::Unsupported));
    }
}
