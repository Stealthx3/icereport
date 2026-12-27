// SPDX-License-Identifier: MIT OR Apache-2.0
//! Scrubber stage 1, normalize (spec/draft.md#scrubber): decode simple escapes, NFKC, strip
//! invisible characters. Defeats easy evasion such as `j\u006fhn@example.com` or a zero-width
//! space inside an address.

use unicode_normalization::UnicodeNormalization;

/// Normalizes `input` for scanning. The result is also what the payload carries.
#[must_use]
pub fn normalize(input: &str) -> String {
    // Up to three passes, so double and triple encoding (`%2540`) can't hide a character.
    let mut decoded = decode_escapes(input);
    for _ in 0..2 {
        let next = decode_escapes(&decoded);
        if next == decoded {
            break;
        }
        decoded = next;
    }
    decoded.nfkc().filter(|c| !is_invisible(*c)).collect()
}

/// Characters with no visible form that can split a token without showing (draft.md stage 1).
#[must_use]
pub fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}' | '\u{FEFF}')
}

fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'f' => Some(u32::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u32::from(b - b'A' + 10)),
        _ => None,
    }
}

fn hex_n(b: &[u8], n: usize) -> Option<u32> {
    if b.len() < n {
        return None;
    }
    b[..n]
        .iter()
        .try_fold(0u32, |acc, &d| Some(acc * 16 + hex_val(d)?))
}

/// Printable ASCII, the only results an escape is decoded to.
fn printable(cp: u32) -> Option<char> {
    if (0x21..=0x7E).contains(&cp) {
        char::from_u32(cp)
    } else {
        None
    }
}

/// One pass over `\uXXXX`, `\xXX` and `%XX`; an escape is decoded only when it yields printable
/// ASCII, so text that merely contains a backslash or percent sign is left alone.
fn decode_escapes(input: &str) -> String {
    let b = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut run = 0;
    while i < b.len() {
        let decoded = match b[i] {
            b'\\' if b.get(i + 1) == Some(&b'u') => {
                hex_n(&b[i + 2..], 4).and_then(printable).map(|c| (c, 6))
            }
            b'\\' if b.get(i + 1) == Some(&b'x') => {
                hex_n(&b[i + 2..], 2).and_then(printable).map(|c| (c, 4))
            }
            b'\\' if b.get(i + 1) == Some(&b'/') => Some(('/', 2)),
            b'%' => hex_n(&b[i + 1..], 2).and_then(printable).map(|c| (c, 3)),
            _ => None,
        };
        if let Some((c, len)) = decoded {
            out.push_str(&input[run..i]);
            out.push(c);
            i += len;
            run = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&input[run..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_escapes_to_printable_ascii_only() {
        assert_eq!(normalize("j\\u006fhn%40example.com"), "john@example.com");
        assert_eq!(normalize("a\\x41b"), "aAb");
        assert_eq!(normalize("100%"), "100%");
        assert_eq!(normalize("50%20off"), "50%20off"); // %20 is a space: not decoded
        assert_eq!(normalize("C:\\users\\x"), "C:\\users\\x");
        assert_eq!(normalize("\\u000a"), "\\u000a");
        assert_eq!(normalize("%2541"), "A"); // up to three passes
        assert_eq!(normalize("%252541"), "A");
        assert_eq!(normalize("http:\\/\\/x"), "http://x");
    }

    #[test]
    fn nfkc_and_invisible_characters() {
        assert_eq!(normalize("ｊｏｈｎ＠example.com"), "john@example.com");
        assert_eq!(normalize("jo\u{200B}hn"), "john");
        assert_eq!(normalize("\u{FEFF}a\u{00AD}b"), "ab");
        assert_eq!(normalize("ﬁle"), "file");
    }
}
