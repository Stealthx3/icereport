// SPDX-License-Identifier: MIT OR Apache-2.0
//! Safe issue markdown (spec/render.md#body, threats T40, T41). Every value from a report goes
//! inside a fenced code block whose fence is longer than any backtick run in the value, so
//! nothing in it renders: no markup, HTML, `@mentions`, `#refs` or links. The little text outside
//! blocks is icereport's own or host configuration, passed through [`inline_safe`]. The body is
//! built against a size predicate and cut only between blocks or inside a block's content,
//! never through a fence.

/// One `<details>` section: a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// The field's title (catalog title, or its id), shown in the summary line.
    pub title: String,
    /// The field id.
    pub id: String,
    /// The fence's info string: `text` or `json`.
    pub lang: &'static str,
    /// The value, verbatim.
    pub content: String,
    /// At least how many details the Caps intake left out (spec/caps.md#omitted); 0 for none.
    pub omitted: i64,
}

/// Length in UTF-16 code units, as GitHub's character limits count.
#[must_use]
pub fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// A fence longer than any run of backticks in `content` (at least three).
#[must_use]
pub fn fence_for(content: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for c in content.chars() {
        if c == '`' {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat((longest + 1).max(3))
}

/// Text that may appear outside a code block: HTML-escaped, markdown punctuation
/// backslash-escaped, `@` and `#` followed by a zero-width space (no mention, no reference) and
/// `://` broken (no autolink).
#[must_use]
pub fn inline_safe(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '@' => out.push_str("@&#8203;"),
            '#' => out.push_str("#&#8203;"),
            '\\' | '`' | '*' | '_' | '[' | ']' | '(' | ')' | '~' | '|' | '!' => {
                out.push('\\');
                out.push(c);
            }
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.replace("://", ":&#8203;//")
}

fn section(s: &Section, content: &str, truncated: bool) -> String {
    let fence = fence_for(&s.content);
    let mut body = content.to_owned();
    if truncated {
        body.push_str("\n[truncated]");
    }
    let note = if s.omitted > 0 {
        format!("_Details left out: at least {}._\n\n", s.omitted)
    } else {
        String::new()
    };
    format!(
        "\n<details><summary>{} (<code>{}</code>)</summary>\n\n{note}{fence}{}\n{body}\n{fence}\n\n</details>\n",
        inline_safe(&s.title),
        // Field ids are `[a-z0-9._]` only (the draft reader refuses others), so they need no
        // escaping, and escaping `_` would show a backslash inside <code>.
        s.id,
        s.lang,
    )
}

/// Builds `header` plus one section per field while `fits` holds. A section that doesn't fit is
/// cut inside its content (marked `[truncated]`); the fields after it are left out, and `note`
/// (given how many fields were cut or left out) is appended. Returns the body and whether
/// anything was cut.
pub fn body(
    header: &str,
    sections: &[Section],
    fits: &dyn Fn(&str) -> bool,
    note: &dyn Fn(usize) -> String,
) -> (String, bool) {
    let mut out = header.to_owned();
    for (i, s) in sections.iter().enumerate() {
        let whole = section(s, &s.content, false);
        if fits(&format!("{out}{whole}")) {
            out.push_str(&whole);
            continue;
        }
        let left = sections.len() - i;
        let tail = note(left);
        // The longest prefix of the content (whole characters) that still fits with the note.
        let chars: Vec<(usize, char)> = s.content.char_indices().collect();
        let (mut lo, mut hi) = (0usize, chars.len());
        let cut = |n: usize| chars.get(n).map_or(s.content.len(), |(b, _)| *b);
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            let candidate = format!("{out}{}{tail}", section(s, &s.content[..cut(mid)], true));
            if fits(&candidate) {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        if lo > 0 {
            out.push_str(&section(s, &s.content[..cut(lo)], true));
        }
        out.push_str(&tail);
        return (out, true);
    }
    (out, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fences_outgrow_backtick_runs() {
        assert_eq!(fence_for("plain"), "```");
        assert_eq!(fence_for("a ``` b"), "````");
        assert_eq!(fence_for("`````"), "``````");
    }

    #[test]
    fn inline_text_is_inert() {
        assert_eq!(
            inline_safe("@octocat #12 <b>[x](https://e.example)</b>"),
            "@&#8203;octocat #&#8203;12 &lt;b&gt;\\[x\\]\\(https:&#8203;//e.example\\)&lt;/b&gt;"
        );
    }

    #[test]
    fn cut_never_breaks_a_fence() {
        let s = Section {
            title: "Log".into(),
            id: "log.tail".into(),
            lang: "text",
            content: "x".repeat(500) + "```\n@here",
            omitted: 0,
        };
        let fits = |b: &str| utf16_len(b) <= 300;
        let (b, cut) = body("H\n", &[s], &fits, &|n| format!("\n_{n} cut_\n"));
        assert!(cut && utf16_len(&b) <= 300);
        assert!(b.contains("````text\n") && b.contains("[truncated]\n````\n"));
    }
}
