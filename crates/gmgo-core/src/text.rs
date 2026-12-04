//! Checks for text that ends up in front of the user: approval prompts, the
//! Touch ID sheet, the app, `gmgo` output and the audit log. Agents write
//! some of it (token labels, projects, tags), so it must not be able to hide
//! or reorder what the user reads.

use crate::{Error, Result};

/// Characters that change how text displays without being visible:
/// bidi overrides and isolates, zero-width characters, and other format
/// characters (Unicode category Cf).
pub fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Control characters (C0, DEL, C1, including the terminal escape) or
/// invisible ones, other than the newlines `multiline` allows.
pub fn has_hidden_chars(s: &str, multiline: bool) -> bool {
    s.chars()
        .any(|c| (c.is_control() && !(multiline && c == '\n')) || is_invisible(c))
}

/// Refuse text with hidden characters or longer than `max` characters.
pub fn check_display(s: &str, what: &str, max: usize, multiline: bool) -> Result<()> {
    if has_hidden_chars(s, multiline) {
        return Err(Error::InvalidConfig(format!(
            "{what} contains control or invisible characters"
        )));
    }
    if s.chars().count() > max {
        return Err(Error::InvalidConfig(format!(
            "{what} is longer than {max} characters"
        )));
    }
    Ok(())
}

/// Text from elsewhere (a command line, a process name) made safe to show:
/// hidden characters become visible escapes (`\u{202e}`, `\u{1b}`).
pub fn escape_hidden(s: &str) -> String {
    if !has_hidden_chars(s, false) {
        return s.to_string();
    }
    s.chars()
        .map(|c| {
            if c.is_control() || is_invisible(c) {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// At most `n` characters, with "…" when cut.
pub fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

/// `s` as one word for a POSIX shell: as it is when every character is
/// plain, else in single quotes.
pub fn shell_quote(s: &str) -> String {
    let plain = !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./=:@,+".contains(&b));
    if plain {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// A command line as a shell would read it, quoting what needs it. Hidden
/// characters (escapes, bidi overrides) are shown as `\u{…}`.
pub fn shell_words(args: &[String]) -> String {
    args.iter()
        .map(|a| shell_quote(&escape_hidden(a)))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_and_clipping() {
        let w = |v: &[&str]| shell_words(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(w(&["psql", "-h", "prod"]), "psql -h prod");
        assert_eq!(
            w(&["sh", "-c", "echo 'hi' $X"]),
            "sh -c 'echo '\\''hi'\\'' $X'"
        );
        assert_eq!(w(&[""]), "''");
        assert_eq!(
            shell_quote("/Users/me/.cargo/bin/gmgo"),
            "/Users/me/.cargo/bin/gmgo"
        );
        assert_eq!(shell_quote("/Users/a b/gmgo"), "'/Users/a b/gmgo'");
        assert_eq!(shell_quote("/x/it's/gmgo"), "'/x/it'\\''s/gmgo'");
        assert_eq!(clip("abc", 3), "abc");
        assert_eq!(clip("abcd", 3), "abc…");
    }

    #[test]
    fn hidden() {
        assert!(has_hidden_chars("a\u{1b}[2Kb", false));
        assert!(has_hidden_chars("read-only \u{202e}lla", false));
        assert!(has_hidden_chars("https:\u{200b}//x", false));
        assert!(has_hidden_chars("\u{85}", false));
        assert!(!has_hidden_chars("line one\nline two", true));
        assert!(has_hidden_chars("line one\nline two", false));
        assert!(!has_hidden_chars(
            "vercel: my-app (production) 한글 ✓",
            false
        ));
        assert_eq!(escape_hidden("a\u{202e}b"), "a\\u{202e}b");
        assert!(check_display("x".repeat(5).as_str(), "label", 4, false).is_err());
    }
}
