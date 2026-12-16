//! Core data model: severities, rules, findings, responses, reports, and sanitization.

const MAX_SANITIZED_CHARS: usize = 300;

fn is_disallowed(ch: char) -> bool {
    ch.is_control() || matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Sanitizes target-controlled text for safe terminal and report output.
///
/// Replaces control characters (C0, DEL, C1) and bidirectional override/isolate
/// characters with `U+FFFD`, and truncates inputs longer than 300 characters
/// with `'…'`.
pub fn sanitize(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_SANITIZED_CHARS * 4));
    let mut chars = s.chars();
    for ch in chars.by_ref().take(MAX_SANITIZED_CHARS) {
        if is_disallowed(ch) {
            out.push('\u{FFFD}');
        } else {
            out.push(ch);
        }
    }
    if chars.next().is_some() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_plain_ascii_unchanged() {
        assert_eq!(sanitize("max-age=31536000"), "max-age=31536000");
    }

    #[test]
    fn sanitize_replaces_esc_and_bel() {
        let out = sanitize("\x1b]0;PWNED\x07");
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\x07'));
        assert!(out.contains('\u{FFFD}'));
    }

    #[test]
    fn sanitize_replaces_c1_controls() {
        let out = sanitize("\u{9b}2J");
        assert!(!out.contains('\u{9b}'));
        assert!(out.starts_with('\u{FFFD}'));
        assert_eq!(out, "\u{FFFD}2J");
    }

    #[test]
    fn sanitize_replaces_bidi_overrides() {
        let out = sanitize("a\u{202E}b");
        assert!(!out.contains('\u{202E}'));
        assert_eq!(out, "a\u{FFFD}b");

        for ch in [
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}',
        ] {
            let s = format!("x{ch}y");
            assert_eq!(sanitize(&s), "x\u{FFFD}y");
        }
    }

    #[test]
    fn sanitize_truncates_long_input() {
        let input = "a".repeat(1000);
        let out = sanitize(&input);
        assert_eq!(out.chars().count(), 301);
        assert!(out.ends_with('…'));
    }

    #[test]
    fn sanitize_multibyte_safe() {
        let input = "é".repeat(400);
        let out = sanitize(&input);
        assert_eq!(out.chars().count(), 301);
        assert!(out.ends_with('…'));
        assert_eq!(out.chars().take(300).filter(|&c| c == 'é').count(), 300);
    }

    #[test]
    fn sanitize_empty_and_exact_boundary() {
        assert_eq!(sanitize(""), "");

        let exact = "a".repeat(300);
        let out_exact = sanitize(&exact);
        assert_eq!(out_exact.chars().count(), 300);
        assert!(!out_exact.ends_with('…'));
        assert_eq!(out_exact, exact);

        let over_by_one = "a".repeat(301);
        let out_over = sanitize(&over_by_one);
        assert_eq!(out_over.chars().count(), 301);
        assert!(out_over.ends_with('…'));
    }
}
