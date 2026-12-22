//! Core data model: severities, rules, findings, responses, reports, and sanitization.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use url::Url;

use crate::error::ScanError;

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

fn is_scheme_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

fn is_url_boundary(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'[' | b'(' | b'<' | b'=' | b',')
}

fn find_scheme_sep(s: &str, from: usize) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        let rem = &s[i..];
        if rem.starts_with(":/") || rem.starts_with(";/") {
            let mut start = i;
            while start > 0 && is_scheme_char(bytes[start - 1]) {
                start -= 1;
            }
            let scheme_len = i - start;
            let mut sep_end = i + 1;
            while sep_end < bytes.len() && bytes[sep_end] == b'/' {
                sep_end += 1;
            }
            let slash_count = sep_end - (i + 1);
            let min_len = if slash_count >= 2 && rem.starts_with(":/") {
                1
            } else {
                2
            };
            let valid_start = start == 0 || is_url_boundary(bytes[start - 1]);
            if valid_start && scheme_len >= min_len && bytes[start].is_ascii_alphabetic() {
                return Some((start, sep_end));
            }
        } else if rem.starts_with("//") {
            let mut start = i;
            while start > 0 && is_scheme_char(bytes[start - 1]) {
                start -= 1;
            }
            let prefix = &s[start..i];
            let valid_boundary = i == 0 || (is_url_boundary(bytes[i - 1]) && bytes[i - 1] != b':');
            let mistyped_http = (start == 0 || is_url_boundary(bytes[start - 1]))
                && (prefix.eq_ignore_ascii_case("http") || prefix.eq_ignore_ascii_case("https"));
            if valid_boundary || mistyped_http {
                let mut sep_end = i + 2;
                while sep_end < bytes.len() && bytes[sep_end] == b'/' {
                    sep_end += 1;
                }
                return Some((if mistyped_http { start } else { i }, sep_end));
            }
        }
        // Advance to next UTF-8 char boundary.
        i += s[i..].chars().next().map_or(1, char::len_utf8);
    }
    None
}

fn find_last_at_or_pct40(s: &str) -> Option<usize> {
    let at_end = s.rfind('@').map(|p| p + 1);
    let pct_end = s
        .as_bytes()
        .windows(3)
        .rposition(|w| w == b"%40")
        .map(|p| p + 3);
    match (at_end, pct_end) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

fn find_first_at_or_pct40(s: &str) -> Option<usize> {
    let at_end = s.find('@').map(|p| p + 1);
    let pct_end = s
        .as_bytes()
        .windows(3)
        .position(|w| w == b"%40")
        .map(|p| p + 3);
    match (at_end, pct_end) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn has_non_port_colon(s: &str) -> bool {
    let rest = if let Some(after_open) = s.strip_prefix('[') {
        let Some((_, after_close)) = after_open.split_once(']') else {
            return true;
        };
        if after_close.is_empty() {
            return false;
        }
        let Some(port) = after_close.strip_prefix(':') else {
            return true;
        };
        return port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err();
    } else {
        s
    };

    let Some((host, port)) = rest.split_once(':') else {
        return false;
    };
    host.is_empty()
        || port.contains(':')
        || port.is_empty()
        || !port.bytes().all(|b| b.is_ascii_digit())
        || port.parse::<u16>().is_err()
}

fn redact_authority_tail(tail: &str) -> String {
    let delim_pos = tail.find(['/', '?', '#']).unwrap_or(tail.len());
    let before_delim = &tail[..delim_pos];

    let cut = if let Some(end) = find_last_at_or_pct40(before_delim) {
        Some(end)
    } else if has_non_port_colon(before_delim)
        && let Some(first_end) = find_first_at_or_pct40(tail)
    {
        let host_end = tail[first_end..]
            .find(['/', '?', '#'])
            .map_or(tail.len(), |p| first_end + p);
        find_last_at_or_pct40(&tail[..host_end])
    } else {
        None
    };

    if let Some(end) = cut {
        let marker_len = if tail[..end].ends_with('@') { 1 } else { 3 };
        if tail[..end - marker_len].ends_with("[REDACTED]") {
            return tail.to_string();
        }
        return format!("[REDACTED]@{}", &tail[end..]);
    }
    tail.to_string()
}

fn is_escaped(s: &str, idx: usize) -> bool {
    let bytes = s.as_bytes();
    let mut backslashes = 0usize;
    let mut i = idx;
    while i > 0 && bytes[i - 1] == b'\\' {
        backslashes += 1;
        i -= 1;
    }
    backslashes % 2 == 1
}

fn find_closing_quote(s: &str, from: usize, quote: char) -> Option<usize> {
    let mut i = from;
    while let Some(rel) = s[i..].find(quote) {
        let pos = i + rel;
        if quote == '"' && is_escaped(s, pos) {
            i = pos + 1;
            continue;
        }
        return Some(pos);
    }
    None
}

fn is_closing_quote_boundary(b: u8) -> bool {
    is_url_boundary(b) || matches!(b, b']' | b')' | b'>' | b':' | b';' | b'}')
}

fn next_wrapper_quote(
    s: &str,
    plain_start: usize,
    mut scan: usize,
) -> Option<(usize, Option<usize>)> {
    let bytes = s.as_bytes();
    while let Some(rel_q) = s[scan..].find(['"', '\'']) {
        let q_idx = scan + rel_q;
        let quote = bytes[q_idx] as char;
        if quote == '"' && is_escaped(s, q_idx) {
            scan = q_idx + 1;
            continue;
        }
        let open_ok = q_idx == plain_start
            || is_url_boundary(bytes[q_idx - 1])
            || (q_idx == plain_start + 1 && bytes[q_idx - 1] == b':');
        let close = find_closing_quote(s, q_idx + 1, quote);
        let close_ok =
            close.is_none_or(|c| c + 1 == s.len() || is_closing_quote_boundary(bytes[c + 1]));
        if open_ok && close_ok {
            return Some((q_idx, close));
        }
        scan = q_idx + 1;
    }
    None
}

fn redact_quoted_or_raw(s: &str) -> String {
    if !s.contains('"') && !s.contains('\'') {
        return redact_authority_tail(s);
    }

    let mut out = String::with_capacity(s.len());
    let mut plain_start = 0;
    let mut scan = 0;
    while let Some((q_idx, close)) = next_wrapper_quote(s, plain_start, scan) {
        let quote = s.as_bytes()[q_idx] as char;
        out.push_str(&redact_authority_tail(&s[plain_start..q_idx]));
        out.push(quote);
        if let Some(c) = close {
            out.push_str(&redact_authority_tail(&s[q_idx + 1..c]));
            out.push(quote);
            plain_start = c + 1;
            scan = c + 1;
        } else {
            out.push_str(&redact_authority_tail(&s[q_idx + 1..]));
            plain_start = s.len();
            break;
        }
    }
    if plain_start < s.len() {
        out.push_str(&redact_authority_tail(&s[plain_start..]));
    }
    out
}

fn should_skip_mistyped_sep(line: &str, cursor: usize, sep_start: usize, sep_end: usize) -> bool {
    let sep = &line[sep_start..sep_end];
    if sep.contains(":/") || sep.starts_with("//") {
        return false;
    }

    let prefix = &line[cursor..sep_start];
    let mut plain_start = 0;
    let mut in_quote = None;
    while let Some((q_idx, close)) = next_wrapper_quote(prefix, plain_start, plain_start) {
        if let Some(c) = close {
            plain_start = c + 1;
        } else {
            in_quote = Some(prefix.as_bytes()[q_idx] as char);
            plain_start = q_idx + 1;
            break;
        }
    }

    let active = &prefix[plain_start..];
    if find_first_at_or_pct40(active).is_some() {
        return false;
    }
    let delim_pos = active.find(['/', '?', '#']).unwrap_or(active.len());
    if !has_non_port_colon(&active[..delim_pos]) {
        return false;
    }

    let tail_bound = in_quote
        .and_then(|q| find_closing_quote(line, sep_end, q))
        .unwrap_or(line.len());
    find_first_at_or_pct40(&line[sep_end..tail_bound]).is_some()
}

fn redact_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0;
    let mut search_from = 0;

    while let Some((sep_start, sep_end)) = find_scheme_sep(line, search_from) {
        if should_skip_mistyped_sep(line, cursor, sep_start, sep_end) {
            search_from = sep_end;
            continue;
        }
        out.push_str(&redact_quoted_or_raw(&line[cursor..sep_start]));
        out.push_str(&line[sep_start..sep_end]);
        let quote = (sep_start > 0)
            .then(|| line.as_bytes()[sep_start - 1])
            .filter(|&b| matches!(b, b'"' | b'\''))
            .map(|b| b as char);
        if let Some(q_pos) = quote.and_then(|q| find_closing_quote(line, sep_end, q)) {
            out.push_str(&redact_authority_tail(&line[sep_end..q_pos]));
            out.push(line.as_bytes()[q_pos] as char);
            cursor = q_pos + 1;
        } else {
            out.push_str(&redact_authority_tail(&line[sep_end..]));
            cursor = line.len();
        }
        search_from = cursor;
    }

    if cursor < line.len() {
        out.push_str(&redact_quoted_or_raw(&line[cursor..]));
    }
    out
}

/// Redacts any `userinfo@` segment in a target URL or error string so credentials are never echoed.
pub fn redact_userinfo(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (idx, line) in s.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&redact_line(line));
    }
    out
}

/// Severity level of a finding or rule, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational observation.
    Info,
    /// Low-severity issue.
    Low,
    /// Medium-severity issue.
    Medium,
    /// High-severity issue.
    High,
    /// Critical-severity issue.
    Critical,
}

impl Severity {
    /// Returns the lowercase canonical string representation of this severity.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Maps this severity to a SARIF 2.1.0 result level.
    pub const fn sarif_level(self) -> &'static str {
        match self {
            Self::Info => "note",
            Self::Low | Self::Medium => "warning",
            Self::High | Self::Critical => "error",
        }
    }

    /// Maps this severity to a GitHub code-scanning `security-severity` score string.
    pub const fn security_score(self) -> &'static str {
        match self {
            Self::Info => "0.1",
            Self::Low => "3.0",
            Self::Medium => "5.5",
            Self::High => "7.5",
            Self::Critical => "9.5",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing a [`Severity`] from a string fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseSeverityError(String);

impl fmt::Display for ParseSeverityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid severity '{}': expected info, low, medium, high, or critical",
            self.0
        )
    }
}

impl std::error::Error for ParseSeverityError {}

impl FromStr for Severity {
    type Err = ParseSeverityError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("info") {
            Ok(Self::Info)
        } else if trimmed.eq_ignore_ascii_case("low") {
            Ok(Self::Low)
        } else if trimmed.eq_ignore_ascii_case("medium") {
            Ok(Self::Medium)
        } else if trimmed.eq_ignore_ascii_case("high") {
            Ok(Self::High)
        } else if trimmed.eq_ignore_ascii_case("critical") {
            Ok(Self::Critical)
        } else {
            Err(ParseSeverityError(sanitize(trimmed)))
        }
    }
}

impl<'de> Deserialize<'de> for Severity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        s.parse::<Self>().map_err(serde::de::Error::custom)
    }
}

/// Static definition of an audit rule in the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// Stable rule identifier (for example `"WSA-HSTS-001"`).
    pub id: &'static str,
    /// Short human-readable title.
    pub title: &'static str,
    /// Default severity when this rule triggers.
    pub severity: Severity,
    /// Documentation or specification URL (`https://`).
    pub reference: &'static str,
    /// Concise remediation guidance.
    pub fix: &'static str,
}

impl Rule {
    /// Builds a [`Finding`] from this rule, sanitizing `detail`.
    pub fn finding(&'static self, detail: impl AsRef<str>) -> Finding {
        Finding::new(self, detail)
    }
}

/// A single security finding emitted for a scanned target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Identifier of the rule that produced this finding.
    pub rule_id: &'static str,
    /// Effective severity of this finding (may override the rule default).
    pub severity: Severity,
    /// Short human-readable title copied from the rule.
    pub title: &'static str,
    /// Sanitized explanation of the observed issue.
    pub detail: String,
    /// Documentation or specification URL copied from the rule.
    pub reference: &'static str,
    /// Concise remediation guidance copied from the rule.
    pub fix: &'static str,
    /// Stable per-target deduplication key (cookie name, header name, or empty).
    #[serde(skip)]
    pub key: String,
}

impl Finding {
    /// Creates a new finding from a rule and detail string, sanitizing `detail`.
    pub fn new(rule: &'static Rule, detail: impl AsRef<str>) -> Self {
        Self {
            rule_id: rule.id,
            severity: rule.severity,
            title: rule.title,
            detail: sanitize(detail.as_ref()),
            reference: rule.reference,
            fix: rule.fix,
            key: String::new(),
        }
    }

    /// Returns this finding with its severity overridden.
    pub fn with_severity(mut self, s: Severity) -> Self {
        self.severity = s;
        self
    }

    /// Returns this finding with its deduplication key set and sanitized.
    pub fn with_key(mut self, key: impl AsRef<str>) -> Self {
        self.key = sanitize(key.as_ref());
        self
    }
}

/// Metadata from a single HTTP response hop, without body bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseData {
    /// Final or hop URL of this response.
    pub url: Url,
    /// HTTP status code.
    pub status: u16,
    /// Response headers with lower-cased names, preserving order and duplicates.
    pub headers: Vec<(String, String)>,
}

impl ResponseData {
    /// Creates a `ResponseData`, normalizing all header names to lowercase.
    pub fn new(url: Url, status: u16, headers: Vec<(String, String)>) -> Self {
        let headers = headers
            .into_iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value))
            .collect();
        Self {
            url,
            status,
            headers,
        }
    }

    /// Returns the first header value matching `name` (case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Yields all header values matching `name` (case-insensitive) in order.
    pub fn header_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns `true` if this response URL uses the `https` scheme.
    pub fn is_https(&self) -> bool {
        self.url.scheme().eq_ignore_ascii_case("https")
    }
}

/// Complete audit outcome for a single target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TargetReport {
    /// Target input string as requested.
    pub target: String,
    /// Final URL reached after redirects, if HTTP fetch succeeded.
    pub final_url: Option<String>,
    /// Deduplicated, sorted findings for this target.
    pub findings: Vec<Finding>,
    /// Sanitized error message when the target could not be scanned.
    pub error: Option<String>,
}

impl TargetReport {
    /// Builds a failed report for `target` with redacted userinfo and a sanitized error string.
    pub fn failed(target: impl Into<String>, err: &ScanError) -> Self {
        let target_raw = target.into();
        Self {
            target: sanitize(&redact_userinfo(&target_raw)),
            final_url: None,
            findings: Vec::new(),
            error: Some(sanitize(&redact_userinfo(&err.to_string()))),
        }
    }

    /// Returns the highest severity among all findings in this report, if any.
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    use super::ResponseData;
    use url::Url;

    pub(crate) fn resp(headers: &[(&str, &str)]) -> ResponseData {
        let url = Url::parse("https://t.test/").expect("valid constant test URL");
        let headers = headers
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        ResponseData::new(url, 200, headers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_RULE: Rule = Rule {
        id: "WSA-TEST-001",
        title: "Test rule",
        severity: Severity::Medium,
        reference: "https://example.com/ref",
        fix: "Fix it.",
    };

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

    #[test]
    fn severity_ordering() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn severity_from_str_case_insensitive() {
        assert_eq!("info".parse::<Severity>(), Ok(Severity::Info));
        assert_eq!("Low".parse::<Severity>(), Ok(Severity::Low));
        assert_eq!("medium".parse::<Severity>(), Ok(Severity::Medium));
        assert_eq!("HIGH".parse::<Severity>(), Ok(Severity::High));
        assert_eq!("Critical".parse::<Severity>(), Ok(Severity::Critical));
        assert!("bogus".parse::<Severity>().is_err());
    }

    #[test]
    fn sarif_level_mapping() {
        assert_eq!(Severity::Info.sarif_level(), "note");
        assert_eq!(Severity::Low.sarif_level(), "warning");
        assert_eq!(Severity::Medium.sarif_level(), "warning");
        assert_eq!(Severity::High.sarif_level(), "error");
        assert_eq!(Severity::Critical.sarif_level(), "error");
    }

    #[test]
    fn info_security_score_is_0_1() {
        assert_eq!(Severity::Info.security_score(), "0.1");
        assert_eq!(Severity::Low.security_score(), "3.0");
        assert_eq!(Severity::Medium.security_score(), "5.5");
        assert_eq!(Severity::High.security_score(), "7.5");
        assert_eq!(Severity::Critical.security_score(), "9.5");
    }

    #[test]
    fn finding_detail_is_sanitized() {
        let finding = TEST_RULE.finding("a\x1bb");
        assert!(!finding.detail.contains('\x1b'));
        assert_eq!(finding.detail, "a\u{FFFD}b");
    }

    #[test]
    fn finding_key_is_sanitized() {
        let finding = TEST_RULE.finding("ok").with_key("hdr\u{9b}name\x07");
        assert!(!finding.key.contains('\u{9b}'));
        assert!(!finding.key.contains('\x07'));
        assert_eq!(finding.key, "hdr\u{FFFD}name\u{FFFD}");
    }

    #[test]
    fn header_lookup_case_insensitive() {
        let r = test_util::resp(&[("Content-Type", "text/html")]);
        assert_eq!(r.header("content-type"), Some("text/html"));
        assert_eq!(r.header("CONTENT-TYPE"), Some("text/html"));
        assert_eq!(r.header("x-missing"), None);
        assert!(r.is_https());
    }

    #[test]
    fn header_all_preserves_order_and_duplicates() {
        let r = test_util::resp(&[
            ("Set-Cookie", "a=1; Secure"),
            ("X-Other", "ignored"),
            ("set-cookie", "b=2; HttpOnly"),
            ("SET-COOKIE", "a=1; Secure"),
        ]);
        let vals: Vec<&str> = r.header_all("Set-Cookie").collect();
        assert_eq!(vals, vec!["a=1; Secure", "b=2; HttpOnly", "a=1; Secure"]);
    }

    #[test]
    fn max_severity_none_when_empty() {
        let report = TargetReport {
            target: "https://t.test/".to_string(),
            final_url: Some("https://t.test/".to_string()),
            findings: Vec::new(),
            error: None,
        };
        assert_eq!(report.max_severity(), None);
    }

    #[test]
    fn max_severity_picks_highest() {
        let report = TargetReport {
            target: "https://t.test/".to_string(),
            final_url: Some("https://t.test/".to_string()),
            findings: vec![
                TEST_RULE.finding("a").with_severity(Severity::Low),
                TEST_RULE.finding("b").with_severity(Severity::High),
                TEST_RULE.finding("c").with_severity(Severity::Info),
            ],
            error: None,
        };
        assert_eq!(report.max_severity(), Some(Severity::High));
    }

    #[test]
    fn finding_json_has_no_key_field() {
        let finding = TEST_RULE.finding("detail").with_key("cookie_name");
        let value = serde_json::to_value(finding).expect("Finding should serialize to JSON");
        let obj = value
            .as_object()
            .expect("Finding should serialize as object");
        assert!(!obj.contains_key("key"));
        assert_eq!(obj.get("severity").and_then(|v| v.as_str()), Some("medium"));
    }

    #[test]
    fn target_report_failed_sanitizes_error() {
        let err = ScanError::Dns("lookup failed for \x1b]0;PWNED\x07\u{9b}2Jhost".to_string());
        let report = TargetReport::failed("https://example.test/", &err);
        assert_eq!(report.target, "https://example.test/");
        assert!(report.final_url.is_none());
        assert!(report.findings.is_empty());
        let msg = report.error.as_deref().expect("error should be Some");
        assert!(!msg.contains('\x1b'));
        assert!(!msg.contains('\x07'));
        assert!(!msg.contains('\u{9b}'));
        assert!(msg.contains('\u{FFFD}'));
    }

    #[test]
    fn redact_userinfo_strips_credentials_and_preserves_path_at() {
        assert_eq!(
            redact_userinfo("http://alice:hunter2@127.0.0.1:1/"),
            "http://[REDACTED]@127.0.0.1:1/"
        );
        assert_eq!(
            redact_userinfo("https://alice:p@ss@example.com/@profile"),
            "https://[REDACTED]@example.com/@profile"
        );
        assert_eq!(
            redact_userinfo("alice:hunter2@example.com/app"),
            "[REDACTED]@example.com/app"
        );
        assert_eq!(
            redact_userinfo("https://example.com/@alice?email=a@b"),
            "https://example.com/@alice?email=a@b"
        );
        assert_eq!(
            redact_userinfo("http://alice:hu#nter2@host:1/"),
            "http://[REDACTED]@host:1/"
        );
        assert_eq!(
            redact_userinfo("http://alice:hu?nter2@host:1/"),
            "http://[REDACTED]@host:1/"
        );
        assert_eq!(
            redact_userinfo("http://alice:hu/nter2@host:1/"),
            "http://[REDACTED]@host:1/"
        );
        assert_eq!(redact_userinfo("//alice:hunter2@host"), "//[REDACTED]@host");
        assert_eq!(
            redact_userinfo("http:/alice:hunter2@host"),
            "http:/[REDACTED]@host"
        );
        assert_eq!(redact_userinfo("alice:hun ter2@host"), "[REDACTED]@host");
        assert_eq!(
            redact_userinfo("http://alice:hunter2%40host:1"),
            "http://[REDACTED]@host:1"
        );
        assert_eq!(
            redact_userinfo("http//alice:hunter2@host"),
            "http//[REDACTED]@host"
        );
        assert_eq!(
            redact_userinfo("https//alice:hunter2@host/app"),
            "https//[REDACTED]@host/app"
        );
        assert_eq!(
            redact_userinfo("https;//alice:hunter2@host"),
            "https;//[REDACTED]@host"
        );
        assert_eq!(
            redact_userinfo("http:///alice:hunter2@host"),
            "http:///[REDACTED]@host"
        );
        assert_eq!(
            redact_userinfo("http:////alice:hunter2@host"),
            "http:////[REDACTED]@host"
        );
        assert_eq!(
            redact_userinfo("https://example.com/http//foo@bar"),
            "https://example.com/http//foo@bar"
        );
    }

    #[test]
    fn redaction_no_regression_vs_main() {
        for s in [
            "u:hunter2@host/?next=http//x",
            "u:hunter2@host?n=https//x",
            "u:hunter2@host/,http//x",
            "u:hunter2@host/?next=ab;/x",
            "u:hunter2@host/?next=//x",
            "u:hunter2@host/?next=http://x",
            r#"targets = ["u:hunter2@h", "http//x" "y"]"#,
            r#"targets = ["u:hunter2@h" "https;//x"]"#,
            r#"targets = ["http//a:b@h", "u:hunter2@h2"]"#,
            "u:hunter2,http//@host",
            "u:hunter2=http//@host",
            "u:hunter2 https;//x@host",
            "u:x,hunter2;/@host",
            "u:hunter2,ab;/@host",
            "u:hunter2(http//x@host",
            r#"targets = ["u:hunter2,http//@h" "y"]"#,
            r#"u:"hunter2"@host"#,
            r#"targets = ["u:\"hunter2\"@h" "y"]"#,
        ] {
            let out = redact_userinfo(s);
            assert!(!out.contains("hunter2"), "leaked in {s:?} -> {out:?}");
            assert!(
                out.contains("[REDACTED]@"),
                "missing marker in {s:?} -> {out:?}"
            );
        }
    }

    #[test]
    fn target_report_failed_redacts_userinfo() {
        let err = ScanError::InvalidTarget(
            "http://alice:hunter2@127.0.0.1:99999/: invalid port".to_string(),
        );
        let report = TargetReport::failed("http://alice:hunter2@127.0.0.1:99999/", &err);
        assert!(!report.target.contains("alice"));
        assert!(!report.target.contains("hunter2"));
        let msg = report.error.as_deref().expect("error should be Some");
        assert!(!msg.contains("alice"));
        assert!(!msg.contains("hunter2"));
    }
}
