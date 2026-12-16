//! HTTP Strict Transport Security (HSTS) parser and checks.

use std::collections::HashSet;

use crate::model::{Finding, ResponseData, Severity};
use crate::rules;

const SIX_MONTHS_SECS: u64 = 15_768_000;
const ONE_YEAR_SECS: u64 = 31_536_000;

/// Parsed directives from a `Strict-Transport-Security` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Hsts {
    /// Parsed `max-age` value in seconds (saturating at `u64::MAX`), if valid.
    pub max_age: Option<u64>,
    /// Whether `includeSubDomains` was present.
    pub include_subdomains: bool,
    /// Whether `preload` was present.
    pub preload: bool,
    /// Whether any directive name appeared more than once.
    pub duplicate: bool,
}

fn parse_max_age(raw: &str) -> Option<u64> {
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw);
    if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut acc: u64 = 0;
    for b in inner.bytes() {
        acc = acc.saturating_mul(10).saturating_add(u64::from(b - b'0'));
    }
    Some(acc)
}

/// Parses a `Strict-Transport-Security` header value.
pub fn parse(value: &str) -> Hsts {
    let mut hsts = Hsts::default();
    let mut seen = HashSet::new();

    for part in value.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (name, val) = match part.split_once('=') {
            Some((n, v)) => (n.trim(), Some(v.trim())),
            None => (part, None),
        };
        let name_lower = name.to_ascii_lowercase();
        if !seen.insert(name_lower.clone()) {
            hsts.duplicate = true;
            continue;
        }
        match name_lower.as_str() {
            "max-age" => {
                if let Some(raw_val) = val {
                    hsts.max_age = parse_max_age(raw_val);
                }
            }
            "includesubdomains" if val.is_none() => {
                hsts.include_subdomains = true;
            }
            "preload" if val.is_none() => {
                hsts.preload = true;
            }
            _ => {}
        }
    }

    hsts
}

/// Evaluates HSTS posture for a single HTTP response.
pub fn check(resp: &ResponseData) -> Vec<Finding> {
    if !resp.is_https() {
        return Vec::new();
    }

    let host_key = resp.url.host_str().unwrap_or_default();
    let Some(raw) = resp.header("strict-transport-security") else {
        return vec![
            rules::HSTS_MISSING
                .finding(format!(
                    "No Strict-Transport-Security header on {}",
                    resp.url
                ))
                .with_key(host_key),
        ];
    };

    let parsed = parse(raw);
    let (Some(max_age), false) = (parsed.max_age, parsed.duplicate) else {
        return vec![
            rules::HSTS_INVALID
                .finding(format!(
                    "Invalid Strict-Transport-Security header on {}: {raw}",
                    resp.url
                ))
                .with_key(host_key),
        ];
    };

    let mut findings = Vec::new();

    if max_age == 0 {
        findings.push(
            rules::HSTS_SHORT_MAX_AGE
                .finding(format!("HSTS max-age=0 disables HSTS on {}", resp.url))
                .with_severity(Severity::Medium)
                .with_key(host_key),
        );
    } else if max_age < SIX_MONTHS_SECS {
        findings.push(
            rules::HSTS_SHORT_MAX_AGE
                .finding(format!(
                    "HSTS max-age={max_age}s is shorter than 6 months ({SIX_MONTHS_SECS}s) on {}",
                    resp.url
                ))
                .with_key(host_key),
        );
    }

    if !parsed.include_subdomains {
        findings.push(
            rules::HSTS_NO_INCLUDE_SUBDOMAINS
                .finding(format!(
                    "HSTS header omits includeSubDomains on {}",
                    resp.url
                ))
                .with_key(host_key),
        );
    }

    if parsed.preload && (max_age < ONE_YEAR_SECS || !parsed.include_subdomains) {
        findings.push(
            rules::HSTS_PRELOAD_NOT_ELIGIBLE
                .finding(format!(
                    "HSTS declares preload on {} without max-age >= {ONE_YEAR_SECS} and includeSubDomains",
                    resp.url
                ))
                .with_key(host_key),
        );
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Severity, test_util::resp};
    use url::Url;

    #[test]
    fn missing_header_is_hsts001() {
        let r = resp(&[]);
        let findings = check(&r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-HSTS-001");
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn http_response_ignored() {
        let r = ResponseData::new(Url::parse("http://t.test/").unwrap(), 200, Vec::new());
        assert!(check(&r).is_empty());
    }

    #[test]
    fn good_header_no_findings() {
        let r = resp(&[(
            "Strict-Transport-Security",
            "max-age=63072000; includeSubDomains; preload",
        )]);
        assert!(check(&r).is_empty());
    }

    #[test]
    fn short_max_age_is_low() {
        let r = resp(&[(
            "Strict-Transport-Security",
            "max-age=86400; includeSubDomains",
        )]);
        let findings = check(&r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-HSTS-002");
        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[test]
    fn max_age_zero_is_medium() {
        let r = resp(&[("Strict-Transport-Security", "max-age=0; includeSubDomains")]);
        let findings = check(&r);
        let f = findings
            .iter()
            .find(|f| f.rule_id == "WSA-HSTS-002")
            .expect("expected WSA-HSTS-002");
        assert_eq!(f.severity, Severity::Medium);
    }

    #[test]
    fn no_include_subdomains_is_info() {
        let r = resp(&[("Strict-Transport-Security", "max-age=31536000")]);
        let findings = check(&r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-HSTS-003");
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn preload_not_eligible() {
        let r = resp(&[("Strict-Transport-Security", "max-age=31536000; preload")]);
        let findings = check(&r);
        assert!(findings.iter().any(|f| f.rule_id == "WSA-HSTS-004"));
        assert!(findings.iter().any(|f| f.rule_id == "WSA-HSTS-003"));

        let short_preload = resp(&[(
            "Strict-Transport-Security",
            "max-age=15768000; includeSubDomains; preload",
        )]);
        let findings2 = check(&short_preload);
        assert!(findings2.iter().any(|f| f.rule_id == "WSA-HSTS-004"));
    }

    #[test]
    fn quoted_max_age_accepted() {
        let r = resp(&[(
            "Strict-Transport-Security",
            "max-age=\"31536000\"; includeSubDomains",
        )]);
        assert!(check(&r).is_empty());
    }

    #[test]
    fn duplicate_max_age_is_invalid() {
        let r = resp(&[(
            "Strict-Transport-Security",
            "max-age=0; max-age=63072000; includeSubDomains",
        )]);
        let findings = check(&r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-HSTS-005");
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn overflowing_max_age_saturates() {
        let parsed = parse("max-age=99999999999999999999999; includeSubDomains");
        assert_eq!(parsed.max_age, Some(u64::MAX));
        assert!(!parsed.duplicate);
        assert!(parsed.include_subdomains);

        let r = resp(&[(
            "Strict-Transport-Security",
            "max-age=99999999999999999999999; includeSubDomains",
        )]);
        let findings = check(&r);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-HSTS-005"));
        assert!(findings.is_empty());
    }

    #[test]
    fn garbage_is_invalid() {
        let r = resp(&[("Strict-Transport-Security", "foo")]);
        let findings = check(&r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-HSTS-005");
    }

    #[test]
    fn edge_cases_empty_trailing_whitespace_negative() {
        // Empty value -> HSTS-005
        let empty = resp(&[("Strict-Transport-Security", "")]);
        assert_eq!(check(&empty)[0].rule_id, "WSA-HSTS-005");

        // Trailing semicolon and whitespace around '=' -> valid
        let trailing = resp(&[(
            "Strict-Transport-Security",
            " max-age = 31536000 ; includeSubDomains ; ",
        )]);
        assert!(check(&trailing).is_empty());

        // Negative max-age -> invalid (HSTS-005)
        let negative = resp(&[("Strict-Transport-Security", "max-age=-1; includeSubDomains")]);
        assert_eq!(check(&negative)[0].rule_id, "WSA-HSTS-005");

        // Duplicate includeSubDomains -> invalid (HSTS-005)
        let dup_sub = resp(&[(
            "Strict-Transport-Security",
            "max-age=31536000; includeSubDomains; includesubdomains",
        )]);
        assert_eq!(check(&dup_sub)[0].rule_id, "WSA-HSTS-005");

        // Only the first HSTS header is used
        let two_headers = resp(&[
            (
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            ),
            ("Strict-Transport-Security", "max-age=0"),
        ]);
        assert!(check(&two_headers).is_empty());
    }
}
