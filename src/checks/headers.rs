//! General security header checks.

use std::collections::BTreeSet;

use crate::checks::csp;
use crate::model::{Finding, ResponseData, Rule};
use crate::rules;

const RECOGNISED_REFERRER_POLICIES: &[&str] = &[
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
];

const OPTIONAL_ISOLATION_HEADERS: &[(&str, &Rule, &str)] = &[
    (
        "permissions-policy",
        &rules::HDR_PERMISSIONS_POLICY_MISSING,
        "Permissions-Policy header is missing",
    ),
    (
        "cross-origin-opener-policy",
        &rules::HDR_COOP_MISSING,
        "Cross-Origin-Opener-Policy header is missing",
    ),
    (
        "cross-origin-embedder-policy",
        &rules::HDR_COEP_MISSING,
        "Cross-Origin-Embedder-Policy header is missing",
    ),
    (
        "cross-origin-resource-policy",
        &rules::HDR_CORP_MISSING,
        "Cross-Origin-Resource-Policy header is missing",
    ),
];

fn check_nosniff(resp: &ResponseData, findings: &mut Vec<Finding>) {
    match resp.header("x-content-type-options") {
        Some(val) if val.trim().eq_ignore_ascii_case("nosniff") => {}
        Some(val) => {
            findings.push(rules::HDR_NOSNIFF_MISSING.finding(format!(
                "X-Content-Type-Options is '{val}' instead of 'nosniff'"
            )));
        }
        None => {
            findings.push(
                rules::HDR_NOSNIFF_MISSING.finding("X-Content-Type-Options header is missing"),
            );
        }
    }
}

fn check_clickjacking(resp: &ResponseData, findings: &mut Vec<Finding>) {
    let csp_headers: Vec<&str> = resp.header_all("content-security-policy").collect();
    let policies = csp::parse_header_list(&csp_headers);
    if policies.iter().any(csp::Policy::has_frame_ancestors) {
        return;
    }

    let xfo_values: Vec<&str> = resp.header_all("x-frame-options").collect();
    let mut tokens = BTreeSet::new();
    for raw in &xfo_values {
        for part in raw.split(',') {
            let tok = part.trim().to_ascii_lowercase();
            if !tok.is_empty() {
                tokens.insert(tok);
            }
        }
    }

    let xfo_ok = tokens.len() == 1 && (tokens.contains("deny") || tokens.contains("sameorigin"));
    if !xfo_ok {
        let detail = if xfo_values.is_empty() {
            "No CSP frame-ancestors directive or X-Frame-Options header".to_string()
        } else {
            format!(
                "No CSP frame-ancestors directive and X-Frame-Options ({}) does not provide valid clickjacking protection",
                xfo_values.join(", ")
            )
        };
        findings.push(rules::HDR_CLICKJACKING_MISSING.finding(detail));
    }
}

fn check_referrer_policy(resp: &ResponseData, findings: &mut Vec<Finding>) {
    let effective = resp
        .header_all("referrer-policy")
        .flat_map(|h| h.split(','))
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|tok| RECOGNISED_REFERRER_POLICIES.contains(&tok.as_str()))
        .last();

    match effective.as_deref() {
        None => {
            let detail = if resp.header("referrer-policy").is_some() {
                "Referrer-Policy header contains no recognised policy token"
            } else {
                "Referrer-Policy header is missing"
            };
            findings.push(rules::HDR_REFERRER_POLICY_MISSING.finding(detail));
        }
        Some(tok @ ("unsafe-url" | "no-referrer-when-downgrade")) => {
            findings.push(rules::HDR_REFERRER_POLICY_UNSAFE.finding(format!(
                "Referrer-Policy resolves to '{tok}', which may leak full URLs"
            )));
        }
        Some(_) => {}
    }
}

/// Evaluates general security headers for a single HTTP response.
pub fn check(resp: &ResponseData) -> Vec<Finding> {
    let mut findings = Vec::new();

    check_nosniff(resp, &mut findings);
    check_clickjacking(resp, &mut findings);
    check_referrer_policy(resp, &mut findings);

    for &(header_name, rule, detail) in OPTIONAL_ISOLATION_HEADERS {
        if resp
            .header(header_name)
            .is_none_or(|val| val.trim().is_empty())
        {
            findings.push(rule.finding(detail));
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Severity, test_util::resp};

    fn full_baseline_headers() -> Vec<(&'static str, &'static str)> {
        vec![
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ("Permissions-Policy", "geolocation=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("Cross-Origin-Embedder-Policy", "require-corp"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
        ]
    }

    #[test]
    fn nosniff_ok() {
        let r = resp(&[("X-Content-Type-Options", "  NoSniff  ")]);
        let findings = check(&r);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-HDR-001"));

        let baseline = resp(&full_baseline_headers());
        assert!(check(&baseline).is_empty());
    }

    #[test]
    fn nosniff_missing() {
        let r = resp(&[]);
        let findings = check(&r);
        assert!(findings.iter().any(|f| f.rule_id == "WSA-HDR-001"));

        let wrong = resp(&[("X-Content-Type-Options", "sniff")]);
        let findings2 = check(&wrong);
        assert!(findings2.iter().any(|f| f.rule_id == "WSA-HDR-001"));
    }

    #[test]
    fn xfo_deny_ok() {
        let r = resp(&[("X-Frame-Options", "DENY")]);
        let findings = check(&r);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-HDR-002"));
    }

    #[test]
    fn xfo_duplicate_sameorigin_is_ok() {
        let r = resp(&[("X-Frame-Options", "SAMEORIGIN, SAMEORIGIN")]);
        let findings = check(&r);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-HDR-002"));

        let two_headers = resp(&[
            ("X-Frame-Options", "sameorigin"),
            ("X-Frame-Options", "SAMEORIGIN"),
        ]);
        assert!(
            !check(&two_headers)
                .iter()
                .any(|f| f.rule_id == "WSA-HDR-002")
        );
    }

    #[test]
    fn xfo_allowall_is_missing_protection() {
        let r = resp(&[("X-Frame-Options", "ALLOWALL")]);
        let findings = check(&r);
        let f = findings
            .iter()
            .find(|f| f.rule_id == "WSA-HDR-002")
            .expect("expected WSA-HDR-002");
        assert_eq!(f.severity, Severity::Medium);
    }

    #[test]
    fn xfo_conflicting_values_flagged() {
        let r = resp(&[("X-Frame-Options", "DENY, SAMEORIGIN")]);
        let findings = check(&r);
        assert!(findings.iter().any(|f| f.rule_id == "WSA-HDR-002"));

        let unknown = resp(&[("X-Frame-Options", "ALLOW-FROM https://example.com")]);
        assert!(check(&unknown).iter().any(|f| f.rule_id == "WSA-HDR-002"));
    }

    #[test]
    fn frame_ancestors_satisfies_clickjacking() {
        let r = resp(&[(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'",
        )]);
        let findings = check(&r);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-HDR-002"));

        // Report-Only does not enforce frame-ancestors.
        let report_only = resp(&[(
            "Content-Security-Policy-Report-Only",
            "frame-ancestors 'none'",
        )]);
        assert!(
            check(&report_only)
                .iter()
                .any(|f| f.rule_id == "WSA-HDR-002")
        );
    }

    #[test]
    fn referrer_last_recognised_token_wins() {
        let r = resp(&[("Referrer-Policy", "unsafe-url, made-up")]);
        let findings = check(&r);
        assert!(findings.iter().any(|f| f.rule_id == "WSA-HDR-005"));
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-HDR-004"));

        let overridden = resp(&[("Referrer-Policy", "unsafe-url, strict-origin, made-up")]);
        let findings2 = check(&overridden);
        assert!(!findings2.iter().any(|f| f.rule_id == "WSA-HDR-004"));
        assert!(!findings2.iter().any(|f| f.rule_id == "WSA-HDR-005"));
    }

    #[test]
    fn referrer_unknown_only_is_missing() {
        let r = resp(&[("Referrer-Policy", "made-up, bogus")]);
        let findings = check(&r);
        assert!(findings.iter().any(|f| f.rule_id == "WSA-HDR-004"));
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-HDR-005"));
    }

    #[test]
    fn referrer_strict_ok() {
        for val in [
            "no-referrer",
            "origin",
            "origin-when-cross-origin",
            "same-origin",
            "strict-origin",
            "strict-origin-when-cross-origin",
        ] {
            let r = resp(&[("Referrer-Policy", val)]);
            let findings = check(&r);
            assert!(
                !findings
                    .iter()
                    .any(|f| f.rule_id == "WSA-HDR-004" || f.rule_id == "WSA-HDR-005"),
                "unexpected referrer finding for {val}"
            );
        }

        let downgrade = resp(&[("Referrer-Policy", "no-referrer-when-downgrade")]);
        assert!(check(&downgrade).iter().any(|f| f.rule_id == "WSA-HDR-005"));
    }

    #[test]
    fn coop_coep_corp_missing_are_info() {
        let r = resp(&[]);
        let findings = check(&r);
        for id in ["WSA-HDR-006", "WSA-HDR-007", "WSA-HDR-008", "WSA-HDR-009"] {
            let f = findings
                .iter()
                .find(|f| f.rule_id == id)
                .unwrap_or_else(|| panic!("expected {id}"));
            assert_eq!(f.severity, Severity::Info);
        }
    }
}
