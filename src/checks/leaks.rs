//! Information-leakage header checks.

use crate::model::{Finding, ResponseData};
use crate::rules;

const TECH_HEADERS: &[&str] = &[
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
];

fn has_version(value: &str) -> bool {
    let bytes = value.as_bytes();
    let slash_digit = bytes
        .windows(2)
        .any(|w| w[0] == b'/' && w[1].is_ascii_digit());
    let digit_dot_digit = bytes
        .windows(3)
        .any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit());
    slash_digit || digit_dot_digit
}

/// Evaluates information-leakage headers (`Server` version and technology headers).
pub fn check(resp: &ResponseData) -> Vec<Finding> {
    let mut findings = Vec::new();

    if let Some(server_val) = resp.header_all("server").find(|v| has_version(v)) {
        findings.push(
            rules::LEAK_SERVER_VERSION
                .finding(format!("Server header discloses version: {server_val}"))
                .with_key("server"),
        );
    }

    for &header_name in TECH_HEADERS {
        let values: Vec<&str> = resp.header_all(header_name).collect();
        if !values.is_empty() {
            findings.push(
                rules::LEAK_TECH_HEADER
                    .finding(format!("{header_name}: {}", values.join(", ")))
                    .with_key(header_name),
            );
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Severity, test_util::resp};

    #[test]
    fn server_with_version_flagged() {
        let r = resp(&[("Server", "nginx/1.25.3")]);
        let findings = check(&r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-LEAK-001");
        assert_eq!(findings[0].severity, Severity::Low);
        assert!(findings[0].detail.contains("nginx/1.25.3"));

        let space_ver = resp(&[("Server", "openresty 1.21.4")]);
        let findings2 = check(&space_ver);
        assert_eq!(findings2.len(), 1);
        assert_eq!(findings2[0].rule_id, "WSA-LEAK-001");
    }

    #[test]
    fn server_without_version_ok() {
        for server in ["nginx", "cloudflare", "AmazonS3", "Server/v"] {
            let r = resp(&[("Server", server)]);
            assert!(
                check(&r).is_empty(),
                "expected no findings for Server: {server}"
            );
        }
    }

    #[test]
    fn x_powered_by_flagged() {
        let r = resp(&[("X-Powered-By", "Express")]);
        let findings = check(&r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-LEAK-002");
        assert_eq!(findings[0].key, "x-powered-by");
        assert!(findings[0].detail.contains("Express"));
    }

    #[test]
    fn multiple_leak_headers_one_finding_each() {
        let r = resp(&[
            ("X-Powered-By", "PHP/8.3"),
            ("X-AspNet-Version", "4.0.30319"),
            ("X-AspNetMvc-Version", "5.2"),
            ("X-Generator", "Drupal 10"),
        ]);
        let findings = check(&r);
        assert_eq!(findings.len(), 4);
        assert!(findings.iter().all(|f| f.rule_id == "WSA-LEAK-002"));
        let keys: Vec<&str> = findings.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "x-powered-by",
                "x-aspnet-version",
                "x-aspnetmvc-version",
                "x-generator"
            ]
        );

        let dup = resp(&[("X-Powered-By", "PHP/8.3"), ("X-Powered-By", "PleskLin")]);
        assert_eq!(check(&dup).len(), 1);
    }

    #[test]
    fn leak_value_is_sanitized() {
        let r = resp(&[
            ("Server", "nginx/1.2\u{9b}2J"),
            ("X-Powered-By", "bad\u{9b}value"),
        ]);
        let findings = check(&r);
        assert_eq!(findings.len(), 2);
        for f in &findings {
            assert!(!f.detail.contains('\u{9b}'));
            assert!(f.detail.contains('\u{FFFD}'));
        }
    }
}
