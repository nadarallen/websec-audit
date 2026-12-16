//! Cross-Origin Resource Sharing (CORS) checks.

use crate::model::{Finding, ResponseData, Severity};
use crate::rules;

/// Benign probe `Origin` header value using the RFC 2606/6761 `.invalid` TLD.
pub const PROBE_ORIGIN: &str = "https://websec-audit-probe.invalid";

fn has_vary_origin(resp: &ResponseData) -> bool {
    resp.header_all("vary")
        .flat_map(|v| v.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("origin"))
}

/// Evaluates CORS response headers for a request sent with `sent_origin`.
pub fn check(sent_origin: &str, resp: &ResponseData) -> Vec<Finding> {
    let Some(acao) = resp.header("access-control-allow-origin").map(str::trim) else {
        return Vec::new();
    };

    let credentials = resp
        .header("access-control-allow-credentials")
        .map(str::trim)
        == Some("true");

    let vary_note = if has_vary_origin(resp) {
        ""
    } else {
        "; Vary: Origin is missing"
    };

    if sent_origin == "null" && acao == "null" {
        let severity = if credentials {
            Severity::High
        } else {
            Severity::Info
        };
        let detail = if credentials {
            format!(
                "Access-Control-Allow-Origin: null with Access-Control-Allow-Credentials: true{vary_note}"
            )
        } else {
            format!("Access-Control-Allow-Origin: null without credentials{vary_note}")
        };
        return vec![
            rules::CORS_NULL_ORIGIN
                .finding(detail)
                .with_severity(severity),
        ];
    }

    if !sent_origin.is_empty() && acao == sent_origin {
        if credentials {
            return vec![rules::CORS_REFLECT_WITH_CREDENTIALS.finding(format!(
                "Reflected Origin '{sent_origin}' with Access-Control-Allow-Credentials: true{vary_note}"
            ))];
        }
        return vec![rules::CORS_REFLECT_WITHOUT_CREDENTIALS.finding(format!(
            "Reflected Origin '{sent_origin}' without credentials{vary_note}"
        ))];
    }

    if acao == "*" && credentials {
        return vec![rules::CORS_WILDCARD_WITH_CREDENTIALS.finding(
            "Access-Control-Allow-Origin: * paired with Access-Control-Allow-Credentials: true",
        )];
    }

    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::test_util::resp;

    #[test]
    fn no_acao_no_findings() {
        let r = resp(&[]);
        assert!(check(PROBE_ORIGIN, &r).is_empty());
    }

    #[test]
    fn reflect_with_credentials_is_high() {
        let r = resp(&[
            ("Access-Control-Allow-Origin", PROBE_ORIGIN),
            ("Access-Control-Allow-Credentials", "true"),
            ("Vary", "Origin"),
        ]);
        let findings = check(PROBE_ORIGIN, &r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-CORS-001");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(!findings[0].detail.contains("Vary: Origin is missing"));
    }

    #[test]
    fn reflect_without_credentials_is_info() {
        let r = resp(&[
            ("Access-Control-Allow-Origin", PROBE_ORIGIN),
            ("Vary", "Accept-Encoding, Origin"),
        ]);
        let findings = check(PROBE_ORIGIN, &r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-CORS-002");
        assert_eq!(findings[0].severity, Severity::Info);
        assert!(!findings[0].detail.contains("Vary: Origin is missing"));
    }

    #[test]
    fn null_with_credentials_is_high() {
        let r = resp(&[
            ("Access-Control-Allow-Origin", "null"),
            ("Access-Control-Allow-Credentials", "true"),
        ]);
        let findings = check("null", &r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-CORS-003");
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[test]
    fn null_without_credentials_is_info() {
        let r = resp(&[("Access-Control-Allow-Origin", "null")]);
        let findings = check("null", &r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-CORS-003");
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn star_without_credentials_no_finding() {
        let r = resp(&[("Access-Control-Allow-Origin", "*")]);
        assert!(check(PROBE_ORIGIN, &r).is_empty());
    }

    #[test]
    fn star_with_credentials_is_low() {
        let r = resp(&[
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true"),
        ]);
        let findings = check(PROBE_ORIGIN, &r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-CORS-004");
        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[test]
    fn acac_uppercase_true_is_not_credentials() {
        let r = resp(&[
            ("Access-Control-Allow-Origin", PROBE_ORIGIN),
            ("Access-Control-Allow-Credentials", "TRUE"),
            ("Vary", "Origin"),
        ]);
        let findings = check(PROBE_ORIGIN, &r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-CORS-002");
        assert_eq!(findings[0].severity, Severity::Info);

        let star = resp(&[
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "TRUE"),
        ]);
        assert!(check(PROBE_ORIGIN, &star).is_empty());
    }

    #[test]
    fn vary_note_when_missing() {
        let r = resp(&[("Access-Control-Allow-Origin", PROBE_ORIGIN)]);
        let findings = check(PROBE_ORIGIN, &r);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].detail.contains("Vary"));
    }

    #[test]
    fn probe_origin_is_reserved_tld() {
        assert!(PROBE_ORIGIN.ends_with(".invalid"));
        assert!(PROBE_ORIGIN.starts_with("https://"));
    }
}
