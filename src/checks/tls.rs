//! TLS posture and certificate validity checks.

use time::{Duration, OffsetDateTime};

use crate::model::{Finding, Severity};
use crate::rules;

const MIN_LIFETIME_FOR_EXPIRY_WARN: Duration = Duration::days(30);
const MEDIUM_EXPIRY_WINDOW: Duration = Duration::days(7);

/// Negotiated TLS protocol version observed during the handshake probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersion {
    /// TLS 1.2 (RFC 5246).
    Tls12,
    /// TLS 1.3 (RFC 8446).
    Tls13,
}

/// Certificate trust or validity error reported by TLS verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertError {
    /// Certificate `notAfter` timestamp is in the past.
    Expired,
    /// Certificate `notBefore` timestamp is in the future.
    NotYetValid,
    /// Certificate chain does not anchor to a trusted root CA.
    UnknownIssuer,
    /// Certificate subject alternative names do not match the target host.
    NameMismatch,
    /// Other certificate verification failure.
    Other(String),
}

/// Metadata collected from a completed TLS handshake probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsInfo {
    /// Negotiated TLS protocol version.
    pub version: TlsVersion,
    /// Verification error encountered under strict root trust, if any.
    pub verify_error: Option<CertError>,
    /// Leaf certificate `notBefore` timestamp.
    pub not_before: OffsetDateTime,
    /// Leaf certificate `notAfter` timestamp.
    pub not_after: OffsetDateTime,
}

/// Whole days from `a` to `b`, truncated toward zero.
fn days_between(a: OffsetDateTime, b: OffsetDateTime) -> i64 {
    (b - a).whole_days()
}

fn day_unit(days: i64) -> &'static str {
    if days == 1 { "day" } else { "days" }
}

/// Builds a `WSA-TLS-006` finding when a server cannot complete a modern TLS handshake.
pub fn incompatible(reason: &str) -> Finding {
    rules::TLS_INCOMPATIBLE.finding(reason)
}

/// Evaluates negotiated TLS version, certificate trust, and certificate lifetime.
pub fn check(info: &TlsInfo, now: OffsetDateTime) -> Vec<Finding> {
    let mut findings = Vec::new();

    if info.version != TlsVersion::Tls13 {
        findings.push(rules::TLS_NOT_1_3.finding("Server negotiated TLS 1.2 instead of TLS 1.3"));
    }

    match &info.verify_error {
        None | Some(CertError::Expired | CertError::NotYetValid) => {}
        Some(CertError::UnknownIssuer) => findings.push(
            rules::TLS_CERT_UNTRUSTED
                .finding("Certificate chain is not issued by a trusted root CA"),
        ),
        Some(CertError::NameMismatch) => findings.push(
            rules::TLS_CERT_UNTRUSTED
                .finding("Certificate subject names do not match the target host"),
        ),
        Some(CertError::Other(reason)) => findings.push(
            rules::TLS_CERT_UNTRUSTED.finding(format!("Certificate failed verification: {reason}")),
        ),
    }

    let total = info.not_after - info.not_before;
    let left = info.not_after - now;

    if info.not_before > info.not_after {
        findings.push(
            rules::TLS_CERT_EXPIRED_OR_NOT_YET_VALID.finding(
                "Certificate has an invalid validity period (notBefore is after notAfter)",
            ),
        );
    } else if left <= Duration::ZERO {
        let expired_days = days_between(info.not_after, now);
        let unit = day_unit(expired_days);
        findings.push(rules::TLS_CERT_EXPIRED_OR_NOT_YET_VALID.finding(format!(
            "Certificate expired {expired_days} {unit} ago (notAfter: {})",
            info.not_after
        )));
    } else if now < info.not_before {
        let days_until = days_between(now, info.not_before);
        let unit = day_unit(days_until);
        findings.push(rules::TLS_CERT_EXPIRED_OR_NOT_YET_VALID.finding(format!(
            "Certificate is not yet valid (valid from {}, in {days_until} {unit})",
            info.not_before
        )));
    } else if matches!(info.verify_error, Some(CertError::Expired)) {
        findings.push(rules::TLS_CERT_EXPIRED_OR_NOT_YET_VALID.finding(format!(
            "Certificate reported as expired by verifier (notAfter: {})",
            info.not_after
        )));
    } else if matches!(info.verify_error, Some(CertError::NotYetValid)) {
        findings.push(rules::TLS_CERT_EXPIRED_OR_NOT_YET_VALID.finding(format!(
            "Certificate reported as not yet valid by verifier (notBefore: {})",
            info.not_before
        )));
    } else if total > MIN_LIFETIME_FOR_EXPIRY_WARN && left < total / 3 {
        let days_left = days_between(now, info.not_after);
        let total_days = days_between(info.not_before, info.not_after);
        let unit = day_unit(days_left);
        let severity = if left < MEDIUM_EXPIRY_WINDOW {
            Severity::Medium
        } else {
            Severity::Low
        };
        findings.push(
            rules::TLS_CERT_EXPIRING_SOON
                .finding(format!(
                    "Certificate expires in {days_left} {unit} (of {total_days}-day lifetime, notAfter: {})",
                    info.not_after
                ))
                .with_severity(severity),
        );
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-06-01 00:00 UTC);

    fn info_with(
        version: TlsVersion,
        verify_error: Option<CertError>,
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
    ) -> TlsInfo {
        TlsInfo {
            version,
            verify_error,
            not_before,
            not_after,
        }
    }

    #[test]
    fn tls13_trusted_long_validity_no_findings() {
        let info = info_with(
            TlsVersion::Tls13,
            None,
            NOW - Duration::days(30),
            NOW + Duration::days(60),
        );
        assert!(check(&info, NOW).is_empty());
    }

    #[test]
    fn tls12_is_low_002() {
        let info = info_with(
            TlsVersion::Tls12,
            None,
            NOW - Duration::days(30),
            NOW + Duration::days(60),
        );
        let findings = check(&info, NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-TLS-002");
        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[test]
    fn untrusted_is_003() {
        let info = info_with(
            TlsVersion::Tls13,
            Some(CertError::UnknownIssuer),
            NOW - Duration::days(30),
            NOW + Duration::days(60),
        );
        let findings = check(&info, NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-TLS-003");
        assert_eq!(findings[0].severity, Severity::High);

        let mismatch = info_with(
            TlsVersion::Tls13,
            Some(CertError::NameMismatch),
            NOW - Duration::days(30),
            NOW + Duration::days(60),
        );
        let mismatch_findings = check(&mismatch, NOW);
        assert_eq!(mismatch_findings.len(), 1);
        assert_eq!(mismatch_findings[0].rule_id, "WSA-TLS-003");
    }

    #[test]
    fn expired_cert_reports_only_tls004() {
        let info = info_with(
            TlsVersion::Tls13,
            Some(CertError::Expired),
            NOW - Duration::days(90),
            NOW - Duration::days(1),
        );
        let findings = check(&info, NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-TLS-004");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-TLS-003"));
    }

    #[test]
    fn not_yet_valid_is_004() {
        let info = info_with(
            TlsVersion::Tls13,
            Some(CertError::NotYetValid),
            NOW + Duration::days(2),
            NOW + Duration::days(92),
        );
        let findings = check(&info, NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-TLS-004");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-TLS-003"));
    }

    #[test]
    fn expired_3_days_60s_ago_says_3_days() {
        let info = info_with(
            TlsVersion::Tls13,
            Some(CertError::Expired),
            NOW - Duration::days(90),
            NOW - Duration::days(3) - Duration::seconds(60),
        );
        let findings = check(&info, NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-TLS-004");
        assert!(
            findings[0].detail.contains("3 day"),
            "unexpected detail: {}",
            findings[0].detail
        );
    }

    #[test]
    fn short_lived_6_day_cert_with_4_days_left_no_finding() {
        let info = info_with(
            TlsVersion::Tls13,
            None,
            NOW - Duration::days(2),
            NOW + Duration::days(4),
        );
        assert!(check(&info, NOW).is_empty());

        let almost_done = info_with(
            TlsVersion::Tls13,
            None,
            NOW - Duration::days(5),
            NOW + Duration::days(1),
        );
        assert!(check(&almost_done, NOW).is_empty());
    }

    #[test]
    fn cert_47_days_with_20_left_no_finding() {
        let info = info_with(
            TlsVersion::Tls13,
            None,
            NOW - Duration::days(27),
            NOW + Duration::days(20),
        );
        assert!(check(&info, NOW).is_empty());
    }

    #[test]
    fn cert_90_days_with_20_left_is_low() {
        let info = info_with(
            TlsVersion::Tls13,
            None,
            NOW - Duration::days(70),
            NOW + Duration::days(20),
        );
        let findings = check(&info, NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-TLS-005");
        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[test]
    fn cert_365_days_with_5_left_is_medium() {
        let info = info_with(
            TlsVersion::Tls13,
            None,
            NOW - Duration::days(360),
            NOW + Duration::days(5),
        );
        let findings = check(&info, NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-TLS-005");
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn incompatible_finding_is_tls006_high() {
        let f = incompatible("Server rejected TLS 1.2+ with protocol_version alert");
        assert_eq!(f.rule_id, "WSA-TLS-006");
        assert_eq!(f.severity, Severity::High);
        assert!(f.detail.contains("protocol_version"));
    }

    #[test]
    fn edge_cases_not_after_equals_now_and_invalid_validity_period() {
        let at_expiry = info_with(TlsVersion::Tls13, None, NOW - Duration::days(90), NOW);
        let at_expiry_findings = check(&at_expiry, NOW);
        assert_eq!(at_expiry_findings.len(), 1);
        assert_eq!(at_expiry_findings[0].rule_id, "WSA-TLS-004");

        let inverted = info_with(
            TlsVersion::Tls13,
            None,
            NOW + Duration::days(10),
            NOW - Duration::days(10),
        );
        let inverted_findings = check(&inverted, NOW);
        assert_eq!(inverted_findings.len(), 1);
        assert_eq!(inverted_findings[0].rule_id, "WSA-TLS-004");
        assert!(
            inverted_findings[0]
                .detail
                .contains("invalid validity period"),
            "unexpected detail: {}",
            inverted_findings[0].detail
        );
    }
}
