//! HTTP-to-HTTPS redirect checks.

use url::Url;

use crate::model::Finding;
use crate::rules;

fn host_change_note(first: &Url, last: &Url) -> String {
    match (first.host_str(), last.host_str()) {
        (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b) => {
            format!(" (redirected across hosts from {a} to {b})")
        }
        _ => String::new(),
    }
}

/// Checks whether a redirect chain starting at `http://host/` ends at an `https://` URL
/// with a non-error HTTP status (`< 400`).
///
/// A redirect to `https://` on another host is accepted; when a failure occurs after a
/// cross-host redirect, the detail notes the host change.
pub fn check(chain: &[Url], final_status: u16) -> Vec<Finding> {
    let (Some(first), Some(last)) = (chain.first(), chain.last()) else {
        return vec![
            rules::TLS_NO_HTTPS_REDIRECT
                .finding("Plaintext HTTP check produced an empty redirect chain"),
        ];
    };

    let is_https = last.scheme().eq_ignore_ascii_case("https");
    if is_https && final_status < 400 {
        return Vec::new();
    }

    let host_note = host_change_note(first, last);
    let detail = if !is_https {
        if chain.len() == 1 {
            format!("GET {first} returned HTTP {final_status} without redirecting to HTTPS")
        } else {
            format!(
                "Redirects from {first} ended at non-HTTPS URL {last} (HTTP {final_status}){host_note}"
            )
        }
    } else {
        format!("Redirects from {first} reached {last} but returned HTTP {final_status}{host_note}")
    };

    vec![rules::TLS_NO_HTTPS_REDIRECT.finding(detail)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    fn u(s: &str) -> Url {
        s.parse().expect("valid test URL")
    }

    #[test]
    fn redirects_to_https_ok() {
        assert!(check(&[u("http://a.test/"), u("https://a.test/")], 200).is_empty());
    }

    #[test]
    fn stays_on_http_flagged() {
        let single = check(&[u("http://a.test/")], 200);
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].rule_id, "WSA-TLS-001");
        assert_eq!(single[0].severity, Severity::High);
        assert!(single[0].detail.contains("200"));

        let multi = check(&[u("http://a.test/"), u("http://a.test/login")], 200);
        assert_eq!(multi.len(), 1);
        assert_eq!(multi[0].rule_id, "WSA-TLS-001");
        assert!(multi[0].detail.contains("non-HTTPS"));
    }

    #[test]
    fn https_but_error_status_flagged() {
        let findings = check(&[u("http://a.test/"), u("https://a.test/")], 404);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-TLS-001");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].detail.contains("404"));
    }

    #[test]
    fn cross_host_https_ok_with_note() {
        let ok = check(&[u("http://a.test/"), u("https://www.b.test/")], 200);
        assert!(ok.is_empty());

        let err = check(&[u("http://a.test/"), u("https://www.b.test/")], 502);
        assert_eq!(err.len(), 1);
        assert_eq!(err[0].rule_id, "WSA-TLS-001");
        assert!(err[0].detail.contains("a.test"));
        assert!(err[0].detail.contains("www.b.test"));
    }

    #[test]
    fn empty_chain_flagged() {
        let findings = check(&[], 0);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-TLS-001");
        assert_eq!(findings[0].severity, Severity::High);
    }
}
