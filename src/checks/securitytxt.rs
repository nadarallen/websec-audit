//! RFC 9116 `security.txt` parser and checks.

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use url::Url;

use crate::model::Finding;
use crate::rules;

/// Metadata and body fetched from `/.well-known/security.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecTxtResponse {
    /// Final URL of the `security.txt` response.
    pub url: Url,
    /// HTTP status code.
    pub status: u16,
    /// `Content-Type` header value, if present.
    pub content_type: Option<String>,
    /// Response body text (capped at 64 KiB by the fetcher).
    pub body: String,
}

fn media_type(content_type: Option<&str>) -> Option<String> {
    content_type.map(|ct| {
        ct.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    })
}

fn is_valid_field_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Evaluates an optional `/.well-known/security.txt` response against RFC 9116 rules.
pub fn check(resp: Option<&SecTxtResponse>, now: OffsetDateTime) -> Vec<Finding> {
    let Some(r) = resp else {
        return vec![rules::SECTXT_MISSING.finding("No response for /.well-known/security.txt")];
    };

    if r.status != 200 {
        return vec![rules::SECTXT_MISSING.finding(format!(
            "/.well-known/security.txt returned HTTP {}",
            r.status
        ))];
    }

    let ct_media = media_type(r.content_type.as_deref());
    if let Some(ref mt) = ct_media
        && !mt.starts_with("text/")
    {
        return vec![rules::SECTXT_MISSING.finding(format!(
            "/.well-known/security.txt served non-text Content-Type '{mt}'"
        ))];
    }

    let stripped = r.body.trim_start_matches('\u{FEFF}').trim_start();
    if stripped.is_empty() {
        return vec![
            rules::SECTXT_MISSING.finding("/.well-known/security.txt returned an empty body"),
        ];
    }
    if stripped.starts_with('<') {
        return vec![
            rules::SECTXT_MISSING.finding("/.well-known/security.txt returned an HTML body"),
        ];
    }
    if stripped.starts_with('{') || stripped.starts_with('[') {
        return vec![
            rules::SECTXT_MISSING.finding("/.well-known/security.txt returned a JSON body"),
        ];
    }

    let mut contacts = 0usize;
    let mut expires: Vec<&str> = Vec::new();
    let mut field_count = 0usize;
    let mut in_pgp_armor_headers = false;
    let mut in_pgp_signature = false;

    for raw_line in stripped.lines() {
        let line = raw_line.trim();

        if line == "-----BEGIN PGP SIGNED MESSAGE-----" {
            in_pgp_armor_headers = true;
            continue;
        }
        if in_pgp_armor_headers {
            if line.is_empty() {
                in_pgp_armor_headers = false;
            }
            continue;
        }
        if line == "-----BEGIN PGP SIGNATURE-----" {
            in_pgp_signature = true;
            continue;
        }
        if in_pgp_signature {
            if line == "-----END PGP SIGNATURE-----" {
                in_pgp_signature = false;
            }
            continue;
        }
        if line.starts_with("-----") || line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some((raw_field, raw_value)) = line.split_once(':') {
            let field = raw_field.trim();
            if !is_valid_field_name(field) {
                continue;
            }
            field_count += 1;
            let value = raw_value.trim();
            if field.eq_ignore_ascii_case("contact") {
                if !value.is_empty() {
                    contacts += 1;
                }
            } else if field.eq_ignore_ascii_case("expires") {
                expires.push(value);
            }
        }
    }

    if field_count == 0 {
        return vec![
            rules::SECTXT_MISSING
                .finding("/.well-known/security.txt contains no valid RFC 9116 Field: value lines"),
        ];
    }

    let mut findings = Vec::new();

    if contacts == 0 {
        findings.push(
            rules::SECTXT_MISSING_FIELD
                .finding("security.txt is missing a required Contact field")
                .with_key("contact"),
        );
    }

    match expires.as_slice() {
        [] => findings.push(
            rules::SECTXT_MISSING_FIELD
                .finding("security.txt is missing a required Expires field")
                .with_key("expires"),
        ),
        [one] => match OffsetDateTime::parse(one, &Rfc3339) {
            Ok(dt) if dt < now => findings.push(
                rules::SECTXT_EXPIRED
                    .finding(format!(
                        "security.txt Expires timestamp is in the past: {one}"
                    ))
                    .with_key("expires"),
            ),
            Ok(_) => {}
            Err(_) => findings.push(
                rules::SECTXT_MISSING_FIELD
                    .finding(format!(
                        "security.txt Expires field is not a valid RFC 3339 timestamp: {one}"
                    ))
                    .with_key("expires"),
            ),
        },
        _ => findings.push(
            rules::SECTXT_MISSING_FIELD
                .finding("security.txt contains multiple Expires fields (expected exactly one)")
                .with_key("expires"),
        ),
    }

    let is_https = r.url.scheme().eq_ignore_ascii_case("https");
    let is_text_plain = ct_media.as_deref() == Some("text/plain");
    if !is_https || !is_text_plain {
        findings.push(rules::SECTXT_NOT_TEXT_HTTPS.finding(format!(
            "Served from {} with Content-Type {}",
            r.url,
            r.content_type.as_deref().unwrap_or("(none)")
        )));
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-06-01 00:00 UTC);

    fn make_resp(url: &str, status: u16, ct: Option<&str>, body: &str) -> SecTxtResponse {
        SecTxtResponse {
            url: url.parse().expect("valid test URL"),
            status,
            content_type: ct.map(str::to_string),
            body: body.to_string(),
        }
    }

    fn ok_resp(ct: Option<&str>, body: &str) -> SecTxtResponse {
        make_resp("https://t.test/.well-known/security.txt", 200, ct, body)
    }

    #[test]
    fn none_is_missing() {
        let findings = check(None, NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-SECTXT-001");
        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[test]
    fn http_404_is_missing() {
        let r = make_resp(
            "https://t.test/.well-known/security.txt",
            404,
            Some("text/plain"),
            "Contact: mailto:sec@t.test\nExpires: 2027-01-01T00:00:00Z\n",
        );
        let findings = check(Some(&r), NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-SECTXT-001");
    }

    #[test]
    fn html_soft404_is_missing() {
        let r = ok_resp(
            Some("text/html"),
            "<!DOCTYPE html><html><body>Not found</body></html>",
        );
        let findings = check(Some(&r), NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-SECTXT-001");
    }

    #[test]
    fn bom_html_is_missing() {
        let r = ok_resp(Some("text/plain"), "\u{FEFF}  <html>404</html>");
        let findings = check(Some(&r), NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-SECTXT-001");
    }

    #[test]
    fn json_soft404_is_missing() {
        let r = ok_resp(Some("text/plain"), r#"{"error": "not found"}"#);
        let findings = check(Some(&r), NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-SECTXT-001");
    }

    #[test]
    fn non_text_content_type_is_missing() {
        let r = ok_resp(
            Some("application/json"),
            "Contact: mailto:sec@t.test\nExpires: 2027-01-01T00:00:00Z\n",
        );
        let findings = check(Some(&r), NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-SECTXT-001");
    }

    #[test]
    fn valid_file_no_findings() {
        let body =
            "# Security policy\nContact: mailto:security@t.test\nExpires: 2027-06-01T00:00:00Z\n";
        let r = ok_resp(Some("text/plain; charset=utf-8"), body);
        assert!(check(Some(&r), NOW).is_empty());
    }

    #[test]
    fn missing_contact_is_002() {
        let r = ok_resp(Some("text/plain"), "Expires: 2027-06-01T00:00:00Z\n");
        let findings = check(Some(&r), NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-SECTXT-002");
        assert!(findings[0].detail.contains("Contact"));
    }

    #[test]
    fn two_expires_is_002() {
        let body = "Contact: mailto:sec@t.test\nExpires: 2027-01-01T00:00:00Z\nExpires: 2028-01-01T00:00:00Z\n";
        let r = ok_resp(Some("text/plain"), body);
        let findings = check(Some(&r), NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-SECTXT-002");
        assert!(findings[0].detail.contains("Expires"));
    }

    #[test]
    fn bad_expires_is_002() {
        let body = "Contact: mailto:sec@t.test\nExpires: next-tuesday\n";
        let r = ok_resp(Some("text/plain"), body);
        let findings = check(Some(&r), NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-SECTXT-002");
        assert!(findings[0].detail.contains("Expires"));
    }

    #[test]
    fn expired_is_003() {
        let body = "Contact: mailto:sec@t.test\nExpires: 2025-01-01T00:00:00Z\n";
        let r = ok_resp(Some("text/plain"), body);
        let findings = check(Some(&r), NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-SECTXT-003");
        assert_eq!(findings[0].severity, Severity::Low);
    }

    #[test]
    fn pgp_signed_file_parses() {
        let body = "\
-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

Contact: mailto:sec@t.test
Expires: 2027-06-01T00:00:00Z
-----BEGIN PGP SIGNATURE-----
Version: GnuPG v2

iQIzBAEBCgAdFiEEexample
=abcd
-----END PGP SIGNATURE-----
";
        let r = ok_resp(Some("text/plain; charset=utf-8"), body);
        assert!(check(Some(&r), NOW).is_empty());
    }

    #[test]
    fn crlf_handled() {
        let body = "Contact: mailto:sec@t.test\r\nExpires: 2027-06-01T00:00:00Z\r\n";
        let r = ok_resp(Some("text/plain"), body);
        assert!(check(Some(&r), NOW).is_empty());
    }

    #[test]
    fn http_delivery_is_004() {
        let body = "Contact: mailto:sec@t.test\nExpires: 2027-06-01T00:00:00Z\n";
        let r = make_resp(
            "http://t.test/.well-known/security.txt",
            200,
            Some("text/plain"),
            body,
        );
        let findings = check(Some(&r), NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-SECTXT-004");
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn expires_with_escape_sequence_is_sanitized() {
        let body = "Contact: mailto:sec@t.test\nExpires: \x1b]0;PWNED\x07\x1b[2J\n";
        let r = ok_resp(Some("text/plain"), body);
        let findings = check(Some(&r), NOW);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-SECTXT-002");
        assert!(!findings[0].detail.contains('\x1b'));
        assert!(!findings[0].detail.contains('\x07'));
        assert!(findings[0].detail.contains('\u{FFFD}'));
    }
}
