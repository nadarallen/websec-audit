//! Cookie security attribute checks.

use crate::model::{Finding, Severity};
use crate::rules;

/// Parsed `SameSite` attribute value of a `Set-Cookie` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SameSite {
    /// `SameSite=Strict`
    Strict,
    /// `SameSite=Lax`
    Lax,
    /// `SameSite=None`
    None,
    /// Any other unrecognized `SameSite` value.
    Other,
}

/// Security-relevant attributes parsed from a `Set-Cookie` header.
///
/// The cookie value is intentionally discarded and never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CookieAttrs {
    /// Cookie name.
    pub name: String,
    /// Whether the `Secure` flag is set.
    pub secure: bool,
    /// Whether the `HttpOnly` flag is set.
    pub http_only: bool,
    /// Parsed `SameSite` attribute, if present.
    pub same_site: Option<SameSite>,
    /// `Path` attribute value, if non-empty.
    pub path: Option<String>,
    /// `Domain` attribute value, if non-empty.
    pub domain: Option<String>,
}

/// Parses a single `Set-Cookie` header value, discarding the cookie value.
///
/// Returns `None` if the header is empty or lacks a non-empty cookie name before `=`.
pub fn parse(set_cookie: &str) -> Option<CookieAttrs> {
    let mut parts = set_cookie.split(';');
    let name_value = parts.next()?.trim();
    let (raw_name, _value) = name_value.split_once('=')?;
    let name = raw_name.trim();
    if name.is_empty() {
        return None;
    }

    let mut attrs = CookieAttrs {
        name: name.to_string(),
        secure: false,
        http_only: false,
        same_site: None,
        path: None,
        domain: None,
    };

    for segment in parts {
        let attr = segment.trim();
        if attr.is_empty() {
            continue;
        }
        let (attr_name, attr_val) = match attr.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v.trim())),
            None => (attr, None),
        };

        if attr_name.eq_ignore_ascii_case("secure") {
            attrs.secure = true;
        } else if attr_name.eq_ignore_ascii_case("httponly") {
            attrs.http_only = true;
        } else if attr_name.eq_ignore_ascii_case("samesite") {
            attrs.same_site = Some(match attr_val {
                Some(v) if v.eq_ignore_ascii_case("strict") => SameSite::Strict,
                Some(v) if v.eq_ignore_ascii_case("lax") => SameSite::Lax,
                Some(v) if v.eq_ignore_ascii_case("none") => SameSite::None,
                _ => SameSite::Other,
            });
        } else if attr_name.eq_ignore_ascii_case("path") {
            if let Some(v) = attr_val
                && !v.is_empty()
            {
                attrs.path = Some(v.to_string());
            }
        } else if attr_name.eq_ignore_ascii_case("domain")
            && let Some(v) = attr_val
            && !v.is_empty()
        {
            attrs.domain = Some(v.to_string());
        }
    }

    Some(attrs)
}

fn tokenize_name(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = name.chars().collect();

    for (idx, &ch) in chars.iter().enumerate() {
        if matches!(ch, '_' | '-' | '.') || !ch.is_ascii_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }

        if !current.is_empty() && idx > 0 && chars[idx - 1].is_ascii_alphanumeric() {
            let prev = chars[idx - 1];
            let next = chars.get(idx + 1).copied();
            let lower_to_upper = !prev.is_ascii_uppercase() && ch.is_ascii_uppercase();
            let acronym_to_word = prev.is_ascii_uppercase()
                && ch.is_ascii_uppercase()
                && next.is_some_and(|n| n.is_ascii_lowercase());
            if lower_to_upper || acronym_to_word {
                tokens.push(std::mem::take(&mut current));
            }
        }

        current.push(ch.to_ascii_lowercase());
    }

    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Returns `true` if `name` contains a whole session/authentication token.
///
/// Splits on `_`, `-`, `.`, and camelCase/acronym boundaries to avoid substring
/// false positives such as `author_pref` (`auth`) or `consid` (`sid`).
pub fn is_session_like(name: &str) -> bool {
    const SESSION_TOKENS: &[&str] = &[
        "session",
        "sessionid",
        "sess",
        "sessid",
        "sid",
        "auth",
        "token",
        "jwt",
        "jsessionid",
        "phpsessid",
    ];
    tokenize_name(name)
        .iter()
        .any(|tok| SESSION_TOKENS.contains(&tok.as_str()))
}

fn is_csrf_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let stripped = lower
        .strip_prefix("__host-")
        .or_else(|| lower.strip_prefix("__secure-"))
        .unwrap_or(&lower);
    stripped.starts_with("csrf")
        || stripped.starts_with("xcsrf")
        || stripped.starts_with("xsrf")
        || stripped.starts_with("x-csrf")
        || stripped.starts_with("x_csrf")
        || stripped.starts_with("x-xsrf")
        || stripped.starts_with("x_xsrf")
        || tokenize_name(name).iter().any(|t| {
            matches!(
                t.as_str(),
                "csrf" | "xsrf" | "xcsrf" | "csrftoken" | "xsrftoken" | "xcsrftoken"
            )
        })
}

/// Evaluates `Set-Cookie` header values for missing security attributes and prefix violations.
pub fn check(set_cookies: &[&str]) -> Vec<Finding> {
    let mut findings = Vec::new();

    for raw in set_cookies {
        let Some(cookie) = parse(raw) else {
            continue;
        };

        let session = is_session_like(&cookie.name);
        let csrf = is_csrf_name(&cookie.name);

        if !cookie.secure {
            let sev = if session {
                Severity::Medium
            } else {
                Severity::Low
            };
            findings.push(
                rules::COOKIE_MISSING_SECURE
                    .finding(format!(
                        "Cookie '{}' is missing the Secure attribute",
                        cookie.name
                    ))
                    .with_severity(sev)
                    .with_key(&cookie.name),
            );
        }

        if !cookie.http_only {
            let sev = if session && !csrf {
                Severity::Medium
            } else {
                Severity::Low
            };
            findings.push(
                rules::COOKIE_MISSING_HTTPONLY
                    .finding(format!(
                        "Cookie '{}' is missing the HttpOnly attribute",
                        cookie.name
                    ))
                    .with_severity(sev)
                    .with_key(&cookie.name),
            );
        }

        if cookie.same_site.is_none() {
            findings.push(
                rules::COOKIE_MISSING_SAMESITE
                    .finding(format!(
                        "Cookie '{}' is missing an explicit SameSite attribute",
                        cookie.name
                    ))
                    .with_key(&cookie.name),
            );
        }

        if cookie.same_site == Some(SameSite::None) && !cookie.secure {
            findings.push(
                rules::COOKIE_SAMESITE_NONE_INSECURE
                    .finding(format!(
                        "Cookie '{}' specifies SameSite=None without Secure",
                        cookie.name
                    ))
                    .with_key(&cookie.name),
            );
        }

        let lower_name = cookie.name.to_ascii_lowercase();
        if lower_name.starts_with("__host-") {
            let mut violations = Vec::new();
            if !cookie.secure {
                violations.push("missing Secure");
            }
            if cookie.path.as_deref() != Some("/") {
                violations.push("Path must be '/'");
            }
            if cookie.domain.is_some() {
                violations.push("Domain must not be set");
            }
            if !violations.is_empty() {
                findings.push(
                    rules::COOKIE_PREFIX_VIOLATION
                        .finding(format!(
                            "Cookie '{}' violates __Host- prefix rules: {}",
                            cookie.name,
                            violations.join(", ")
                        ))
                        .with_key(&cookie.name),
                );
            }
        } else if lower_name.starts_with("__secure-") && !cookie.secure {
            findings.push(
                rules::COOKIE_PREFIX_VIOLATION
                    .finding(format!(
                        "Cookie '{}' violates __Secure- prefix rules: missing Secure",
                        cookie.name
                    ))
                    .with_key(&cookie.name),
            );
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_discards_value() {
        let parsed = parse("sid=SECRET; Secure").expect("valid cookie");
        assert_eq!(parsed.name, "sid");
        assert!(parsed.secure);
        assert!(!format!("{parsed:?}").contains("SECRET"));
    }

    #[test]
    fn secure_httponly_samesite_ok() {
        let findings = check(&["session=abc; Secure; HttpOnly; SameSite=Lax"]);
        assert!(findings.is_empty());
    }

    #[test]
    fn non_session_cookie_missing_secure_is_low() {
        let findings = check(&["theme=dark; HttpOnly; SameSite=Lax"]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-COOKIE-001");
        assert_eq!(findings[0].severity, Severity::Low);
        assert_eq!(findings[0].key, "theme");
    }

    #[test]
    fn session_cookie_missing_secure_is_medium() {
        let findings = check(&["session=abc; HttpOnly; SameSite=Lax"]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-COOKIE-001");
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[0].key, "session");
    }

    #[test]
    fn xsrf_token_missing_httponly_is_low() {
        let findings = check(&["XSRF-TOKEN=a; Secure; SameSite=Lax"]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-COOKIE-002");
        assert_eq!(findings[0].severity, Severity::Low);
        assert_eq!(findings[0].key, "XSRF-TOKEN");
    }

    #[test]
    fn csrftoken_missing_httponly_is_low() {
        let findings = check(&["csrftoken=a; Secure; SameSite=Lax"]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-COOKIE-002");
        assert_eq!(findings[0].severity, Severity::Low);
        assert_eq!(findings[0].key, "csrftoken");
    }

    #[test]
    fn author_pref_not_session_like() {
        assert!(!is_session_like("author_pref"));
    }

    #[test]
    fn consid_not_session_like() {
        assert!(!is_session_like("consid"));
    }

    #[test]
    fn inside_not_session_like() {
        assert!(!is_session_like("inside"));
    }

    #[test]
    fn sessionid_missing_httponly_is_medium() {
        let findings = check(&["sessionid=abc; Secure; SameSite=Lax"]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-COOKIE-002");
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn jsessionid_and_phpsessid_are_session_like() {
        assert!(is_session_like("JSESSIONID"));
        assert!(is_session_like("PHPSESSID"));
        assert!(is_session_like("connect.sid"));
        assert!(is_session_like("authToken"));
    }

    #[test]
    fn missing_samesite_is_info() {
        let findings = check(&["prefs=1; Secure; HttpOnly"]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-COOKIE-003");
        assert_eq!(findings[0].severity, Severity::Info);
    }

    #[test]
    fn samesite_none_without_secure_is_004() {
        let findings = check(&["prefs=1; HttpOnly; SameSite=None"]);
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "WSA-COOKIE-004" && f.severity == Severity::Medium)
        );
    }

    #[test]
    fn host_prefix_requires_secure_path_root_no_domain() {
        let ok = check(&["__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/"]);
        assert!(ok.is_empty());

        let no_secure = check(&["__Host-id=1; HttpOnly; SameSite=Lax; Path=/"]);
        assert!(no_secure.iter().any(|f| f.rule_id == "WSA-COOKIE-005"));

        let bad_path = check(&["__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/app"]);
        assert!(bad_path.iter().any(|f| f.rule_id == "WSA-COOKIE-005"));

        let no_path = check(&["__Host-id=1; Secure; HttpOnly; SameSite=Lax"]);
        assert!(no_path.iter().any(|f| f.rule_id == "WSA-COOKIE-005"));

        let with_domain =
            check(&["__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=example.com"]);
        assert!(with_domain.iter().any(|f| f.rule_id == "WSA-COOKIE-005"));
    }

    #[test]
    fn host_prefix_empty_domain_ignored() {
        let findings = check(&["__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/; Domain="]);
        assert!(findings.is_empty());
    }

    #[test]
    fn secure_prefix_requires_secure() {
        let ok = check(&["__Secure-id=1; Secure; HttpOnly; SameSite=Lax"]);
        assert!(ok.is_empty());

        let missing = check(&["__Secure-id=1; HttpOnly; SameSite=Lax"]);
        assert!(
            missing
                .iter()
                .any(|f| f.rule_id == "WSA-COOKIE-005" && f.severity == Severity::Medium)
        );
    }

    #[test]
    fn prefix_case_insensitive() {
        let host = check(&["__HOST-id=1; HttpOnly; SameSite=Lax; Path=/"]);
        assert!(host.iter().any(|f| f.rule_id == "WSA-COOKIE-005"));

        let secure = check(&["__sEcUrE-id=1; HttpOnly; SameSite=Lax"]);
        assert!(secure.iter().any(|f| f.rule_id == "WSA-COOKIE-005"));
    }

    #[test]
    fn malformed_cookie_skipped() {
        assert!(parse("=; Secure").is_none());
        assert!(parse("").is_none());
        assert!(parse("no_equals_sign").is_none());
        assert!(check(&["=; Secure", "", "no_equals"]).is_empty());
    }
}
