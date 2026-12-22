//! Static rule catalogue.

use crate::model::{Rule, Severity};

// --- HSTS ---

/// Strict-Transport-Security header missing on an HTTPS response.
pub static HSTS_MISSING: Rule = Rule {
    id: "WSA-HSTS-001",
    title: "Strict-Transport-Security header missing",
    severity: Severity::Medium,
    reference: "https://datatracker.ietf.org/doc/html/rfc6797",
    fix: "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` to all HTTPS responses.",
};

/// HSTS `max-age` is shorter than 6 months (15,768,000 seconds), or `0` (Medium).
pub static HSTS_SHORT_MAX_AGE: Rule = Rule {
    id: "WSA-HSTS-002",
    title: "HSTS max-age shorter than 6 months (max-age=0 -> Medium)",
    severity: Severity::Low,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
    fix: "Set HSTS `max-age` to at least 15768000 (6 months) or 31536000 (1 year).",
};

/// HSTS header omits the `includeSubDomains` directive.
pub static HSTS_NO_INCLUDE_SUBDOMAINS: Rule = Rule {
    id: "WSA-HSTS-003",
    title: "HSTS does not include subdomains",
    severity: Severity::Info,
    reference: "https://datatracker.ietf.org/doc/html/rfc6797",
    fix: "Add `includeSubDomains` to the Strict-Transport-Security header once all subdomains support HTTPS.",
};

/// HSTS declares `preload` without meeting preload eligibility (`max-age >= 31536000` and `includeSubDomains`).
pub static HSTS_PRELOAD_NOT_ELIGIBLE: Rule = Rule {
    id: "WSA-HSTS-004",
    title: "HSTS declares preload but is not preload-eligible",
    severity: Severity::Low,
    reference: "https://hstspreload.org/",
    fix: "Ensure `max-age` is at least 31536000 and `includeSubDomains` is present when specifying `preload`.",
};

/// HSTS header cannot be parsed cleanly (missing valid `max-age` or duplicate directives).
pub static HSTS_INVALID: Rule = Rule {
    id: "WSA-HSTS-005",
    title: "HSTS header invalid (no valid max-age or duplicate directives)",
    severity: Severity::Medium,
    reference: "https://datatracker.ietf.org/doc/html/rfc6797",
    fix: "Send a single valid `max-age=<seconds>` directive without duplicate directive names.",
};

// --- CSP ---

/// No enforced `Content-Security-Policy` response header is present.
pub static CSP_MISSING: Rule = Rule {
    id: "WSA-CSP-001",
    title: "No enforced Content-Security-Policy header (a <meta> CSP is not checked)",
    severity: Severity::Medium,
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
    fix: "Configure an enforced `Content-Security-Policy` response header restricting script and object execution.",
};

/// Effective CSP allows inline scripts without nonce, hash, or `'strict-dynamic'`.
pub static CSP_UNSAFE_INLINE: Rule = Rule {
    id: "WSA-CSP-002",
    title: "CSP allows inline scripts",
    severity: Severity::Medium,
    reference: "https://www.w3.org/TR/CSP3/",
    fix: "Remove `'unsafe-inline'` from `script-src` (or `default-src`) and use nonces, hashes, or `'strict-dynamic'`.",
};

/// Effective CSP allows `'unsafe-eval'`.
pub static CSP_UNSAFE_EVAL: Rule = Rule {
    id: "WSA-CSP-003",
    title: "CSP allows 'unsafe-eval'",
    severity: Severity::Low,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
    fix: "Remove `'unsafe-eval'` from `script-src` and refactor dynamic code evaluation.",
};

/// Effective CSP permits wildcard or broad scheme script sources.
pub static CSP_BROAD_SOURCE: Rule = Rule {
    id: "WSA-CSP-004",
    title: "CSP script source is a wildcard or a broad scheme",
    severity: Severity::Medium,
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
    fix: "Replace wildcard (`*`) and broad scheme (`https:`, `data:`, `blob:`, etc.) script sources with explicit origins or nonces.",
};

/// Enforced CSP sets neither `script-src` nor `default-src`.
pub static CSP_NO_SCRIPT_RESTRICTION: Rule = Rule {
    id: "WSA-CSP-005",
    title: "CSP does not restrict scripts",
    severity: Severity::Medium,
    reference: "https://www.w3.org/TR/CSP3/",
    fix: "Add `script-src` (or `default-src`) to your Content-Security-Policy.",
};

/// Enforced CSP does not restrict plugins via `object-src 'none'` or `default-src 'none'`.
pub static CSP_MISSING_OBJECT_SRC: Rule = Rule {
    id: "WSA-CSP-006",
    title: "CSP does not restrict object-src",
    severity: Severity::Low,
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
    fix: "Add `object-src 'none'` to block legacy plugin execution.",
};

/// Enforced CSP does not define `base-uri`.
pub static CSP_MISSING_BASE_URI: Rule = Rule {
    id: "WSA-CSP-007",
    title: "CSP does not set base-uri",
    severity: Severity::Low,
    reference: "https://www.w3.org/TR/CSP3/",
    fix: "Add `base-uri 'none'` or `base-uri 'self'` to prevent `<base>` tag injection.",
};

// --- Security Headers (WSA-HDR-003 intentionally omitted and never reused) ---

/// `X-Content-Type-Options: nosniff` header is missing or has another value.
pub static HDR_NOSNIFF_MISSING: Rule = Rule {
    id: "WSA-HDR-001",
    title: "X-Content-Type-Options: nosniff missing",
    severity: Severity::Low,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
    fix: "Set `X-Content-Type-Options: nosniff` on all responses.",
};

/// Neither a valid `X-Frame-Options` nor CSP `frame-ancestors` protects against clickjacking.
pub static HDR_CLICKJACKING_MISSING: Rule = Rule {
    id: "WSA-HDR-002",
    title: "No clickjacking protection",
    severity: Severity::Medium,
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
    fix: "Set `Content-Security-Policy: frame-ancestors 'none'` (or `'self'`) and/or `X-Frame-Options: DENY` or `SAMEORIGIN`.",
};

/// `Referrer-Policy` header is missing or contains no recognised policy token.
pub static HDR_REFERRER_POLICY_MISSING: Rule = Rule {
    id: "WSA-HDR-004",
    title: "Referrer-Policy missing",
    severity: Severity::Low,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
    fix: "Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
};

/// `Referrer-Policy` uses a token that leaks full URLs across origins (`unsafe-url` or `no-referrer-when-downgrade`).
pub static HDR_REFERRER_POLICY_UNSAFE: Rule = Rule {
    id: "WSA-HDR-005",
    title: "Referrer-Policy leaks full URLs",
    severity: Severity::Low,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
    fix: "Use `strict-origin-when-cross-origin`, `same-origin`, or `no-referrer` instead.",
};

/// `Permissions-Policy` header is missing.
pub static HDR_PERMISSIONS_POLICY_MISSING: Rule = Rule {
    id: "WSA-HDR-006",
    title: "Permissions-Policy missing",
    severity: Severity::Info,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
    fix: "Define a `Permissions-Policy` header disabling unused browser features.",
};

/// `Cross-Origin-Opener-Policy` header is missing.
pub static HDR_COOP_MISSING: Rule = Rule {
    id: "WSA-HDR-007",
    title: "Cross-Origin-Opener-Policy missing",
    severity: Severity::Info,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy",
    fix: "Set `Cross-Origin-Opener-Policy: same-origin` where cross-origin window isolation is desired.",
};

/// `Cross-Origin-Embedder-Policy` header is missing.
pub static HDR_COEP_MISSING: Rule = Rule {
    id: "WSA-HDR-008",
    title: "Cross-Origin-Embedder-Policy missing",
    severity: Severity::Info,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Embedder-Policy",
    fix: "Set `Cross-Origin-Embedder-Policy: require-corp` if cross-origin isolation is required.",
};

/// `Cross-Origin-Resource-Policy` header is missing.
pub static HDR_CORP_MISSING: Rule = Rule {
    id: "WSA-HDR-009",
    title: "Cross-Origin-Resource-Policy missing",
    severity: Severity::Info,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy",
    fix: "Set `Cross-Origin-Resource-Policy: same-origin` (or `same-site`) for sensitive resources.",
};

// --- Cookies ---

/// Cookie lacks the `Secure` attribute (escalated to Medium for session-like names).
pub static COOKIE_MISSING_SECURE: Rule = Rule {
    id: "WSA-COOKIE-001",
    title: "Cookie missing Secure (Medium for session-like names)",
    severity: Severity::Low,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
    fix: "Add the `Secure` attribute to the `Set-Cookie` header so the cookie is only sent over HTTPS.",
};

/// Cookie lacks `HttpOnly` (escalated to Medium for session-like names; never for CSRF tokens).
pub static COOKIE_MISSING_HTTPONLY: Rule = Rule {
    id: "WSA-COOKIE-002",
    title: "Cookie missing HttpOnly (Medium for session-like names; never for CSRF tokens)",
    severity: Severity::Low,
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
    fix: "Add `HttpOnly` to cookies that do not need client-side JavaScript access.",
};

/// Cookie lacks an explicit `SameSite` attribute.
pub static COOKIE_MISSING_SAMESITE: Rule = Rule {
    id: "WSA-COOKIE-003",
    title: "Cookie missing SameSite",
    severity: Severity::Info,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
    fix: "Set `SameSite=Lax` or `SameSite=Strict` unless cross-site delivery is required.",
};

/// Cookie specifies `SameSite=None` without `Secure`.
pub static COOKIE_SAMESITE_NONE_INSECURE: Rule = Rule {
    id: "WSA-COOKIE-004",
    title: "SameSite=None without Secure",
    severity: Severity::Medium,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie",
    fix: "Always pair `SameSite=None` with `Secure`, or switch to `SameSite=Lax`.",
};

/// Cookie name uses `__Host-` or `__Secure-` prefix without satisfying its requirements.
pub static COOKIE_PREFIX_VIOLATION: Rule = Rule {
    id: "WSA-COOKIE-005",
    title: "Cookie violates __Host- / __Secure- prefix rules",
    severity: Severity::Medium,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#cookie_prefixes",
    fix: "Ensure `__Secure-` cookies set `Secure`, and `__Host-` cookies set `Secure`, `Path=/`, and no `Domain` attribute.",
};

// --- TLS ---

/// Plaintext HTTP endpoint does not redirect to HTTPS.
pub static TLS_NO_HTTPS_REDIRECT: Rule = Rule {
    id: "WSA-TLS-001",
    title: "HTTP does not redirect to HTTPS",
    severity: Severity::High,
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
    fix: "Redirect all `http://` requests to `https://` with a permanent redirect status.",
};

/// TLS handshake negotiated a protocol older than TLS 1.3.
pub static TLS_NOT_1_3: Rule = Rule {
    id: "WSA-TLS-002",
    title: "TLS 1.3 not negotiated",
    severity: Severity::Low,
    reference: "https://datatracker.ietf.org/doc/html/rfc8446",
    fix: "Enable TLS 1.3 on the server and prefer it during cipher/protocol negotiation.",
};

/// Server certificate failed trust verification (untrusted issuer or name mismatch).
pub static TLS_CERT_UNTRUSTED: Rule = Rule {
    id: "WSA-TLS-003",
    title: "Certificate not trusted",
    severity: Severity::High,
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
    fix: "Install a valid certificate chain issued by a publicly trusted CA matching the target hostname.",
};

/// Server certificate is expired, not yet valid, or has an invalid validity period.
pub static TLS_CERT_EXPIRED_OR_NOT_YET_VALID: Rule = Rule {
    id: "WSA-TLS-004",
    title: "Certificate expired or not yet valid",
    severity: Severity::High,
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
    fix: "Renew and deploy a currently valid TLS certificate (ideally automated with ACME).",
};

/// Server certificate is close to expiry relative to its total lifetime (Medium under 7 days).
pub static TLS_CERT_EXPIRING_SOON: Rule = Rule {
    id: "WSA-TLS-005",
    title: "Certificate close to expiry for its lifetime (Medium under 7 days)",
    severity: Severity::Low,
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
    fix: "Renew the certificate promptly and verify automated renewal jobs.",
};

/// Server failed to complete a modern TLS 1.2+ AEAD handshake.
pub static TLS_INCOMPATIBLE: Rule = Rule {
    id: "WSA-TLS-006",
    title: "Server does not support TLS 1.2+ with modern AEAD cipher suites",
    severity: Severity::High,
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
    fix: "Enable TLS 1.2 and TLS 1.3 with AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) and disable legacy protocols.",
};

// --- CORS ---

/// Server reflects arbitrary `Origin` in `Access-Control-Allow-Origin` alongside `Allow-Credentials: true`.
pub static CORS_REFLECT_WITH_CREDENTIALS: Rule = Rule {
    id: "WSA-CORS-001",
    title: "Reflects arbitrary Origin with credentials",
    severity: Severity::High,
    reference: "https://fetch.spec.whatwg.org/#http-cors-protocol",
    fix: "Validate `Origin` against a strict allowlist instead of echoing arbitrary origins.",
};

/// Server reflects arbitrary `Origin` in `Access-Control-Allow-Origin` without credentials.
pub static CORS_REFLECT_WITHOUT_CREDENTIALS: Rule = Rule {
    id: "WSA-CORS-002",
    title: "Reflects arbitrary Origin without credentials",
    severity: Severity::Info,
    reference: "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
    fix: "Use a fixed allowlist or `Access-Control-Allow-Origin: *` for intentionally public non-credentialed endpoints.",
};

/// Server trusts `null` origin (`Info` without credentials, `High` with credentials).
pub static CORS_NULL_ORIGIN: Rule = Rule {
    id: "WSA-CORS-003",
    title: "Trusts null origin with credentials (Info without credentials)",
    severity: Severity::High,
    reference: "https://fetch.spec.whatwg.org/#http-cors-protocol",
    fix: "Do not allow `Origin: null` in `Access-Control-Allow-Origin`.",
};

/// Server returns `Access-Control-Allow-Origin: *` alongside `Access-Control-Allow-Credentials: true`.
pub static CORS_WILDCARD_WITH_CREDENTIALS: Rule = Rule {
    id: "WSA-CORS-004",
    title: "* together with Allow-Credentials: true (browsers reject it)",
    severity: Severity::Low,
    reference: "https://fetch.spec.whatwg.org/#http-cors-protocol",
    fix: "Remove `Access-Control-Allow-Credentials: true` or specify explicit allowed origins.",
};

// --- Information Leaks ---

/// `Server` response header discloses a software version number.
pub static LEAK_SERVER_VERSION: Rule = Rule {
    id: "WSA-LEAK-001",
    title: "Server header discloses a version",
    severity: Severity::Low,
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
    fix: "Configure the web server or proxy to omit or strip version strings from the `Server` header.",
};

/// Response includes a technology-disclosing header (`X-Powered-By`, etc.).
pub static LEAK_TECH_HEADER: Rule = Rule {
    id: "WSA-LEAK-002",
    title: "Technology-disclosing header present",
    severity: Severity::Low,
    reference: "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
    fix: "Remove `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, and `X-Generator` headers.",
};

// --- security.txt ---

/// `/.well-known/security.txt` is missing or served a non-200/soft-404 response.
pub static SECTXT_MISSING: Rule = Rule {
    id: "WSA-SECTXT-001",
    title: "security.txt not found",
    severity: Severity::Low,
    reference: "https://datatracker.ietf.org/doc/html/rfc9116",
    fix: "Publish a valid `/.well-known/security.txt` file with `Contact:` and `Expires:` fields.",
};

/// `security.txt` omits a required RFC 9116 field (`Contact` or valid unique `Expires`).
pub static SECTXT_MISSING_FIELD: Rule = Rule {
    id: "WSA-SECTXT-002",
    title: "security.txt missing a required field",
    severity: Severity::Low,
    reference: "https://datatracker.ietf.org/doc/html/rfc9116",
    fix: "Include at least one `Contact:` field and exactly one valid RFC 3339 `Expires:` timestamp.",
};

/// `security.txt` `Expires` timestamp is in the past.
pub static SECTXT_EXPIRED: Rule = Rule {
    id: "WSA-SECTXT-003",
    title: "security.txt expired",
    severity: Severity::Low,
    reference: "https://datatracker.ietf.org/doc/html/rfc9116",
    fix: "Review and update the `Expires:` timestamp in `/.well-known/security.txt`.",
};

/// `security.txt` is not served with `text/plain` content type over HTTPS.
pub static SECTXT_NOT_TEXT_HTTPS: Rule = Rule {
    id: "WSA-SECTXT-004",
    title: "security.txt not served as text/plain over HTTPS",
    severity: Severity::Info,
    reference: "https://datatracker.ietf.org/doc/html/rfc9116",
    fix: "Serve `/.well-known/security.txt` over HTTPS with `Content-Type: text/plain; charset=utf-8`.",
};

/// Complete static catalogue of all audit rules.
pub static RULES: &[&Rule] = &[
    &HSTS_MISSING,
    &HSTS_SHORT_MAX_AGE,
    &HSTS_NO_INCLUDE_SUBDOMAINS,
    &HSTS_PRELOAD_NOT_ELIGIBLE,
    &HSTS_INVALID,
    &CSP_MISSING,
    &CSP_UNSAFE_INLINE,
    &CSP_UNSAFE_EVAL,
    &CSP_BROAD_SOURCE,
    &CSP_NO_SCRIPT_RESTRICTION,
    &CSP_MISSING_OBJECT_SRC,
    &CSP_MISSING_BASE_URI,
    &HDR_NOSNIFF_MISSING,
    &HDR_CLICKJACKING_MISSING,
    &HDR_REFERRER_POLICY_MISSING,
    &HDR_REFERRER_POLICY_UNSAFE,
    &HDR_PERMISSIONS_POLICY_MISSING,
    &HDR_COOP_MISSING,
    &HDR_COEP_MISSING,
    &HDR_CORP_MISSING,
    &COOKIE_MISSING_SECURE,
    &COOKIE_MISSING_HTTPONLY,
    &COOKIE_MISSING_SAMESITE,
    &COOKIE_SAMESITE_NONE_INSECURE,
    &COOKIE_PREFIX_VIOLATION,
    &TLS_NO_HTTPS_REDIRECT,
    &TLS_NOT_1_3,
    &TLS_CERT_UNTRUSTED,
    &TLS_CERT_EXPIRED_OR_NOT_YET_VALID,
    &TLS_CERT_EXPIRING_SOON,
    &TLS_INCOMPATIBLE,
    &CORS_REFLECT_WITH_CREDENTIALS,
    &CORS_REFLECT_WITHOUT_CREDENTIALS,
    &CORS_NULL_ORIGIN,
    &CORS_WILDCARD_WITH_CREDENTIALS,
    &LEAK_SERVER_VERSION,
    &LEAK_TECH_HEADER,
    &SECTXT_MISSING,
    &SECTXT_MISSING_FIELD,
    &SECTXT_EXPIRED,
    &SECTXT_NOT_TEXT_HTTPS,
];

/// Looks up a rule by its exact identifier (for example `"WSA-HSTS-001"`).
pub fn by_id(id: &str) -> Option<&'static Rule> {
    RULES.iter().copied().find(|r| r.id == id)
}

/// Extracts the `WSA-<FAMILY>` prefix from a rule identifier.
pub fn family(id: &str) -> &str {
    match id.find('-') {
        Some(first) => match id[first + 1..].find('-') {
            Some(second) => &id[..first + 1 + second],
            None => id,
        },
        None => id,
    }
}

/// Returns `true` if `rule_id` matches `pattern` exactly or as a family prefix at a `-` boundary (case-insensitive).
pub fn matches_ignore(rule_id: &str, pattern: &str) -> bool {
    let pat = pattern.trim();
    if pat.is_empty() {
        return false;
    }
    let rule_lower = rule_id.to_ascii_lowercase();
    let pat_lower = pat.to_ascii_lowercase();
    rule_lower == pat_lower
        || (rule_lower.starts_with(&pat_lower)
            && rule_lower.as_bytes().get(pat_lower.len()) == Some(&b'-'))
}

/// Returns `true` if `rule_id` matches any entry in `ignore`.
pub fn is_ignored(rule_id: &str, ignore: &[String]) -> bool {
    ignore.iter().any(|pat| matches_ignore(rule_id, pat))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn is_valid_rule_id(id: &str) -> bool {
        let Some(rest) = id.strip_prefix("WSA-") else {
            return false;
        };
        let Some((fam, num)) = rest.split_once('-') else {
            return false;
        };
        let valid_family = matches!(
            fam,
            "HSTS" | "CSP" | "HDR" | "COOKIE" | "TLS" | "CORS" | "LEAK" | "SECTXT"
        );
        valid_family && num.len() == 3 && num.bytes().all(|b| b.is_ascii_digit())
    }

    #[test]
    fn rule_ids_unique() {
        let mut seen = HashSet::new();
        for r in RULES {
            assert!(seen.insert(r.id), "duplicate rule id: {}", r.id);
        }
        assert_eq!(RULES.len(), 41);
    }

    #[test]
    fn rule_ids_well_formed() {
        for r in RULES {
            assert!(is_valid_rule_id(r.id), "malformed rule id: {}", r.id);
        }
    }

    #[test]
    fn references_are_https() {
        for r in RULES {
            assert!(
                r.reference.starts_with("https://"),
                "rule {} reference must start with https://: {}",
                r.id,
                r.reference
            );
        }
    }

    #[test]
    fn fix_and_title_non_empty() {
        for r in RULES {
            assert!(!r.title.trim().is_empty(), "empty title for {}", r.id);
            assert!(!r.fix.trim().is_empty(), "empty fix for {}", r.id);
        }
    }

    #[test]
    fn by_id_roundtrip() {
        for &r in RULES {
            assert_eq!(by_id(r.id), Some(r));
        }
        assert_eq!(by_id("WSA-NOPE-001"), None);
    }

    #[test]
    fn hdr_003_not_reused() {
        assert_eq!(by_id("WSA-HDR-003"), None);
    }

    #[test]
    fn family_extracts_prefix() {
        assert_eq!(family("WSA-CORS-001"), "WSA-CORS");
        assert_eq!(family("WSA-SECTXT-004"), "WSA-SECTXT");
        assert_eq!(family("WSA-HSTS-001"), "WSA-HSTS");
        assert_eq!(family("WSA-CORS"), "WSA-CORS");
    }

    #[test]
    fn ignore_family_respects_dash_boundary() {
        let ignore = vec!["WSA-CORS".to_string()];
        assert!(is_ignored("WSA-CORS-001", &ignore));
        assert!(is_ignored("wsa-cors-002", &ignore));
        assert!(!is_ignored("WSA-CORSX-001", &ignore));

        let lower_ignore = vec!["wsa-hsts-001".to_string()];
        assert!(is_ignored("WSA-HSTS-001", &lower_ignore));
        assert!(!is_ignored("WSA-HSTS-002", &lower_ignore));
    }
}
