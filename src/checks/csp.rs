//! Content-Security-Policy (CSP) parser and checks.

use std::collections::HashSet;

use crate::model::{Finding, ResponseData};
use crate::rules;

/// A single parsed Content-Security-Policy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Policy {
    directives: Vec<(String, Vec<String>)>,
}

impl Policy {
    /// Returns the source tokens for `name` (case-insensitive), if present.
    pub fn get(&self, name: &str) -> Option<&[String]> {
        self.directives
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }

    /// Returns the effective script source list (`script-src`, else `default-src`).
    pub fn script_sources(&self) -> Option<&[String]> {
        self.get("script-src").or_else(|| self.get("default-src"))
    }

    /// Returns `true` if this policy defines a `frame-ancestors` directive.
    pub fn has_frame_ancestors(&self) -> bool {
        self.get("frame-ancestors").is_some()
    }
}

/// Parses a single CSP string into a [`Policy`]; the first duplicate directive wins.
pub fn parse_policy(s: &str) -> Policy {
    let mut directives = Vec::new();
    let mut seen = HashSet::new();

    for segment in s.split(';') {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut tokens = trimmed.split_ascii_whitespace();
        let Some(name_raw) = tokens.next() else {
            continue;
        };
        let name = name_raw.to_ascii_lowercase();
        if !seen.insert(name.clone()) {
            continue;
        }
        let values = tokens.map(ToString::to_string).collect();
        directives.push((name, values));
    }

    Policy { directives }
}

/// Parses a list of `Content-Security-Policy` header values (splitting each on `,`).
pub fn parse_header_list(values: &[&str]) -> Vec<Policy> {
    values
        .iter()
        .flat_map(|header| header.split(','))
        .map(parse_policy)
        .filter(|policy| !policy.directives.is_empty())
        .collect()
}

fn is_nonce(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    lower
        .strip_prefix("'nonce-")
        .and_then(|rest| rest.strip_suffix('\''))
        .is_some_and(|val| !val.is_empty())
}

fn is_hash(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    ["'sha256-", "'sha384-", "'sha512-"].iter().any(|prefix| {
        lower
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix('\''))
            .is_some_and(|val| !val.is_empty())
    })
}

fn has_strict_dynamic(sources: &[String]) -> bool {
    sources
        .iter()
        .any(|s| s.eq_ignore_ascii_case("'strict-dynamic'"))
}

fn is_broad_source(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    if lower == "*"
        || matches!(
            lower.as_str(),
            "http:" | "https:" | "data:" | "blob:" | "filesystem:" | "ws:" | "wss:"
        )
    {
        return true;
    }
    if lower.starts_with('\'') {
        return false;
    }
    let after_scheme = match lower.split_once("://") {
        Some((_, rest)) => rest,
        None => lower.as_str(),
    };
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host = authority.split(':').next().unwrap_or(authority);
    host == "*"
}

fn policy_allows_inline(policy: &Policy) -> bool {
    let Some(sources) = policy.script_sources() else {
        return true;
    };
    let has_unsafe_inline = sources
        .iter()
        .any(|s| s.eq_ignore_ascii_case("'unsafe-inline'"));
    let has_override = sources
        .iter()
        .any(|s| is_nonce(s) || is_hash(s) || s.eq_ignore_ascii_case("'strict-dynamic'"));
    has_unsafe_inline && !has_override
}

fn policy_allows_eval(policy: &Policy) -> bool {
    let Some(sources) = policy.script_sources() else {
        return true;
    };
    sources
        .iter()
        .any(|s| s.eq_ignore_ascii_case("'unsafe-eval'"))
}

fn policy_broad_sources(policy: &Policy) -> Option<Vec<&str>> {
    let sources = policy.script_sources()?;
    if has_strict_dynamic(sources) {
        return Some(Vec::new());
    }
    Some(
        sources
            .iter()
            .map(String::as_str)
            .filter(|s| is_broad_source(s))
            .collect(),
    )
}

fn policy_allows_broad(policy: &Policy) -> bool {
    match policy_broad_sources(policy) {
        None => true,
        Some(list) => !list.is_empty(),
    }
}

fn is_none_only(sources: &[String]) -> bool {
    sources.is_empty() || (sources.len() == 1 && sources[0].eq_ignore_ascii_case("'none'"))
}

fn policy_restricts_object_src(policy: &Policy) -> bool {
    if let Some(obj) = policy.get("object-src") {
        is_none_only(obj)
    } else if let Some(def) = policy.get("default-src") {
        is_none_only(def)
    } else {
        false
    }
}

/// Evaluates Content-Security-Policy posture for a single HTTP response.
pub fn check(resp: &ResponseData) -> Vec<Finding> {
    let raw_headers: Vec<&str> = resp.header_all("content-security-policy").collect();
    let policies = parse_header_list(&raw_headers);

    if policies.is_empty() {
        let detail = if resp.header("content-security-policy-report-only").is_some() {
            "Only Content-Security-Policy-Report-Only header is present; no enforced Content-Security-Policy header (a <meta> CSP, if any, was not checked)"
        } else {
            "No Content-Security-Policy header (a <meta> CSP, if any, was not checked)"
        };
        return vec![rules::CSP_MISSING.finding(detail)];
    }

    let mut findings = Vec::new();

    if policies.iter().all(|p| p.script_sources().is_none()) {
        findings.push(
            rules::CSP_NO_SCRIPT_RESTRICTION
                .finding("Enforced CSP defines neither script-src nor default-src"),
        );
    } else {
        if policies.iter().all(policy_allows_inline) {
            findings.push(rules::CSP_UNSAFE_INLINE.finding(
                "Effective CSP allows 'unsafe-inline' scripts without nonce, hash, or 'strict-dynamic'",
            ));
        }
        if policies.iter().all(policy_allows_eval) {
            findings.push(rules::CSP_UNSAFE_EVAL.finding("Effective CSP allows 'unsafe-eval'"));
        }
        if policies.iter().all(policy_allows_broad) {
            let mut broad_tokens = Vec::new();
            let mut seen = HashSet::new();
            for tok in policies.iter().filter_map(policy_broad_sources).flatten() {
                if seen.insert(tok) {
                    broad_tokens.push(tok);
                }
            }
            findings.push(rules::CSP_BROAD_SOURCE.finding(format!(
                "Effective CSP permits broad script source(s): {}",
                broad_tokens.join(", ")
            )));
        }
    }

    if !policies.iter().any(policy_restricts_object_src) {
        findings.push(
            rules::CSP_MISSING_OBJECT_SRC
                .finding("No enforced policy sets object-src 'none' or default-src 'none'"),
        );
    }

    if !policies.iter().any(|p| p.get("base-uri").is_some()) {
        findings.push(rules::CSP_MISSING_BASE_URI.finding("No enforced policy sets base-uri"));
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::test_util::resp;

    #[test]
    fn missing_csp_detail_mentions_meta_not_checked() {
        let r = resp(&[]);
        let findings = check(&r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-CSP-001");
        assert!(findings[0].detail.contains("<meta>"));
        assert!(findings[0].detail.contains("not checked"));
    }

    #[test]
    fn report_only_only_is_missing_with_note() {
        let r = resp(&[(
            "Content-Security-Policy-Report-Only",
            "default-src 'none'; script-src 'self'",
        )]);
        let findings = check(&r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-CSP-001");
        assert!(findings[0].detail.contains("Report-Only"));
    }

    #[test]
    fn strict_policy_no_findings() {
        let r = resp(&[(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'none'",
        )]);
        assert!(check(&r).is_empty());
    }

    #[test]
    fn unsafe_inline_flagged() {
        let r = resp(&[(
            "Content-Security-Policy",
            "script-src 'unsafe-inline'; object-src 'none'; base-uri 'none'",
        )]);
        let findings = check(&r);
        assert!(findings.iter().any(|f| f.rule_id == "WSA-CSP-002"));
    }

    #[test]
    fn nonce_neutralises_unsafe_inline() {
        let r = resp(&[(
            "Content-Security-Policy",
            "script-src 'unsafe-inline' 'nonce-abc123'; object-src 'none'; base-uri 'none'",
        )]);
        let findings = check(&r);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-CSP-002"));
    }

    #[test]
    fn hash_neutralises_unsafe_inline() {
        let r = resp(&[(
            "Content-Security-Policy",
            "script-src 'unsafe-inline' 'sha256-abcdef'; object-src 'none'; base-uri 'none'",
        )]);
        let findings = check(&r);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-CSP-002"));
    }

    #[test]
    fn strict_dynamic_neutralises_unsafe_inline() {
        let r = resp(&[(
            "Content-Security-Policy",
            "script-src 'unsafe-inline' 'strict-dynamic'; object-src 'none'; base-uri 'none'",
        )]);
        let findings = check(&r);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-CSP-002"));
    }

    #[test]
    fn unsafe_eval_flagged_even_with_strict_dynamic() {
        let r = resp(&[(
            "Content-Security-Policy",
            "script-src 'strict-dynamic' 'nonce-abc' 'unsafe-eval'; object-src 'none'; base-uri 'none'",
        )]);
        let findings = check(&r);
        assert!(findings.iter().any(|f| f.rule_id == "WSA-CSP-003"));
    }

    #[test]
    fn wasm_unsafe_eval_not_flagged() {
        let r = resp(&[(
            "Content-Security-Policy",
            "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'",
        )]);
        let findings = check(&r);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-CSP-003"));
    }

    #[test]
    fn broad_sources_are_flagged() {
        for source in [
            "*",
            "http:",
            "https:",
            "data:",
            "blob:",
            "filesystem:",
            "ws:",
            "wss:",
            "https://*",
        ] {
            let hdr = format!("script-src {source}; object-src 'none'; base-uri 'none'");
            let r = resp(&[("Content-Security-Policy", &hdr)]);
            let findings = check(&r);
            assert!(
                findings.iter().any(|f| f.rule_id == "WSA-CSP-004"),
                "expected WSA-CSP-004 for broad source {source}, got {findings:?}"
            );
        }
    }

    #[test]
    fn subdomain_wildcard_not_broad() {
        let r = resp(&[(
            "Content-Security-Policy",
            "script-src https://*.example.com; object-src 'none'; base-uri 'none'",
        )]);
        let findings = check(&r);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-CSP-004"));
    }

    #[test]
    fn no_script_restriction_is_005() {
        let r = resp(&[(
            "Content-Security-Policy",
            "img-src 'self'; object-src 'none'; base-uri 'none'",
        )]);
        let findings = check(&r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-CSP-005");
    }

    #[test]
    fn default_src_fallback_for_scripts() {
        let r = resp(&[(
            "Content-Security-Policy",
            "default-src 'unsafe-inline'; object-src 'none'; base-uri 'none'",
        )]);
        let findings = check(&r);
        assert!(findings.iter().any(|f| f.rule_id == "WSA-CSP-002"));
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-CSP-005"));
    }

    #[test]
    fn object_src_does_not_fall_back_from_default_src_self() {
        let r = resp(&[(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'none'",
        )]);
        let findings = check(&r);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "WSA-CSP-006");
    }

    #[test]
    fn two_policies_inline_allowed_by_both_flags_002() {
        let r = resp(&[
            ("Content-Security-Policy", "script-src 'unsafe-inline'"),
            (
                "Content-Security-Policy",
                "default-src 'self' 'unsafe-inline'",
            ),
        ]);
        let findings = check(&r);
        assert!(findings.iter().any(|f| f.rule_id == "WSA-CSP-002"));
    }

    #[test]
    fn two_policies_one_blocks_inline_no_002() {
        let r = resp(&[
            ("Content-Security-Policy", "script-src 'unsafe-inline'"),
            ("Content-Security-Policy", "script-src 'self'"),
        ]);
        let findings = check(&r);
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-CSP-002"));
    }

    #[test]
    fn policy_none_plus_unsafe_inline_flags_002() {
        let r = resp(&[
            ("Content-Security-Policy", "img-src 'self'"),
            ("Content-Security-Policy", "script-src 'unsafe-inline'"),
        ]);
        let findings = check(&r);
        assert!(findings.iter().any(|f| f.rule_id == "WSA-CSP-002"));
        assert!(!findings.iter().any(|f| f.rule_id == "WSA-CSP-005"));
    }

    #[test]
    fn duplicate_directive_first_wins() {
        let p = parse_policy("script-src 'self'; script-src 'unsafe-inline'");
        assert_eq!(p.script_sources(), Some(&["'self'".to_string()][..]));

        let r = resp(&[(
            "Content-Security-Policy",
            "script-src 'self'; script-src 'unsafe-inline'; object-src 'none'; base-uri 'none'",
        )]);
        assert!(check(&r).is_empty());
    }

    #[test]
    fn edge_cases_empty_trailing_uppercase_none() {
        let empty = resp(&[("Content-Security-Policy", "")]);
        assert_eq!(check(&empty)[0].rule_id, "WSA-CSP-001");

        let upper = resp(&[(
            "Content-Security-Policy",
            "DEFAULT-SRC 'none'; SCRIPT-SRC 'SELF'; OBJECT-SRC 'NONE'; BASE-URI 'NONE'; ",
        )]);
        assert!(check(&upper).is_empty());

        let comma_list = resp(&[(
            "Content-Security-Policy",
            "script-src 'unsafe-inline', script-src 'self'; object-src 'none'; base-uri 'none'",
        )]);
        assert!(check(&comma_list).is_empty());

        let base_missing = resp(&[("Content-Security-Policy", "default-src 'none'")]);
        let f = check(&base_missing);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "WSA-CSP-007");

        let script_none = resp(&[(
            "Content-Security-Policy",
            "script-src 'none'; object-src 'none'; base-uri 'none'",
        )]);
        assert!(check(&script_none).is_empty());

        let fa = parse_policy("default-src 'self'; frame-ancestors 'none'");
        assert!(fa.has_frame_ancestors());
        assert!(!parse_policy("default-src 'self'").has_frame_ancestors());
    }
}
