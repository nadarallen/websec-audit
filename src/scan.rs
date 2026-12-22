//! Scan orchestration, target normalization, ignore filtering, and deduplication.

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::time::Duration;

use time::OffsetDateTime;
use url::Url;

use crate::checks;
use crate::checks::cors::PROBE_ORIGIN;
use crate::error::ScanError;
use crate::model::{Finding, ResponseData, TargetReport, redact_userinfo};
use crate::net::{self, Fetcher, TlsOutcome};

/// Options controlling a single target scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Per-request and TLS probe timeout.
    pub timeout: Duration,
    /// Rule IDs or family prefixes (`WSA-XXX`) to exclude from findings.
    pub ignore: Vec<String>,
    /// Override for the current UTC timestamp (uses `OffsetDateTime::now_utc()` when `None`).
    pub now: Option<OffsetDateTime>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            ignore: Vec::new(),
            now: None,
        }
    }
}

/// Normalizes a target string into an `http` or `https` URL (defaulting bare hosts to `https`).
pub fn normalize_target(input: &str) -> Result<Url, ScanError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ScanError::InvalidTarget("empty target".to_string()));
    }

    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else if trimmed.parse::<Ipv6Addr>().is_ok() {
        format!("https://[{trimmed}]/")
    } else {
        format!("https://{trimmed}")
    };

    let url = Url::parse(&candidate)
        .map_err(|e| ScanError::InvalidTarget(format!("{}: {e}", redact_userinfo(trimmed))))?;

    if !matches!(url.scheme(), "http" | "https") {
        return Err(ScanError::InvalidTarget(format!(
            "unsupported scheme '{}' (expected http or https)",
            url.scheme()
        )));
    }

    if url.host_str().is_none_or(str::is_empty) {
        return Err(ScanError::InvalidTarget(format!(
            "missing host in target '{}'",
            redact_userinfo(trimmed)
        )));
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(ScanError::InvalidTarget(
            "credentials in target URL are not supported".to_string(),
        ));
    }

    Ok(url)
}

/// Returns `true` if `rule_id` matches any entry in `ignore` exactly or at a `-` family boundary.
pub fn is_ignored(rule_id: &str, ignore: &[String]) -> bool {
    let rule_lower = rule_id.to_ascii_lowercase();
    ignore.iter().any(|pattern| {
        let pat_lower = pattern.trim().to_ascii_lowercase();
        !pat_lower.is_empty()
            && (rule_lower == pat_lower
                || (pat_lower.contains('-')
                    && rule_lower.starts_with(&pat_lower)
                    && rule_lower.as_bytes().get(pat_lower.len()) == Some(&b'-')))
    })
}

/// Deduplicates findings by `(rule_id, key)` keeping the highest severity, then sorts cleanly.
pub fn dedupe_and_sort(findings: Vec<Finding>) -> Vec<Finding> {
    let mut by_identity: HashMap<(&'static str, String), Finding> =
        HashMap::with_capacity(findings.len());

    for finding in findings {
        let identity = (finding.rule_id, finding.key.clone());
        match by_identity.get_mut(&identity) {
            Some(existing) if finding.severity > existing.severity => {
                *existing = finding;
            }
            Some(_) => {}
            None => {
                by_identity.insert(identity, finding);
            }
        }
    }

    let mut out: Vec<Finding> = by_identity.into_values().collect();
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(b.rule_id))
            .then_with(|| a.key.cmp(&b.key))
    });
    out
}

fn filter_dedupe_sort(findings: Vec<Finding>, ignore: &[String]) -> Vec<Finding> {
    let filtered = findings
        .into_iter()
        .filter(|f| !is_ignored(f.rule_id, ignore))
        .collect();
    dedupe_and_sort(filtered)
}

fn default_http_url(https_url: &Url) -> Option<Url> {
    if !https_url.scheme().eq_ignore_ascii_case("https") || https_url.port().is_some() {
        return None;
    }
    let mut http_url = https_url.clone();
    net::strip_userinfo(&mut http_url);
    http_url.set_scheme("http").ok()?;
    let _ = http_url.set_port(None);
    http_url.set_path("/");
    http_url.set_query(None);
    http_url.set_fragment(None);
    Some(http_url)
}

fn collect_chain_urls(chain: &[ResponseData]) -> Vec<Url> {
    chain.iter().map(|r| r.url.clone()).collect()
}

/// Probes an explicit plaintext HTTP URL and checks whether it redirects to HTTPS.
pub async fn probe_http_redirect_at(fetcher: &Fetcher, http_url: Url) -> Vec<Finding> {
    let Ok(chain) = fetcher.get_chain(http_url, &[]).await else {
        return Vec::new();
    };
    let Some(last) = chain.last() else {
        return Vec::new();
    };
    let urls = collect_chain_urls(&chain);
    checks::redirect::check(&urls, last.status)
}

async fn probe_http_redirect(fetcher: &Fetcher, url: &Url) -> Vec<Finding> {
    let Some(http_url) = default_http_url(url) else {
        return Vec::new();
    };
    probe_http_redirect_at(fetcher, http_url).await
}

async fn probe_cors(fetcher: &Fetcher, url: &Url, sent_origin: &str) -> Vec<Finding> {
    let Ok(chain) = fetcher
        .get_same_host_chain(url.clone(), &[("Origin", sent_origin)])
        .await
    else {
        return Vec::new();
    };
    let Some(last) = chain.last() else {
        return Vec::new();
    };
    checks::cors::check(sent_origin, last)
}

async fn scan_inner(target: &str, opts: &ScanOptions) -> TargetReport {
    let now = opts.now.unwrap_or_else(OffsetDateTime::now_utc);
    let url = match normalize_target(target) {
        Ok(u) => u,
        Err(e) => return TargetReport::failed(target, &e),
    };

    let mut findings = Vec::new();
    let mut accept_invalid_certs = false;

    if url.scheme().eq_ignore_ascii_case("https") {
        let host = url.host_str().unwrap_or_default();
        let port = url.port_or_known_default().unwrap_or(443);
        match net::probe_tls(host, port, opts.timeout).await {
            Ok(TlsOutcome::Incompatible(reason)) => {
                let findings =
                    filter_dedupe_sort(vec![checks::tls::incompatible(&reason)], &opts.ignore);
                return TargetReport {
                    target: redact_userinfo(target),
                    final_url: None,
                    findings,
                    error: None,
                };
            }
            Ok(TlsOutcome::Handshake(info)) => {
                accept_invalid_certs = info.verify_error.is_some();
                findings.extend(checks::tls::check(&info, now));
            }
            Err(e) => return TargetReport::failed(target, &e),
        }
    }

    let fetcher = match Fetcher::new(opts.timeout, accept_invalid_certs) {
        Ok(f) => f,
        Err(e) => return TargetReport::failed(target, &e),
    };

    let main_chain = match fetcher.get_chain(url.clone(), &[]).await {
        Ok(chain) => chain,
        Err(e) => return TargetReport::failed(target, &e),
    };

    let Some(final_resp) = main_chain.last() else {
        return TargetReport::failed(
            target,
            &ScanError::Http("empty response chain from target".to_string()),
        );
    };
    let final_url = Some(crate::model::sanitize(final_resp.url.as_str()));

    for hop in &main_chain {
        findings.extend(checks::hsts::check(hop));
        let cookies: Vec<&str> = hop.header_all("set-cookie").collect();
        findings.extend(checks::cookies::check(&cookies));
    }
    findings.extend(checks::csp::check(final_resp));
    findings.extend(checks::headers::check(final_resp));
    findings.extend(checks::leaks::check(final_resp));

    if url.scheme().eq_ignore_ascii_case("http") {
        let urls = collect_chain_urls(&main_chain);
        findings.extend(checks::redirect::check(&urls, final_resp.status));
    }

    let (redirect_findings, cors_probe_findings, cors_null_findings, sec_txt_resp) = tokio::join!(
        probe_http_redirect(&fetcher, &url),
        probe_cors(&fetcher, &url, PROBE_ORIGIN),
        probe_cors(&fetcher, &url, "null"),
        fetcher.security_txt(&url),
    );

    findings.extend(redirect_findings);
    findings.extend(cors_probe_findings);
    findings.extend(cors_null_findings);
    findings.extend(checks::securitytxt::check(sec_txt_resp.as_ref(), now));

    TargetReport {
        target: redact_userinfo(target),
        final_url,
        findings: filter_dedupe_sort(findings, &opts.ignore),
        error: None,
    }
}

/// Runs a passive security posture scan against a single target URL or host.
pub async fn scan(target: &str, opts: &ScanOptions) -> TargetReport {
    let deadline = opts.timeout.saturating_mul(6);
    if deadline.is_zero() {
        return scan_inner(target, opts).await;
    }
    tokio::time::timeout(deadline, scan_inner(target, opts))
        .await
        .unwrap_or_else(|_| TargetReport::failed(target, &ScanError::Timeout(deadline)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;
    use crate::rules;

    #[test]
    fn normalize_bare_host_is_https() {
        let url = normalize_target("example.com").expect("valid bare host");
        assert_eq!(url.as_str(), "https://example.com/");
    }

    #[test]
    fn normalize_keeps_port_and_path() {
        let with_scheme = normalize_target("https://example.com:8443/app?x=1").expect("valid URL");
        assert_eq!(with_scheme.as_str(), "https://example.com:8443/app?x=1");

        let bare = normalize_target("example.com:8443/app").expect("valid host:port/path");
        assert_eq!(bare.as_str(), "https://example.com:8443/app");
    }

    #[test]
    fn normalize_rejects_ftp() {
        assert!(matches!(
            normalize_target("ftp://example.com"),
            Err(ScanError::InvalidTarget(_))
        ));
    }

    #[test]
    fn normalize_rejects_empty() {
        assert!(matches!(
            normalize_target(""),
            Err(ScanError::InvalidTarget(_))
        ));
        assert!(matches!(
            normalize_target("   \t "),
            Err(ScanError::InvalidTarget(_))
        ));
    }

    #[test]
    fn normalize_rejects_userinfo() {
        for raw in [
            "https://u:p@example.com/",
            "https://u@example.com/",
            "https://:p@example.com/",
            "http://user:pass@example.com/app",
            "u:p@example.com",
        ] {
            assert!(
                matches!(normalize_target(raw), Err(ScanError::InvalidTarget(_))),
                "expected InvalidTarget for {raw}"
            );
        }

        let err = normalize_target("http://alice:hunter2@127.0.0.1:99999/")
            .expect_err("invalid port with userinfo must fail");
        let msg = err.to_string();
        assert!(!msg.contains("alice") && !msg.contains("hunter2"), "{msg}");
    }

    #[test]
    fn ignore_exact_and_family() {
        let ignore = vec!["WSA-HSTS-003".to_string(), "WSA-CORS".to_string()];
        assert!(is_ignored("WSA-HSTS-003", &ignore));
        assert!(!is_ignored("WSA-HSTS-001", &ignore));
        assert!(is_ignored("WSA-CORS-001", &ignore));
        assert!(is_ignored("WSA-CORS-004", &ignore));
    }

    #[test]
    fn ignore_family_boundary() {
        let ignore = vec!["WSA-CORS".to_string()];
        assert!(is_ignored("WSA-CORS-001", &ignore));
        assert!(!is_ignored("WSA-CORSX-001", &ignore));
    }

    #[test]
    fn bare_prefix_is_not_a_family() {
        assert!(!is_ignored("WSA-CORS-001", &["WSA".to_string()]));
    }

    #[test]
    fn ignore_case_insensitive() {
        let ignore = vec!["wsa-cors".to_string(), "wsa-hsts-001".to_string()];
        assert!(is_ignored("WSA-CORS-002", &ignore));
        assert!(is_ignored("WSA-HSTS-001", &ignore));
        assert!(!is_ignored("WSA-HSTS-002", &ignore));
    }

    #[test]
    fn findings_deduped_by_rule_and_key() {
        let findings = vec![
            rules::COOKIE_MISSING_SECURE
                .finding("first hop")
                .with_severity(Severity::Low)
                .with_key("sid"),
            rules::COOKIE_MISSING_SECURE
                .finding("second hop escalated")
                .with_severity(Severity::Medium)
                .with_key("sid"),
            rules::COOKIE_MISSING_SECURE
                .finding("other cookie")
                .with_severity(Severity::Low)
                .with_key("theme"),
        ];

        let deduped = dedupe_and_sort(findings);
        assert_eq!(deduped.len(), 2);
        let sid = deduped
            .iter()
            .find(|f| f.key == "sid")
            .expect("sid finding");
        assert_eq!(sid.severity, Severity::Medium);
        assert_eq!(sid.detail, "second hop escalated");
    }

    #[test]
    fn sort_by_severity_then_id() {
        let findings = vec![
            rules::HDR_COOP_MISSING.finding("coop"),
            rules::HSTS_MISSING.finding("hsts"),
            rules::TLS_NO_HTTPS_REDIRECT.finding("tls"),
            rules::CSP_MISSING.finding("csp"),
        ];

        let sorted = dedupe_and_sort(findings);
        let ids: Vec<&str> = sorted.iter().map(|f| f.rule_id).collect();
        assert_eq!(
            ids,
            vec![
                "WSA-TLS-001",  // High
                "WSA-CSP-001",  // Medium (alphabetically before HSTS)
                "WSA-HSTS-001", // Medium
                "WSA-HDR-007",  // Info
            ]
        );
    }

    #[test]
    fn default_http_url_strips_path_query_and_port() {
        let url = Url::parse("https://example.com/app/login?next=1#top").expect("valid URL");
        let http = default_http_url(&url).expect("should build default http URL");
        assert_eq!(http.as_str(), "http://example.com/");

        let explicit_default_port =
            Url::parse("https://example.com:443/path?x=2").expect("valid URL");
        let http2 =
            default_http_url(&explicit_default_port).expect("default 443 is stripped by Url");
        assert_eq!(http2.as_str(), "http://example.com/");
    }

    #[test]
    fn default_http_url_none_for_http_or_explicit_port() {
        let http = Url::parse("http://example.com/").expect("valid URL");
        assert_eq!(default_http_url(&http), None);

        let custom_port = Url::parse("https://example.com:8443/").expect("valid URL");
        assert_eq!(default_http_url(&custom_port), None);
    }
}
