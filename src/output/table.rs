//! Human-readable table output renderer.

use std::fmt::Write as _;

use crate::model::{Severity, TargetReport, redact_userinfo, sanitize};

const ALL_SEVERITIES_DESC: [Severity; 5] = [
    Severity::Critical,
    Severity::High,
    Severity::Medium,
    Severity::Low,
    Severity::Info,
];

fn severity_ansi(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "\x1b[1;31m",
        Severity::High => "\x1b[31m",
        Severity::Medium => "\x1b[33m",
        Severity::Low => "\x1b[36m",
        Severity::Info => "\x1b[2m",
    }
}

/// Renders one or more [`TargetReport`]s as a human-readable terminal table.
///
/// Re-sanitizes all target-derived strings as defense in depth, and emits ANSI
/// color sequences only when `color` is `true`.
pub fn render_table(reports: &[TargetReport], color: bool) -> String {
    let mut out = String::new();

    for (idx, report) in reports.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }

        let target = sanitize(&redact_userinfo(&report.target));
        if color {
            let _ = writeln!(out, "\x1b[1mTarget: {target}\x1b[0m");
        } else {
            let _ = writeln!(out, "Target: {target}");
        }

        if let Some(final_url) = &report.final_url {
            let _ = writeln!(out, "Final URL: {}", sanitize(&redact_userinfo(final_url)));
        }

        if let Some(err) = &report.error {
            let err = sanitize(&redact_userinfo(err));
            if color {
                let _ = writeln!(out, "  \x1b[31mERROR\x1b[0m  {err}");
            } else {
                let _ = writeln!(out, "  ERROR  {err}");
            }
            continue;
        }

        if report.findings.is_empty() {
            let _ = writeln!(out, "  No findings.");
        } else {
            for f in &report.findings {
                let sev_upper = f.severity.as_str().to_ascii_uppercase();
                let rule_id = sanitize(f.rule_id);
                let title = sanitize(f.title);
                let detail = sanitize(&f.detail);
                if color {
                    let _ = writeln!(
                        out,
                        "  {}{sev_upper:<8}\x1b[0m  {rule_id:<14}  {title} — {detail}",
                        severity_ansi(f.severity)
                    );
                } else {
                    let _ = writeln!(out, "  {sev_upper:<8}  {rule_id:<14}  {title} — {detail}");
                }
            }
        }

        let summary = format_summary(&report.findings);
        let _ = writeln!(out, "Summary: {summary}");
    }

    out
}

fn format_summary(findings: &[crate::model::Finding]) -> String {
    let parts: Vec<String> = ALL_SEVERITIES_DESC
        .iter()
        .filter_map(|&sev| {
            let count = findings.iter().filter(|f| f.severity == sev).count();
            (count > 0).then(|| format!("{count} {}", sev.as_str()))
        })
        .collect();

    if parts.is_empty() {
        "0 findings".to_string()
    } else {
        parts.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::securitytxt::{self, SecTxtResponse};
    use crate::model::{Finding, Severity, TargetReport};
    use crate::rules;
    use time::macros::datetime;
    use url::Url;

    fn sample_report() -> TargetReport {
        TargetReport {
            target: "https://example.test/".to_string(),
            final_url: Some("https://www.example.test/".to_string()),
            findings: vec![
                rules::TLS_NO_HTTPS_REDIRECT.finding("HTTP returned 200 instead of redirecting"),
                rules::HSTS_MISSING
                    .finding("No Strict-Transport-Security header on https://example.test/"),
                rules::HDR_COOP_MISSING.finding("Cross-Origin-Opener-Policy header missing"),
            ],
            error: None,
        }
    }

    #[test]
    fn table_lists_findings_and_summary() {
        let out = render_table(&[sample_report()], false);
        assert!(out.contains("Target: https://example.test/"));
        assert!(out.contains("Final URL: https://www.example.test/"));
        assert!(out.contains("HIGH"));
        assert!(out.contains("WSA-TLS-001"));
        assert!(out.contains("HTTP returned 200 instead of redirecting"));
        assert!(out.contains("MEDIUM"));
        assert!(out.contains("WSA-HSTS-001"));
        assert!(out.contains("INFO"));
        assert!(out.contains("WSA-HDR-007"));
        assert!(out.contains("Summary: 1 high, 1 medium, 1 info"));
    }

    #[test]
    fn table_no_color_has_no_ansi() {
        let out = render_table(&[sample_report()], false);
        assert!(!out.contains('\x1b'));
    }

    #[test]
    fn table_color_has_ansi() {
        let out = render_table(&[sample_report()], true);
        assert!(out.contains("\x1b[31m"));
        assert!(out.contains("\x1b[0m"));
    }

    #[test]
    fn table_shows_error_for_failed_target() {
        let report = TargetReport {
            target: "https://broken.test/".to_string(),
            final_url: None,
            findings: Vec::new(),
            error: Some("connection failed: refused".to_string()),
        };
        let out = render_table(&[report], false);
        assert!(out.contains("Target: https://broken.test/"));
        assert!(out.contains("ERROR"));
        assert!(out.contains("connection failed: refused"));
    }

    #[test]
    fn table_never_contains_escape_from_target() {
        let resp = SecTxtResponse {
            url: Url::parse("https://hostile.test/.well-known/security.txt")
                .expect("valid test URL"),
            status: 200,
            content_type: Some("text/plain".to_string()),
            body: "Contact: mailto:sec@hostile.test\nExpires: \x1b]0;PWNED\x07\x1b[2J\n"
                .to_string(),
        };
        let mut findings = securitytxt::check(Some(&resp), datetime!(2026-06-01 00:00 UTC));
        // Also verify renderer defense-in-depth if an unsanitized Finding or target enters directly.
        findings.push(Finding {
            rule_id: rules::LEAK_TECH_HEADER.id,
            severity: Severity::Low,
            title: rules::LEAK_TECH_HEADER.title,
            detail: "raw \x1b[31m\x07\u{9b}2J".to_string(),
            reference: rules::LEAK_TECH_HEADER.reference,
            fix: rules::LEAK_TECH_HEADER.fix,
            key: String::new(),
        });
        let report = TargetReport {
            target: "https://hostile.test/\x1b]0;TITLE\x07".to_string(),
            final_url: Some("https://hostile.test/\u{9b}2J".to_string()),
            findings,
            error: None,
        };

        let out = render_table(&[report], false);
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\x07'));
        assert!(!out.contains('\u{9b}'));
        assert!(out.contains('\u{FFFD}'));
    }
}
