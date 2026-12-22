//! JSON output renderer.

use serde::Serialize;

use crate::model::{Finding, Severity, TargetReport, redact_userinfo, sanitize};

#[derive(Serialize)]
struct JsonReportPayload {
    tool: &'static str,
    version: &'static str,
    reports: Vec<SanitizedReport>,
}

#[derive(Serialize)]
struct SanitizedReport {
    target: String,
    final_url: Option<String>,
    findings: Vec<SanitizedFinding>,
    error: Option<String>,
}

#[derive(Serialize)]
struct SanitizedFinding {
    rule_id: &'static str,
    severity: Severity,
    title: &'static str,
    detail: String,
    reference: &'static str,
    fix: &'static str,
}

impl From<&Finding> for SanitizedFinding {
    fn from(f: &Finding) -> Self {
        Self {
            rule_id: f.rule_id,
            severity: f.severity,
            title: f.title,
            detail: sanitize(&f.detail),
            reference: f.reference,
            fix: f.fix,
        }
    }
}

impl From<&TargetReport> for SanitizedReport {
    fn from(r: &TargetReport) -> Self {
        Self {
            target: sanitize(&redact_userinfo(&r.target)),
            final_url: r
                .final_url
                .as_deref()
                .map(|u| sanitize(&redact_userinfo(u))),
            findings: r.findings.iter().map(SanitizedFinding::from).collect(),
            error: r.error.as_deref().map(|e| sanitize(&redact_userinfo(e))),
        }
    }
}

/// Renders one or more [`TargetReport`]s as pretty-printed JSON.
///
/// Re-sanitizes all target-derived strings as defense in depth.
pub fn render_json(reports: &[TargetReport]) -> String {
    let payload = JsonReportPayload {
        tool: "websec-audit",
        version: env!("CARGO_PKG_VERSION"),
        reports: reports.iter().map(SanitizedReport::from).collect(),
    };

    serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Finding, Severity, TargetReport};
    use crate::rules;
    use serde_json::Value;

    pub(crate) fn assert_no_raw_control_chars(value: &Value) {
        match value {
            Value::String(s) => {
                for ch in s.chars() {
                    assert!(
                        !ch.is_control()
                            && !matches!(ch, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'),
                        "unexpected control or bidi character U+{:04X} in string {s:?}",
                        ch as u32
                    );
                }
            }
            Value::Array(items) => {
                for item in items {
                    assert_no_raw_control_chars(item);
                }
            }
            Value::Object(map) => {
                for v in map.values() {
                    assert_no_raw_control_chars(v);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    fn sample_report() -> TargetReport {
        TargetReport {
            target: "https://example.test/".to_string(),
            final_url: Some("https://www.example.test/".to_string()),
            findings: vec![
                rules::HSTS_MISSING
                    .finding("Missing HSTS header")
                    .with_key("example.test"),
            ],
            error: None,
        }
    }

    #[test]
    fn json_shape_stable() {
        let raw = render_json(&[sample_report()]);
        let val: Value = serde_json::from_str(&raw).expect("valid JSON");

        assert_eq!(val["tool"], "websec-audit");
        assert_eq!(val["version"], env!("CARGO_PKG_VERSION"));
        assert!(val["reports"].is_array());
        assert_eq!(val["reports"][0]["target"], "https://example.test/");
        assert_eq!(val["reports"][0]["final_url"], "https://www.example.test/");
        assert!(val["reports"][0]["error"].is_null());

        let f = &val["reports"][0]["findings"][0];
        assert_eq!(f["rule_id"], "WSA-HSTS-001");
        assert_eq!(f["severity"], "medium");
        assert_eq!(f["title"], rules::HSTS_MISSING.title);
        assert_eq!(f["detail"], "Missing HSTS header");
        assert_eq!(f["reference"], rules::HSTS_MISSING.reference);
        assert_eq!(f["fix"], rules::HSTS_MISSING.fix);
    }

    #[test]
    fn json_has_no_key_field() {
        let raw = render_json(&[sample_report()]);
        let val: Value = serde_json::from_str(&raw).expect("valid JSON");
        let finding = val["reports"][0]["findings"][0]
            .as_object()
            .expect("finding object");
        assert!(!finding.contains_key("key"));
    }

    #[test]
    fn json_and_sarif_contain_no_raw_control_chars() {
        let hostile_report = TargetReport {
            target: "https://hostile.test/\x1b]0;PWN\x07".to_string(),
            final_url: Some("https://hostile.test/\u{9b}2J".to_string()),
            findings: vec![Finding {
                rule_id: rules::SECTXT_MISSING_FIELD.id,
                severity: Severity::Low,
                title: rules::SECTXT_MISSING_FIELD.title,
                detail: "Expires: \x1b]0;PWNED\x07\r\n\u{202E}bad".to_string(),
                reference: rules::SECTXT_MISSING_FIELD.reference,
                fix: rules::SECTXT_MISSING_FIELD.fix,
                key: "expires\x07".to_string(),
            }],
            error: Some("err\x1b[31mmsg\x07".to_string()),
        };

        let json_raw = render_json(std::slice::from_ref(&hostile_report));
        let json_val: Value = serde_json::from_str(&json_raw).expect("valid JSON");
        assert_no_raw_control_chars(&json_val);

        let sarif_raw = crate::output::sarif::render_sarif(&[hostile_report], "README.md");
        let sarif_val: Value = serde_json::from_str(&sarif_raw).expect("valid SARIF JSON");
        assert_no_raw_control_chars(&sarif_val);
    }

    #[test]
    fn json_roundtrips_through_serde_value() {
        let raw = render_json(&[sample_report()]);
        let val: Value = serde_json::from_str(&raw).expect("valid JSON");
        let re_pretty = serde_json::to_string_pretty(&val).expect("re-serialize Value");
        let reparsed: Value = serde_json::from_str(&re_pretty).expect("re-parse Value");
        assert_eq!(val, reparsed);
    }
}
