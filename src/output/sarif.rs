//! SARIF 2.1.0 output renderer.

use std::fmt::Write as _;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::model::{Finding, Rule, TargetReport, redact_userinfo, sanitize};
use crate::rules::{self, RULES};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const SARIF_VERSION: &str = "2.1.0";

#[derive(Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
    invocations: Vec<SarifInvocation>,
}

#[derive(Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: &'static str,
    version: &'static str,
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: &'static str,
    name: String,
    short_description: SarifText,
    help: SarifText,
    help_uri: &'static str,
    default_configuration: SarifConfig,
    properties: SarifRuleProperties,
}

#[derive(Serialize)]
struct SarifText {
    text: String,
}

#[derive(Serialize)]
struct SarifConfig {
    level: &'static str,
}

#[derive(Serialize)]
struct SarifRuleProperties {
    #[serde(rename = "security-severity")]
    security_severity: &'static str,
    tags: [&'static str; 2],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_index: Option<usize>,
    level: &'static str,
    message: SarifText,
    locations: Vec<SarifLocation>,
    partial_fingerprints: SarifFingerprints,
    properties: SarifResultProperties,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
    logical_locations: Vec<SarifLogicalLocation>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: u32,
}

#[derive(Serialize)]
struct SarifLogicalLocation {
    name: String,
    kind: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifFingerprints {
    primary_location_line_hash: String,
}

#[derive(Serialize)]
struct SarifResultProperties {
    severity: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifInvocation {
    execution_successful: bool,
    tool_execution_notifications: Vec<SarifNotification>,
}

#[derive(Serialize)]
struct SarifNotification {
    level: &'static str,
    message: SarifText,
}

fn pascal_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for word in s.split(|c: char| !c.is_ascii_alphanumeric()) {
        let mut chars = word.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for ch in chars {
                out.push(ch.to_ascii_lowercase());
            }
        }
    }
    out
}

fn build_rule(rule: &Rule) -> SarifRule {
    SarifRule {
        id: rule.id,
        name: pascal_case(rule.title),
        short_description: SarifText {
            text: rule.title.to_string(),
        },
        help: SarifText {
            text: rule.fix.to_string(),
        },
        help_uri: rule.reference,
        default_configuration: SarifConfig {
            level: rule.severity.sarif_level(),
        },
        properties: SarifRuleProperties {
            security_severity: rule.severity.security_score(),
            tags: ["security", rules::family(rule.id)],
        },
    }
}

fn normalized_fingerprint_target(target: &str) -> String {
    let clean = sanitize(target);
    match crate::scan::normalize_target(&clean) {
        Ok(url) => sanitize(url.as_str()),
        Err(_) => clean,
    }
}

fn fingerprint(target: &str, f: &Finding) -> String {
    let norm_target = normalized_fingerprint_target(target);
    let clean_key = sanitize(&f.key);
    let mut hasher = Sha256::new();
    hasher.update(norm_target.as_bytes());
    hasher.update(b"|");
    hasher.update(f.rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(clean_key.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Renders one or more [`TargetReport`]s as a SARIF 2.1.0 document.
///
/// Re-sanitizes all target-derived strings as defense in depth.
pub fn render_sarif(reports: &[TargetReport], artifact: &str) -> String {
    let rules_vec: Vec<SarifRule> = RULES.iter().map(|r| build_rule(r)).collect();
    let mut results = Vec::new();
    let mut notifications = Vec::new();

    for report in reports {
        let clean_target = sanitize(&redact_userinfo(&report.target));
        if let Some(err) = &report.error {
            notifications.push(SarifNotification {
                level: "error",
                message: SarifText {
                    text: format!("{clean_target}: {}", sanitize(&redact_userinfo(err))),
                },
            });
            continue;
        }

        let logical_name = report
            .final_url
            .as_deref()
            .map(|u| sanitize(&redact_userinfo(u)))
            .unwrap_or_else(|| clean_target.clone());

        for f in &report.findings {
            let clean_detail = sanitize(&f.detail);
            let rule_index = RULES.iter().position(|r| r.id == f.rule_id);
            results.push(SarifResult {
                rule_id: f.rule_id,
                rule_index,
                level: f.severity.sarif_level(),
                message: SarifText {
                    text: format!("{clean_target}: {} — {clean_detail}", f.title),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: artifact.to_string(),
                        },
                        region: SarifRegion { start_line: 1 },
                    },
                    logical_locations: vec![SarifLogicalLocation {
                        name: logical_name.clone(),
                        kind: "resource",
                    }],
                }],
                partial_fingerprints: SarifFingerprints {
                    primary_location_line_hash: fingerprint(&clean_target, f),
                },
                properties: SarifResultProperties {
                    severity: f.severity.as_str(),
                },
            });
        }
    }

    let log = SarifLog {
        schema: SARIF_SCHEMA,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "websec-audit",
                    version: env!("CARGO_PKG_VERSION"),
                    information_uri: env!("CARGO_PKG_REPOSITORY"),
                    rules: rules_vec,
                },
            },
            results,
            invocations: vec![SarifInvocation {
                execution_successful: notifications.is_empty(),
                tool_execution_notifications: notifications,
            }],
        }],
    };

    serde_json::to_string_pretty(&log).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Severity, TargetReport};
    use crate::rules;
    use serde_json::Value;

    fn sample_report() -> TargetReport {
        TargetReport {
            target: "https://example.test/".to_string(),
            final_url: Some("https://www.example.test/".to_string()),
            findings: vec![
                rules::TLS_NO_HTTPS_REDIRECT.finding("HTTP did not redirect"),
                rules::HSTS_MISSING
                    .finding("No HSTS header")
                    .with_key("example.test"),
                rules::HDR_COOP_MISSING.finding("Missing COOP"),
            ],
            error: None,
        }
    }

    #[test]
    fn sarif_version_and_schema() {
        let raw = render_sarif(&[sample_report()], "README.md");
        let val: Value = serde_json::from_str(&raw).expect("valid SARIF JSON");
        assert_eq!(val["version"], "2.1.0");
        assert_eq!(
            val["$schema"],
            "https://json.schemastore.org/sarif-2.1.0.json"
        );
    }

    #[test]
    fn sarif_information_uri_is_repository() {
        let raw = render_sarif(&[], "README.md");
        let val: Value = serde_json::from_str(&raw).expect("valid SARIF JSON");
        let uri = val["runs"][0]["tool"]["driver"]["informationUri"]
            .as_str()
            .expect("informationUri string");
        assert_eq!(uri, env!("CARGO_PKG_REPOSITORY"));
        assert!(uri.ends_with("/websec-audit"));
    }

    #[test]
    fn sarif_rules_cover_catalogue() {
        let raw = render_sarif(&[], "README.md");
        let val: Value = serde_json::from_str(&raw).expect("valid SARIF JSON");
        let sarif_rules = val["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .expect("rules array");
        assert_eq!(sarif_rules.len(), RULES.len());
        for (sarif_rule, cat_rule) in sarif_rules.iter().zip(RULES.iter()) {
            assert_eq!(sarif_rule["id"], cat_rule.id);
            assert_eq!(sarif_rule["shortDescription"]["text"], cat_rule.title);
            assert_eq!(sarif_rule["help"]["text"], cat_rule.fix);
            assert_eq!(sarif_rule["helpUri"], cat_rule.reference);
            assert_eq!(
                sarif_rule["defaultConfiguration"]["level"],
                cat_rule.severity.sarif_level()
            );
            assert_eq!(
                sarif_rule["properties"]["security-severity"],
                cat_rule.severity.security_score()
            );
            assert_eq!(
                sarif_rule["properties"]["tags"],
                serde_json::json!(["security", rules::family(cat_rule.id)])
            );
        }
    }

    #[test]
    fn sarif_rule_index_matches() {
        let raw = render_sarif(&[sample_report()], "README.md");
        let val: Value = serde_json::from_str(&raw).expect("valid SARIF JSON");
        let sarif_rules = val["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .expect("rules array");
        let results = val["runs"][0]["results"].as_array().expect("results array");

        for res in results {
            let idx = res["ruleIndex"].as_u64().expect("ruleIndex") as usize;
            assert_eq!(sarif_rules[idx]["id"], res["ruleId"]);
        }
    }

    #[test]
    fn sarif_level_mapping_per_result() {
        let report = TargetReport {
            target: "https://example.test/".to_string(),
            final_url: Some("https://example.test/".to_string()),
            findings: vec![
                rules::HDR_COOP_MISSING
                    .finding("info")
                    .with_severity(Severity::Info),
                rules::HDR_NOSNIFF_MISSING
                    .finding("low")
                    .with_severity(Severity::Low),
                rules::HSTS_MISSING
                    .finding("med")
                    .with_severity(Severity::Medium),
                rules::TLS_NO_HTTPS_REDIRECT
                    .finding("high")
                    .with_severity(Severity::High),
                rules::CORS_REFLECT_WITH_CREDENTIALS
                    .finding("crit")
                    .with_severity(Severity::Critical),
            ],
            error: None,
        };
        let raw = render_sarif(&[report], "README.md");
        let val: Value = serde_json::from_str(&raw).expect("valid SARIF JSON");
        let results = val["runs"][0]["results"].as_array().expect("results");

        assert_eq!(results[0]["level"], "note");
        assert_eq!(results[0]["properties"]["severity"], "info");
        assert_eq!(results[1]["level"], "warning");
        assert_eq!(results[1]["properties"]["severity"], "low");
        assert_eq!(results[2]["level"], "warning");
        assert_eq!(results[2]["properties"]["severity"], "medium");
        assert_eq!(results[3]["level"], "error");
        assert_eq!(results[3]["properties"]["severity"], "high");
        assert_eq!(results[4]["level"], "error");
        assert_eq!(results[4]["properties"]["severity"], "critical");
    }

    #[test]
    fn info_security_severity_is_0_1() {
        let raw = render_sarif(&[], "README.md");
        let val: Value = serde_json::from_str(&raw).expect("valid SARIF JSON");
        let sarif_rules = val["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .expect("rules array");
        let info_rule = sarif_rules
            .iter()
            .find(|r| r["id"] == rules::HSTS_NO_INCLUDE_SUBDOMAINS.id)
            .expect("WSA-HSTS-003 present in SARIF rules");
        assert_eq!(info_rule["properties"]["security-severity"], "0.1");
        assert_eq!(info_rule["defaultConfiguration"]["level"], "note");
    }

    #[test]
    fn fingerprint_ignores_detail() {
        let f1 = rules::TLS_CERT_EXPIRING_SOON
            .finding("Certificate expires in 5 days")
            .with_key("example.test");
        let f2 = rules::TLS_CERT_EXPIRING_SOON
            .finding("Certificate expires in 4 days")
            .with_key("example.test");
        assert_eq!(
            fingerprint("https://example.test/", &f1),
            fingerprint("https://example.test/", &f2)
        );
    }

    #[test]
    fn fingerprint_differs_by_key() {
        let f1 = rules::COOKIE_MISSING_SECURE
            .finding("Missing Secure")
            .with_key("session");
        let f2 = rules::COOKIE_MISSING_SECURE
            .finding("Missing Secure")
            .with_key("prefs");
        assert_ne!(
            fingerprint("https://example.test/", &f1),
            fingerprint("https://example.test/", &f2)
        );
    }

    #[test]
    fn fingerprint_same_for_equivalent_target_forms() {
        let f = rules::HSTS_MISSING
            .finding("Missing HSTS")
            .with_key("example.test");
        let base = fingerprint("https://example.test/", &f);
        assert_eq!(fingerprint("example.test", &f), base);
        assert_eq!(fingerprint("https://example.test", &f), base);
        assert_eq!(fingerprint("HTTPS://EXAMPLE.TEST:443/", &f), base);
    }

    #[test]
    fn errored_target_becomes_notification() {
        let report = TargetReport {
            target: "https://down.test/".to_string(),
            final_url: None,
            findings: Vec::new(),
            error: Some("DNS resolution failed: nxdomain".to_string()),
        };
        let raw = render_sarif(&[report], "README.md");
        let val: Value = serde_json::from_str(&raw).expect("valid SARIF JSON");
        let inv = &val["runs"][0]["invocations"][0];
        assert_eq!(inv["executionSuccessful"], false);
        let notifications = inv["toolExecutionNotifications"]
            .as_array()
            .expect("notifications array");
        assert_eq!(notifications.len(), 1);
        assert_eq!(notifications[0]["level"], "error");
        let msg = notifications[0]["message"]["text"]
            .as_str()
            .expect("notification text");
        assert!(msg.contains("https://down.test/"));
        assert!(msg.contains("DNS resolution failed: nxdomain"));
    }

    #[test]
    fn physical_location_uses_artifact_arg() {
        let raw = render_sarif(&[sample_report()], "docs/audit-target.md");
        let val: Value = serde_json::from_str(&raw).expect("valid SARIF JSON");
        let loc = &val["runs"][0]["results"][0]["locations"][0];
        assert_eq!(
            loc["physicalLocation"]["artifactLocation"]["uri"],
            "docs/audit-target.md"
        );
        assert_eq!(loc["physicalLocation"]["region"]["startLine"], 1);
        assert_eq!(
            loc["logicalLocations"][0]["name"],
            "https://www.example.test/"
        );
        assert_eq!(loc["logicalLocations"][0]["kind"], "resource");
    }
}
