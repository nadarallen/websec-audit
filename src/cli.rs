//! Command-line interface, configuration merge, and exit-code handling.

use std::fmt::Write as _;
use std::io::{IsTerminal, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::Parser;
use serde::Serialize;

use crate::config::{self, Config, ConfigError};
use crate::model::{Severity, TargetReport};
use crate::net;
use crate::output::{self, Format};
use crate::rules::RULES;
use crate::scan::{self, ScanOptions};

const DEFAULT_TIMEOUT_SECS: u64 = 10;

/// Terminal color behavior for table output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, clap::ValueEnum)]
pub enum ColorMode {
    /// Emit ANSI colors only when writing to a TTY and `NO_COLOR` is unset.
    #[default]
    Auto,
    /// Always emit ANSI colors (disabled when `--output` writes to a file).
    Always,
    /// Never emit ANSI colors.
    Never,
}

/// Passive web-security posture auditor.
#[derive(Debug, Parser)]
#[command(name = "websec-audit", version, about)]
pub struct Cli {
    /// Target hosts or URLs to audit sequentially (bare hosts default to https://).
    pub targets: Vec<String>,

    /// Path to a TOML configuration file.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Output format (table, json, or sarif).
    #[arg(long, value_enum, ignore_case = true)]
    pub format: Option<Format>,

    /// Exit with code 1 if any finding has severity at or above this threshold.
    #[arg(long, value_enum, ignore_case = true)]
    pub fail_on: Option<Severity>,

    /// Rule ID or family prefix (e.g. WSA-CORS) to ignore; may be repeated.
    #[arg(long, value_name = "RULE_OR_FAMILY")]
    pub ignore: Vec<String>,

    /// Per-request and TLS probe timeout in seconds (default: 10).
    #[arg(long, value_name = "SECS")]
    pub timeout: Option<u64>,

    /// Write output to a file instead of stdout (disables ANSI color).
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// When to use ANSI colors in table output.
    #[arg(long, value_enum, ignore_case = true, default_value = "auto")]
    pub color: ColorMode,

    /// Relative repository path used as physical artifactLocation URI in SARIF output.
    #[arg(long, default_value = "README.md", value_name = "PATH")]
    pub sarif_artifact: String,

    /// Print the rule catalogue and exit 0.
    #[arg(long)]
    pub list_rules: bool,
}

/// Validated runtime settings merged from CLI flags and configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Targets to audit sequentially.
    pub targets: Vec<String>,
    /// Minimum finding severity that causes exit code 1.
    pub fail_on: Option<Severity>,
    /// Output format.
    pub format: Format,
    /// Per-request and TLS probe timeout.
    pub timeout: Duration,
    /// Rule IDs or family prefixes to ignore.
    pub ignore: Vec<String>,
    /// Optional output file path.
    pub output: Option<PathBuf>,
    /// Terminal color setting.
    pub color: ColorMode,
    /// Validated, percent-encoded relative URI for SARIF physical locations.
    pub sarif_artifact: String,
    /// Print the rule catalogue and exit 0.
    pub list_rules: bool,
}

fn validate_and_encode_sarif_artifact(raw: &str) -> Result<String, ConfigError> {
    if raw.trim().is_empty() {
        return Err(ConfigError::Invalid(
            "--sarif-artifact must not be empty".to_string(),
        ));
    }

    if raw
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
    {
        return Err(ConfigError::Invalid(
            "--sarif-artifact must not contain control characters".to_string(),
        ));
    }

    if raw.contains('\\') {
        return Err(ConfigError::Invalid(
            "--sarif-artifact must use '/' separators, not '\\'".to_string(),
        ));
    }

    if raw.starts_with('/') || raw.ends_with('/') {
        return Err(ConfigError::Invalid(
            "--sarif-artifact must be a relative file path without leading or trailing '/'"
                .to_string(),
        ));
    }

    let first_segment = raw.split('/').next().unwrap_or(raw);
    if raw.contains("://") || first_segment.contains(':') {
        return Err(ConfigError::Invalid(
            "--sarif-artifact must not contain a URI scheme or drive prefix".to_string(),
        ));
    }

    if raw
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(ConfigError::Invalid(
            "--sarif-artifact must not contain empty, '.', or '..' path segments".to_string(),
        ));
    }

    Ok(percent_encode_uri_path(raw))
}

fn percent_encode_uri_path(path: &str) -> String {
    let mut encoded = String::with_capacity(path.len());
    for byte in path.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                encoded.push(*byte as char);
            }
            _ => {
                let _ = write!(encoded, "%{byte:02X}");
            }
        }
    }
    encoded
}

/// Merges CLI arguments with loaded TOML configuration and validates the result.
pub fn merge(cli: &Cli, cfg: Config) -> Result<Settings, ConfigError> {
    let targets = if cli.targets.is_empty() {
        cfg.targets
    } else {
        cli.targets.clone()
    };

    if !cli.list_rules && targets.is_empty() {
        return Err(ConfigError::Invalid(
            "no targets specified (pass targets as arguments, in --config, or use --list-rules)"
                .to_string(),
        ));
    }

    let timeout_secs = cli
        .timeout
        .or(cfg.timeout_secs)
        .unwrap_or(DEFAULT_TIMEOUT_SECS);
    if timeout_secs == 0 {
        return Err(ConfigError::Invalid(
            "timeout must be greater than 0 seconds".to_string(),
        ));
    }

    let mut ignore = cfg.ignore;
    ignore.extend(cli.ignore.iter().cloned());
    config::validate_ignore(&ignore)?;

    let sarif_artifact = validate_and_encode_sarif_artifact(&cli.sarif_artifact)?;

    Ok(Settings {
        targets,
        fail_on: cli.fail_on.or(cfg.fail_on),
        format: cli.format.or(cfg.format).unwrap_or_default(),
        timeout: Duration::from_secs(timeout_secs),
        ignore,
        output: cli.output.clone(),
        color: cli.color,
        sarif_artifact,
        list_rules: cli.list_rules,
    })
}

/// Computes the process exit code from scan reports and `--fail-on` threshold.
///
/// Returns `1` if any finding reaches `fail_on`, else `3` if any target errored, else `0`.
pub fn exit_code(reports: &[TargetReport], fail_on: Option<Severity>) -> i32 {
    let threshold_hit = fail_on.is_some_and(|threshold| {
        reports
            .iter()
            .any(|r| r.max_severity().is_some_and(|max| max >= threshold))
    });
    if threshold_hit {
        return 1;
    }
    if reports.iter().any(|r| r.error.is_some()) {
        return 3;
    }
    0
}

fn resolve_color(mode: ColorMode, has_output_file: bool, is_tty: bool, no_color_set: bool) -> bool {
    if has_output_file {
        return false;
    }
    match mode {
        ColorMode::Always => true,
        ColorMode::Never => false,
        ColorMode::Auto => is_tty && !no_color_set,
    }
}

fn should_use_color(mode: ColorMode, output: Option<&Path>) -> bool {
    resolve_color(
        mode,
        output.is_some(),
        std::io::stdout().is_terminal(),
        std::env::var_os("NO_COLOR").is_some(),
    )
}

#[derive(Serialize)]
struct RuleEntry {
    id: &'static str,
    severity: Severity,
    title: &'static str,
    reference: &'static str,
    fix: &'static str,
}

fn render_rules(format: Format, sarif_artifact: &str) -> String {
    match format {
        Format::Table => {
            let mut out = String::new();
            for rule in RULES {
                let _ = writeln!(
                    out,
                    "{:<14}  {:<8}  {}",
                    rule.id,
                    rule.severity.as_str().to_ascii_uppercase(),
                    rule.title
                );
            }
            out
        }
        Format::Json => {
            let entries: Vec<RuleEntry> = RULES
                .iter()
                .map(|r| RuleEntry {
                    id: r.id,
                    severity: r.severity,
                    title: r.title,
                    reference: r.reference,
                    fix: r.fix,
                })
                .collect();
            serde_json::to_string_pretty(&entries).unwrap_or_else(|_| "[]".to_string())
        }
        Format::Sarif => output::sarif::render_sarif(&[], sarif_artifact),
    }
}

fn render_reports(reports: &[TargetReport], settings: &Settings) -> String {
    match settings.format {
        Format::Table => {
            let color = should_use_color(settings.color, settings.output.as_deref());
            output::table::render_table(reports, color)
        }
        Format::Json => output::json::render_json(reports),
        Format::Sarif => output::sarif::render_sarif(reports, &settings.sarif_artifact),
    }
}

fn write_output(output: Option<&Path>, text: &str) -> std::io::Result<()> {
    match output {
        Some(path) => {
            let content = if text.ends_with('\n') {
                text.to_string()
            } else {
                format!("{text}\n")
            };
            std::fs::write(path, content)
        }
        None => {
            let mut stdout = std::io::stdout().lock();
            if text.ends_with('\n') {
                stdout.write_all(text.as_bytes())?;
            } else {
                writeln!(stdout, "{text}")?;
            }
            stdout.flush()
        }
    }
}

fn write_stderr_error(msg: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "error: {msg}");
    let _ = stderr.flush();
}

fn finish_output(res: std::io::Result<()>, success_code: i32) -> i32 {
    match res {
        Ok(()) => success_code,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => success_code,
        Err(e) => {
            write_stderr_error(&format!("failed to write output: {e}"));
            2
        }
    }
}

/// Runs the CLI command and returns the POSIX-compatible exit code (`0`, `1`, `2`, or `3`).
pub async fn run(cli: Cli) -> i32 {
    let cfg = match &cli.config {
        Some(path) => match config::load(path) {
            Ok(c) => c,
            Err(e) => {
                write_stderr_error(&e.to_string());
                return 2;
            }
        },
        None => Config::default(),
    };

    let settings = match merge(&cli, cfg) {
        Ok(s) => s,
        Err(e) => {
            write_stderr_error(&e.to_string());
            return 2;
        }
    };

    if settings.list_rules {
        let rendered = render_rules(settings.format, &settings.sarif_artifact);
        return finish_output(write_output(settings.output.as_deref(), &rendered), 0);
    }

    net::init_crypto();
    let opts = ScanOptions {
        timeout: settings.timeout,
        ignore: settings.ignore.clone(),
        now: None,
    };

    let mut reports = Vec::with_capacity(settings.targets.len());
    for target in &settings.targets {
        reports.push(scan::scan(target, &opts).await);
    }

    let rendered = render_reports(&reports, &settings);
    finish_output(
        write_output(settings.output.as_deref(), &rendered),
        exit_code(&reports, settings.fail_on),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules;
    use clap::CommandFactory;

    fn parse_cli(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("CLI args should parse")
    }

    fn report_with_severity(sev: Severity) -> TargetReport {
        TargetReport {
            target: "https://example.test/".to_string(),
            final_url: Some("https://example.test/".to_string()),
            findings: vec![rules::HSTS_MISSING.finding("test").with_severity(sev)],
            error: None,
        }
    }

    fn errored_report() -> TargetReport {
        TargetReport {
            target: "https://broken.test/".to_string(),
            final_url: None,
            findings: Vec::new(),
            error: Some("connection failed".to_string()),
        }
    }

    #[test]
    fn cli_overrides_config_format() {
        let cli = parse_cli(&["websec-audit", "--format", "sarif", "example.com"]);
        let cfg = Config {
            format: Some(Format::Json),
            ..Config::default()
        };
        let settings = merge(&cli, cfg).expect("merge should succeed");
        assert_eq!(settings.format, Format::Sarif);
    }

    #[test]
    fn ignore_lists_concatenate() {
        let cli = parse_cli(&[
            "websec-audit",
            "--ignore",
            "WSA-CORS",
            "--ignore",
            "WSA-LEAK-001",
            "example.com",
        ]);
        let cfg = Config {
            ignore: vec!["WSA-HDR-007".to_string()],
            ..Config::default()
        };
        let settings = merge(&cli, cfg).expect("merge should succeed");
        assert_eq!(
            settings.ignore,
            vec![
                "WSA-HDR-007".to_string(),
                "WSA-CORS".to_string(),
                "WSA-LEAK-001".to_string(),
            ]
        );
    }

    #[test]
    fn targets_from_config_when_none_on_cli() {
        let cli = parse_cli(&["websec-audit"]);
        let cfg = Config {
            targets: vec!["one.example".to_string(), "two.example".to_string()],
            ..Config::default()
        };
        let settings = merge(&cli, cfg).expect("merge should succeed");
        assert_eq!(
            settings.targets,
            vec!["one.example".to_string(), "two.example".to_string()]
        );
    }

    #[test]
    fn cli_targets_replace_config_targets() {
        let cli = parse_cli(&["websec-audit", "cli.example"]);
        let cfg = Config {
            targets: vec!["cfg.example".to_string()],
            ..Config::default()
        };
        let settings = merge(&cli, cfg).expect("merge should succeed");
        assert_eq!(settings.targets, vec!["cli.example".to_string()]);
    }

    #[test]
    fn no_targets_is_usage_error() {
        let cli = parse_cli(&["websec-audit"]);
        let err = merge(&cli, Config::default()).expect_err("missing targets must fail");
        assert!(matches!(err, ConfigError::Invalid(_)));

        let list_cli = parse_cli(&["websec-audit", "--list-rules"]);
        assert!(merge(&list_cli, Config::default()).is_ok());
    }

    #[test]
    fn default_timeout_is_10s() {
        let cli = parse_cli(&["websec-audit", "example.com"]);
        let settings = merge(&cli, Config::default()).expect("merge should succeed");
        assert_eq!(settings.timeout, Duration::from_secs(10));
        assert_eq!(settings.format, Format::Table);
    }

    #[test]
    fn clap_debug_assert() {
        Cli::command().debug_assert();
    }

    #[test]
    fn severity_case_insensitive_on_cli() {
        for raw in ["info", "Low", "MeDiUm", "HIGH", "Critical"] {
            let cli = parse_cli(&["websec-audit", "--fail-on", raw, "example.com"]);
            let settings = merge(&cli, Config::default()).expect("merge should succeed");
            assert_eq!(
                settings.fail_on,
                Some(raw.parse::<Severity>().expect("valid severity"))
            );
        }
    }

    #[test]
    fn sarif_artifact_rejects_parent_dir() {
        for bad in ["../README.md", "docs/../secret.txt", "..", "..\\secret.txt"] {
            let cli = parse_cli(&["websec-audit", "--sarif-artifact", bad, "example.com"]);
            let err = merge(&cli, Config::default()).expect_err("parent dir must fail");
            assert!(
                matches!(err, ConfigError::Invalid(_)),
                "expected invalid for {bad}"
            );
        }
    }

    #[test]
    fn sarif_artifact_rejects_absolute_and_scheme() {
        for bad in [
            "/etc/passwd",
            "\\Windows\\win.ini",
            "file:///etc/passwd",
            "https://example.com/README.md",
            "C:\\repo\\README.md",
            "bad\x1bartifact.md",
        ] {
            let cli = parse_cli(&["websec-audit", "--sarif-artifact", bad, "example.com"]);
            let err = merge(&cli, Config::default()).expect_err("absolute/scheme/ctrl must fail");
            assert!(
                matches!(err, ConfigError::Invalid(_)),
                "expected invalid for {bad}"
            );
        }
    }

    #[test]
    fn sarif_artifact_percent_encodes_spaces() {
        let cli = parse_cli(&[
            "websec-audit",
            "--sarif-artifact",
            "docs/security report.md",
            "example.com",
        ]);
        let settings = merge(&cli, Config::default()).expect("spaces should be percent-encoded");
        assert_eq!(settings.sarif_artifact, "docs/security%20report.md");
    }

    #[test]
    fn sarif_artifact_rejects_backslash_dot_empty_and_trailing_slash() {
        for bad in [
            "docs\\report.md",
            ".",
            "./",
            "./README.md",
            "docs/./report.md",
            "docs/",
            "docs//report.md",
        ] {
            let cli = parse_cli(&["websec-audit", "--sarif-artifact", bad, "example.com"]);
            let err = merge(&cli, Config::default()).expect_err("invalid artifact path must fail");
            assert!(
                matches!(err, ConfigError::Invalid(_)),
                "expected invalid for {bad}"
            );
        }
    }

    #[test]
    fn exit_0_when_below_threshold() {
        let reports = vec![report_with_severity(Severity::Medium)];
        assert_eq!(exit_code(&reports, Some(Severity::High)), 0);
    }

    #[test]
    fn exit_1_when_at_threshold() {
        let reports = vec![report_with_severity(Severity::High)];
        assert_eq!(exit_code(&reports, Some(Severity::High)), 1);

        let critical = vec![report_with_severity(Severity::Critical)];
        assert_eq!(exit_code(&critical, Some(Severity::High)), 1);
    }

    #[test]
    fn exit_3_when_error() {
        let reports = vec![errored_report()];
        assert_eq!(exit_code(&reports, Some(Severity::High)), 3);
    }

    #[test]
    fn exit_1_wins_over_3() {
        let reports = vec![errored_report(), report_with_severity(Severity::High)];
        assert_eq!(exit_code(&reports, Some(Severity::High)), 1);
    }

    #[test]
    fn no_fail_on_never_1() {
        let reports = vec![report_with_severity(Severity::Critical)];
        assert_eq!(exit_code(&reports, None), 0);

        let mixed = vec![errored_report(), report_with_severity(Severity::Critical)];
        assert_eq!(exit_code(&mixed, None), 3);
    }

    #[test]
    fn color_resolution_rules() {
        assert!(resolve_color(ColorMode::Auto, false, true, false));
        assert!(!resolve_color(ColorMode::Auto, false, true, true));
        assert!(!resolve_color(ColorMode::Auto, false, false, false));
        assert!(resolve_color(ColorMode::Always, false, false, true));
        assert!(!resolve_color(ColorMode::Always, true, true, false));
        assert!(!resolve_color(ColorMode::Never, false, true, false));
    }

    #[test]
    fn bare_prefix_ignore_rejected_on_cli() {
        for bad in ["WSA", "CORS", "WSA-TLS-", ""] {
            let cli = parse_cli(&["websec-audit", "--ignore", bad, "example.com"]);
            let err = merge(&cli, Config::default()).expect_err("invalid ignore must fail");
            assert!(matches!(err, ConfigError::Invalid(_)), "{bad}: {err}");
        }
    }
}
