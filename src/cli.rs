//! Command-line interface, configuration merge, and exit-code handling.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;

use crate::config::{Config, ConfigError};
use crate::model::Severity;
use crate::output::Format;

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

    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ConfigError::Invalid(
            "--sarif-artifact must be a relative repository path".to_string(),
        ));
    }

    let first_segment = raw.split(['/', '\\']).next().unwrap_or(raw);
    if raw.contains("://") || first_segment.contains(':') {
        return Err(ConfigError::Invalid(
            "--sarif-artifact must not contain a URI scheme or drive prefix".to_string(),
        ));
    }

    if raw.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(ConfigError::Invalid(
            "--sarif-artifact must not contain '..' path segments".to_string(),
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

/// Run the CLI and return the process exit code.
pub fn run(_cli: Cli) -> std::process::ExitCode {
    println!("websec-audit {}", env!("CARGO_PKG_VERSION"));
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn parse_cli(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("CLI args should parse")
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
}
