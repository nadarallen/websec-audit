//! TOML configuration parsing and loading.

use std::fmt;
use std::path::Path;

use serde::Deserialize;

use crate::model::{Severity, redact_userinfo, sanitize};
use crate::output::Format;
use crate::rules::{self, RULES};

/// Errors returned when loading, parsing, or validating configuration and CLI options.
#[derive(Debug)]
pub enum ConfigError {
    /// Failed to read the configuration file from disk.
    Io {
        /// Path that could not be read.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// Failed to parse TOML configuration.
    Parse(toml::de::Error),
    /// Configuration or CLI argument validation failed.
    Invalid(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(
                f,
                "failed to read config file '{}': {source}",
                redact_userinfo(path)
            ),
            Self::Parse(err) => {
                write!(
                    f,
                    "invalid config TOML: {}",
                    redact_userinfo(&err.to_string())
                )
            }
            Self::Invalid(msg) => f.write_str(&redact_userinfo(msg)),
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Parse(err) => Some(err),
            Self::Invalid(_) => None,
        }
    }
}

impl From<toml::de::Error> for ConfigError {
    fn from(err: toml::de::Error) -> Self {
        Self::Parse(err)
    }
}

/// Configuration loaded from a TOML file (`--config`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Target hosts or URLs to scan when none are provided on the CLI.
    pub targets: Vec<String>,
    /// Minimum severity that causes exit code 1.
    pub fail_on: Option<Severity>,
    /// Output format override.
    pub format: Option<Format>,
    /// Per-request and TLS probe timeout in seconds (must be > 0).
    pub timeout_secs: Option<u64>,
    /// Rule IDs or family prefixes (`WSA-XXX`) to ignore.
    pub ignore: Vec<String>,
}

/// Validates that every `ignore` entry matches a known rule ID or `WSA-<FAMILY>` prefix.
pub(crate) fn validate_ignore(ignore: &[String]) -> Result<(), ConfigError> {
    for raw in ignore {
        let pat = raw.trim();
        let valid = !pat.is_empty()
            && RULES.iter().any(|r| {
                r.id.eq_ignore_ascii_case(pat) || rules::family(r.id).eq_ignore_ascii_case(pat)
            });
        if !valid {
            return Err(ConfigError::Invalid(format!(
                "invalid ignore entry '{}': expected a rule ID (e.g. WSA-HSTS-001) or family prefix (e.g. WSA-CORS)",
                sanitize(pat)
            )));
        }
    }
    Ok(())
}

/// Parses and validates TOML configuration text.
pub fn parse(text: &str) -> Result<Config, ConfigError> {
    let cfg: Config = toml::from_str(text)?;
    if cfg.timeout_secs == Some(0) {
        return Err(ConfigError::Invalid(
            "timeout_secs must be greater than 0".to_string(),
        ));
    }
    validate_ignore(&cfg.ignore)?;
    Ok(cfg)
}

/// Loads, parses, and validates a TOML configuration file from disk.
pub fn load(path: &Path) -> Result<Config, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    parse(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_full_example() {
        let example = include_str!("../examples/websec-audit.toml");
        let cfg = parse(example).expect("example config should parse");
        assert_eq!(
            cfg.targets,
            vec![
                "example.com".to_string(),
                "https://www.example.com/".to_string(),
            ]
        );
        assert_eq!(cfg.fail_on, Some(Severity::High));
        assert_eq!(cfg.format, Some(Format::Table));
        assert_eq!(cfg.timeout_secs, Some(10));
        assert_eq!(
            cfg.ignore,
            vec!["WSA-HDR-007".to_string(), "WSA-CORS".to_string()]
        );
    }

    #[test]
    fn unknown_key_rejected() {
        let err = parse("bogus = true\n").expect_err("unknown key must fail");
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn bad_severity_rejected() {
        let err = parse("fail_on = \"extreme\"\n").expect_err("bad severity must fail");
        assert!(matches!(err, ConfigError::Parse(_)));
    }

    #[test]
    fn empty_file_is_default() {
        let cfg = parse("").expect("empty config should parse as default");
        assert_eq!(cfg, Config::default());
    }

    #[test]
    fn timeout_zero_rejected() {
        let err = parse("timeout_secs = 0\n").expect_err("zero timeout must fail");
        assert!(matches!(err, ConfigError::Invalid(_)));
    }

    #[test]
    fn severity_case_insensitive_in_config() {
        let cfg = parse("fail_on = \"High\"\n").expect("mixed-case severity must parse");
        assert_eq!(cfg.fail_on, Some(Severity::High));

        let cfg_upper = parse("fail_on = \"CRITICAL\"\n").expect("uppercase severity must parse");
        assert_eq!(cfg_upper.fail_on, Some(Severity::Critical));
    }

    #[test]
    fn bare_prefix_ignore_rejected_in_config() {
        for bad in ["WSA", "CORS", "WSA-TLS-", ""] {
            let toml = format!("ignore = [\"{bad}\"]\n");
            let err = parse(&toml).expect_err("invalid ignore entry must fail");
            assert!(matches!(err, ConfigError::Invalid(_)), "{bad}: {err}");
        }
    }

    #[test]
    fn format_case_insensitive_in_config() {
        let json = parse("format = \"JSON\"\n").expect("uppercase format must parse");
        assert_eq!(json.format, Some(Format::Json));

        let sarif = parse("format = \"Sarif\"\n").expect("mixed-case format must parse");
        assert_eq!(sarif.format, Some(Format::Sarif));

        let table = parse("format = \"table\"\n").expect("lowercase format must parse");
        assert_eq!(table.format, Some(Format::Table));

        assert!(matches!(
            parse("format = \"xml\"\n"),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn parse_error_redacts_credentials() {
        let err = parse("targets = [\"http://alice:hunter2@h/\" \"x\"]\n")
            .expect_err("syntax error must fail");
        let msg = err.to_string();
        assert!(!msg.contains("hunter2") && !msg.contains("alice"), "{msg}");
    }
}
