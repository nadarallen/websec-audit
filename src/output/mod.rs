//! Output formatters for scan results.

use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

pub mod json;
pub mod sarif;
pub mod table;

/// Supported output formats for audit results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// Human-readable terminal table.
    #[default]
    Table,
    /// Pretty-printed JSON report.
    Json,
    /// SARIF 2.1.0 report for code-scanning integration.
    Sarif,
}

impl FromStr for Format {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("table") {
            Ok(Self::Table)
        } else if trimmed.eq_ignore_ascii_case("json") {
            Ok(Self::Json)
        } else if trimmed.eq_ignore_ascii_case("sarif") {
            Ok(Self::Sarif)
        } else {
            Err(format!(
                "invalid format '{}': expected table, json, or sarif",
                crate::model::sanitize(trimmed)
            ))
        }
    }
}

impl<'de> Deserialize<'de> for Format {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        s.parse::<Self>().map_err(serde::de::Error::custom)
    }
}
