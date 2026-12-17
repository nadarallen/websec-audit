//! Output formatters for scan results.

use serde::{Deserialize, Serialize};

pub mod json;
pub mod sarif;
pub mod table;

/// Supported output formats for audit results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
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
