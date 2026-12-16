//! Typed error definitions for scanning and configuration.

use std::time::Duration;

/// Errors that prevent scanning a target altogether.
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    /// The target string could not be parsed as an HTTP or HTTPS URL.
    #[error("invalid target: {0}")]
    InvalidTarget(String),
    /// DNS lookup failed for the target host.
    #[error("DNS resolution failed: {0}")]
    Dns(String),
    /// TCP or TLS socket connection failed.
    #[error("connection failed: {0}")]
    Connect(String),
    /// A network operation exceeded the configured timeout.
    #[error("timed out after {0:?}")]
    Timeout(Duration),
    /// An HTTP client or protocol error prevented fetching the target.
    #[error("HTTP error: {0}")]
    Http(String),
}
