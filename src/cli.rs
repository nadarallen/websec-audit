//! Command-line interface, configuration merge, and exit-code handling.

use clap::Parser;

/// Passive web-security posture auditor.
#[derive(Debug, Parser)]
#[command(name = "websec-audit", version, about)]
pub struct Cli {}

/// Run the CLI and return the process exit code.
pub fn run(_cli: Cli) -> std::process::ExitCode {
    println!("websec-audit {}", env!("CARGO_PKG_VERSION"));
    std::process::ExitCode::SUCCESS
}
