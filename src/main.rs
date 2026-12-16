//! Binary entry point for `websec-audit`.

use clap::Parser;

fn main() -> std::process::ExitCode {
    let cli = websec_audit::cli::Cli::parse();
    websec_audit::cli::run(cli)
}
