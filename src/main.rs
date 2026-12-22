//! Binary entry point for `websec-audit`.

use clap::Parser;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = websec_audit::cli::Cli::parse();
    let code = websec_audit::cli::run(cli).await;
    let byte = u8::try_from(code).unwrap_or(1);
    std::process::ExitCode::from(byte)
}
