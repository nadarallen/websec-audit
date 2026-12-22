//! Binary entry point for `websec-audit`.

use std::io::Write as _;

use clap::Parser;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = match websec_audit::cli::Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let code = u8::try_from(err.exit_code()).unwrap_or(2);
            let rendered = err.render().to_string();
            let write_res = if err.use_stderr() {
                let mut stderr = std::io::stderr().lock();
                stderr
                    .write_all(rendered.as_bytes())
                    .and_then(|()| stderr.flush())
            } else {
                let mut stdout = std::io::stdout().lock();
                stdout
                    .write_all(rendered.as_bytes())
                    .and_then(|()| stdout.flush())
            };
            let final_code = match write_res {
                Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe && !err.use_stderr() => 2,
                _ => code,
            };
            return std::process::ExitCode::from(final_code);
        }
    };
    let code = websec_audit::cli::run(cli).await;
    let byte = u8::try_from(code).unwrap_or(1);
    std::process::ExitCode::from(byte)
}
