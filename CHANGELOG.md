# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-26

First release.

### Added

- Passive checks for security headers, CSP, HSTS, CORS, cookies, redirects, `security.txt` and TLS.
- Table, JSON and SARIF 2.1.0 output, with an example GitHub code-scanning workflow.
- Command-line options and a TOML configuration file, including ignored rules and a `--fail-on` severity threshold.
- Best-effort redaction of credentials in target URLs.
- Pre-built binaries for Linux (x86_64) and macOS (Intel and Apple Silicon), each with a SHA-256 checksum.

### Known limits

- Passwords containing spaces or URL symbols inside a target URL may still be printed. Do not put
  credentials in target URLs.

[0.1.0]: https://github.com/nadarallen/websec-audit/releases/tag/v0.1.0
