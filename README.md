# websec-audit

[![CI](https://github.com/nadarallen/websec-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/nadarallen/websec-audit/actions/workflows/ci.yml)

`websec-audit` is a passive web-security posture auditor written in Rust. It checks security headers, Content-Security-Policy, HSTS, CORS, cookies, the HTTP→HTTPS redirect, `security.txt`, information-leak headers, and the TLS certificate, emitting a terminal table, JSON, or **SARIF 2.1.0** for GitHub Code Scanning.

Per target, it performs **1 TLS handshake (2 if the certificate is untrusted), typically 5–8 GETs, at most ~30 with redirects**. It never fuzzes, injects payloads, crawls, or brute-forces anything, and identifies itself with `User-Agent: websec-audit/<version> (+https://github.com/nadarallen/websec-audit)`.

## Screenshots

A scan in the terminal. With `--fail-on high`, the exit code is 1 because there is a high finding, so a CI job stops:

![Terminal output of websec-audit with one high, two medium, four low and four info findings, and exit code 1](docs/images/scan-table.png)

The same finding as SARIF, the format GitHub Code Scanning reads:

![One finding of the SARIF output with its rule ID, level, message, location and fingerprint](docs/images/scan-sarif.png)

## How it works

A website tells every browser how it wants to be protected: through response headers, cookies, its certificate and a few well-known addresses. `websec-audit` asks for these like a normal visitor, and compares the answers with a fixed list of rules.

```mermaid
flowchart LR
    Args["Command line<br/>or TOML file"] --> Scan["For each site"]
    Scan --> TLS["TLS handshake:<br/>version, certificate"]
    Scan --> Page["Page and<br/>every redirect"]
    Scan --> HTTP["Plain http://<br/>address"]
    Scan --> CORS["Request from a<br/>foreign origin"]
    Scan --> Sec["security.txt"]
    TLS --> Checks["Checks<br/>(no network)"]
    Page --> Checks
    HTTP --> Checks
    CORS --> Checks
    Sec --> Checks
    Checks --> Filter["Ignore list,<br/>remove doubles, sort"]
    Filter --> Out["Table, JSON<br/>or SARIF"]
    Filter --> Exit["Exit code<br/>0 to 3"]
```

1. **Read the settings.** Options come from the command line, a TOML file, or both. Unknown rules are refused, so a typing error can't hide a check.
2. **Test the connection.** One TLS handshake shows the version and the certificate. If the server only speaks old TLS or weak ciphers, that is reported and the scan of this site ends.
3. **Fetch the page.** Redirects are followed one by one, and the headers of every step are kept.
4. **Ask three more questions at the same time.** Does `http://` lead to `https://`? Does the site trust a foreign origin (CORS)? Is there a `security.txt`?
5. **Run the checks.** Each check gets the collected answers and returns findings. Checks never use the network or the clock, so every one can be tested with fixed input.
6. **Report.** Ignored rules and doubles are removed, the rest is sorted by severity and printed. The exit code lets CI stop on serious findings.

| Part | What it does | Code |
|---|---|---|
| Command line and settings | Options, TOML file, exit codes | `src/cli.rs`, `src/config.rs` |
| Scan | Order of the steps for each site | `src/scan.rs` |
| Network | HTTP and TLS. The only code that goes online | `src/net.rs` |
| Rules | ID, severity, reference and fix for every rule | `src/rules.rs` |
| Checks | One file per topic: HSTS, CSP, cookies, CORS, TLS and so on | `src/checks/` |
| Output | Table, JSON and SARIF | `src/output/` |

More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Features

| Area | Checks |
|---|---|
| HSTS | missing / invalid / duplicate directives, short `max-age`, `includeSubDomains`, preload eligibility (checked on every HTTPS hop) |
| CSP | missing or report-only policy, `'unsafe-inline'`, `'unsafe-eval'`, wildcard and broad-scheme script sources, missing `object-src` / `base-uri`; nonces, hashes, and `'strict-dynamic'` honoured; multiple policies combined by effective permissiveness |
| Other headers | `X-Content-Type-Options: nosniff`, clickjacking (`X-Frame-Options` / `frame-ancestors`), `Referrer-Policy`, `Permissions-Policy`, COOP / COEP / CORP |
| Cookies | `Secure`, `HttpOnly` (escalated for session-like names; CSRF tokens exempt), `SameSite`, `__Host-` / `__Secure-` prefixes; cookie **values are never stored or printed** |
| CORS | reflected origin, `null` origin, `*` with credentials, using a reserved `.invalid` probe origin |
| Redirect | HTTP → HTTPS redirect on the default port |
| TLS | negotiated version (expects TLS 1.3), certificate trust, expiry relative to certificate lifetime, and `WSA-TLS-006` instead of a scan abort on servers without TLS 1.2+/AEAD |
| Information leaks | versioned `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator` |
| `security.txt` | RFC 9116 presence and validity, soft-404 detection |

Every finding carries a stable rule ID, severity (`info`, `low`, `medium`, `high`, `critical`), detail line, reference URL, and fix hint.

## Installation

Build from source (requires Rust `>= 1.88` and a C compiler for `ring`; OpenSSL is not required):

```sh
cargo install --git https://github.com/nadarallen/websec-audit --tag v0.1.0 --locked
```

Pre-built binaries for Linux (x86_64) and macOS (Intel and Apple Silicon), with SHA-256 checksums, are attached to the [v0.1.0 release](https://github.com/nadarallen/websec-audit/releases/tag/v0.1.0). The crate is not published on crates.io.

## Usage

Audit a site (table output, default):

```sh
websec-audit https://nadarallen.github.io
```

Example output from the built binary:

```text
Target: https://nadarallen.github.io
Final URL: https://nadarallen.github.io/
  HIGH      WSA-TLS-001     HTTP does not redirect to HTTPS — GET http://nadarallen.github.io/ returned HTTP 404 without redirecting to HTTPS
  MEDIUM    WSA-HDR-002     No clickjacking protection — No CSP frame-ancestors directive or X-Frame-Options header
  MEDIUM    WSA-HSTS-001    Strict-Transport-Security header missing — No Strict-Transport-Security header on https://nadarallen.github.io/
  LOW       WSA-CSP-007     CSP does not set base-uri — No enforced policy sets base-uri
  LOW       WSA-HDR-001     X-Content-Type-Options: nosniff missing — X-Content-Type-Options header is missing
  LOW       WSA-HDR-004     Referrer-Policy missing — Referrer-Policy header is missing
  LOW       WSA-SECTXT-001  security.txt not found — /.well-known/security.txt returned HTTP 404
  INFO      WSA-HDR-006     Permissions-Policy missing — Permissions-Policy header is missing
  INFO      WSA-HDR-007     Cross-Origin-Opener-Policy missing — Cross-Origin-Opener-Policy header is missing
  INFO      WSA-HDR-008     Cross-Origin-Embedder-Policy missing — Cross-Origin-Embedder-Policy header is missing
  INFO      WSA-HDR-009     Cross-Origin-Resource-Policy missing — Cross-Origin-Resource-Policy header is missing
Summary: 1 high, 2 medium, 4 low, 4 info
```

JSON output excerpt (`--format json`, truncated to the first finding):

```sh
websec-audit https://nadarallen.github.io --format json
```

```json
{
  "tool": "websec-audit",
  "version": "0.1.0",
  "reports": [
    {
      "target": "https://nadarallen.github.io",
      "final_url": "https://nadarallen.github.io/",
      "findings": [
        {
          "rule_id": "WSA-TLS-001",
          "severity": "high",
          "title": "HTTP does not redirect to HTTPS",
          "detail": "GET http://nadarallen.github.io/ returned HTTP 404 without redirecting to HTTPS",
          "reference": "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
          "fix": "Redirect all `http://` requests to `https://` with a permanent redirect status."
        }
      ],
      "error": null
    }
  ]
}
```

Other common commands:

```sh
# Fail the command (exit 1) on any high-or-worse finding
websec-audit https://nadarallen.github.io --fail-on high

# Ignore a specific rule and an entire rule family
# (unknown rule IDs or family prefixes are rejected with exit code 2)
websec-audit https://nadarallen.github.io --ignore WSA-HDR-006 --ignore WSA-SECTXT

# Emit SARIF 2.1.0
websec-audit https://nadarallen.github.io --format sarif

# Use a TOML configuration file (see examples/websec-audit.toml)
websec-audit --config examples/websec-audit.toml --list-rules

# List the full rule catalogue
websec-audit --list-rules
```

Credentials in target URLs (`user:password@host`) are unsupported: they are rejected as invalid targets. For valid URLs, userinfo is hidden; in any other echoed text (malformed targets, configuration errors, or error messages) containing `@` or `%40`, everything before the last `@` or `%40` in that token is hidden. Redaction is best effort: a password containing spaces or URL delimiters may still be shown. Do not pass credentials on the command line or in configuration files.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | scan completed; no findings at or above `--fail-on` |
| 1 | at least one finding at or above `--fail-on` |
| 2 | usage, configuration, or output write error |
| 3 | at least one target could not be scanned (DNS, connect, timeout) when `--fail-on` was not triggered |

### GitHub Code Scanning (SARIF)

An example scheduled and manual workflow is provided at [examples/github-code-scanning.yml](examples/github-code-scanning.yml). It generates SARIF with `--format sarif --output websec.sarif --sarif-artifact README.md` and uploads it via `github/codeql-action/upload-sarif@v4`.

> **Note:** End-to-end SARIF upload to GitHub Code Scanning is **not yet verified live** (local OASIS SARIF 2.1.0 schema checks are implemented; the live upload check on GitHub is pending).

## Scope and limitations

- **Passive only.** No fuzzing, injection, crawling, authentication, or JavaScript execution.
- **Legacy TLS (`WSA-TLS-006`).** `rustls` only speaks TLS 1.2 and 1.3 with modern AEAD cipher suites. Servers that cannot negotiate those receive `WSA-TLS-006` (High) rather than an error, and legacy protocols or cipher suites are not enumerated. Use a dedicated TLS scanner such as `testssl.sh` for deep TLS enumeration.
- **Header-level CSP only.** Policies delivered via `<meta http-equiv="Content-Security-Policy">` are not parsed; `WSA-CSP-001` notes that `<meta>` CSP is not checked.
- **Trust store difference.** The TLS probe verifies certificates against bundled `webpki-roots` for deterministic results, whereas the HTTP fetcher (`reqwest`) uses the operating system trust store. A site signed by a private CA installed only in the OS trust store will still trigger `WSA-TLS-003` in the TLS probe.
- **Per-finding severity overrides vs SARIF rule severity.** Some rules adjust finding severity based on context (for example, `WSA-HSTS-002` escalates `max-age=0` to Medium, `WSA-COOKIE-001` and `WSA-COOKIE-002` escalate session-like cookies to Medium, `WSA-TLS-005` escalates `< 7` days to Medium, and `WSA-CORS-003` lowers `null` without credentials to Info). In SARIF output, `tool.driver.rules[].defaultConfiguration.level` and `security-severity` reflect the catalogue default, while each result records its effective `level` and `properties.severity`.
- **Crypto provider (`ring`).** `websec-audit` uses `rustls` with the `ring` crypto provider, which does not offer post-quantum key exchange (accepted until `rustls` 0.24; see [ADR 0001](docs/decisions/0001-rust-cli-architecture.md)).

## Authorised use

Only scan systems you own or are authorised to test. The tool is low-impact, but scanning someone else's site without permission may still breach their terms of service.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Requirements](docs/REQUIREMENTS.md)
- [ADR 0001: architecture and crate choices](docs/decisions/0001-rust-cli-architecture.md)
- [Implementation plan](docs/plans/IMPLEMENTATION_PLAN.md)
- [Lessons from the prototype](docs/plans/LESSONS_FROM_PROTOTYPE.md)

## Licence

Dual-licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
