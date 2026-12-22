# websec-audit

> **Status: architecture/planning — implementation in progress.**
> Nothing below works yet. This repository currently holds the design and the implementation plan.
> Every usage example is marked *planned*.

`websec-audit` is a planned command-line tool, written in Rust, that audits a website's **passive** web-security posture:
security headers, Content-Security-Policy, HSTS, CORS, cookies, the HTTP→HTTPS redirect, `security.txt` and the TLS certificate.
It reports findings as a terminal table, JSON or **SARIF 2.1.0**, so results can show up in GitHub code scanning.

It only sends a handful of ordinary `GET` requests and one TLS handshake per target. It never fuzzes, injects payloads, crawls or brute-forces anything.

## The problem

Security headers and TLS settings drift. A CDN change drops `Strict-Transport-Security`, a framework upgrade adds `X-Powered-By`, a new cookie ships without `Secure`, a certificate quietly approaches expiry.
These are cheap to check but rarely checked continuously, and hosted graders don't fit in a CI pipeline or emit machine-readable results.

## Who it is for

- **Developers and DevOps engineers** who want a fast posture check in CI that fails the build on regressions.
- **Security engineers** who want a scriptable, local, single-binary baseline check before deeper manual testing.
- **Teams using GitHub code scanning** who want posture findings alongside their other alerts.

## Planned features

| Area | Planned checks |
|---|---|
| HSTS | missing / invalid / duplicate directives, short `max-age`, `includeSubDomains`, preload eligibility |
| CSP | missing or report-only policy, `'unsafe-inline'`, `'unsafe-eval'`, wildcard and scheme sources, missing `object-src` / `base-uri`; nonces, hashes and `'strict-dynamic'` respected; multiple policies combined correctly |
| Other headers | `X-Content-Type-Options`, clickjacking (`X-Frame-Options` / `frame-ancestors`), `Referrer-Policy`, `Permissions-Policy`, COOP / COEP / CORP |
| Cookies | `Secure`, `HttpOnly` (session-like names only, CSRF tokens exempt), `SameSite`, `__Host-` / `__Secure-` prefixes; cookie **values are never printed** |
| CORS | reflected origin, `null` origin, `*` with credentials, using a reserved `.invalid` probe origin |
| Redirect | HTTP → HTTPS |
| TLS | negotiated version, certificate trust, expiry relative to the certificate's own lifetime, a clear finding (not a crash) for servers without TLS 1.2+/AEAD |
| Information leaks | versioned `Server`, `X-Powered-By`, `X-AspNet-Version` and similar |
| security.txt | RFC 9116 presence and validity, soft-404 detection |

Every finding carries a stable rule id, a severity, a detail line, a reference (OWASP / MDN / RFC) and a fix hint.

Output formats: a coloured table (default), JSON and SARIF 2.1.0. Exit codes are designed for CI (see below).

## Planned usage

> These examples describe the intended interface. They do not run yet.

```sh
# planned: audit one site, print a table
websec-audit https://example.com

# planned: several targets; fail the CI job on any medium-or-worse finding
websec-audit https://example.com https://api.example.com --fail-on medium

# planned: SARIF for GitHub code scanning
websec-audit https://example.com --format sarif --output websec.sarif

# planned: JSON, ignoring one rule and one whole rule family
# (unknown rule IDs or family prefixes are rejected with exit code 2)
websec-audit example.com --format json --ignore WSA-HDR-006 --ignore WSA-SECTXT

# planned: targets and settings from a TOML file
websec-audit --config websec-audit.toml

# planned: list every rule with its severity and reference
websec-audit --list-rules
```

Planned exit codes:

| Code | Meaning |
|---|---|
| 0 | scan completed; nothing at or above `--fail-on` |
| 1 | at least one finding at or above `--fail-on` |
| 2 | usage or configuration error |
| 3 | at least one target could not be scanned (unreachable, DNS failure, and so on) |

## Planned installation

Pre-built binaries for Linux and macOS will be attached to GitHub Releases. Building from source will need a stable Rust toolchain (see `rust-version` in `Cargo.toml` once it exists) and a C compiler. OpenSSL is not needed.

There are no plans to publish to crates.io.

## Scope and limits (by design)

- **Passive only.** No fuzzing, injection, crawling, authentication or JavaScript execution.
- **TLS depth is shallow.** The TLS stack (rustls) only speaks TLS 1.2 and 1.3. The tool reports when a server cannot negotiate those, but it does not enumerate legacy protocol versions or cipher suites. Use a dedicated TLS scanner such as testssl.sh for that.
- **Header-level CSP only.** Policies delivered through `<meta http-equiv>` will not be parsed; the finding text will say so.

## Authorised use

Only scan systems you own or are allowed to test. The tool is low-impact, but scanning someone else's site may still breach their terms of service.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Requirements](docs/REQUIREMENTS.md)
- [ADR 0001: architecture and crate choices](docs/decisions/0001-rust-cli-architecture.md)
- [Implementation plan](docs/plans/IMPLEMENTATION_PLAN.md)
- [Lessons from the prototype](docs/plans/LESSONS_FROM_PROTOTYPE.md)

## Licence

Dual-licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
