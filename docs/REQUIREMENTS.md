# Requirements — websec-audit

IDs are stable. A requirement is never renumbered or silently dropped. To change one, edit it in place and add a line to the change log.
`LP-*` references point to [LESSONS_FROM_PROTOTYPE.md](plans/LESSONS_FROM_PROTOTYPE.md).

## Functional

| ID | Requirement | Priority | Lessons |
|---|---|---|---|
| FR-001 | `websec-audit <url>...` audits one or more targets in sequence. A bare host (`example.com`) is treated as `https://example.com/`. Non-http(s) schemes are a usage error. | Must | |
| FR-002 | HSTS, evaluated on **every HTTPS hop** of the redirect chain: missing, invalid (no valid `max-age`, **duplicate directives**), `max-age=0`, max-age < 6 months, no `includeSubDomains`, preload declared but not eligible (≥ 1 year + `includeSubDomains` + `preload`). An overflowing max-age saturates and is not invalid. | Must | LP-m4, LP-m5 |
| FR-003 | CSP is parsed (including comma-separated policy lists and multiple headers). Flags: missing CSP, report-only only, effective `'unsafe-inline'` scripts, `'unsafe-eval'`, wildcard / broad-scheme script sources (`*`, `https:`, `http:`, `data:`, `blob:`, `filesystem:`, `ws:`, `wss:`, `https://*`, host `*`), no script restriction, missing `object-src`, missing `base-uri`. Nonces, hashes and `'strict-dynamic'` are honoured. Multiple enforced policies are combined by **effective permissiveness**, not by rule id. | Must | LP-m1, LP-m2, LP-m3 |
| FR-004 | Other headers: `X-Content-Type-Options: nosniff`; clickjacking protection via `X-Frame-Options` (parsed as a set) or CSP `frame-ancestors`; `Referrer-Policy` (last **recognised** token wins); `Permissions-Policy`; COOP / COEP / CORP. | Must | LP-m8, LP-m9 |
| FR-005 | Cookies from every hop, deduplicated by cookie name: `Secure`, `HttpOnly`, `SameSite`, `SameSite=None` without `Secure`, `__Host-` / `__Secure-` prefix rules (empty `Domain=` ignored). Severity escalation for session-like names uses **whole-token matching**. CSRF/XSRF tokens are never escalated for missing HttpOnly. Cookie values are never stored or printed. | Must | LP-M1, LP-m15 |
| FR-006 | HTTP → HTTPS redirect check on the default port. | Must | |
| FR-007 | TLS probe: negotiated version (TLS 1.3 expected), certificate trust, expired / not-yet-valid certificate (one finding, not two), and expiring-soon **relative to the certificate's total validity**. | Must | LP-M2, LP-m11, LP-m12 |
| FR-008 | CORS probes with a benign `Origin` on a reserved `.invalid` host and with `null`. Flags reflected origin and `null` with credentials (High); reflection without credentials (Info); `*` with credentials (Low). `Access-Control-Allow-Credentials` must equal exactly `true`. | Must | LP-m6, LP-m7 |
| FR-009 | Information-leak headers: `Server` with a version, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`. | Must | |
| FR-010 | security.txt (RFC 9116) at `/.well-known/security.txt`: present, `Contact` ≥ 1, exactly one valid `Expires`, not expired, `text/plain` over HTTPS. HTML, JSON and other soft-404 bodies (including a BOM-prefixed body) count as **missing**. | Must | LP-m10 |
| FR-011 | Every finding has a rule id, severity, title, detail, reference URL and fix hint. Rules live in one catalogue. | Must | |
| FR-012 | Output formats: table (default, optional colour), `--format json`, `--format sarif` (SARIF 2.1.0, schema-valid). | Must | LP-m13, LP-m14 |
| FR-013 | Exit codes: 0 ok; 1 a finding at or above `--fail-on`; 2 usage/config error; 3 a target could not be scanned. 1 wins over 3. | Must | |
| FR-014 | `--config <file.toml>` supplies `targets`, `fail_on`, `format`, `timeout_secs`, `ignore`. CLI flags override the file. Unknown keys are an error. | Must | |
| FR-015 | `--ignore <rule-id or family>`, `--list-rules`, `--output <file>`, `--color auto|always|never`, `--timeout <secs>`, `--sarif-artifact <repo path>`. | Should | |
| FR-016 | A server that cannot complete a TLS 1.2+/AEAD handshake produces finding `WSA-TLS-006` (High) instead of aborting the scan. Only network-level failures (DNS, connect refused, timeout) are scan errors. | Must | LP-M3 |
| FR-017 | SARIF `informationUri` and the README badge point at the real repository (`https://github.com/nadarallen/websec-audit`), taken from `CARGO_PKG_REPOSITORY`. No placeholder owners anywhere. | Must | LP-B1 |

## Non-functional

| ID | Requirement | Target | Lessons |
|---|---|---|---|
| NFR-001 | Passive and non-intrusive: GET only, no payloads, no crawling. Per target: 1 TLS handshake (2 if the certificate is untrusted), typically 5–8 GETs, at most ~30 with redirects. Identifiable `User-Agent: websec-audit/<version> (+repo URL)`. | always | LP-m16 |
| NFR-002 | Every check is a pure function over plain data and is unit-tested without a network. | each check module | |
| NFR-003 | Integration tests use only local servers (HTTP via axum, TLS via rcgen certs). No test touches the internet. | `cargo test` | |
| NFR-004 | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test --locked` pass in CI on Linux and macOS. | CI green | |
| NFR-005 | No OpenSSL. rustls only. | always | |
| NFR-006 | Dual licence MIT OR Apache-2.0. | present | |
| NFR-007 | **Terminal safety:** every target-derived string is sanitised (control characters, including ESC and C1 controls, replaced with U+FFFD) and truncated before it enters a `Finding`. No output format can emit a raw control character originating from the target. | always | LP-M5 |
| NFR-008 | **Repo hygiene:** no personal absolute paths, usernames, e-mail addresses, secrets or placeholder repository owners in the tree. CI enforces it with a grep step. | always | LP-B1, LP-M6 |
| NFR-009 | `rust-version` is declared in `Cargo.toml` and CI tests on it (MSRV job). | CI | LP-m17 |
| NFR-010 | Release workflow builds Linux x86_64, macOS arm64 and macOS x86_64 binaries on **currently supported** GitHub runners and attaches them, with SHA-256 checksums, to a GitHub Release. No crates.io publishing. | on tag | LP-M4 |
| NFR-011 | SARIF fingerprints are stable across runs: they never include day counts or other time-varying text. | always | LP-m13 |

## Out of scope

Active testing (fuzzing, injection, brute force, crawling), exploitation, legacy TLS / cipher enumeration, JavaScript or DOM analysis, `<meta>` CSP parsing, authenticated scanning, letter grades, crates.io publishing.

## Open questions

- Acceptance of the SARIF output by a live GitHub code-scanning upload has not been tested yet (milestone M8 covers it).

## Change log

- 2026-12-15: Requirements rewritten for the clean implementation. FR-001..FR-015 and NFR-001..NFR-006 carried over from the prototype and tightened with the QA findings. FR-016, FR-017 and NFR-007..NFR-011 added from the QA review.
