# Architecture — websec-audit

Decision record: [ADR 0001](decisions/0001-rust-cli-architecture.md) (Accepted). Requirements: [REQUIREMENTS.md](REQUIREMENTS.md).
This document is the **contract** the implementation must follow. If code needs to deviate, update this document in the same change and say why.

## 1. Overview and data flow

```
argv / TOML ──► cli + config ──► for each target (sequential):
                                   scan::scan(target, &opts)
                                     ├─ net::probe_tls(host, port)      ──► TlsOutcome
                                     │    └─ Incompatible ⇒ WSA-TLS-006, stop this target (no HTTP possible)
                                     ├─ net::Fetcher::get_chain(url)     ──► Vec<ResponseData> (every hop)
                                     └─ concurrently (tokio::join!):
                                          ├─ GET http://host/            ──► redirect check (default port only)
                                          ├─ 2× GET with Origin header    ──► CORS checks (original host only)
                                          └─ GET /.well-known/security.txt ──► security.txt check (original host only)
                                   pure checks::* ──► Vec<Finding>
                                   filter --ignore, dedupe, sort
                                 ──► TargetReport
all reports ──► output::{table,json,sarif} ──► stdout or --output file
            ──► exit code (0 / 1 / 2 / 3)
```

Rules:
- **Checks are pure.** No I/O, no `SystemTime::now()`. The current time is passed in as `OffsetDateTime`.
- **`net` is the only module that touches the network.** `scan` orchestrates; it contains no rule logic.
- **Targets run sequentially**; the probes for one target run concurrently.
- **FR-006 HTTP → HTTPS probe:** only runs for `https://` targets without an explicit non-default port (`url.port().is_none()`). Targets on an explicit non-default port (for example `https://host:8443/`) skip the port-80 plaintext probe because port 80 does not correspond to the non-default service port.
- **`http://` targets:** `http://` targets do not run `net::probe_tls` (even if they redirect to `https://`), so TLS rules (`WSA-TLS-002`..`006`) only apply to `https://` targets.

## 2. Modules

| Module | Path | Responsibility | Depends on |
|---|---|---|---|
| model | `src/model.rs` | `Severity`, `Rule`, `Finding`, `ResponseData`, `TargetReport`, `sanitize` | — |
| rules | `src/rules.rs` | The static catalogue `RULES: &[Rule]`, named constants per rule, `by_id` | model |
| checks | `src/checks/{hsts,csp,headers,cookies,cors,leaks,redirect,securitytxt,tls}.rs` | Pure checks | model, rules |
| net | `src/net.rs` | reqwest fetcher (manual redirects), security.txt fetch, TLS probe, crypto provider init | model, checks::tls (types), error |
| scan | `src/scan.rs` | Target normalisation, orchestration, ignore filtering, dedupe | net, checks, model |
| output | `src/output/{mod,table,json,sarif}.rs` | Renderers | model, rules, scan |
| config | `src/config.rs` | TOML config (`deny_unknown_fields`), `ConfigError` (thiserror) | model, rules, output |
| cli | `src/cli.rs` | clap args, merge with config, run, exit code | everything |
| error | `src/error.rs` | `ScanError` (thiserror) | — |
| bin | `src/main.rs` | `#[tokio::main]`, calls `cli::run`, maps to `ExitCode` | cli |

Notes:
- `ConfigError` lives in `src/config.rs` alongside `Config` (rather than `src/error.rs`), keeping TOML parse error dependencies local to `config`.
- `output::sarif` depends on `scan::normalize_target` to normalize target strings in SARIF fingerprints.

`src/lib.rs` re-exports the modules so integration tests can use the public API.

## 3. Core types and contracts

```rust
// model.rs
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity { Info, Low, Medium, High, Critical }   // ordered least → most severe

pub struct Rule {
    pub id: &'static str,          // "WSA-<FAMILY>-<NNN>", unique, never reused
    pub title: &'static str,
    pub severity: Severity,        // default severity
    pub reference: &'static str,   // https URL (OWASP / MDN / RFC)
    pub fix: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,        // may differ from the rule default (see §4)
    pub title: &'static str,
    pub detail: String,            // ALWAYS sanitised; built only via Finding::new
    pub reference: &'static str,
    pub fix: &'static str,
    #[serde(skip)]
    pub key: String,               // stable identity within a target (cookie name, header name, or "")
}

impl Rule {
    pub fn finding(&'static self, detail: impl AsRef<str>) -> Finding;   // sanitises
}
impl Finding {
    pub fn with_severity(self, s: Severity) -> Self;
    pub fn with_key(self, key: impl AsRef<str>) -> Self;                  // sanitises
}

pub fn sanitize(s: &str) -> String;   // control chars (incl. ESC, BEL, C1 U+0080–U+009F) → U+FFFD; truncate to 300 chars + '…'

pub struct ResponseData {
    pub url: Url,
    pub status: u16,
    pub headers: Vec<(String, String)>,   // names lower-cased, order preserved, duplicates kept
}
impl ResponseData {
    pub fn header(&self, name: &str) -> Option<&str>;                  // first value, case-insensitive
    pub fn header_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str>;
    pub fn is_https(&self) -> bool;
}

#[derive(Serialize)]
pub struct TargetReport {
    pub target: String,
    pub final_url: Option<String>,
    pub findings: Vec<Finding>,
    pub error: Option<String>,            // sanitised; Some only for ScanError
}
```

### Error contract

```rust
// error.rs
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("invalid target: {0}")]           InvalidTarget(String),
    #[error("DNS resolution failed: {0}")]    Dns(String),
    #[error("connection failed: {0}")]        Connect(String),
    #[error("timed out after {0:?}")]         Timeout(std::time::Duration),
    #[error("HTTP error: {0}")]               Http(String),
}
```

- A **TLS incompatibility is not a `ScanError`**. It is `TlsOutcome::Incompatible`, which becomes finding `WSA-TLS-006`.
- Library code never panics on network input and never calls `unwrap()` on it. Configuration and CLI errors use `ConfigError` and explicit exit codes in `cli.rs` / `main.rs`.
- `TargetReport.error` is `Some` only when the target could not be scanned at all. Partial failures (for example the security.txt fetch timing out) are logged at debug level and skipped, not reported as errors.

### TLS contract

```rust
// checks/tls.rs
pub struct TlsInfo {
    pub version: TlsVersion,               // Tls12 | Tls13
    pub verify_error: Option<CertError>,   // None = trusted
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
}
pub enum CertError { Expired, NotYetValid, UnknownIssuer, NameMismatch, Other(String) }

// net.rs
pub enum TlsOutcome {
    Handshake(TlsInfo),
    Incompatible(String),                  // PeerIncompatible, alert handshake_failure / protocol_version, InappropriateHandshakeMessage
}
pub async fn probe_tls(host: &str, port: u16, timeout: Duration) -> Result<TlsOutcome, ScanError>;
```

Expiry rule (LP-M2): let `total = not_after - not_before` and `left = not_after - now`.
- `left <= 0` → `WSA-TLS-004` (High). `WSA-TLS-003` is suppressed when `verify_error` is `Expired` or `NotYetValid`.
- otherwise, flag `WSA-TLS-005` only if `left < total / 3` **and** `total > 30 days`. Severity is Medium if `left < 7 days`, else Low.
- Short-lived certificates (`total <= 30 days`) never trigger `WSA-TLS-005` while they are valid.
- Day counts round toward zero for both future and past values.

## 4. Rule model

- IDs are `WSA-<FAMILY>-<NNN>`. Families: `HSTS`, `CSP`, `HDR`, `COOKIE`, `TLS`, `CORS`, `LEAK`, `SECTXT`.
- The catalogue is the single source of truth for `--list-rules`, finding metadata and SARIF `tool.driver.rules`.
- A rule id is never reused for a different meaning. A retired rule stays in the catalogue, marked deprecated.
- `--ignore X` matches a rule id exactly, or a family prefix at a `-` boundary (`WSA-CORS` matches `WSA-CORS-001`, not `WSA-CORSX-001`). Matching is case-insensitive. Unknown rule IDs or family prefixes in `--ignore` or config `ignore` are rejected as usage/configuration errors (exit 2).
- **Per-finding severity overrides** are allowed only where the catalogue documents them in the rule's `fix`/title (for example COOKIE-001/002 escalate to Medium for session-like names). Prefer separate rule ids when the SARIF badge severity matters (LP-m14).
- **Deduplication:** within one target, findings with the same `(rule_id, key)` collapse to one (keep the highest severity). This removes duplicate cookie findings across redirect hops.
- **Sort order:** severity descending, then rule id, then key.

Starting catalogue (severities reflect the QA review; the implementer may refine them with a note in the change log):

| ID | Default | Title |
|---|---|---|
| WSA-HSTS-001 | Medium | Strict-Transport-Security header missing |
| WSA-HSTS-002 | Low | HSTS max-age shorter than 6 months (`max-age=0` → Medium) |
| WSA-HSTS-003 | Info | HSTS does not include subdomains |
| WSA-HSTS-004 | Low | HSTS declares `preload` but is not preload-eligible |
| WSA-HSTS-005 | Medium | HSTS header invalid (no valid max-age or duplicate directives) |
| WSA-CSP-001 | Medium | No enforced Content-Security-Policy header (a `<meta>` CSP is not checked) |
| WSA-CSP-002 | Medium | CSP allows inline scripts |
| WSA-CSP-003 | Low | CSP allows `'unsafe-eval'` |
| WSA-CSP-004 | Medium | CSP script source is a wildcard or a broad scheme |
| WSA-CSP-005 | Medium | CSP does not restrict scripts |
| WSA-CSP-006 | Low | CSP does not restrict `object-src` |
| WSA-CSP-007 | Low | CSP does not set `base-uri` |
| WSA-HDR-001 | Low | `X-Content-Type-Options: nosniff` missing |
| WSA-HDR-002 | Medium | No clickjacking protection |
| WSA-HDR-004 | Low | Referrer-Policy missing |
| WSA-HDR-005 | Low | Referrer-Policy leaks full URLs |
| WSA-HDR-006..009 | Info | Permissions-Policy / COOP / COEP / CORP missing |
| WSA-COOKIE-001 | Low | Cookie missing `Secure` (Medium for session-like names) |
| WSA-COOKIE-002 | Low | Cookie missing `HttpOnly` (Medium for session-like names; never for CSRF tokens) |
| WSA-COOKIE-003 | Info | Cookie missing `SameSite` |
| WSA-COOKIE-004 | Medium | `SameSite=None` without `Secure` |
| WSA-COOKIE-005 | Medium | Cookie violates `__Host-` / `__Secure-` prefix rules |
| WSA-TLS-001 | High | HTTP does not redirect to HTTPS |
| WSA-TLS-002 | Low | TLS 1.3 not negotiated |
| WSA-TLS-003 | High | Certificate not trusted |
| WSA-TLS-004 | High | Certificate expired or not yet valid |
| WSA-TLS-005 | Low | Certificate close to expiry for its lifetime (Medium under 7 days) |
| WSA-TLS-006 | High | Server does not support TLS 1.2+ with modern AEAD cipher suites |
| WSA-CORS-001 | High | Reflects arbitrary Origin with credentials |
| WSA-CORS-002 | Info | Reflects arbitrary Origin without credentials |
| WSA-CORS-003 | High | Trusts `null` origin with credentials (Info without credentials) |
| WSA-CORS-004 | Low | `*` together with `Allow-Credentials: true` (browsers reject it) |
| WSA-LEAK-001 | Low | `Server` header discloses a version |
| WSA-LEAK-002 | Low | Technology-disclosing header present |
| WSA-SECTXT-001 | Low | security.txt not found |
| WSA-SECTXT-002 | Low | security.txt missing a required field |
| WSA-SECTXT-003 | Low | security.txt expired |
| WSA-SECTXT-004 | Info | security.txt not served as `text/plain` over HTTPS |

(`WSA-HDR-003` existed in the prototype as "invalid X-Frame-Options". It is folded into HDR-002 and is **not** reused.)

## 5. Output contracts

### Table
- One section per target: target, final URL, then rows `SEVERITY  RULE-ID  title — detail`, then a summary line (`N high, N medium, …`).
- Colour only when `--color always`, or `auto` and stdout is a TTY and `NO_COLOR` is unset. Never with `--output`.
- Defence in depth: the renderer passes every string through `sanitize` again.

### JSON
```json
{ "tool": "websec-audit", "version": "0.1.0",
  "reports": [ { "target": "...", "final_url": "...", "error": null,
                 "findings": [ { "rule_id": "...", "severity": "medium", "title": "...", "detail": "...",
                                 "reference": "https://...", "fix": "..." } ] } ] }
```
Field names are stable. Adding fields is non-breaking; renaming or removing one is breaking.

### SARIF 2.1.0 mapping

| SARIF field | Source |
|---|---|
| `$schema` | `https://json.schemastore.org/sarif-2.1.0.json` |
| `runs[0].tool.driver.name` / `version` | `websec-audit` / `CARGO_PKG_VERSION` |
| `runs[0].tool.driver.informationUri` | `CARGO_PKG_REPOSITORY` (must be the real repo URL) |
| `tool.driver.rules[]` | every catalogue rule: `id`, `name` (PascalCase of title), `shortDescription.text` = title, `help.text` = fix, `helpUri` = reference, `properties.security-severity` = score, `properties.tags` = `["security", family]`, `defaultConfiguration.level` |
| `results[].ruleId` / `ruleIndex` | finding rule id / its index in `rules[]` |
| `results[].level` | Info → `note`; Low, Medium → `warning`; High, Critical → `error` |
| `results[].message.text` | `"<target>: <title> — <detail>"` |
| `results[].locations[0].physicalLocation.artifactLocation.uri` | `--sarif-artifact` (default `README.md`), with `region.startLine = 1` |
| `results[].locations[0].logicalLocations[0]` | `{ "name": <final URL>, "kind": "resource" }` |
| `results[].partialFingerprints.primaryLocationLineHash` | hex SHA-256 (or stable FNV) of `target|rule_id|key`. **Never** includes `detail` (NFR-011) |
| `results[].properties.severity` | the finding's severity string |
| `runs[0].invocations[0].executionSuccessful` | `true` unless any target errored |
| `invocations[0].toolExecutionNotifications[]` | one per errored target, `level: "error"` |

`security-severity` scores: Info `0.1`, Low `3.0`, Medium `5.5`, High `7.5`, Critical `9.5`.

## 6. Crate choices

| Crate | Purpose | Why |
|---|---|---|
| `tokio` (rt-multi-thread, macros, net, time, io-util) | async runtime | required by reqwest and tokio-rustls |
| `reqwest` (default-features off, rustls) | HTTP client | mature; manual redirect policy exposes every hop |
| `rustls` (ring, std, tls12) + `tokio-rustls` | TLS probe | no OpenSSL (NFR-005); detailed error enums for classification |
| `webpki-roots` | probe trust store | deterministic, no system dependency |
| `x509-parser` | read `notBefore` / `notAfter` | pure Rust |
| `clap` (derive) | CLI | standard |
| `serde`, `serde_json`, `toml` | config and output | standard; SARIF built by hand (ADR 0001 option D rejected) |
| `thiserror` | errors | typed library errors |
| `time` | dates (RFC 3339 for security.txt, cert dates) | already used by x509-parser |
| `url` | URL parsing | standard |
| `sha2` | SARIF fingerprints | small, pure Rust |
| dev: `axum`, `rcgen`, `tempfile`, `assert_cmd`, `jsonschema` (optional) | local servers, certs, CLI tests, SARIF schema validation | hermetic tests (NFR-003) |

Exact versions are pinned in `Cargo.lock`. Use the newest compatible release at implementation time.

## 7. Security model

**Threat: the scanned target is hostile.** It controls every header, the security.txt body, the certificate fields and the timing.
- Sanitise every target-derived string before storing it (`Rule::finding`, `with_key`, `TargetReport.error`). The renderers sanitise again (NFR-007).
- Bound everything: 5 redirects max; security.txt body capped at 64 KiB; header values truncated by `sanitize`; per-request timeout (default 10 s); total per-target deadline.
- Never follow redirects to non-http(s) schemes. A redirect to another host is followed and noted, but CORS/security.txt probes stay on the original host.
- No response bodies are read except security.txt.

**Threat: the tool harms the target or a third party.**
- GET only; fixed, small request count (NFR-001); honest `User-Agent`; targets scanned sequentially.
- The CORS probe origin uses the reserved `.invalid` TLD so it can never be a real site.

**Threat: the tool leaks the operator's data.**
- Cookie values are parsed only far enough to read attribute names and never stored.
- No telemetry and no third-party uploads.
- The repository itself contains no personal paths, secrets or placeholders (NFR-008, CI grep).

## 8. Directory layout to build

```
.
├── Cargo.toml                 # name, version, edition 2024, rust-version, repository, license, exclude
├── Cargo.lock                 # committed (binary crate)
├── README.md
├── LICENSE-MIT, LICENSE-APACHE
├── AGENTS.md
├── .github/workflows/
│   ├── ci.yml                 # fmt, clippy, test (linux + macos), MSRV, hygiene grep, SARIF schema check
│   └── release.yml            # tag v* → binaries + checksums → GitHub Release
├── examples/
│   ├── github-code-scanning.yml
│   └── websec-audit.toml
├── src/
│   ├── main.rs  lib.rs  cli.rs  config.rs  error.rs  model.rs  rules.rs  net.rs  scan.rs
│   ├── checks/{mod,hsts,csp,headers,cookies,cors,leaks,redirect,securitytxt,tls}.rs
│   └── output/{mod,table,json,sarif}.rs
├── tests/
│   ├── common/mod.rs          # axum + rustls test servers, rcgen helpers
│   ├── scan_http.rs           # good / bad header configs end to end
│   ├── tls_probe.rs           # self-signed, expired, short-lived, incompatible server
│   ├── cli.rs                 # exit codes, formats, config merge
│   └── fixtures/sarif-2.1.0.schema.json (optional, for schema validation)
└── docs/
    ├── ARCHITECTURE.md  REQUIREMENTS.md
    ├── decisions/0001-rust-cli-architecture.md
    └── plans/IMPLEMENTATION_PLAN.md  LESSONS_FROM_PROTOTYPE.md
```
