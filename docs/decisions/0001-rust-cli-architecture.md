# 0001 — Rust CLI architecture and crate choices

- **Status:** Accepted
- **Date:** 2026-12-15
- **Requirements:** FR-001..FR-017, NFR-001..NFR-011
- **Evidence:** a working prototype (kept on a separate local branch) and an independent QA review of it, summarised in [LESSONS_FROM_PROTOTYPE.md](../plans/LESSONS_FROM_PROTOTYPE.md).

## Context

We need a passive web-security auditor with CI-friendly output. It needs an HTTP client that exposes every redirect hop, a TLS handshake probe that can read certificate details even when verification fails, table/JSON/SARIF rendering, and checks that can be tested without a network. Rust was chosen for a single static binary and memory safety.

## Options considered

| Option | Security | Cost | Complexity | Scalability | Maintainability | Verdict |
|---|---|---|---|---|---|---|
| **A. lib + bin; pure `checks::*` over plain data; thin I/O layer (`net`, `scan`); reqwest + rustls (ring); hand-built SARIF with `serde_json`** | memory-safe, no OpenSSL | low | low | targets sequential, probes per target concurrent | checks isolated, rules in one catalogue | **Chosen** |
| B. Single binary, checks inline with the request code | same | lowest | lowest | same | untestable without a network | Rejected |
| C. native-tls / OpenSSL to probe TLS 1.0/1.1 | OpenSSL attack surface, system dependency | medium | medium | same | cross-platform build pain | Rejected; documented limitation |
| D. Typed SARIF crate (`serde-sarif`) | same | extra dependency | low | — | couples us to a large schema | Rejected; we emit a small subset, guarded by a shape test and schema validation in CI |

## Decision

Option A.

- **Pure checks.** Each check is `fn check(input: &T) -> Vec<Finding>` with no I/O and no clock reads. Time is passed in.
- **I/O layer.** `net` owns reqwest with redirects disabled (we follow them manually, max 5, so `Set-Cookie` and HSTS on every hop are visible) and a tokio-rustls handshake probe. The probe verifies against `webpki-roots`; on a certificate error it retries once without verification, only to read certificate details.
- **TLS failures are findings, not errors.** Handshake incompatibility becomes `WSA-TLS-006`; only network failures (DNS, connect, timeout) are scan errors (FR-016).
- **One rule catalogue** (`rules.rs`) feeds findings, `--list-rules` and SARIF `tool.driver.rules`.
- **Sanitise at the boundary.** `Finding::new` sanitises the detail string, so no rule can forget (NFR-007).
- **Crypto provider: `ring`.** It cross-compiles for macOS x86_64 from arm64 without cmake. rustls marks the ring provider deprecated (no post-quantum key exchange). That is acceptable for a passive scanner; the `#[allow(deprecated)]` stays scoped to one function. Moving to `aws-lc-rs` is tracked as a follow-up.
- **Exit codes:** 0 ok, 1 `--fail-on` hit, 2 usage/config, 3 scan error; 1 wins over 3.

## Consequences

- Positive: fast hermetic unit tests, rules are easy to add, single binary, reproducible CI.
- Negative / accepted risks:
  - rustls cannot enumerate legacy protocols or ciphers. We report incompatibility and point users to testssl.sh.
  - The probe trusts `webpki-roots` while reqwest uses the platform verifier, so trust verdicts can differ in rare cases. This is documented.
  - The ring provider will likely be removed in rustls 0.24; the next major bump needs a provider switch.
  - SARIF results must anchor to a repository file (`--sarif-artifact`, default `README.md`) because GitHub requires a physical location.

## Rejected alternatives

- Active scanning or crawling: violates the passive requirement.
- Letter grades: opaque. Severities with `--fail-on` suit CI better.
