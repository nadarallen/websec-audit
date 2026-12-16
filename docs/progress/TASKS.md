# Tasks — websec-audit

## Handoff
- **Goal:** implement M0–M9 of `docs/plans/IMPLEMENTATION_PLAN.md`; public on GitHub with working code by ~2026-12-23.
- **Process:** Antigravity (gemini-4-hydrogen) implements one milestone per worktree delegation; coordinator verifies (fmt, clippy, tests, privacy grep, deps, owned paths), runs `qa-reviewer` beyond scaffolding, fast-forwards `main`. Pushing `main` after each verified milestone is pre-approved (2026-12-16). Never push `prototype`.
- **Last verified state:** M4 merged; fmt/clippy/test (145 passed) pass; QA APPROVE (docs/progress/reviews/m4.md). CI was green on 9c10d49 (M3).
- **Next action:** delegate M5 (network and scan).
- **Blockers:** none.

## Board
| Milestone | Status | Notes |
|---|---|---|
| M0 Scaffold | merged | CI green |
| M1 Core model and rules | merged | QA approve, 6 nits |
| M2 Header checks | merged | QA approve, 0 blockers |
| M3 Cookie/CORS/redirect/security.txt | merged | QA approve, 1 nit |
| M4 TLS | merged | QA approve, 5 minor |
| M5 Network and scan | todo | |
| M6 Output | todo | |
| M7 CLI and config | todo | |
| M8 CI, lint, docs | todo | |
| M9 Release | todo | |

## Carried follow-ups (from reviews)
- T5 (m4 review): `classify_tls_error` must carry the real timeout, not `Duration::ZERO`; add the LP-M3 incompatible-server integration test; say "no SNI sent" in the TLS-006 reason for IP targets; skip the IPv6 test half if `::1` cannot bind.
- T5: sanitising constructor for `TargetReport` error + ESC test (m1 review).
- T6: renderers sanitise again; add LESSONS test name `info_security_severity_is_0_1`.
- T7: `--ignore` family match must respect the `-` boundary (`WSA-CORS` ≠ `WSA-CORSX-001`); unify severity case handling across FromStr / clap / serde config.
- Any milestone: add `catalogue_matches_architecture` test pinning rule severities/titles; optionally update MDN URLs to current paths.
- Decision pending: extend `sanitize` to zero-width / U+2028/2029 / U+FEFF (would need an ADR).
