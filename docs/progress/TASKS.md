# Tasks — websec-audit

## Handoff
- **Goal:** implement M0–M9 of `docs/plans/IMPLEMENTATION_PLAN.md`; public on GitHub with working code by ~2026-12-23.
- **Process:** Antigravity (gemini-4-hydrogen) implements one milestone per worktree delegation; coordinator verifies (fmt, clippy, tests, privacy grep, deps, owned paths), runs `qa-reviewer` beyond scaffolding, fast-forwards `main`. Pushing `main` after each verified milestone is pre-approved (2026-12-16). Never push `prototype`.
- **Last verified state:** M6 merged; fmt/clippy/test (197 passed) pass; QA APPROVE (docs/progress/reviews/m6.md). CI green on M6 (35e5652).
- **Next action:** delegate M7 (CLI and config) with the ready brief `docs/progress/briefs/m7.md` (2026-12-21; folds in the T7 follow-ups) once the Antigravity weekly quota resets (2026-12-22T06:19Z); then M8, M9. Push needs Allen's yes (his 2026-12-21 instruction overrides the 2026-12-16 pre-approval).
- **Blockers:** HOLD: Antigravity weekly limit is 0% (shared by 5 projects) until 2026-12-22T06:19Z. Briefs must start with the ponytail SKILL.md read line (see ~/.claude/CLAUDE.md).

## Board
| Milestone | Status | Notes |
|---|---|---|
| M0 Scaffold | merged | CI green |
| M1 Core model and rules | merged | QA approve, 6 nits |
| M2 Header checks | merged | QA approve, 0 blockers |
| M3 Cookie/CORS/redirect/security.txt | merged | QA approve, 1 nit |
| M4 TLS | merged | QA approve, 5 minor |
| M5 Network and scan | merged | QA CHANGES then fix-up (userinfo, host scope, partial chains) done |
| M6 Output | merged | QA approve; SARIF validated offline against 2.1.0 |
| M7 CLI and config | todo | |
| M8 CI, lint, docs | todo | |
| M9 Release | todo | |

## Carried follow-ups (from reviews)
- T7 (m6): SARIF fingerprint uses target as typed; consider hashing normalised URL (`fingerprint_same_for_equivalent_target_forms`); percent-encode/validate `--sarif-artifact` in `merge`.
- T8.1 (m6): CI job validating SARIF against vendored OASIS 2.1.0 schema.
- M5 minors skipped: reqwest OS trust store vs webpki-roots mismatch (matters for M8/M9 minimal containers); header checks run on a final 3xx when a chain is truncated; scan deadline 6x timeout may be short for multi-hop; bare host with `://` in query rejected.
- T5 (m4 review): `classify_tls_error` must carry the real timeout, not `Duration::ZERO`; add the LP-M3 incompatible-server integration test; say "no SNI sent" in the TLS-006 reason for IP targets; skip the IPv6 test half if `::1` cannot bind.
- T5: sanitising constructor for `TargetReport` error + ESC test (m1 review).
- T6: renderers sanitise again; add LESSONS test name `info_security_severity_is_0_1`.
- T7: `--ignore` family match must respect the `-` boundary (`WSA-CORS` ≠ `WSA-CORSX-001`); unify severity case handling across FromStr / clap / serde config.
- Any milestone: add `catalogue_matches_architecture` test pinning rule severities/titles; optionally update MDN URLs to current paths.
- Decision pending: extend `sanitize` to zero-width / U+2028/2029 / U+FEFF (would need an ADR).
