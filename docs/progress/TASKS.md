# Tasks — websec-audit

## Handoff
- **Goal:** implement M0–M9 of `docs/plans/IMPLEMENTATION_PLAN.md`; public on GitHub with working code by ~2026-12-23.
- **Process:** Antigravity (gemini-4-hydrogen) implements one milestone per worktree delegation; coordinator verifies (fmt, clippy, tests, privacy grep, deps, owned paths), runs `qa-reviewer` beyond scaffolding, fast-forwards local `main`. Push only with user approval. Never push `prototype`.
- **Last verified state:** local `main` = M2 merged (fedd309); fmt/clippy/test (73 passed) pass; QA APPROVE (docs/progress/reviews/m2.md). Not pushed.
- **Next action:** Stopped after M2 per portfolio coordinator instruction; do NOT start M3 until instructed. Await user approval for first push of `main` (needed to confirm T0.2 CI green).
- **Blockers:** T0.2 "CI green" can only be confirmed after the user approves the first push.

## Board
| Milestone | Status | Notes |
|---|---|---|
| M0 Scaffold | merged locally | CI green unverified until push |
| M1 Core model and rules | merged locally | QA approve, 6 nits |
| M2 Header checks | merged locally | QA approve, 0 blockers |
| M3 Cookie/CORS/redirect/security.txt | todo | |
| M4 TLS | todo | |
| M5 Network and scan | todo | |
| M6 Output | todo | |
| M7 CLI and config | todo | |
| M8 CI, lint, docs | todo | |
| M9 Release | todo | |

## Carried follow-ups (from reviews)
- T5: sanitising constructor for `TargetReport` error + ESC test (m1 review).
- T6: renderers sanitise again; add LESSONS test name `info_security_severity_is_0_1`.
- T7: `--ignore` family match must respect the `-` boundary (`WSA-CORS` ≠ `WSA-CORSX-001`); unify severity case handling across FromStr / clap / serde config.
- Any milestone: add `catalogue_matches_architecture` test pinning rule severities/titles; optionally update MDN URLs to current paths.
- Decision pending: extend `sanitize` to zero-width / U+2028/2029 / U+FEFF (would need an ADR).
