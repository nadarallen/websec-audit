# Tasks — websec-audit

## Handoff
- **Goal:** implement M0–M9 of `docs/plans/IMPLEMENTATION_PLAN.md`; public on GitHub with working code by ~2026-12-23.
- **Process:** Antigravity (gemini-4-hydrogen) implements one milestone per worktree delegation; coordinator verifies (fmt, clippy, tests, privacy grep, deps, owned paths), runs `qa-reviewer` beyond scaffolding, fast-forwards local `main`. Push only with user approval. Never push `prototype`.
- **Last verified state:** local `main` = M1 merged (689fb51); QA APPROVE (docs/progress/reviews/m1.md). Not pushed.
- **Next action:** ON HOLD (job-agent coordinator, user's instruction) until explicit RESUME; Antigravity quota back ~13:46 IST. On RESUME: delegate M2 T2.2–T2.4 starting from e87595f (WIP T2.2 CSP diff still uncommitted in the M2 worktree), then QA, then merge; await user approval for first push (needed to confirm T0.2 CI green).
- **Blockers:** Antigravity quota exhausted on 2026-12-16 mid-M2 (reset ~3h38m later). Branch `t3/m2-header-checks` @ e87595f has T2.1 committed; T2.2 CSP was uncommitted WIP in that worktree. Resume M2 from e87595f (T2.2 onward) once quota resets. T0.2 "CI green" can only be confirmed after the user approves the first push.

## Board
| Milestone | Status | Notes |
|---|---|---|
| M0 Scaffold | merged locally | CI green unverified until push |
| M1 Core model and rules | merged locally | QA approve, 6 nits |
| M2 Header checks | paused | T2.1 done on t3/m2-header-checks (e87595f); quota hit |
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
