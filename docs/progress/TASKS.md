# Tasks — websec-audit

## Handoff
- **Goal:** implement M0–M9 of `docs/plans/IMPLEMENTATION_PLAN.md`; public on GitHub with working code by ~2026-12-23.
- **Process:** Antigravity (gemini-4-hydrogen) implements one milestone per worktree delegation; coordinator verifies (fmt, clippy, tests, privacy grep, deps, owned paths), runs `qa-reviewer` beyond scaffolding, fast-forwards local `main`. Push only with user approval. Never push `prototype`.
- **Last verified state:** local `main` = M0 merged (b484d90): fmt/clippy/test pass, `cargo +1.88 check --locked` passes, no openssl/native-tls. Not pushed.
- **Next action:** delegate M1 to Antigravity; await user approval for first push (needed to confirm T0.2 CI green).
- **Blockers:** none. T0.2 "CI green" can only be confirmed after the user approves the first push.

## Board
| Milestone | Status | Notes |
|---|---|---|
| M0 Scaffold | merged locally | CI green unverified until push |
| M1 Core model and rules | in progress | delegated |
| M2 Header checks | todo | |
| M3 Cookie/CORS/redirect/security.txt | todo | |
| M4 TLS | todo | |
| M5 Network and scan | todo | |
| M6 Output | todo | |
| M7 CLI and config | todo | |
| M8 CI, lint, docs | todo | |
| M9 Release | todo | |
