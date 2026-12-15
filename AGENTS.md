# AGENTS.md — instructions for coding agents

This repository is **websec-audit**, a passive web-security posture auditor written in Rust. Right now it contains the design and the plan. Your job is to implement it.

## Read first, in this order

1. `docs/plans/IMPLEMENTATION_PLAN.md`: the ordered milestones and tasks, with the tests to write. **This is your work queue.**
2. `docs/plans/LESSONS_FROM_PROTOTYPE.md`: mistakes a previous prototype made. Every item is a must-avoid plus a must-test.
3. `docs/ARCHITECTURE.md`: the contracts (types, signatures, rule model, SARIF mapping, security model, directory layout).
4. `docs/REQUIREMENTS.md`: requirement IDs (FR-*, NFR-*).
5. `docs/decisions/`: accepted decisions. Don't contradict them without writing a new decision record.

## How to work

- Work **milestone by milestone, task by task, in the order given**. Don't start a task until the previous one meets its definition of done.
- **Write the unit tests named in the task together with the code.** Write a failing test first where practical, especially for the LESSONS items.
- Before marking a task done, run the acceptance command from the repo root and make sure it passes:
  ```sh
  cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
  ```
- Then tick the task's box in the **Progress checklist** in `docs/plans/IMPLEMENTATION_PLAN.md`, in the same commit as the code.
- If a contract in `docs/ARCHITECTURE.md` turns out to be wrong, update that document in the same change and explain why in the commit message. Don't silently diverge.
- Keep commits small and focused, one task per commit where possible, with messages like `feat(checks): T2.1 HSTS parser and check`.

## Rules that always apply

- **Passive only.** GET requests only, no payloads, no crawling, no brute force. Don't add active checks.
- **Tests are hermetic.** No test may reach the internet. Use local servers (axum, rustls with rcgen certificates).
- **Sanitise target data.** Every string that comes from a scanned site goes through `model::sanitize` before it reaches a `Finding` or any output.
- **Never commit secrets.** No tokens, keys or credentials in code, tests, fixtures, docs or CI files. Test certificates are generated at runtime with rcgen, never committed.
- **Never add personal or machine-specific paths** (home directories, usernames, local tool configuration) or placeholder repository owners. The repository owner is `nadarallen`; the repository URL is `https://github.com/nadarallen/websec-audit`.
- No `unwrap()` or `expect()` on network or target-controlled data in `src/`.
- No OpenSSL dependency. rustls only.
- No crates.io publishing. Releases are GitHub Release binaries only.

## Commands

| Purpose | Command |
|---|---|
| Fetch dependencies | `cargo fetch` |
| Build | `cargo build` |
| Test | `cargo test` |
| Lint | `cargo fmt --check && cargo clippy --all-targets -- -D warnings` |
| Run (once implemented) | `cargo run -- https://example.com` |
| Repo hygiene (after T8.1) | `bash scripts/hygiene.sh` |
