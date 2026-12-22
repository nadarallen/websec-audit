# M8 fix-up re-review

Scope: `main..HEAD` at `c301a09` (fix-ups `9bdbc16`, `c5aa2d2`, `701ef5c`, `c301a09`), base `main` at `3353cc6`.

**Verdict: APPROVE WITH FIXES.** No blockers, no majors, 2 minors, 3 nits. Both majors are fixed for every input they reported.

## Verification

| Check | Result |
|---|---|
| `cargo fmt --check` | exit 0 |
| `cargo clippy --all-targets --locked -- -D warnings` | exit 0 (one Cargo manifest warning: redundant `package.homepage`) |
| `cargo test --locked` | 248 passed (lib 206, cli 18, scan_http 16, tls_probe 8), 0 failed |
| `bash scripts/hygiene.sh` | passed |
| Redaction functions from `main` and HEAD, 2,744,280 generated inputs | 41,040 where HEAD keeps the marker password and `main` did not (see m1); none without a space, quote, `[ ( < = ,` in the input; none starting `http://` or `//`; double application stable |
| `main` and HEAD binaries, 39 targets x table/JSON/SARIF and 7 bad TOML files | M2 inputs clean; 6 targets and 1 TOML line regress (m1) |
| SARIF from HEAD binary (connection-error scan) with check-jsonschema 0.40.0 and the vendored schema | valid |
| Vendored schema sha256 against the OASIS errata01 and oasis-tcs copies | identical |
| Hygiene probes in a scratch clone | see below |

`quality.sh` was not run.

## Previous findings

| Item | Status |
|---|---|
| M1 home path and `docs/progress/` exclusion | Fixed. Paths are `~`, the directory is scanned, a planted home path under it fails the check. History on the remote is unchanged (user decision). |
| M2 redaction regression | Fixed for all reported inputs (all formats and both TOML lines). A narrower residual remains (m1). |
| m1 other mistyped forms | Unchanged (same as `main`): `htps//`, `ftp//`, `http.//`, `http/`, double scheme. Now covered by the README wording. |
| m2 e-mail filter | Fixed. Test, example and corp as middle domain labels, a dotted local part before noreply, an ordinary webmail address and a mixed allowed/real line all exit 1; noreply, security, `.test` and `example.com.` addresses pass. |
| m3 fail-open | Fixed. Outside a git repository the script exits 128. |
| m4 README overclaim | Fixed ("best-effort"). |
| m5 hermetic schema job | Fixed: pinned tool, vendored schema. |
| m6 unpinned install | Fixed with `--tag v0.1.0`; the example fails until M9 creates the tag (commented in the file). |
| m7 live checks | Recorded as pending in the plan. Still not run. |

## Minor

### m1. Some scheme-less credentials that `main` redacted are still printed
`src/model.rs:208-228` (`redact_line`), with the separators at `src/model.rs:51` and `:72-86`. The text before the first separator is redacted on its own. If the password itself contains a boundary character followed by `http//`, `https//`, `https;//` or `word;/`, the `@` falls after the separator, so the leading part is copied unredacted. `main` did not see a separator there.

Reproduced on both binaries (printed by HEAD in all three formats, redacted by `main`), password marker `PW`:
`u:PW,http//@host`, `u:PW=http//@host`, `u:PW https;//x@host`, `u:x,PW;/@host`, `u:PW,ab;/@host`, `u:PW(http//x@host`, and the TOML line `targets = ["u:PW,http//@h" "y"]` (stderr).

Rated minor: it needs a scheme-less target (always rejected) whose password holds that exact sequence. It does fail a strict "never weaker than `main`" bar.

Proposed failing test (`src/model.rs` tests; inputs reproduced on the binary, test not compiled):
```rust
#[test]
fn separator_inside_password_does_not_expose_it() {
    for s in [
        "u:hunter2,http//@host",
        "u:hunter2 https;//x@host",
        "u:x,hunter2;/@host",
        r#"targets = ["u:hunter2,http//@h" "y"]"#,
    ] {
        assert!(!redact_userinfo(s).contains("hunter2"), "{s}");
    }
}
```
Fix direction: when the segment before a separator has a non-port colon and no `@`, and an `@` follows later, redact across the separator. Alternatively accept it and note it as a residual.

### m2. Quoted password in a scheme-less target is printed (also on `main`)
`u:"PW"@host` prints the password in all formats on both builds (`src/model.rs:175-201`, quote handling splits the authority). The README lists scheme-less `user:pass@host` as redacted, on a best-effort basis. Also on both: `http://host/?u=//u:PW@x`. Test: add `u:"hunter2"@127.0.0.1:1` to `redaction_no_regression_vs_main`.

## Nits
1. `scripts/hygiene.sh:45` excludes all of `m8.md` from the e-mail check.
2. `redaction_no_regression_vs_main` compares nothing with `main`; it is a fixed-input leak test, and the name overstates it.
3. Earlier nits (`/root` and capitalised home names, `actions: read` for private repositories, redundant `package.homepage`) are unchanged.

## Unverified
GitHub-hosted runners, macOS, MSRV 1.88, live SARIF upload, `actionlint`.
