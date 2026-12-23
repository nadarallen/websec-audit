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

## Round 3 (`cc0bf1c`)

**Verdict: APPROVE WITH FIXES.** No blockers or majors. Not APPROVE: the generated-input comparison with `main` still has 13,542 regressions (required: 0). Down from 41,040.

| Check | Result |
|---|---|
| fmt, clippy `-D warnings`, hygiene | pass (same manifest warning) |
| `cargo test --locked` | 248 passed (lib 206, cli 18, scan_http 16, tls_probe 8), 0 failed |
| 39 targets x table/JSON/SARIF and 7 TOML files, `main` vs HEAD binaries | 0 regressions |
| Same 2,744,280 generated inputs, redaction functions | **13,542 regressions**, all containing a quote; 0 quote-free; double application stable |
| 20,000,000 random token inputs | no panic; 43,228 leak on HEAD but not `main`, including 23 quote-free ones (contrived mixes of a mistyped separator and `:/`) |
| m1 and m2 inputs from round 2 | fixed |

### r3-m1. Unbalanced or mid-password quotes now leak (`src/model.rs:202-256`)
`next_wrapper_quote` rejects a quote that does not follow a boundary. `redact_quoted_or_raw` then treats the segment as raw, and `redact_authority_tail` stops at the first `/`, `?` or `#`. An unclosed quote inside a password has a similar effect. `main` redacted these.

Reproduced on both binaries (scheme-less, port 1), marker `PW`: `u:1/"PW@host`, `a/u:"PW@host`, `u:'PW "@host`, `u:'PW""@host`. HEAD prints the marker, `main` does not. Eight TOML lines with oddly wrapped quotes did not leak on HEAD.

Rated minor: needs an invalid, scheme-less target with a stray quote in the password.

Proposed failing test (inputs reproduced on the binary, test not compiled):
```rust
#[test]
fn stray_quote_in_password_stays_redacted() {
    for s in [r#"u:1/"hunter2@h"#, r#"a/u:"hunter2@h"#, r#"u:'hunter2 "@h"#, r#"u:'hunter2""@h"#] {
        assert!(!redact_userinfo(s).contains("hunter2"), "{s}");
    }
}
```
No verified fix. Two scratch experiments (a `main`-style quote pass after the new one, and `main`'s whole function applied to HEAD's output) each left 441 of the generated regressions, because the first pass inserts a marker that hides the text from the second. Masking the union of both passes' spans on the original string might work (untested). Otherwise record it as an accepted residual.

### r3-m2. Quadratic time on many skipped separators (`src/model.rs:263-319`)
`should_skip_mistyped_sep` rescans the prefix and the tail for every skipped separator. Input `u:p ` + `ab;/ ` repeated + `@h`, release build: 32 KB 0.49 s, 128 KB 6.7 s, 256 KB 26 s. No panic. It needs a huge operator-supplied argument or config line. Fix: cache the prefix state and the first `@` position across skips.

### New helpers
No out-of-bounds or character-boundary fault found by reading or by the random run (which included multibyte and bidi characters). Quote-heavy and backslash-heavy 32 KB inputs finished in under 1 ms.

## Round 4 (`2a7e255`)

**Verdict: APPROVE WITH FIXES.** No blockers or majors, 3 minors. Not APPROVE: the generated-input comparison has 2,775 regressions against `main` (required: 0; round 3 had 13,542, round 2 41,040).

| Check | Result |
|---|---|
| fmt, clippy `-D warnings`, hygiene | pass |
| `cargo test --locked` | 249 passed (lib 207, cli 18, scan_http 16, tls_probe 8), 0 failed |
| 39 targets x 3 formats and 7 TOML files, `main` vs HEAD binaries | 0 regressions |
| 2,744,280 generated inputs | 2,775 regressions, every one containing a space; double application stable |
| 20,000,000 random inputs | no panic; 120,034 leak on HEAD but not `main` (468 shaped `u:...PW@h`) |
| Timing, release build, ten adversarial shapes | at most 6 ms at 256 KB, 22 ms at 1 MB, 87 ms at 4 MB; linear |
| New helpers, read | no out-of-bounds or UTF-8 boundary fault found |

r3-m1 (stray quote) and r3-m2 (quadratic time) are fixed.

### r4-m1. A password after a space is printed when the first token does not look like `user:`
`src/model.rs` (`is_cred_prefix_token`, `redact_line`). Confirmed on the binaries in all formats, `main` redacts: `u: PW x@host`, `u :PW x@host`, `u://PW x@host`. Also in the redaction function: `u:a@PW x@host`, `http://u:1 PW@host`. `alice:p w@host` is handled. Test: assert that none of those five outputs contains the marker. Needs a space and an invalid target, so rated minor.

### r4-m2. The valid-URL branch trusts URLs with an empty port
`src/model.rs` (`try_redact_valid_url`). `http://u:/PW@host`, `http://u:\PW@host`, `http://u:#PW@host` and `http://u:?PW@host` parse as host `u`, so they are returned unchanged; `main`'s function redacted them. On the binaries `https://u:/PW@host` is a regression (`main` hides it, HEAD prints it); the `http://` forms print on both, via the request error on `main` and also the `Target:` line on HEAD. By URL rules the text is a path, not userinfo, but the user meant a password. Test: add those strings to the leak test. Fix idea (untested): return `None` when the authority ends with `:` and an `@` follows.

### r4-m3. Over-redaction and README wording
Lines where HEAD hides ordinary text that `main` kept:
- `error sending request for url (https://example.com/@handle): ...` loses the scheme and host.
- `/srv/node_modules/@scope/websec.toml` becomes `[REDACTED]@scope/websec.toml`.
- `redirect to https://cdn.example.com/pkg@1.2.3/x.js blocked` loses the host.

A `word:value` token also swallows everything up to a later `@` token (`at line:3 near admin@example.com` becomes `at [REDACTED]@example.com`); `main` mostly did the same or more. Valid target and final URLs are unaffected, so the cost is diagnostic only. Acceptable.

README line 112 matches the token rule but omits that a `user:` word hides the following words too, and that a password containing spaces can still be printed. Suggested addition: "Redaction is best effort; a password containing spaces or URL delimiters may still be shown."
