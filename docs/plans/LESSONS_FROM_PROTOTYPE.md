# Lessons from the prototype

A first prototype of websec-audit was built and then reviewed independently before release. The verdict was "approve with fixes": 1 blocker, 6 major and 17 minor findings.
Instead of patching it, the project restarts on a clean `main` with the lessons designed in from the start.

> **Prototype branch.** The maintainer's clone has a **local-only** branch called `prototype`. It holds the full prototype source, its tests and the QA report (`docs/progress/reviews/qa-pre-publish.md`). It is never pushed. If you have access to that clone, read it with `git show prototype:<path>` or `git diff main prototype -- src/`. Treat it as reference material, not as code to copy blindly: the prototype contains the bugs listed below.

Each item below is a **must avoid** (what went wrong) plus a **must test** (the unit or integration test that proves it cannot recur). The task IDs point to [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md). Every "must test" here appears as a named test in that plan.

## What the prototype got right (keep it)

- Genuinely passive: GET only, honest User-Agent, sequential targets, 64 KiB cap on security.txt.
- Pure checks over a `ResponseData` value gave fast, hermetic tests. 73 tests ran with no internet access.
- SARIF output validated against the official 2.1.0 schema with 0 errors.
- CSP fallback rules (script-src → default-src; object-src/base-uri/frame-ancestors do not fall back), nonce/hash/strict-dynamic handling, cookie prefix rules, `.invalid` CORS probe origin, exit-code precedence (1 over 3), `--ignore` family boundary matching.

## Blocker

### LP-B1 — Placeholder owners and unset project URLs
- **Must avoid:** a placeholder GitHub owner in the README badge and the example workflow; a bare `https://github.com/` as SARIF `informationUri`; no `repository` / `homepage` in `Cargo.toml`.
- **Must test:**
  - `sarif_information_uri_is_repository` (T6.3): `informationUri == env!("CARGO_PKG_REPOSITORY")` and ends with `/websec-audit`.
  - CI step `hygiene` (T8.1) fails on placeholder owners (regex `YOUR[-]ORG|example-org|<owner>`) anywhere in the tree.

## Major

### LP-M1 — CSRF cookie HttpOnly false positive and substring matching
- **Must avoid:** escalating missing `HttpOnly` to Medium for `XSRF-TOKEN` / `csrftoken` (double-submit tokens *must* be readable by JS); substring matches such as `author_pref` → `auth`, `consid` → `sid`.
- **Design:** split the cookie name on `_`, `-`, `.` and case changes into lower-case tokens; escalate only on whole tokens `session`, `sessionid`, `sess`, `sid`, `auth`, `token`, `jwt`, `connect.sid`-style. Never escalate names matching `(?i)^(x?csrf|xsrf)`.
- **Must test** (T3.1): `xsrf_token_missing_httponly_is_low`, `csrftoken_missing_httponly_is_low`, `author_pref_not_session_like`, `consid_not_session_like`, `sessionid_missing_httponly_is_medium`, `jsessionid_and_phpsessid_are_session_like`.

### LP-M2 — Fixed certificate-expiry windows
- **Must avoid:** "Medium under 14 days" for every certificate. A healthy 6-day Let's Encrypt short-lived cert would always be flagged, and 45/47-day certificates would spend half their life flagged.
- **Design:** record `not_before`; flag only when `left < total/3` and `total > 30 days` (ARCHITECTURE §3).
- **Must test** (T4.1): `short_lived_6_day_cert_with_4_days_left_no_finding`, `cert_90_days_with_20_left_is_low`, `cert_365_days_with_5_left_is_medium`, `cert_47_days_with_20_left_no_finding`.

### LP-M3 — A TLS failure aborted the whole scan
- **Must avoid:** `probe_tls(..).await?` turning a legacy-only server (TLS 1.0/1.1, CBC, static RSA) into a scan error with zero findings and exit 3. The worst servers got the least output.
- **Design:** `TlsOutcome::Incompatible` → finding `WSA-TLS-006` (High), report `error == None`, then stop that target. Only DNS, connect and timeout failures are `ScanError`.
- **Must test:**
  - `classify_peer_incompatible_is_incompatible`, `classify_alert_protocol_version_is_incompatible`, `classify_io_error_is_scan_error` (T4.2, unit tests on the classifier).
  - `incompatible_server_yields_tls006_not_error` (T5.3, integration: a TCP server that answers the ClientHello with a TLS `protocol_version` alert).

### LP-M4 — Release workflow targeted a retired runner
- **Must avoid:** `macos-13` in the release matrix. GitHub retired that image in December 2025; the job never gets a runner, and because `publish` needs `build`, no release is ever created.
- **Design:** `x86_64-apple-darwin` cross-built on `macos-latest` (arm64), or on a currently supported Intel image. `publish` uses plain `needs: build` (decided in M9: a failed target must never produce a partial release), and the build matrix sets `fail-fast: false`.
- **Must test** (T9.2): run the release workflow via `workflow_dispatch` or a throwaway `v0.0.0-rc.1` tag before the first real tag; all three artifacts plus `.sha256` files must be attached. Delete the rc release afterwards. Add a CI hygiene check that greps workflow files for `macos-13` and `ubuntu-20.04`.

### LP-M5 — Terminal-escape injection through table output
- **Must avoid:** copying raw target text (the security.txt `Expires` value, header values) into `detail`, then printing it. A hostile site could send OSC/CSI sequences to change the terminal title, clear the screen, plant OSC 8 links or write the clipboard (OSC 52). C1 controls such as U+009B survive `from_utf8_lossy`.
- **Design:** `sanitize` runs inside `Rule::finding` and `with_key` (so no rule can bypass it), and again in every renderer.
- **Must test:** `sanitize_replaces_esc_and_bel`, `sanitize_replaces_c1_controls`, `sanitize_truncates_long_input` (T1.1); `finding_detail_is_sanitized` (T1.2); `table_never_contains_escape_from_target` with a security.txt body of `Expires: \x1b]0;PWNED\x07\x1b[2J` and `color=false` (T6.1); `json_and_sarif_contain_no_raw_control_chars` (T6.2, T6.3).

### LP-M6 — Personal paths and agent files in the public tree
- **Must avoid:** absolute local paths (which expose a username), private tooling configuration files and internal task boards in the published repository.
- **Design:** the public tree holds only the project, its docs and one generic `AGENTS.md`. Local tooling files go in `.git/info/exclude`, never in `.gitignore` entries that name private tools.
- **Must test** (T8.1): CI `hygiene` step fails on `/home/`, `/Users/`, `C:\\Users\\`, e-mail addresses other than `noreply@`, and on private-key headers (`BEGIN .*PRIVATE KEY`) outside `tests/`.

## Minor

| ID | Must avoid | Must test (task) |
|---|---|---|
| LP-m1 | CSP "strictest wins" by rule id let policy A (no script-src) + policy B (`'unsafe-inline'`) cancel out. | `two_policies_inline_allowed_by_both_flags_002`, `two_policies_one_blocks_inline_no_002` (T2.2) |
| LP-m2 | Wildcard rule missed `https://*`, `blob:`, `filesystem:`, `ws:`/`wss:` and host `*`. | `broad_sources_are_flagged` (table-driven, one case per source) (T2.2) |
| LP-m3 | A `<meta>` CSP is invisible, but the finding claimed "no CSP". | `missing_csp_detail_mentions_meta_not_checked` (T2.2) |
| LP-m4 | HSTS with duplicate directives was accepted (last value won); browsers ignore the whole header. Overflowing max-age was called invalid. | `duplicate_max_age_is_invalid`, `overflowing_max_age_saturates` (T2.1) |
| LP-m5 | HSTS checked only on the final hop; the apex header that preload depends on was never evaluated. | `hsts_checked_on_every_https_hop` (T5.2) |
| LP-m6 | `Access-Control-Allow-Credentials: TRUE` treated as true. | `acac_uppercase_true_is_not_credentials` (T3.2) |
| LP-m7 | Reflect-without-credentials and `null`-without-credentials were Low while `*` was nothing; `*`+credentials Medium though browsers reject it. | `reflect_without_credentials_is_info`, `null_without_credentials_is_info`, `star_with_credentials_is_low` (T3.2) |
| LP-m8 | `X-Frame-Options: SAMEORIGIN, SAMEORIGIN` reported invalid; `ALLOWALL` reported Low "invalid" instead of "missing". | `xfo_duplicate_sameorigin_is_ok`, `xfo_allowall_is_missing_protection` (T2.3) |
| LP-m9 | Referrer-Policy took the last token instead of the last *recognised* token. | `referrer_last_recognised_token_wins` (T2.3) |
| LP-m10 | security.txt JSON soft-404 reported as "missing fields"; BOM + `<` not recognised as HTML. | `json_soft404_is_missing`, `bom_html_is_missing`, `non_text_content_type_is_missing` (T3.4) |
| LP-m11 | Expired certificate produced both TLS-003 and TLS-004. | `expired_cert_reports_only_tls004` (T4.1) |
| LP-m12 | "Expired N days ago" was off by one (`div_euclid` floors negatives). | `expired_3_days_60s_ago_says_3_days` (T4.1) |
| LP-m13 | SARIF fingerprints hashed `detail`, which contains day counts, so alerts churned daily. | `fingerprint_ignores_detail` (T6.3) |
| LP-m14 | Info mapped to `security-severity 0.0` (outside GitHub's bands); per-finding overrides didn't change rule-level severity. | `info_security_severity_is_0_1` (T6.3); document override behaviour in README |
| LP-m15 | `WSA-COOKIE-001` Medium for `theme=dark`; COOKIE-003 too loud; duplicate cookies across hops duplicated findings and fingerprints. | `non_session_cookie_missing_secure_is_low`, `missing_samesite_is_info` (T3.1); `findings_deduped_by_rule_and_key` (T5.2) |
| LP-m16 | README overstated passivity ("one TLS handshake") and understated worst-case GETs. | README states "1 handshake (2 if untrusted), typically 5–8 GETs, at most ~30" (T8.3) |
| LP-m17 | No `rust-version` despite let-chains (Rust ≥ 1.88); `upload-sarif@v3` deprecated; Node-20 actions. | MSRV CI job (T8.1); example uses `upload-sarif@v4` (T8.2) |
| LP-nit | Empty `Domain=` tripped the `__Host-` rule (RFC 6265bis says ignore it). | `host_prefix_empty_domain_ignored` (T3.1) |

## Process lessons

- Write the test that reproduces a finding **before** the fix. Every row above is a regression test.
- Do not claim output in the README that was not produced by the current binary.
- Verify CI runner images and action versions against GitHub's changelog when touching workflows.
