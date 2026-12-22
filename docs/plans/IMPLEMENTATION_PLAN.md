# Implementation plan — websec-audit

This is the build handoff. Work **milestone by milestone, task by task, in order**. Contracts are in [ARCHITECTURE.md](../ARCHITECTURE.md), requirements in [REQUIREMENTS.md](../REQUIREMENTS.md), and the known pitfalls in [LESSONS_FROM_PROTOTYPE.md](LESSONS_FROM_PROTOTYPE.md).

## Conventions

- **ACCEPT** means this command passes from the repo root:
  ```sh
  cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
  ```
- Each task lists the unit tests to write. Test names are mandatory; put them in a `#[cfg(test)] mod tests` at the bottom of the file, unless the task says `tests/`.
- "Asserts" describes the minimum assertion. More assertions are welcome.
- **Definition of done (applies to every task, plus its own DoD):** ACCEPT passes; the named tests exist and pass; no `unwrap()`/`expect()` on network or target data in `src/`; public items have doc comments; the checklist box below is ticked in the same commit.
- Helper for tests: `fn resp(headers: &[(&str, &str)]) -> ResponseData` building an `https://t.test/` response with status 200. Define it once in `src/model.rs` under `#[cfg(test)] pub(crate) mod test_util`.
- Time in checks is always a parameter (`now: OffsetDateTime`). Tests use fixed dates, for example `datetime!(2026-06-01 00:00 UTC)`.

## Progress checklist

- [x] **M0 Scaffold**: [x] T0.1 [x] T0.2
- [x] **M1 Core model and rules**: [x] T1.1 [x] T1.2 [x] T1.3
- [x] **M2 Header checks**: [x] T2.1 [x] T2.2 [x] T2.3 [x] T2.4
- [x] **M3 Cookie, CORS, redirect, security.txt checks**: [x] T3.1 [x] T3.2 [x] T3.3 [x] T3.4
- [x] **M4 TLS**: [x] T4.1 [x] T4.2
- [x] **M5 Network and scan orchestration**: [x] T5.1 [x] T5.2 [x] T5.3
- [x] **M6 Output**: [x] T6.1 [x] T6.2 [x] T6.3
- [x] **M7 CLI and config**: [x] T7.1 [x] T7.2 [x] T7.3
- [x] **M8 CI, lint and docs**: [x] T8.1 [x] T8.2 [x] T8.3
- [ ] **M9 Release**: [x] T9.1 [ ] T9.2

10 milestones (M0–M9), 29 tasks.

---

## M0 — Scaffold

### T0.1 Cargo project
- **Files:** `Cargo.toml`, `Cargo.lock`, `src/main.rs`, `src/lib.rs`, `rustfmt.toml` (optional, defaults are fine).
- **Cargo.toml:** `name = "websec-audit"`, `version = "0.1.0"`, `edition = "2024"`, `rust-version = "1.88"`, `license = "MIT OR Apache-2.0"`, `repository = "https://github.com/nadarallen/websec-audit"`, `homepage` the same, `description`, `readme`, `keywords`, `categories`, `publish = false` (no crates.io), `exclude = [".github", "docs", "AGENTS.md"]`. `[profile.release] lto = "thin"`, `strip = true`. Dependencies per ARCHITECTURE §6.
- **lib.rs:** `pub mod` declarations for every module in ARCHITECTURE §2 (empty stub files are fine for now).
- **main.rs:** `fn main() -> std::process::ExitCode` that prints `websec-audit <version>` for now.
- **Tests:** `tests/cli.rs::binary_runs` using `assert_cmd`: running with `--version` (add a minimal clap struct) exits 0 and stdout contains `CARGO_PKG_VERSION`.
- **Edge cases:** none.
- **Acceptance:** ACCEPT; `cargo build --locked`.
- **DoD:** `Cargo.lock` committed; `env!("CARGO_PKG_REPOSITORY")` resolves to the real URL.

### T0.2 CI workflow (real)
- **Files:** `.github/workflows/ci.yml` (replaces the placeholder).
- **Behaviour:** on push and pull_request to `main`. Jobs:
  - `lint` (ubuntu-latest): `cargo fmt --check`, `cargo clippy --all-targets --locked -- -D warnings`.
  - `test` matrix `[ubuntu-latest, macos-latest]`: `cargo test --locked`.
  - `msrv` (ubuntu-latest): toolchain `1.88`, `cargo check --locked --all-targets`.
  - `hygiene`: see T8.1 (add a stub step now that runs `scripts/hygiene.sh` once it exists).
  - Use `dtolnay/rust-toolchain@stable` and `Swatinem/rust-cache@v2`. Use the current major of `actions/checkout`; check the GitHub changelog so you don't pick a Node-20 major that is being retired.
- **Tests:** CI itself. Push a branch and confirm all jobs are green.
- **Acceptance:** ACCEPT locally; the CI run is green.
- **DoD:** no `macos-13` or `ubuntu-20.04` anywhere (LP-M4).

## M1 — Core model and rules

### T1.1 `sanitize`
- **Files:** `src/model.rs`.
- **Signature:** `pub fn sanitize(s: &str) -> String`
- **Behaviour:** replace every char where `char::is_control()` is true (C0 including ESC/BEL/CR/LF/TAB, DEL and C1 U+0080–U+009F) with U+FFFD. Also replace U+202A–U+202E and U+2066–U+2069 (bidi overrides). Keep at most 300 chars; if truncated, append `…`.
- **Tests:**
  - `sanitize_plain_ascii_unchanged`: `"max-age=31536000"` round-trips.
  - `sanitize_replaces_esc_and_bel`: `"\x1b]0;PWNED\x07"` contains no `'\x1b'` or `'\x07'` and contains `'\u{FFFD}'`.
  - `sanitize_replaces_c1_controls`: `"\u{9b}2J"` → no `'\u{9b}'`.
  - `sanitize_replaces_bidi_overrides`: `"a\u{202E}b"` → no `'\u{202E}'`.
  - `sanitize_truncates_long_input`: 1000 × `'a'` → `chars().count() == 301` and ends with `'…'`.
  - `sanitize_multibyte_safe`: 400 × `'é'` doesn't panic and is truncated on a char boundary.
- **Edge cases:** empty string; exactly 300 chars (no ellipsis).
- **Acceptance / DoD:** ACCEPT.

### T1.2 `Severity`, `Rule`, `Finding`, `ResponseData`, `TargetReport`
- **Files:** `src/model.rs`, `src/error.rs`.
- **Signatures:** exactly as in ARCHITECTURE §3. Plus `Severity::as_str`, `Severity::sarif_level`, `Severity::security_score`, `impl FromStr for Severity` (case-insensitive), `TargetReport::max_severity() -> Option<Severity>`.
- **Behaviour:** `Rule::finding` copies the rule metadata and sanitises `detail`; `with_key` sanitises the key. `ResponseData::new` lower-cases header names. `header()` returns the first value; `header_all()` all values in order. `ScanError` per ARCHITECTURE §3.
- **Tests:**
  - `severity_ordering`: `Info < Low < Medium < High < Critical`.
  - `severity_from_str_case_insensitive`: `"HIGH".parse() == Ok(High)`; `"bogus"` is `Err`.
  - `sarif_level_mapping`: Info→`note`, Low/Medium→`warning`, High/Critical→`error`.
  - `info_security_score_is_0_1`: `Info.security_score() == "0.1"` (LP-m14).
  - `finding_detail_is_sanitized`: `RULE.finding("a\x1bb").detail` has no `'\x1b'` (LP-M5).
  - `finding_key_is_sanitized`.
  - `header_lookup_case_insensitive`: header `Content-Type` is found by `"content-type"` and `"CONTENT-TYPE"`.
  - `header_all_preserves_order_and_duplicates`.
  - `max_severity_none_when_empty`, `max_severity_picks_highest`.
  - `finding_json_has_no_key_field`: `serde_json::to_value(finding)` has no `"key"`.
- **Acceptance / DoD:** ACCEPT.

### T1.3 Rule catalogue
- **Files:** `src/rules.rs`.
- **Signatures:** `pub static HSTS_MISSING: Rule = …;` (one `pub static` per rule, SCREAMING_SNAKE names), `pub static RULES: &[&Rule] = &[…];`, `pub fn by_id(id: &str) -> Option<&'static Rule>`, `pub fn family(id: &str) -> &str` (the `WSA-XXX` prefix).
- **Behaviour:** the catalogue in ARCHITECTURE §4 with real reference URLs (MDN, OWASP cheat sheets, RFC 6797, RFC 9116, CSP3, Fetch).
- **Tests:**
  - `rule_ids_unique`.
  - `rule_ids_well_formed`: every id matches `^WSA-(HSTS|CSP|HDR|COOKIE|TLS|CORS|LEAK|SECTXT)-\d{3}$` (write the check by hand; no regex dependency needed).
  - `references_are_https`: every `reference` starts with `https://`.
  - `fix_and_title_non_empty`.
  - `by_id_roundtrip`: for every rule, `by_id(r.id) == Some(r)`; `by_id("WSA-NOPE-001") == None`.
  - `hdr_003_not_reused`: `by_id("WSA-HDR-003")` is `None`.
  - `family_extracts_prefix`: `family("WSA-CORS-001") == "WSA-CORS"`.
- **Acceptance / DoD:** ACCEPT.

## M2 — Header checks

All are `pub fn check(resp: &ResponseData) -> Vec<Finding>` unless stated otherwise. Only evaluate HTTPS responses where the spec says so.

### T2.1 HSTS
- **Files:** `src/checks/hsts.rs`.
- **Signatures:** `pub struct Hsts { pub max_age: Option<u64>, pub include_subdomains: bool, pub preload: bool, pub duplicate: bool }`, `pub fn parse(value: &str) -> Hsts`, `pub fn check(resp: &ResponseData) -> Vec<Finding>`.
- **Behaviour:** directives split on `;`, names case-insensitive, `max-age` value may be quoted. A repeated directive name sets `duplicate = true`. Overflowing max-age saturates to `u64::MAX`. Non-HTTPS response → no findings. Only the first header is used. Findings per ARCHITECTURE §4.
- **Tests:**
  - `missing_header_is_hsts001`.
  - `http_response_ignored`: an `http://` response with no header gives no findings.
  - `good_header_no_findings`: `max-age=63072000; includeSubDomains; preload` → empty.
  - `short_max_age_is_low`: `max-age=86400; includeSubDomains` → HSTS-002 Low.
  - `max_age_zero_is_medium`: → HSTS-002 with severity Medium.
  - `no_include_subdomains_is_info`.
  - `preload_not_eligible`: `max-age=31536000; preload` → HSTS-004.
  - `quoted_max_age_accepted`: `max-age="31536000"`.
  - `duplicate_max_age_is_invalid` (LP-m4): `max-age=0; max-age=63072000; includeSubDomains` → HSTS-005.
  - `overflowing_max_age_saturates` (LP-m4): `max-age=99999999999999999999999; includeSubDomains` → no HSTS-005.
  - `garbage_is_invalid`: `foo` → HSTS-005.
- **Edge cases:** empty value; trailing `;`; whitespace around `=`; negative max-age is invalid.
- **Acceptance / DoD:** ACCEPT.

### T2.2 CSP
- **Files:** `src/checks/csp.rs`.
- **Signatures:** `pub struct Policy { directives: Vec<(String, Vec<String>)> }`; `pub fn parse_policy(s: &str) -> Policy` (the first duplicate directive wins); `pub fn parse_header_list(values: &[&str]) -> Vec<Policy>` (splits each header on `,`); `impl Policy { pub fn get(&self, name: &str) -> Option<&[String]>; pub fn script_sources(&self) -> Option<&[String]> /* script-src, else default-src */; pub fn has_frame_ancestors(&self) -> bool }`; `pub fn check(resp: &ResponseData) -> Vec<Finding>`.
- **Behaviour:**
  - No enforced policy → CSP-001 with detail "No Content-Security-Policy header (a `<meta>` CSP, if any, was not checked)". If only `-Report-Only` exists, the detail says so.
  - Effective permissiveness across **all** enforced policies (LP-m1): inline scripts are allowed only if **every** policy allows them; a policy with no script restriction allows everything. The same logic applies to eval and broad sources. Per policy: inline is allowed if it has `'unsafe-inline'` and no nonce, hash or `'strict-dynamic'`; broad sources are ignored under `'strict-dynamic'`.
  - Broad sources (LP-m2): `*`, `http:`, `https:`, `data:`, `blob:`, `filesystem:`, `ws:`, `wss:`, any `scheme://*`, and a host that is exactly `*`. `*.example.com` is **not** broad.
  - object-src: flag CSP-006 unless *some* policy has `object-src 'none'`, or a `default-src 'none'` fallback. base-uri: CSP-007 unless some policy sets it.
- **Tests:**
  - `missing_csp_detail_mentions_meta_not_checked` (LP-m3).
  - `report_only_only_is_missing_with_note`.
  - `strict_policy_no_findings`: `default-src 'none'; script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'none'`.
  - `unsafe_inline_flagged`, `nonce_neutralises_unsafe_inline`, `hash_neutralises_unsafe_inline`, `strict_dynamic_neutralises_unsafe_inline`.
  - `unsafe_eval_flagged_even_with_strict_dynamic`, `wasm_unsafe_eval_not_flagged`.
  - `broad_sources_are_flagged`: table-driven over `*`, `https:`, `data:`, `blob:`, `filesystem:`, `ws:`, `wss:`, `https://*` → each yields CSP-004.
  - `subdomain_wildcard_not_broad`: `script-src https://*.example.com` → no CSP-004.
  - `no_script_restriction_is_005`: `img-src 'self'`.
  - `default_src_fallback_for_scripts`.
  - `object_src_does_not_fall_back_from_default_src_self`: `default-src 'self'` → CSP-006.
  - `two_policies_inline_allowed_by_both_flags_002` (LP-m1): header values `"script-src 'unsafe-inline'"` and `"default-src 'self' 'unsafe-inline'"` → CSP-002.
  - `two_policies_one_blocks_inline_no_002`: `"script-src 'unsafe-inline'"` + `"script-src 'self'"` → no CSP-002.
  - `policy_none_plus_unsafe_inline_flags_002`: policy A has no script restriction, policy B is `script-src 'unsafe-inline'` → CSP-002 (the exact LP-m1 case).
  - `duplicate_directive_first_wins`.
- **Edge cases:** empty header; trailing `;`; directive names in upper case; a source list of only `'none'`.
- **Acceptance / DoD:** ACCEPT.

### T2.3 Other security headers
- **Files:** `src/checks/headers.rs`.
- **Behaviour:**
  - HDR-001 unless `x-content-type-options` equals `nosniff` (case-insensitive, trimmed).
  - Clickjacking (LP-m8): OK if any enforced CSP has `frame-ancestors`; otherwise parse XFO as a comma-separated set (trim, lower-case, dedupe). OK iff the set is exactly `{deny}` or `{sameorigin}`. Anything else, including `allowall`, an unknown value, a conflicting set or a missing header, → HDR-002.
  - Referrer-Policy (LP-m9): split on `,`, keep recognised tokens (`no-referrer`, `no-referrer-when-downgrade`, `origin`, `origin-when-cross-origin`, `same-origin`, `strict-origin`, `strict-origin-when-cross-origin`, `unsafe-url`); the last recognised one wins. None recognised → HDR-004. `unsafe-url` or `no-referrer-when-downgrade` → HDR-005.
  - HDR-006..009 when absent.
- **Tests:** `nosniff_ok`, `nosniff_missing`, `xfo_deny_ok`, `xfo_duplicate_sameorigin_is_ok`, `xfo_allowall_is_missing_protection`, `xfo_conflicting_values_flagged`, `frame_ancestors_satisfies_clickjacking`, `referrer_last_recognised_token_wins` (`"unsafe-url, made-up"` → HDR-005), `referrer_unknown_only_is_missing`, `referrer_strict_ok`, `coop_coep_corp_missing_are_info`.
- **Acceptance / DoD:** ACCEPT.

### T2.4 Information leaks
- **Files:** `src/checks/leaks.rs`.
- **Behaviour:** LEAK-001 if `Server` contains a version (a `/` followed by a digit, or a digit-dot-digit sequence). LEAK-002 once per present header among `x-powered-by`, `x-aspnet-version`, `x-aspnetmvc-version`, `x-generator`, with `key` = header name. The detail includes the sanitised value.
- **Tests:** `server_with_version_flagged` (`nginx/1.25.3`), `server_without_version_ok` (`nginx`, `cloudflare`), `x_powered_by_flagged`, `multiple_leak_headers_one_finding_each`, `leak_value_is_sanitized` (a value containing `\u{9b}`).
- **Acceptance / DoD:** ACCEPT.

## M3 — Cookie, CORS, redirect and security.txt checks

### T3.1 Cookies
- **Files:** `src/checks/cookies.rs`.
- **Signatures:** `pub struct CookieAttrs { pub name: String, pub secure: bool, pub http_only: bool, pub same_site: Option<SameSite>, pub path: Option<String>, pub domain: Option<String> }` (**no value field**); `pub enum SameSite { Strict, Lax, None, Other }`; `pub fn parse(set_cookie: &str) -> Option<CookieAttrs>`; `pub fn is_session_like(name: &str) -> bool`; `pub fn check(set_cookies: &[&str]) -> Vec<Finding>`.
- **Behaviour:** the value is discarded in `parse`. Every finding has `key = name`. `is_session_like` tokenises the name per LP-M1. COOKIE-001 is Low, or Medium if session-like. COOKIE-002 is Low, or Medium if session-like and not CSRF. COOKIE-003 is Info. Prefix rules are case-insensitive; an empty `Domain=` is ignored.
- **Tests:**
  - `parse_discards_value`: `CookieAttrs` has no value field, and `format!("{:?}", parse("sid=SECRET; Secure"))` doesn't contain `SECRET`.
  - `secure_httponly_samesite_ok`.
  - `non_session_cookie_missing_secure_is_low` (LP-m15): `theme=dark; HttpOnly; SameSite=Lax`.
  - `session_cookie_missing_secure_is_medium`.
  - `xsrf_token_missing_httponly_is_low` (LP-M1): `XSRF-TOKEN=a; Secure; SameSite=Lax` → COOKIE-002 Low.
  - `csrftoken_missing_httponly_is_low`.
  - `author_pref_not_session_like`, `consid_not_session_like`, `inside_not_session_like`.
  - `sessionid_missing_httponly_is_medium`.
  - `jsessionid_and_phpsessid_are_session_like`.
  - `missing_samesite_is_info`.
  - `samesite_none_without_secure_is_004`.
  - `host_prefix_requires_secure_path_root_no_domain`.
  - `host_prefix_empty_domain_ignored` (LP-nit).
  - `secure_prefix_requires_secure`, `prefix_case_insensitive`.
  - `malformed_cookie_skipped`: `"=; Secure"` and `""` return `None`.
- **Acceptance / DoD:** ACCEPT.

### T3.2 CORS
- **Files:** `src/checks/cors.rs`.
- **Signatures:** `pub const PROBE_ORIGIN: &str = "https://websec-audit-probe.invalid";`, `pub fn check(sent_origin: &str, resp: &ResponseData) -> Vec<Finding>`.
- **Behaviour:** `credentials = header("access-control-allow-credentials").map(str::trim) == Some("true")` (exact match, LP-m6). ACAO equal to the sent origin → CORS-001 High with credentials, CORS-002 Info without. `sent_origin == "null"` and ACAO `null` → CORS-003 High with credentials, Info without (LP-m7). ACAO `*` with credentials → CORS-004 Low. If reflected and `Vary` lacks `Origin`, add a note to the detail.
- **Tests:** `no_acao_no_findings`, `reflect_with_credentials_is_high`, `reflect_without_credentials_is_info`, `null_with_credentials_is_high`, `null_without_credentials_is_info`, `star_without_credentials_no_finding`, `star_with_credentials_is_low`, `acac_uppercase_true_is_not_credentials` (LP-m6), `vary_note_when_missing`, `probe_origin_is_reserved_tld` (ends with `.invalid`).
- **Acceptance / DoD:** ACCEPT.

### T3.3 HTTP → HTTPS redirect
- **Files:** `src/checks/redirect.rs`.
- **Signature:** `pub fn check(chain: &[Url], final_status: u16) -> Vec<Finding>`. The chain starts at `http://host/`.
- **Behaviour:** TLS-001 unless the final URL is https **and** status < 400. A redirect to https on a different host is OK, but the detail notes the host change.
- **Tests:** `redirects_to_https_ok`, `stays_on_http_flagged`, `https_but_error_status_flagged`, `cross_host_https_ok_with_note`, `empty_chain_flagged`.
- **Acceptance / DoD:** ACCEPT.

### T3.4 security.txt
- **Files:** `src/checks/securitytxt.rs`.
- **Signatures:** `pub struct SecTxtResponse { pub url: Url, pub status: u16, pub content_type: Option<String>, pub body: String }`, `pub fn check(resp: Option<&SecTxtResponse>, now: OffsetDateTime) -> Vec<Finding>`.
- **Behaviour:** `None`, status ≠ 200, a body that is HTML after stripping a BOM and whitespace, a body with no `Field: value` lines, or a content type that is not `text/*` → SECTXT-001 (LP-m10). Ignore PGP armour lines. Contact must appear ≥ 1; Expires exactly once and valid RFC 3339 → else SECTXT-002 (detail names the field). Expires < now → SECTXT-003. Not `text/plain` or not https → SECTXT-004. Every value copied into `detail` goes through `finding()`, which sanitises it.
- **Tests:** `none_is_missing`, `404_is_missing`, `html_soft404_is_missing`, `bom_html_is_missing`, `json_soft404_is_missing`, `non_text_content_type_is_missing`, `valid_file_no_findings`, `missing_contact_is_002`, `two_expires_is_002`, `bad_expires_is_002`, `expired_is_003`, `pgp_signed_file_parses`, `crlf_handled`, `http_delivery_is_004`, `expires_with_escape_sequence_is_sanitized` (body `Expires: \x1b]0;PWNED\x07\x1b[2J` → no `'\x1b'` in any detail, LP-M5).
- **Acceptance / DoD:** ACCEPT.

## M4 — TLS

### T4.1 TLS check (pure)
- **Files:** `src/checks/tls.rs`.
- **Signatures:** `TlsInfo`, `TlsVersion`, `CertError` per ARCHITECTURE §3; `pub fn check(info: &TlsInfo, now: OffsetDateTime) -> Vec<Finding>`; `pub fn incompatible(reason: &str) -> Finding` (TLS-006); `fn days_between(a, b) -> i64` (truncates toward zero).
- **Behaviour:** TLS-002 if the version is not 1.3. TLS-003 if `verify_error` is set **and** is not `Expired`/`NotYetValid`. TLS-004 if expired or not yet valid. TLS-005 per the lifetime rule in ARCHITECTURE §3.
- **Tests:**
  - `tls13_trusted_long_validity_no_findings`.
  - `tls12_is_low_002`.
  - `untrusted_is_003`.
  - `expired_cert_reports_only_tls004` (LP-m11): `verify_error = Some(Expired)`, `not_after` in the past → contains 004, not 003.
  - `not_yet_valid_is_004`.
  - `expired_3_days_60s_ago_says_3_days` (LP-m12): the detail contains `"3 day"`.
  - `short_lived_6_day_cert_with_4_days_left_no_finding` (LP-M2).
  - `cert_47_days_with_20_left_no_finding`.
  - `cert_90_days_with_20_left_is_low`.
  - `cert_365_days_with_5_left_is_medium`.
  - `incompatible_finding_is_tls006_high`.
- **Edge cases:** `not_after == now` counts as expired; a negative total validity (`not_before > not_after`) gives TLS-004 with detail "invalid validity period".
- **Acceptance / DoD:** ACCEPT.

### T4.2 TLS probe and error classifier
- **Files:** `src/net.rs` (TLS section).
- **Signatures:** `pub fn init_crypto()` (installs the ring provider once with `std::sync::Once`; the `#[allow(deprecated)]` lives only here); `pub async fn probe_tls(host: &str, port: u16, timeout: Duration) -> Result<TlsOutcome, ScanError>`; `pub(crate) fn classify_tls_error(e: &std::io::Error) -> TlsErrorClass` with `enum TlsErrorClass { Incompatible(String), Cert(CertError), Network(ScanError) }`.
- **Behaviour:** connect with a timeout, then handshake with webpki-roots verification and ALPN off. On a cert error, retry once with a verifier that accepts anything, only to read the leaf certificate (x509-parser → not_before/not_after) and the negotiated version. Map rustls errors: `PeerIncompatible(_)`, `AlertReceived(HandshakeFailure | ProtocolVersion | InsufficientSecurity)` and `InappropriateHandshakeMessage{..}` → `Incompatible`; `InvalidCertificate(Expired | NotValidYet | UnknownIssuer | NotValidForName…)` → `Cert`; IO errors, DNS and timeouts → `Network`.
- **Tests (unit, on the classifier):** `classify_peer_incompatible_is_incompatible`, `classify_alert_protocol_version_is_incompatible`, `classify_alert_handshake_failure_is_incompatible`, `classify_expired_cert_is_cert_expired`, `classify_unknown_issuer`, `classify_io_error_is_scan_error`, `classify_timeout_is_scan_error`. Build the errors with `io::Error::new(ErrorKind::InvalidData, rustls::Error::…)`, which is how tokio-rustls surfaces them.
- **Tests (integration, `tests/tls_probe.rs`, local rustls server with rcgen certs):** `self_signed_is_untrusted`, `expired_cert_detected` (rcgen `not_after` in the past), `short_lived_cert_dates_read` (not_before/not_after round-trip within 1 s), `tls13_negotiated_by_default`.
- **Edge cases:** IPv6 literal host; a non-default port; SNI must not be sent for IP literals.
- **Acceptance / DoD:** ACCEPT; integration tests never touch the internet.

## M5 — Network and scan orchestration

### T5.1 HTTP fetcher
- **Files:** `src/net.rs` (HTTP section).
- **Signatures:** `pub struct Fetcher { client: reqwest::Client }`; `pub fn Fetcher::new(timeout: Duration, accept_invalid_certs: bool) -> Result<Self, ScanError>`; `pub async fn get_chain(&self, url: Url, extra_headers: &[(&str, &str)]) -> Result<Vec<ResponseData>, ScanError>`; `pub async fn security_txt(&self, base: &Url) -> Option<SecTxtResponse>`.
- **Behaviour:** `redirect::Policy::none()`; follow `Location` manually, max 5 hops, http/https only, relative locations resolved. `User-Agent: websec-audit/<ver> (+https://github.com/nadarallen/websec-audit)`. Never read a body except security.txt, which is capped at 64 KiB (read with `chunk()` and stop at the cap). Map reqwest errors to `ScanError` (DNS / connect / timeout / http).
- **Tests (`tests/scan_http.rs`, local axum server):** `follows_redirects_and_keeps_every_hop`, `stops_after_five_redirects`, `refuses_non_http_redirect` (`Location: file:///etc/passwd` → chain ends, no panic), `security_txt_capped_at_64k` (serve 1 MiB → body length ≤ 65 536), `user_agent_is_identifiable` (the server records the UA and asserts it starts with `websec-audit/`), `only_get_requests_sent` (the server records the methods).
- **Acceptance / DoD:** ACCEPT.

### T5.2 Scan orchestration
- **Files:** `src/scan.rs`.
- **Signatures:** `pub struct ScanOptions { pub timeout: Duration, pub ignore: Vec<String>, pub now: Option<OffsetDateTime> }`; `pub fn normalize_target(input: &str) -> Result<Url, ScanError>`; `pub fn is_ignored(rule_id: &str, ignore: &[String]) -> bool`; `pub fn dedupe_and_sort(findings: Vec<Finding>) -> Vec<Finding>`; `pub async fn scan(target: &str, opts: &ScanOptions) -> TargetReport`.
- **Behaviour:** the flow in ARCHITECTURE §1. HSTS is evaluated on **every https hop** (LP-m5); the hop URL goes in the detail, and `key` is the hop host. Cookies are collected from every hop. Concurrent probes use `tokio::join!`. Ignore filter, then `dedupe_and_sort`.
- **Tests:**
  - unit: `normalize_bare_host_is_https`, `normalize_keeps_port_and_path`, `normalize_rejects_ftp`, `normalize_rejects_empty`, `ignore_exact_and_family`, `ignore_family_boundary` (`WSA-CORS` doesn't match `WSA-CORSX-001`), `ignore_case_insensitive`, `findings_deduped_by_rule_and_key` (LP-m15), `sort_by_severity_then_id`.
  - integration (`tests/scan_http.rs`): `good_config_server_has_no_medium_or_higher`, `bad_config_server_reports_expected_rules` (assert the exact set of rule ids), `hsts_checked_on_every_https_hop` (an https apex without HSTS redirects to www with HSTS → HSTS-001 whose detail names the apex), `duplicate_cookie_across_hops_reported_once`.
- **Acceptance / DoD:** ACCEPT.

### T5.3 TLS failure handling in the scan
- **Files:** `src/scan.rs`, `tests/tls_probe.rs`.
- **Behaviour:** `TlsOutcome::Incompatible(r)` → the report has `findings = [tls::incompatible(r)]`, `error = None`, and no HTTP requests are made. A network `ScanError` → `error = Some(sanitised message)` and no findings.
- **Tests:** `incompatible_server_yields_tls006_not_error` (LP-M3: a local TCP server that reads the ClientHello and replies with the 7-byte alert record `15 03 03 00 02 02 46`, protocol_version), `connection_refused_is_error` (bind then drop a port), `dns_failure_is_error` (`nonexistent.invalid`).
- **Acceptance / DoD:** ACCEPT.

## M6 — Output

### T6.1 Table
- **Files:** `src/output/mod.rs`, `src/output/table.rs`.
- **Signatures:** `pub enum Format { Table, Json, Sarif }` (clap `ValueEnum`, serde); `pub fn render_table(reports: &[TargetReport], color: bool) -> String`.
- **Behaviour:** ARCHITECTURE §5. Every string is sanitised again. ANSI colour only when `color`.
- **Tests:** `table_lists_findings_and_summary`, `table_no_color_has_no_ansi`, `table_color_has_ansi`, `table_shows_error_for_failed_target`, `table_never_contains_escape_from_target` (LP-M5: build a report from `securitytxt::check` with the hostile body; `!out.contains('\x1b') && !out.contains('\x07')` with `color=false`).
- **Acceptance / DoD:** ACCEPT.

### T6.2 JSON
- **Files:** `src/output/json.rs`.
- **Signature:** `pub fn render_json(reports: &[TargetReport]) -> String` (pretty).
- **Tests:** `json_shape_stable` (top-level `tool`, `version`, `reports[0].findings[0].rule_id`, …), `json_has_no_key_field`, `json_and_sarif_contain_no_raw_control_chars` (parse the output and walk all strings; no `char::is_control` except none expected), `json_roundtrips_through_serde_value`.
- **Acceptance / DoD:** ACCEPT.

### T6.3 SARIF
- **Files:** `src/output/sarif.rs`, optional `tests/fixtures/sarif-2.1.0.schema.json`.
- **Signature:** `pub fn render_sarif(reports: &[TargetReport], artifact: &str) -> String`; `fn fingerprint(target: &str, f: &Finding) -> String`.
- **Behaviour:** the mapping table in ARCHITECTURE §5.
- **Tests:** `sarif_version_and_schema`, `sarif_information_uri_is_repository` (LP-B1), `sarif_rules_cover_catalogue`, `sarif_rule_index_matches`, `sarif_level_mapping_per_result`, `info_security_severity_is_0_1` (LP-m14), `fingerprint_ignores_detail` (LP-m13: two findings with the same rule and key but different details → identical fingerprints), `fingerprint_differs_by_key`, `errored_target_becomes_notification`, `physical_location_uses_artifact_arg`. Optional `sarif_validates_against_schema` using the `jsonschema` dev-dependency and a vendored schema file.
- **Acceptance / DoD:** ACCEPT.

## M7 — CLI and config

### T7.1 Config file
- **Files:** `src/config.rs`, `examples/websec-audit.toml`.
- **Signatures:** `#[derive(Deserialize, Default)] #[serde(deny_unknown_fields)] pub struct Config { pub targets: Vec<String>, pub fail_on: Option<Severity>, pub format: Option<Format>, pub timeout_secs: Option<u64>, pub ignore: Vec<String> }`; `pub fn parse(text: &str) -> Result<Config, ConfigError>`; `pub fn load(path: &Path) -> Result<Config, ConfigError>`.
- **Tests:** `parse_full_example` (parse `examples/websec-audit.toml` via `include_str!`), `unknown_key_rejected`, `bad_severity_rejected`, `empty_file_is_default`, `timeout_zero_rejected`.
- **Acceptance / DoD:** ACCEPT.

### T7.2 CLI arguments and merge
- **Files:** `src/cli.rs`.
- **Signatures:** `#[derive(Parser)] pub struct Cli { targets: Vec<String>, #[arg(long)] config: Option<PathBuf>, #[arg(long, value_enum)] format: Option<Format>, #[arg(long)] fail_on: Option<Severity>, #[arg(long)] ignore: Vec<String>, #[arg(long)] timeout: Option<u64>, #[arg(short, long)] output: Option<PathBuf>, #[arg(long, value_enum, default_value = "auto")] color: ColorMode, #[arg(long, default_value = "README.md")] sarif_artifact: String, #[arg(long)] list_rules: bool }`; `pub struct Settings { … }`; `pub fn merge(cli: &Cli, cfg: Config) -> Result<Settings, ConfigError>` (pure).
- **Behaviour:** CLI overrides config. `ignore` lists are concatenated. No targets and no `--list-rules` → usage error. Default timeout 10 s, format table.
- **Tests:** `cli_overrides_config_format`, `ignore_lists_concatenate`, `targets_from_config_when_none_on_cli`, `cli_targets_replace_config_targets`, `no_targets_is_usage_error`, `default_timeout_is_10s`, `clap_debug_assert` (`Cli::command().debug_assert()`).
- **Acceptance / DoD:** ACCEPT.

### T7.3 Run loop and exit codes
- **Files:** `src/cli.rs`, `src/main.rs`, `tests/cli.rs`.
- **Signatures:** `pub async fn run(cli: Cli) -> i32`; `pub fn exit_code(reports: &[TargetReport], fail_on: Option<Severity>) -> i32` (pure).
- **Behaviour:** exit codes per FR-013. `--list-rules` prints the catalogue (table or JSON per `--format`) and exits 0. With `--output`, write the file and disable colour. Colour `auto` = TTY and `NO_COLOR` unset.
- **Tests:** unit `exit_0_when_below_threshold`, `exit_1_when_at_threshold`, `exit_3_when_error`, `exit_1_wins_over_3`, `no_fail_on_never_1`. Integration (`assert_cmd` + local axum server): `list_rules_exits_0_and_lists_ids`, `bad_flag_exits_2`, `bad_config_exits_2`, `json_output_to_file`, `fail_on_high_exits_1_on_bad_server`, `unreachable_target_exits_3`, `no_color_env_disables_ansi`.
- **Acceptance / DoD:** ACCEPT.

## M8 — CI, lint and docs

> **Pending live checks:** CI on GitHub runners (Linux, macOS, MSRV) and the live SARIF upload to GitHub Code Scanning are still to be verified.

### T8.1 Hygiene and quality gates in CI
- **Files:** `scripts/hygiene.sh`, `.github/workflows/ci.yml`.
- **Behaviour:** `hygiene.sh` uses `git grep -nE` and exits 1 on any match of: `YOUR[-]ORG|example-org|<owner>` (LP-B1); `/home/[a-z]|/Users/[A-Za-z]|C:\\\\Users` (LP-M6); `BEGIN [A-Z ]*PRIVATE KEY` outside `tests/`; `macos-13|ubuntu-20\.04` in `.github/` (LP-M4); e-mail addresses other than `noreply@…` and `security@…`. The script excludes itself and `docs/plans/` (which quotes the patterns). CI job `hygiene` runs it. Add a `sarif-schema` job that runs the binary against a local fixture server (or a recorded `TargetReport` in a test) and validates the result against the official schema (via the `jsonschema` test from T6.3, or `check-jsonschema` in CI).
- **Tests:** `scripts/hygiene.sh` passes on the clean tree; a temporary file containing a placeholder owner makes it fail (check locally, don't commit that file).
- **Acceptance:** ACCEPT; `bash scripts/hygiene.sh` exits 0; CI green on Linux, macOS and MSRV.
- **DoD:** CI badge in the README points at `nadarallen/websec-audit` and is green.

### T8.2 GitHub code-scanning example
- **Files:** `examples/github-code-scanning.yml`.
- **Behaviour:** a scheduled and manual workflow that installs from a release binary (or `cargo install --git https://github.com/nadarallen/websec-audit --locked`), runs `--format sarif --output websec.sarif --sarif-artifact README.md`, and uploads with `github/codeql-action/upload-sarif@v4` (LP-m17). `permissions: security-events: write`.
- **Tests:** copy it into a test workflow on this repo, run it once against a site you control, and confirm the alerts appear under Security → Code scanning. Record the result in the README (this closes the open question in REQUIREMENTS).
- **Acceptance / DoD:** the upload succeeds; no placeholder owner.

### T8.3 README with real output
- **Files:** `README.md`.
- **Behaviour:** replace the planning status line with real install/usage instructions. Paste **actual** output from the current binary (table, JSON snippet). Passivity wording per LP-m16: "1 TLS handshake (2 if the certificate is untrusted), typically 5–8 GETs, at most ~30 with redirects". Document limitations (legacy TLS → TLS-006, meta CSP, trust store difference, per-finding severity overrides vs SARIF rule severity per LP-m14, the ring provider note). Keep the authorised-use notice.
- **Tests:** a doc-check test `readme_rule_ids_exist` in `tests/cli.rs` that scans README.md for `WSA-[A-Z]+-\d{3}` and asserts each id is in the catalogue.
- **Acceptance / DoD:** ACCEPT; every command shown in the README was run against the built binary.

## M9 — Release (GitHub Releases only; no crates.io)

### T9.1 Release workflow
- **Files:** `.github/workflows/release.yml`, `.github/workflows/ci.yml`, `scripts/hygiene.sh`.
- **Behaviour:** trigger on `push: tags: ["v*"]` and `workflow_dispatch`. A `test` job (`cargo test --locked`, plus non-prerelease tag check against `Cargo.toml` version) gates `build`. Build matrix (`fail-fast: false`):
  - `ubuntu-latest` → `x86_64-unknown-linux-gnu`
  - `macos-latest` → `aarch64-apple-darwin`
  - `macos-26-intel` → `x86_64-apple-darwin` (native build)

  Smoke-run `--version` and `--list-rules` on each built binary, then package `websec-audit-<tag>-<target>.tar.gz` with the binary, README and both licences, plus a `.sha256`. The `publish` job uses plain `needs: build`, runs only on a tag push (`github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')`; `workflow_dispatch` is a build-only dry run, even on a tag), and uses `softprops/action-gh-release` (SHA-pinned) with `prerelease: ${{ contains(github.ref_name, '-') }}`, `fail_on_unmatched_files: true`, and `generate_release_notes: true`. Workflow-level `permissions: contents: read`; `contents: write` only on `publish`; no `rust-cache` in `release.yml`. All actions in `ci.yml` and `release.yml` are SHA-pinned, and `cargo-audit` 0.23.0 runs in `release.yml`'s gating `test` job and in `ci.yml`'s `test` job.
- **Tests:** `bash scripts/hygiene.sh` (including `macos-14` retired-runner check); `actionlint` if available.
- **Acceptance / DoD:** the workflow files pass `actionlint` (or YAML validation + careful review); no retired runner images.
- **Pending live checks:** `release.yml` and the updated `ci.yml` have not yet run on GitHub Actions (exercised in T9.2).

### T9.2 First release
- **Files:** `Cargo.toml` (version), a `CHANGELOG.md` entry.
- **Behaviour:** dry run first: `workflow_dispatch` builds without publishing; then push tag `v0.0.0-rc.1`, confirm 3 tarballs plus 3 checksums are attached, download one and run `--version`, then delete the rc release and its tag. Then tag `v0.1.0`.
- **Tests:** the downloaded binary runs `--list-rules` and `--version` on each OS available to you; `shasum -a 256 -c` passes.
- **Acceptance / DoD:** release `v0.1.0` exists with all assets; the README install section links to it; all checklist boxes above are ticked.
