# M9 release preflight: actions, runners, advisories

**Summary** (all sources accessed 2026-12-23; repo at `3353cc6`)
- The dependency tree is clean: 0 known advisories for the 223 registry packages in `Cargo.lock`. No bump is needed for v0.1.0.
- The M9 plan's runner matrix is valid. `macos-latest` is macOS 26 **arm64**, and `x86_64-apple-darwin` still cross-compiles from it.
- Three problems in the T9.1 text need fixing in the brief: `workflow_dispatch` cannot publish without a tag, an rc needs `prerelease: true`, and the `publish` condition can ship a partial release.
- Pin every action to a full SHA (table below). `dtolnay/rust-toolchain` must be pinned to a commit on `master`, not `stable`.
- `rustsec/audit-check` was declared end-of-life on 2026-12-14. Use plain `cargo audit`.

Question: what will the M9 build (release workflow, v0.1.0) hit, and what should the brief change? **Fact** means sourced or measured; **inference** is labelled.

## 1. Actions: current versions and SHAs

SHAs were resolved with `gh api repos/<owner>/<repo>/commits/<tag>`.

| Action | Latest stable (published) | Commit SHA | Notes |
|---|---|---|---|
| [actions/checkout](https://github.com/actions/checkout/releases/tag/v7.0.1) | v7.0.1 (2026-07-20) | `3d3c42e5aac5ba805825da76410c181273ba90b1` | CI uses v6. v7 blocks fork-PR checkout under `pull_request_target` and `workflow_run`; neither is used here |
| [dtolnay/rust-toolchain](https://github.com/dtolnay/rust-toolchain) | `master` (2026-12-10) | `d915a31d3cb64096b97269d1c7dd6373c82e7d31` | Requires `with: toolchain: stable` |
| [softprops/action-gh-release](https://github.com/softprops/action-gh-release/releases/tag/v3.1.0) | v3.1.0 (2026-12-19) | `b8fc24e13ab96efed5a0dd7ec0e96411a26065e3` | Only 4 days old; see section 2 |
| [actions/upload-artifact](https://github.com/actions/upload-artifact/releases/tag/v7.0.2) | v7.0.2 (2026-10-07) | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | Upload and download majors differ |
| [actions/download-artifact](https://github.com/actions/download-artifact/releases/tag/v8.0.2) | v8.0.2 (2026-10-07) | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | Since [v8.0.0](https://github.com/actions/download-artifact/releases/tag/v8.0.0) (2026-02-26) a hash mismatch is an error by default |
| [Swatinem/rust-cache](https://github.com/Swatinem/rust-cache/releases/tag/v2.9.3) | v2.9.3 (2026-10-20) | `d1527c8f67ef9af357290475d4af4b0fab8f12e0` | CI only |
| [github/codeql-action](https://github.com/github/codeql-action/releases/tag/v4.39.7) | v4.39.7 (2026-12-14) | `536ab0cf61cdc964bbc218ac93b5274e7c297b2c` | `v4` is the current major; there is no `v5` |
| [actions/attest](https://github.com/actions/attest/releases/tag/v4.2.2) (optional) | v4.2.2 (2026-08-04) | `1e69f48acb82d1966a394da916b4c1698aa569d6` | Build provenance |

Facts:
- **rust-toolchain pinning.** The [README](https://github.com/dtolnay/rust-toolchain#choice-of-full-length-commit-sha) (repo pushed 2026-12-10) says a SHA pin must be in the history of `master`; other commits are eventually garbage-collected and workflows then fail. The SHA above is the current `master` head. The MSRV job must also change from `@1.88` to this SHA with `toolchain: "1.88"`.
- **SHA pinning** to a full-length commit is GitHub's recommendation: [Secure use reference](https://docs.github.com/en/actions/reference/security/secure-use) (source file last changed 2026-10-12).
- **Advisories** (GitHub Advisory Database, `ecosystem=actions`, queried 2026-12-23): none affect the versions above.
  - [GHSA-cxww-7g56-2vh6](https://github.com/advisories/GHSA-cxww-7g56-2vh6) (2024-09-03): download-artifact, fixed in 4.1.3.
  - [GHSA-r4rr-x8p7-qv2x](https://github.com/github/codeql-action/security/advisories/GHSA-r4rr-x8p7-qv2x) (2026-12-14, high): token exposure through codeql-action `init`, addressed in [4.39.7](https://github.com/github/codeql-action/blob/main/CHANGELOG.md). It concerns `init` inputs, which an `upload-sarif`-only workflow does not use. Pin 4.39.7 or later anyway.

## 2. Publishing the release

- **`workflow_dispatch` cannot publish as written.** action-gh-release throws `GitHub Releases requires a tag` when the ref is not a tag, no `tag_name` is given and `draft` is not set ([`src/run.ts` at v3.1.0](https://github.com/softprops/action-gh-release/blob/v3.1.0/src/run.ts), lines 21–22; 2026-12-19). On a dispatch from a branch, `<tag>` in the archive name would also be a branch name. Simplest fix: gate `publish` on `startsWith(github.ref, 'refs/tags/v')` and let dispatch be a build-only dry run.
- **The rc must be marked as a prerelease.** `prerelease` is an explicit input, and prereleases cannot become "latest" ([README at v3.1.0](https://github.com/softprops/action-gh-release/blob/v3.1.0/README.md), 2026-12-19). Use `prerelease: ${{ contains(github.ref_name, '-') }}`.
- **Partial releases.** The planned condition `!cancelled() && needs.build.result != 'skipped'` is also true when `build` *failed*. LP-M4 chose this deliberately, so that one dead runner does not block everything. It conflicts with T9.2, which requires all assets. Inference: with all three targets on supported runners, a plain `needs: build` is safer, and a failed leg can be re-run. This changes a documented lesson, so the coordinator should decide.
- **`fail_on_unmatched_files: true`** makes a missing asset an error (same README).
- **v3.1.0 or v3.0.6.** v3.1.0 verifies uploaded assets before publishing a draft and fails on duplicate asset names ([release notes](https://github.com/softprops/action-gh-release/releases/tag/v3.1.0), 2026-12-19). The fallback is [v3.0.6](https://github.com/softprops/action-gh-release/releases/tag/v3.0.6) (2026-12-13). I found no regression reports for v3.1.0, but it is very new. The rc run will exercise it.
- **Alternative with no third-party action:** `gh release create "$TAG" --verify-tag --generate-notes [--prerelease] dist/*` ([manual](https://cli.github.com/manual/gh_release_create); flags confirmed in local `gh` help on 2026-12-23). It removes third-party code from the only job with `contents: write`.
- **Immutable releases** are off for this repo (`gh api repos/nadarallen/websec-audit/immutable-releases` → `enabled: false`, 2026-12-23). When on, assets and the tag are locked and a release attestation is generated. A tag name cannot be reused even after the release is deleted ([docs](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases), source changed 2026-09-03). If wanted, enable it after the rc is cleaned up and before `v0.1.0`; assets must then be attached to a draft before publishing.
- **Provenance:** `actions/attest` works on public repos on all plans and needs `id-token`, `attestations` and `artifact-metadata` write permissions ([README](https://github.com/actions/attest#readme), v4.2.2, 2026-08-04).

## 3. Runners and targets

Sources: [runner-images README](https://github.com/actions/runner-images#available-images) (read 2026-12-23) and [GitHub runner reference](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) (source changed 2026-11-16).

| Label | Today | Source |
|---|---|---|
| `ubuntu-latest` | Ubuntu 26.04 x64; migration ran 2026-10-19 to 2026-11-19 | [#14748](https://github.com/actions/runner-images/issues/14748) (2026-09-17) |
| `macos-latest` | macOS 26 arm64; migration ran 2026-06-15 to 2026-07-15 | [#14167](https://github.com/actions/runner-images/issues/14167) (2026-05-27) |
| `macos-26-intel`, `macos-15-intel` | x64, standard runners, free for public repos | runner reference above |
| `macos-14*` | **Retired 2026-11-02** | [changelog](https://github.blog/changelog/2026-10-01-github-actions-macos-14-runner-image-retirement/) (2026-10-01) |
| `ubuntu-22.04*` | Deprecated 2026-09-17, unsupported from 2027-04-17, brownouts in March and April 2027 | [#14254](https://github.com/actions/runner-images/issues/14254) (2026-06-16) |
| `macos-15*` | Deprecation 2027-08-02, retirement 2027-11-29 | [#15456](https://github.com/actions/runner-images/issues/15456) (2026-12-03) |

- The T8.1 hygiene pattern only covers `macos-13` and `ubuntu-20.04`. `macos-14` is now retired too.
- **Cross-compile is supported.** `x86_64-apple-darwin` is Tier 2 with host tools since [Rust 1.90.0](https://github.com/rust-lang/rust/blob/master/RELEASES.md) (2025-09-18). It is distributed through rustup and cross-compiles with Clang and the macOS SDK ([rustc book](https://doc.rust-lang.org/rustc/platform-support/apple-darwin.html), read 2026-12-23). `ring` compiles C and assembly, so the macOS build itself remains unverified here.
- **Native Intel option:** `macos-26-intel` would let the workflow run the x86_64 binary directly. I found no retirement date for it.
- **glibc floor (measured).** A local `cargo build --release --locked` with rustc 1.100.1 on glibc 2.44 needs at most `GLIBC_2.34` (`objdump -T`, 2026-12-23). So building on Ubuntu 26.04 should not by itself demand a newer glibc. Inference: the binary should run on Ubuntu 22.04 (whose image ships glibc [2.35](https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2204-Readme.md), image 20261213). It will not run on systems below 2.34 or on musl systems such as Alpine. Rust's own floor for the target is 2.17 ([platform support](https://doc.rust-lang.org/rustc/platform-support.html), read 2026-12-23), so the higher figure comes from the build host's libc.
- **aarch64 Linux:** native `ubuntu-24.04-arm` and `ubuntu-26.04-arm` runners are free for public repos (runner reference above). The plan's `cross` option is unnecessary; its last stable release is [v0.2.5](https://github.com/cross-rs/cross/releases/tag/v0.2.5) (2023-02-04).
- **Toolchain:** current stable is 1.100.1 (2026-11-27, [release notes](https://github.com/rust-lang/rust/blob/master/RELEASES.md)). All three images checked (Ubuntu 26.04, Ubuntu 24.04, macOS 26 arm64) list it. Cargo now also prints a warning that `anyhow` is unused; M8 already plans to remove it.

## 4. Dependencies and advisories

`cargo-audit` is not installed locally and the brief forbids installing, so I sent every registry package in `Cargo.lock` to the [OSV API](https://google.github.io/osv-scanner/) (`api.osv.dev/v1/querybatch`), which includes RUSTSEC and GHSA data. Result on 2026-12-23: **223 queried, 0 hits**. This is not identical to running `cargo audit`, which also reports yanked crates; I checked yanking only for the crates below plus 8 other key crates (none yanked).

Lock and latest versions come from the crates.io API, 2026-12-23:

| Crate | Locked (released) | Latest | Newest advisories, all fixed in the lock |
|---|---|---|---|
| [reqwest](https://crates.io/crates/reqwest) | 0.13.5 (2026-09-08) | same | none since mid-2025 |
| [rustls](https://crates.io/crates/rustls) | 0.23.49 (2026-12-11) | same | [GHSA-vp88-798v-h67f](https://github.com/advisories/GHSA-vp88-798v-h67f), [GHSA-w44r-93j7-qv28](https://github.com/advisories/GHSA-w44r-93j7-qv28), [GHSA-c8m5-c952-6cm4](https://github.com/advisories/GHSA-c8m5-c952-6cm4) (2026-10-27), fixed 0.23.46 |
| [rustls-webpki](https://crates.io/crates/rustls-webpki) | 0.103.17 (2026-11-12) | same | [RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382.html) (2026-10-20), fixed 0.103.16 |
| [webpki-roots](https://crates.io/crates/webpki-roots) | 1.0.12 (2026-11-10) | same | [RUSTSEC-2026-0381](https://rustsec.org/advisories/RUSTSEC-2026-0381.html) (2026-10-19), fixed 1.0.10 |
| [ring](https://crates.io/crates/ring) | 0.17.14 (2025-03-11) | same | none since mid-2025 |
| [tokio](https://crates.io/crates/tokio) | 1.54.2 (2026-12-11) | 1.55.0 (2026-12-20) | [RUSTSEC-2026-0384](https://rustsec.org/advisories/RUSTSEC-2026-0384.html) (2026-10-21), fixed 1.54.1 |
| [h2](https://crates.io/crates/h2) | 0.4.21 (2026-11-24) | same | [RUSTSEC-2026-0258](https://rustsec.org/advisories/RUSTSEC-2026-0258.html) (2026-08-17), fixed 0.4.16 |
| [url](https://crates.io/crates/url) | 2.5.9 (2026-11-20) | same | [RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592.html) (2026-11-20), fixed 2.5.9 |
| [serde_json](https://crates.io/crates/serde_json) | 1.0.157 (2026-12-07) | same | [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html), [-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html) (2026-12-06), fixed 1.0.157 |
| [serde](https://crates.io/crates/serde) | 1.0.230 (2026-12-08) | same | none since mid-2025 |
| [clap](https://crates.io/crates/clap) | 4.6.10 (2026-11-24) | same | none since mid-2025 |
| [axum](https://crates.io/crates/axum) (dev) | 0.8.9 (2026-04-14) | same | none since mid-2025 |
| [rcgen](https://crates.io/crates/rcgen) (dev) | 0.14.12 (2026-12-07) | same | none since mid-2025 |

- **The lockfile is load-bearing.** Several fixes are only weeks old and `Cargo.toml` ranges are loose (`rustls = "0.23"`). Builds must use `--locked`, and README instructions using `cargo install --git` must too.
- **tokio 1.55.0** is three days old. The [changelog](https://github.com/tokio-rs/tokio/blob/master/tokio/CHANGELOG.md) (2026-12-20) sections I read (header, Added, part of Changed) name no security fix. No reason to bump before release.
- **MSRV headroom is zero.** `time` 0.3.55, `sha2` 0.11.3 and `rcgen` 0.14.12 already declare Rust 1.88, equal to this project's MSRV (crates.io API, 2026-12-23). Avoid a blanket `cargo update` during M9.
- **Audit tooling:** [`rustsec/audit-check`](https://github.com/rustsec/audit-check) is archived, with an end-of-life notice dated 2026-12-14. It points to [`rustsec/actions/cargo-audit-install`](https://github.com/rustsec/actions/tree/main/cargo-audit-install) (repo head `1d0b89e904527e962e0423d2add11ea2208817bc`, 2026-12-14). [cargo-audit](https://crates.io/crates/cargo-audit) 0.23.0 (2026-11-10) needs Rust 1.88, so `cargo install cargo-audit --version 0.23.0 --locked` also works with no extra action.

## 5. SARIF upload

- `github/codeql-action/upload-sarif@v4` is what [GitHub's docs](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file) use (read 2026-12-23). The job needs `security-events: write`; private repos also need `actions: read` and `contents: read`.
- Limits ([SARIF support](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support), source changed 2026-09-28): 10 MB per gzip-compressed file; 20 runs per file; 25,000 results per run (top 5,000 kept); 25,000 rules per run; 1,000 locations per result (100 kept); 20 tags per rule (10 kept). Inference: this tool's output is far below all of them.
- Precomputed `partialFingerprints` make the action log a warning ([codeql-action #4052](https://github.com/github/codeql-action/issues/4052), 2026-07-29, open). The docs recommend setting them, so the warning is expected; do not remove ours.
- The plan's T8.2 example may install from a release binary, but no release exists until M9. Use `cargo install --git … --locked` in M8 and switch after `v0.1.0`.

## 6. Options compared

| Approach | For | Against | Verdict |
|---|---|---|---|
| Hand-written matrix + action-gh-release (plan) | Small; upload verification in v3.1.0; matches plan | Third-party code with `contents: write` | **Adopt**, SHA-pinned |
| Hand-written matrix + `gh release create` | No third-party action in the privileged job | Slightly more shell | Consider |
| [cargo-dist](https://github.com/axodotdev/cargo-dist/releases/tag/v0.34.0) 0.34.0 (2026-11-02) | Generates installers and CI | Extra tool and generated workflow for three tarballs | Ignore |
| [upload-rust-binary-action](https://github.com/taiki-e/upload-rust-binary-action/releases/tag/v1.30.2) v1.30.2 (2026-04-17) | Builds, packages and uploads in one step | Needs write permission in every build job | Ignore |

The "Against" entries in this table are judgement, not sourced facts.

## 7. Unverified

- No release workflow was written or run, and no macOS build was tested (`ring` cross-build, `strip`, Gatekeeper behaviour of unsigned binaries).
- `actionlint` is not installed locally. The latest is [v1.7.12](https://github.com/rhysd/actionlint/releases/tag/v1.7.12) (2026-03-30), which predates some current runner labels, so it may flag valid ones (inference).
- No live SARIF upload was made.

## Recommendations for the brief

1. **adopt** — Pin every action in `release.yml` and `ci.yml` to the section 1 SHAs with a `# vX.Y.Z` comment. For rust-toolchain, use the `master` SHA plus an explicit `toolchain:` input (`stable`, or `"1.88"` for MSRV).
2. **adopt** — Run `publish` only when `startsWith(github.ref, 'refs/tags/v')`. `workflow_dispatch` is a build-only dry run; use the tag `v0.0.0-rc.1` to test publishing.
3. **adopt** — Set `prerelease: ${{ contains(github.ref_name, '-') }}`, `fail_on_unmatched_files: true` and `generate_release_notes: true`. Upload with artifact v7, download with v8 and `merge-multiple: true`.
4. **adopt** (needs coordinator OK, changes LP-M4 wording) — Use plain `needs: build` for `publish`, so a failed target never produces a partial release. Set `fail-fast: false` on the matrix.
5. **adopt** — Keep the matrix `ubuntu-latest` + `macos-latest` ×2 with `--locked` everywhere. Add `macos-14` to the hygiene pattern, and do not use `ubuntu-22.04`.
6. **adopt** — Add a `cargo audit` step to the gating `test` job, using cargo-audit 0.23.0. Do not use the end-of-life `rustsec/audit-check`. Do not run `cargo update` in M9.
7. **adopt** — Set workflow-level `permissions: contents: read`, with `contents: write` only on `publish`. Do not use `rust-cache` in `release.yml`. On final tags, fail if the tag differs from the `Cargo.toml` version.
8. **consider** — Smoke-run `--version` and `--list-rules` on each built binary, building x86_64 macOS on `macos-26-intel` so it runs natively. State "glibc 2.34 or newer" in the README after confirming it on the CI binary.
9. **consider** — Add `actions/attest` provenance, and enable immutable releases after the rc is deleted and before `v0.1.0`.
10. **ignore** — `cross`, cargo-dist, and the tokio 1.55.0 bump. If arm64 Linux is wanted, use the native `ubuntu-24.04-arm` runner.
