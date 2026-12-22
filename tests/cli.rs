mod common;

use assert_cmd::cargo::cargo_bin_cmd;
use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use serde_json::Value;
use tempfile::TempDir;
use tokio::net::TcpListener;

use websec_audit::rules::RULES;

#[test]
fn binary_runs() {
    let output = cargo_bin_cmd!("websec-audit")
        .arg("--version")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let stdout = String::from_utf8(output).expect("stdout should be valid UTF-8");
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "expected version {} in stdout, got: {stdout}",
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        env!("CARGO_PKG_REPOSITORY"),
        "https://github.com/nadarallen/websec-audit"
    );
}

#[test]
fn list_rules_exits_0_and_lists_ids() {
    let table_out = cargo_bin_cmd!("websec-audit")
        .arg("--list-rules")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let table_str = String::from_utf8(table_out).expect("valid UTF-8");
    for rule in RULES {
        assert!(
            table_str.contains(rule.id),
            "table --list-rules missing rule {}",
            rule.id
        );
    }

    let json_out = cargo_bin_cmd!("websec-audit")
        .args(["--list-rules", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let parsed: Value = serde_json::from_slice(&json_out).expect("valid JSON");
    let arr = parsed.as_array().expect("JSON rules array");
    assert_eq!(arr.len(), RULES.len());
}

#[test]
fn bad_flag_exits_2() {
    cargo_bin_cmd!("websec-audit")
        .arg("--no-such-flag")
        .assert()
        .code(2);
}

#[test]
fn bad_config_exits_2() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("bad.toml");
    std::fs::write(&cfg_path, "unknown_key = 123\n").expect("write bad config");

    let bad_out = cargo_bin_cmd!("websec-audit")
        .args([
            "--config",
            cfg_path.to_str().expect("utf8 path"),
            "https://example.com",
        ])
        .output()
        .expect("run binary");
    assert_eq!(bad_out.status.code(), Some(2));
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert!(
        bad_stderr.contains("unknown_key"),
        "expected unknown_key in stderr: {bad_stderr}"
    );

    let missing_path = dir.path().join("missing.toml");
    let missing_out = cargo_bin_cmd!("websec-audit")
        .args([
            "--config",
            missing_path.to_str().expect("utf8 path"),
            "https://example.com",
        ])
        .output()
        .expect("run binary");
    assert_eq!(missing_out.status.code(), Some(2));
    let missing_stderr = String::from_utf8_lossy(&missing_out.stderr);
    assert!(
        missing_stderr.contains("missing.toml"),
        "expected missing.toml in stderr: {missing_stderr}"
    );
}

#[tokio::test]
async fn json_output_to_file() {
    let app = Router::new().route("/", get(|| async { (StatusCode::OK, "ok") }));
    let (_addr, base_url, server) = common::spawn_http_server(app).await;

    let dir = TempDir::new().expect("tempdir");
    let out_path = dir.path().join("report.json");
    let out_str = out_path.to_str().expect("utf8 path").to_string();
    let target = base_url.to_string();

    let output = tokio::task::spawn_blocking(move || {
        cargo_bin_cmd!("websec-audit")
            .args(["--format", "json", "--output", &out_str, &target])
            .output()
            .expect("run binary")
    })
    .await
    .expect("join blocking");

    assert_eq!(output.status.code(), Some(0));
    let raw = std::fs::read_to_string(&out_path).expect("read output json");
    let val: Value = serde_json::from_str(&raw).expect("valid JSON");
    assert_eq!(val["tool"], "websec-audit");
    let findings = val["reports"][0]["findings"]
        .as_array()
        .expect("findings array");
    assert!(!findings.is_empty());

    server.abort();
}

#[tokio::test]
async fn fail_on_high_exits_1_on_bad_server() {
    // Self-signed HTTPS server triggers WSA-TLS-003 (High) among other findings.
    let app = Router::new().route("/", get(|| async { (StatusCode::OK, "insecure") }));
    let (_addr, base_url, server) = common::spawn_https_server(app).await;
    let target = base_url.to_string();

    let output = tokio::task::spawn_blocking(move || {
        cargo_bin_cmd!("websec-audit")
            .args(["--fail-on", "high", &target])
            .output()
            .expect("run binary")
    })
    .await
    .expect("join blocking");

    assert_eq!(output.status.code(), Some(1));
    let stdout = String::from_utf8(output.stdout).expect("valid UTF-8");
    assert!(stdout.contains("WSA-TLS-003"));

    server.abort();
}

#[tokio::test]
async fn unreachable_target_exits_3() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let port = listener.local_addr().expect("local_addr").port();
    drop(listener);

    let target = format!("http://127.0.0.1:{port}/");
    let code = tokio::task::spawn_blocking(move || {
        cargo_bin_cmd!("websec-audit")
            .args(["--timeout", "2", &target])
            .output()
            .expect("run binary")
            .status
            .code()
    })
    .await
    .expect("join blocking");

    assert_eq!(code, Some(3));
}

#[tokio::test]
async fn no_color_env_disables_ansi() {
    let app = Router::new().route("/", get(|| async { (StatusCode::OK, "ok") }));
    let (_addr, base_url, server) = common::spawn_http_server(app).await;
    let target = base_url.to_string();

    let output = tokio::task::spawn_blocking(move || {
        cargo_bin_cmd!("websec-audit")
            .env("NO_COLOR", "1")
            .args(["--color", "auto", &target])
            .output()
            .expect("run binary")
    })
    .await
    .expect("join blocking");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8(output.stdout).expect("valid UTF-8");
    assert!(!stdout.contains('\x1b'));
    assert!(stdout.contains("WSA-TLS-001"));

    server.abort();
}

#[test]
fn userinfo_password_never_echoed() {
    for target in [
        "http://alice:hunter2@127.0.0.1:1/",
        "http://alice:hunter2@127.0.0.1:99999/",
        "alice:hunter2@127.0.0.1",
    ] {
        for format in ["table", "json", "sarif"] {
            let out = cargo_bin_cmd!("websec-audit")
                .args(["--format", format, target])
                .output()
                .expect("run binary");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !stdout.contains("hunter2") && !stdout.contains("alice"),
                "{format} leaks userinfo for {target}: {stdout}"
            );
            assert!(
                !stderr.contains("hunter2") && !stderr.contains("alice"),
                "{format} stderr leaks userinfo for {target}: {stderr}"
            );
        }
    }
}

#[test]
fn malformed_credential_urls_never_echo_password() {
    for target in [
        "http://alice:hu#nter2@127.0.0.1:1/",
        "http://alice:hu?nter2@127.0.0.1:1/",
        "http://alice:hu/nter2@127.0.0.1:1/",
        "//alice:hunter2@127.0.0.1:1",
        "http:/alice:hunter2@127.0.0.1:1",
        "alice:hun ter2@127.0.0.1:1",
        "http://alice:hunter2%40127.0.0.1:1",
    ] {
        for format in ["table", "json", "sarif"] {
            let out = cargo_bin_cmd!("websec-audit")
                .args(["--timeout", "2", "--format", format, target])
                .output()
                .expect("run binary");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !stdout.contains("nter2") && !stdout.contains("ter2@") && !stdout.contains("alice"),
                "{format} {target}: {stdout}"
            );
            assert!(
                !stderr.contains("nter2") && !stderr.contains("ter2@") && !stderr.contains("alice"),
                "{format} stderr {target}: {stderr}"
            );
        }
    }
}

#[test]
fn config_error_redacts_target_credentials() {
    let dir = TempDir::new().expect("tempdir");
    for (idx, bad_toml) in [
        "targets = [\"http://alice:hunter2@h/\" \"x\"]\n",
        "targets = [\"http://alice:hu#nter2@h/\" \"x\"]\n",
        "targets = [\"//alice:hunter2@h\" \"x\"]\n",
        "targets = [\"http:/alice:hunter2@h\" \"x\"]\n",
        "targets = [\"alice:hun ter2@h\" \"x\"]\n",
        "targets = [\"http://alice:hunter2%40h:1\" \"x\"]\n",
    ]
    .iter()
    .enumerate()
    {
        let cfg_path = dir.path().join(format!("cred_{idx}.toml"));
        std::fs::write(&cfg_path, bad_toml).expect("write bad toml");
        let out = cargo_bin_cmd!("websec-audit")
            .args(["--config", cfg_path.to_str().expect("utf8 path")])
            .output()
            .expect("run binary");
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("nter2") && !stderr.contains("alice"),
            "config error leaked credentials for {bad_toml}: {stderr}"
        );
    }
}

#[test]
fn mistyped_scheme_never_echoes_password() {
    for target in [
        "http//alice:hunter2@127.0.0.1:1",
        "https;//alice:hunter2@127.0.0.1:1",
        "http:///alice:hunter2@127.0.0.1:1",
    ] {
        for format in ["table", "json", "sarif"] {
            let out = cargo_bin_cmd!("websec-audit")
                .args(["--timeout", "2", "--format", format, target])
                .output()
                .expect("run binary");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !stdout.contains("hunter2") && !stdout.contains("alice"),
                "{format} {target}: {stdout}"
            );
            assert!(
                !stderr.contains("hunter2") && !stderr.contains("alice"),
                "{format} stderr {target}: {stderr}"
            );
        }
    }
}

#[test]
fn redaction_no_regression_vs_main() {
    for target in [
        "u:hunter2@127.0.0.1:1/?next=http//x",
        "u:hunter2@127.0.0.1:1?n=https//x",
        "u:hunter2@127.0.0.1:1/,http//x",
        "u:hunter2@127.0.0.1:1/?next=ab;/x",
        "u:hunter2@127.0.0.1:1/?next=//x",
        "u:hunter2@127.0.0.1:1/?next=http://x",
        "u:hunter2,http//@127.0.0.1:1",
        "u:hunter2=http//@127.0.0.1:1",
        "u:hunter2 https;//x@127.0.0.1:1",
        "u:x,hunter2;/@127.0.0.1:1",
        "u:hunter2,ab;/@127.0.0.1:1",
        "u:hunter2(http//x@127.0.0.1:1",
        r#"u:"hunter2"@127.0.0.1:1"#,
        r#"u:1/"hunter2@127.0.0.1:1"#,
        r#"a/u:"hunter2@127.0.0.1:1"#,
        r#"u:'hunter2 "@127.0.0.1:1"#,
        r#"u:'hunter2""@127.0.0.1:1"#,
    ] {
        for format in ["table", "json", "sarif"] {
            let out = cargo_bin_cmd!("websec-audit")
                .args(["--timeout", "2", "--format", format, target])
                .output()
                .expect("run binary");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!stdout.contains("hunter2"), "{format} {target}: {stdout}");
            assert!(
                !stderr.contains("hunter2"),
                "{format} stderr {target}: {stderr}"
            );
        }
    }

    let dir = TempDir::new().expect("tempdir");
    for (idx, bad_toml) in [
        "targets = [\"u:hunter2@h\", \"http//x\" \"y\"]\n",
        "targets = [\"u:hunter2@h\" \"https;//x\"]\n",
        "targets = [\"u:hunter2,http//@h\" \"y\"]\n",
        "targets = [\"u:\\\"hunter2\\\"@h\" \"y\"]\n",
    ]
    .iter()
    .enumerate()
    {
        let cfg_path = dir.path().join(format!("m2_{idx}.toml"));
        std::fs::write(&cfg_path, bad_toml).expect("write bad toml");
        let out = cargo_bin_cmd!("websec-audit")
            .args(["--config", cfg_path.to_str().expect("utf8 path")])
            .output()
            .expect("run binary");
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("hunter2"),
            "config error leaked credentials for {bad_toml}: {stderr}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn stdout_write_failure_exits_2_without_panic() {
    let full_out = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full");
    let output = std::process::Command::new(assert_cmd::cargo::cargo_bin!("websec-audit"))
        .arg("--list-rules")
        .stdout(full_out)
        .output()
        .expect("run binary");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("panicked"),
        "unexpected panic on write error: {stderr}"
    );

    let full_out2 = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full");
    let full_err2 = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full");
    let status = std::process::Command::new(assert_cmd::cargo::cargo_bin!("websec-audit"))
        .arg("--list-rules")
        .stdout(full_out2)
        .stderr(full_err2)
        .status()
        .expect("run binary");
    assert_eq!(status.code(), Some(2));
}

#[tokio::test]
async fn broken_pipe_exits_with_scan_code_without_panic() {
    let (reader, writer) = std::io::pipe().expect("create pipe");
    drop(reader);
    let list_out = std::process::Command::new(assert_cmd::cargo::cargo_bin!("websec-audit"))
        .arg("--list-rules")
        .stdout(writer)
        .output()
        .expect("run binary");
    assert_eq!(list_out.status.code(), Some(0));
    assert!(
        list_out.stderr.is_empty(),
        "expected quiet exit on broken pipe, got: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );

    let app = Router::new().route("/", get(|| async { (StatusCode::OK, "insecure") }));
    let (_addr, base_url, server) = common::spawn_https_server(app).await;
    let target = base_url.to_string();

    let scan_out = tokio::task::spawn_blocking(move || {
        let (reader, writer) = std::io::pipe().expect("create pipe");
        drop(reader);
        std::process::Command::new(assert_cmd::cargo::cargo_bin!("websec-audit"))
            .args(["--fail-on", "high", &target])
            .stdout(writer)
            .output()
            .expect("run binary")
    })
    .await
    .expect("join blocking");

    assert_eq!(scan_out.status.code(), Some(1));
    assert!(
        scan_out.stderr.is_empty(),
        "expected quiet exit on broken pipe, got: {}",
        String::from_utf8_lossy(&scan_out.stderr)
    );

    server.abort();
}

#[test]
fn bare_prefix_ignore_exits_2() {
    let dir = TempDir::new().expect("tempdir");
    let cfg_path = dir.path().join("bad-ignore.toml");
    std::fs::write(&cfg_path, "ignore = [\"WSA\"]\n").expect("write config");

    cargo_bin_cmd!("websec-audit")
        .args(["--ignore", "WSA", "https://example.com"])
        .assert()
        .code(2);

    cargo_bin_cmd!("websec-audit")
        .args([
            "--config",
            cfg_path.to_str().expect("utf8 path"),
            "https://example.com",
        ])
        .assert()
        .code(2);
}

#[test]
fn invalid_sarif_artifact_exits_2() {
    for bad in ["docs\\report.md", ".", "./", "docs/", "docs//report.md"] {
        cargo_bin_cmd!("websec-audit")
            .args(["--sarif-artifact", bad, "https://example.com"])
            .assert()
            .code(2);
    }
}

#[test]
fn readme_rule_ids_exist() {
    let readme = include_str!("../README.md");
    let bytes = readme.as_bytes();
    let mut found = Vec::new();

    for (start, _) in readme.match_indices("WSA-") {
        let mut idx = start + 4;
        let fam_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_uppercase() {
            idx += 1;
        }
        if idx == fam_start || idx >= bytes.len() || bytes[idx] != b'-' {
            continue;
        }
        idx += 1;
        let num_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx - num_start == 3 && !bytes.get(idx).is_some_and(u8::is_ascii_alphanumeric) {
            found.push(&readme[start..idx]);
        }
    }

    assert!(
        !found.is_empty(),
        "expected README.md to mention at least one rule ID"
    );
    for id in found {
        assert!(
            websec_audit::rules::by_id(id).is_some(),
            "README.md references unknown rule ID: {id}"
        );
    }
}
