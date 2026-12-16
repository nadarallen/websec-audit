use assert_cmd::cargo::cargo_bin_cmd;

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
