use std::process::Command;

#[test]
fn version_reports_package_version_without_daemon() {
    let output = Command::new(env!("CARGO_BIN_EXE_ck-cingulate"))
        .arg("--version")
        .env_remove("SUBC_LAUNCH_NONCE")
        .output()
        .expect("run ck-cingulate --version");
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        format!("ck-cingulate {}", env!("CARGO_PKG_VERSION"))
    );
}
