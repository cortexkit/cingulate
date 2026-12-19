use std::process::Command;

#[test]
fn version_reports_package_version_without_daemon() {
    let output = Command::new(env!("CARGO_BIN_EXE_ck-cingulate"))
        .arg("--version")
        .env_remove("SUBC_LAUNCH_NONCE")
        .output()
        .expect("run ck-cingulate --version");
    assert!(output.status.success(), "{output:?}");
    let line = String::from_utf8(output.stdout).unwrap();
    let line = line.trim();
    // The binary and this test are built from the same build.rs output, so the
    // commit suffix, when this build declares one, matches exactly.
    assert_eq!(line, ck_cingulate::build_info::version_line());
    let rest = line
        .strip_prefix(&format!("ck-cingulate {}", env!("CARGO_PKG_VERSION")))
        .expect("the line starts with the package version");
    if !rest.is_empty() {
        let short = rest
            .strip_prefix(" (")
            .and_then(|rest| rest.strip_suffix(')'))
            .expect("a commit suffix is ` (<sha>)`");
        assert_eq!(short.len(), 12, "{line}");
        assert!(
            short
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
            "{line}"
        );
    }
}
