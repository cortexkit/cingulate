use std::process::Command;

#[test]
fn manifest_reports_identity_and_build_provenance_without_daemon() {
    let run = |arg| {
        Command::new(env!("CARGO_BIN_EXE_ck-cingulate"))
            .arg(arg)
            .env_clear()
            .output()
            .expect("run ck-cingulate")
    };
    let output = run("--manifest");
    assert!(output.status.success(), "{output:?}");
    let line = String::from_utf8(output.stdout).unwrap();
    assert_eq!(line.lines().count(), 1, "manifest must occupy one line");
    let manifest: serde_json::Value = serde_json::from_str(&line).unwrap();
    assert_eq!(manifest["module_id"], "cingulate");
    assert_eq!(manifest["module_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        manifest,
        serde_json::to_value(ck_cingulate::manifest()).unwrap()
    );

    let output = run("--version");
    assert!(output.status.success(), "{output:?}");
    let version = String::from_utf8(output.stdout).unwrap();
    let rest = version
        .trim()
        .strip_prefix(&format!("ck-cingulate {}", env!("CARGO_PKG_VERSION")))
        .expect("version starts with module version");
    let provenance = &manifest["provenance"];
    if rest.is_empty() {
        assert!(provenance["build_git_sha_absence_reason"]
            .as_str()
            .is_some());
    } else {
        let sha = rest
            .strip_prefix(" (commit ")
            .and_then(|rest| rest.strip_suffix(')'))
            .expect("version ends with a commit suffix");
        assert_eq!(provenance["build_git_sha"], sha);
    }
}
