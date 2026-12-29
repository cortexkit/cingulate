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
    let version = version.trim();
    assert_eq!(version, ck_cingulate::build_info::version_line());
    let rest = version
        .strip_prefix(&format!("ck-cingulate {}", env!("CARGO_PKG_VERSION")))
        .expect("version starts with module version");
    let provenance = &manifest["provenance"];
    if rest.is_empty() {
        assert!(provenance["build_git_sha"].is_null());
        assert!(provenance["build_git_sha_absence_reason"]
            .as_str()
            .is_some());
    } else {
        let sha = rest
            .strip_prefix(" (commit ")
            .and_then(|rest| rest.strip_suffix(')'))
            .expect("version ends with a commit suffix");
        assert_eq!(sha.len(), 40, "{version}");
        assert!(
            sha.bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
            "{version}"
        );
        assert_eq!(provenance["build_git_sha"], sha);
    }
}

/// A program that reads the manifest or the causes needs them whole, so it has to learn
/// that something is missing. The version is for people, who may stop reading.
#[test]
fn only_the_version_may_end_quietly_when_nobody_reads_on() {
    for (switch, code) in [("--version", 0), ("--manifest", 1), ("--causes", 1)] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_ck-cingulate"))
            .arg(switch)
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
            .wait_with_output()
            .unwrap();
        let error = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(code), "{switch}: {error}");
        assert_eq!(error.is_empty(), code == 0, "{switch}: {error}");
    }
}
