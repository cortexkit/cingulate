fn locked_versions(name: &str) -> Vec<&str> {
    let lock = include_str!("../../../Cargo.lock");
    let name_line = format!("name = \"{name}\"");
    let versions: Vec<_> = lock
        .split("[[package]]")
        .filter(|package| package.lines().any(|line| line == name_line))
        .map(|package| {
            package
                .lines()
                .find_map(|line| {
                    line.strip_prefix("version = \"")
                        .and_then(|v| v.strip_suffix('"'))
                })
                .unwrap()
        })
        .collect();
    assert!(!versions.is_empty(), "{name} missing from Cargo.lock");
    versions
}

#[test]
fn current_subc_releases_are_exactly_pinned_and_locked() {
    for (manifest, client_pin) in [
        (
            include_str!("../Cargo.toml"),
            "subc-client-rs = \"=0.52.52\"",
        ),
        // The vectors crate records served samples through the SDK's fake daemon.
        (
            include_str!("../../cingulate-vectors/Cargo.toml"),
            "subc-client-rs = { version = \"=0.52.52\", features = [\"test-support\"] }",
        ),
    ] {
        for pin in [client_pin, "subc-protocol = \"=0.40.32\""] {
            assert!(
                manifest.lines().any(|line| line == pin),
                "missing exact pin {pin}"
            );
        }
    }
    let manifest = include_str!("../Cargo.toml");
    for pin in [
        "subc-client-rs = { version = \"=0.52.52\", features = [\"test-support\"] }",
        "subc-daemon = { version = \"=0.84.10\", features = [\"test-support\"] }",
        "subc-transport = \"=0.20.8\"",
        "cortexkit-test-support = \"=0.1.21\"",
    ] {
        assert!(
            manifest.lines().any(|line| line == pin),
            "missing exact pin {pin}"
        );
    }
    assert_eq!(locked_versions("subc-client-rs"), ["0.52.52"]);
    // One version of each wire crate: the test daemon speaks the same release
    // lines as the client in the shipped program.
    assert_eq!(locked_versions("subc-protocol"), ["0.40.32"]);
    assert_eq!(locked_versions("subc-control"), ["0.52.42"]);
    assert_eq!(locked_versions("subc-daemon"), ["0.84.10"]);
    assert_eq!(locked_versions("subc-transport"), ["0.20.8"]);
    assert_eq!(locked_versions("cortexkit-test-support"), ["0.1.21"]);
}

#[test]
fn release_manifest_declares_the_restore_command() {
    use cortexkit_restore::manifest::{How, RestoreMember};
    use std::{path::Path, process::Command};

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let python = if cfg!(windows) { "python" } else { "python3" };
    let output = Command::new(python)
        .arg("scripts/release-manifest.py")
        .current_dir(root)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let value = serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap();
    let member = RestoreMember::from_manifest(&value, "cingulate").unwrap();
    assert_eq!(member.how, How::Command);
    assert_eq!(value["restore"], serde_json::json!({"how": "command"}));
}
