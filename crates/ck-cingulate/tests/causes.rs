use std::process::Command;

use cortexkit_causes::{compatible, CauseList};

#[test]
fn causes_print_the_published_bytes_without_a_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ck-cingulate"))
        .arg("--causes")
        .env_clear()
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        output.stdout,
        include_bytes!("../../../test-vectors/causes-cingulate-v1/causes-cingulate.json")
    );
}

#[test]
fn published_causes_stay_compatible() {
    // This starts with the first list prepared for release. Renew it from the
    // released artifact only after a release publishes a newer list.
    let old = CauseList::parse(include_bytes!("causes-last-release.json")).unwrap();
    let new = ck_cingulate::causes::LIST.to_list();
    new.check().unwrap();
    let breaks = compatible(&old, &new);
    assert!(breaks.is_empty(), "{breaks:?}");
}
