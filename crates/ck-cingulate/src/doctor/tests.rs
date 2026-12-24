use std::io::{Seek, SeekFrom, Write};

use cingulate_store::{ConsentStore, StorageBackend, StorageDescriptor};
use cortexkit_doctor::{CheckOutput, FixClass};
use rusqlite::params;

use super::*;

const NOW: i64 = 10 * 24 * 60 * 60 * 1000;

fn descriptor(home: &Path) -> StorageDescriptor {
    let mut descriptor = cingulate_store::storage_descriptor(None, home.to_str().unwrap());
    descriptor.storage_namespace = "default".into();
    descriptor.backend = StorageBackend::Sqlite {
        path: cortexkit_store_types::sqlite_store_path(home.to_str().unwrap(), MODULE_ID),
    };
    descriptor
}

fn seed(home: &Path) -> (ConsentStore, PathBuf) {
    let descriptor = descriptor(home);
    let StorageBackend::Sqlite { path } = &descriptor.backend else {
        unreachable!()
    };
    (ConsentStore::open(&descriptor, NOW).unwrap().0, path.into())
}

fn checked(home: &Path, mode: Mode) -> Vec<Finding> {
    let findings = check(home, mode, NOW).unwrap();
    CheckOutput::new(findings.clone()).unwrap();
    assert!(findings
        .iter()
        .all(|finding| finding.fix().class() == FixClass::None));
    findings
}

fn one<'a>(findings: &'a [Finding], id: &str, severity: Severity) -> &'a Finding {
    let found = findings
        .iter()
        .find(|f| f.id().as_str() == id)
        .unwrap_or_else(|| panic!("expected {id}, got {findings:?}"));
    assert_eq!(found.severity(), severity);
    found
}

fn value<'a>(finding: &'a Finding, name: &str) -> &'a EvidenceValue {
    finding
        .evidence()
        .iter()
        .find(|entry| entry.name() == name)
        .unwrap()
        .value()
}

#[test]
fn missing_store_ignores_the_unsupervised_fallback_and_creates_nothing() {
    let home = tempfile::tempdir().unwrap();
    let fallback = cingulate_store::storage_descriptor(None, home.path().to_str().unwrap());
    let (store, _) = ConsentStore::open(&fallback, NOW).unwrap();
    let findings = checked(home.path(), Mode::Quick);
    one(&findings, "store.missing", Severity::Info);
    assert_eq!(findings.len(), 1);
    assert!(!home.path().join("cortexkit/cingulate").exists());
    drop(store);
}

#[test]
fn real_wal_store_is_in_use_and_neither_check_changes_its_directory() {
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    let dir = path.parent().unwrap();
    assert!(dir.join("store.db-wal").exists());
    assert!(dir.join("store.db-shm").exists());
    let snapshot = || {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let before = snapshot();
    for mode in [Mode::Quick, Mode::Full] {
        let findings = checked(home.path(), mode);
        one(&findings, "store.in_use", Severity::Info);
        assert_eq!(findings.len(), 1);
        assert_eq!(snapshot(), before);
    }
    drop(store);
}

#[test]
fn a_lone_shm_also_prevents_even_the_header_check() {
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    drop(store);
    let dir = path.parent().unwrap();
    fs::write(&path, b"not a SQLite header").unwrap();
    assert!(!dir.join("store.db-wal").exists());
    fs::write(dir.join("store.db-shm"), []).unwrap();
    let findings = checked(home.path(), Mode::Full);
    // Nothing runs here: a crash leaves such a file, too.
    let finding = one(&findings, "store.in_use", Severity::Info);
    assert_eq!(
        finding.summary(),
        "Approvals is running, or it stopped without closing its store, so this check skipped it. \
         If Approvals isn't running, start it and check again."
    );
    assert_eq!(findings.len(), 1);
}

#[test]
fn a_header_version_alone_does_not_make_an_approvals_store_too_new() {
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    drop(store);
    let db = Connection::open(&path).unwrap();
    db.pragma_update(None, "user_version", 305_419_896).unwrap();
    drop(db);
    assert!(checked(home.path(), Mode::Quick).is_empty());
    assert!(ConsentStore::open(&descriptor(home.path()), NOW).is_ok());
}

#[test]
fn recorded_version_that_refuses_real_startup_is_reported_as_ahead() {
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    drop(store);
    let db = Connection::open(&path).unwrap();
    db.execute(
        "INSERT INTO cortexkit_schema_version VALUES ('cingulate', 10000, 0)",
        [],
    )
    .unwrap();
    let header_version: u32 = db
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(header_version, 0);
    drop(db);
    let findings = checked(home.path(), Mode::Quick);
    let finding = one(&findings, "store.newer_than_program", Severity::Error);
    assert!(finding.summary().contains("Run `ck upgrade`"));
    assert_eq!(
        value(finding, "stored_version"),
        &EvidenceValue::Version("10000".into())
    );
    assert_eq!(
        value(finding, "newest_known_version"),
        &EvidenceValue::Version(MIGRATIONS.last().unwrap().version.to_string())
    );
    let result = ConsentStore::open(&descriptor(home.path()), NOW);
    assert!(matches!(result, Err(error) if error.to_string().contains("is ahead")));
}

#[cfg(unix)]
#[test]
fn permissions_reports_exact_paths_and_modes_without_changing_them() {
    use std::os::unix::fs::PermissionsExt;
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    drop(store);
    let path = path.canonicalize().unwrap();
    let dir = path.parent().unwrap();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o720)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o604)).unwrap();
    let findings = checked(home.path(), Mode::Quick);
    let finding = one(&findings, "permissions.not_owner_only", Severity::Warning);
    for (name, path, mode) in [("folder", dir, 0o720), ("store", path.as_path(), 0o604)] {
        assert_eq!(
            value(finding, &format!("{name}_path")),
            &EvidenceValue::Path {
                category: cortexkit_doctor::PathCategory::Data,
                path: path.to_str().unwrap().into(),
            }
        );
        assert_eq!(
            value(finding, &format!("{name}_mode")),
            &EvidenceValue::Code(format!("{mode:04o}"))
        );
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            mode
        );
    }
}

fn revoke(conn: &Connection, id: u32, holder: &str, at: i64, confirmed: Option<i64>) {
    conn.execute(
        "INSERT INTO grant_revokes (revoke_id, module, grant_id, requested_at_ms, confirmed_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            format!("revoke-{id}"),
            holder,
            format!("grant-{id}"),
            at,
            confirmed
        ],
    )
    .unwrap();
}

#[test]
fn stale_revoke_evidence_counts_only_unconfirmed_rows_older_than_six_days() {
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    drop(store);
    let db = Connection::open(path).unwrap();
    let cutoff = NOW - STALE_REVOKE_MS;
    revoke(&db, 1, "entorhinal", cutoff - 200, None);
    revoke(&db, 2, "hippocampus", cutoff - 100, None);
    revoke(&db, 3, "entorhinal", cutoff - 50, None);
    revoke(&db, 4, "not-yet-stale", cutoff, None);
    revoke(
        &db,
        5,
        "already-confirmed",
        cutoff - 1000,
        Some(cutoff - 500),
    );
    drop(db);
    let findings = checked(home.path(), Mode::Quick);
    let finding = one(&findings, "revokes.stale", Severity::Warning);
    assert_eq!(value(finding, "count"), &EvidenceValue::Count(3));
    assert_eq!(
        value(finding, "oldest_requested_at_ms"),
        &EvidenceValue::TimestampMs((cutoff - 200) as u64)
    );
    assert_eq!(
        value(finding, "holder_1"),
        &EvidenceValue::Code("entorhinal".into())
    );
    assert_eq!(
        value(finding, "holder_2"),
        &EvidenceValue::Code("hippocampus".into())
    );
    assert_eq!(finding.evidence().len(), 4);
    assert!(finding.summary().contains("`ck module start`"));
    assert!(finding.summary().contains("take effect when it runs again"));
    assert!(finding.summary().contains("If you uninstalled it"));
    assert!(!finding.summary().contains("lost"));
    assert!(!finding.summary().contains("entorhinal"));
    assert!(!finding.summary().contains("hippocampus"));
    let full = checked(home.path(), Mode::Full);
    assert_eq!(full, findings);
}

#[test]
fn stale_revoke_evidence_bounds_and_accounts_for_omitted_holders() {
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    drop(store);
    let db = Connection::open(path).unwrap();
    revoke(&db, 0, "sk-example", 1, None);
    for i in 1..=15 {
        revoke(&db, i, &format!("holder-{i:02}"), i64::from(i + 1), None);
    }
    drop(db);
    let findings = checked(home.path(), Mode::Quick);
    let finding = one(&findings, "revokes.stale", Severity::Warning);
    let shown = finding
        .evidence()
        .iter()
        .filter(|e| e.name().starts_with("holder_"))
        .count();
    assert_eq!(shown, 13);
    assert_eq!(value(finding, "count"), &EvidenceValue::Count(16));
    assert_eq!(
        value(finding, "oldest_requested_at_ms"),
        &EvidenceValue::TimestampMs(1)
    );
    assert_eq!(
        value(finding, "holders_omitted"),
        &EvidenceValue::Count(16 - shown as u64)
    );
    assert_eq!(
        value(finding, "holder_1"),
        &EvidenceValue::Code("holder-01".into())
    );
    assert!(finding
        .evidence()
        .iter()
        .all(|entry| entry.value() != &EvidenceValue::Code("sk-example".into())));
}

#[test]
fn expired_outbox_evidence_uses_only_unsent_grants_past_the_deadline() {
    let home = tempfile::tempdir().unwrap();
    // The URI must address the literal directory without interpreting its delimiters.
    let data = home.path().join("data # %");
    let (store, path) = seed(&data);
    drop(store);
    let db = Connection::open(path).unwrap();
    for (id, deadline, state) in [
        ("a", NOW - 10, "unpublished"),
        ("b", NOW - 30, "unpublished"),
        ("c", NOW, "unpublished"),
        ("d", NOW + 1, "unpublished"),
        ("e", NOW - 100, "published"),
        ("f", NOW - 50, "expired"),
    ] {
        let container = serde_json::to_vec(&serde_json::json!({
            "record": {"kind": "fleet-grant/v1", "deliver_until_ms": deadline},
        }))
        .unwrap();
        db.execute(
            "INSERT INTO grant_card_outbox (grant_id, elicitation_id, container, state)
                    VALUES (?1, ?1, ?2, ?3)",
            params![id, container, state],
        )
        .unwrap();
    }
    drop(db);
    let findings = checked(&data, Mode::Quick);
    let finding = one(&findings, "fleet_outbox.expired", Severity::Warning);
    assert_eq!(value(finding, "count"), &EvidenceValue::Count(3));
    assert_eq!(
        value(finding, "oldest_deliver_until_ms"),
        &EvidenceValue::TimestampMs((NOW - 50) as u64)
    );
}

#[test]
fn full_check_finds_corruption_beyond_the_header_and_schema() {
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    drop(store);
    let db = Connection::open(&path).unwrap();
    db.execute_batch(
        "CREATE TABLE unrelated (value TEXT); INSERT INTO unrelated VALUES ('valid');",
    )
    .unwrap();
    let page: u64 = db
        .query_row(
            "SELECT rootpage FROM sqlite_schema WHERE name = 'unrelated'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let size: u64 = db
        .pragma_query_value(None, "page_size", |r| r.get(0))
        .unwrap();
    drop(db);
    let mut db = OpenOptions::new().write(true).open(path).unwrap();
    db.seek(SeekFrom::Start((page - 1) * size)).unwrap();
    db.write_all(&[0]).unwrap();
    drop(db);

    let quick = checked(home.path(), Mode::Quick);
    assert!(quick.is_empty());
    let findings = checked(home.path(), Mode::Full);
    let finding = one(&findings, "store.corrupt", Severity::Error);
    assert!(finding
        .summary()
        .contains("Backup & Restore in Alfonso Desktop"));
}

#[cfg(unix)]
#[test]
fn a_symlinked_store_is_not_read() {
    let home = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let (store, target) = seed(outside.path());
    drop(store);
    let dir = home.path().join("cortexkit/cingulate");
    fs::create_dir_all(&dir).unwrap();
    std::os::unix::fs::symlink(target, dir.join("store.db")).unwrap();
    assert!(check(home.path(), Mode::Full, NOW).is_err());
}
