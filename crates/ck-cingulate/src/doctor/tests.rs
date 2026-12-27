use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Seek, SeekFrom, Write},
    process::{Child, Command, Stdio},
    time::SystemTime,
};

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
    let lists = [causes::LIST, cortexkit_store::causes::LIST].map(|list| list.to_list());
    for finding in &findings {
        // The library words what it can't read. All other findings are Approvals' own.
        let ours = !matches!(finding.id().as_str(), "store.in_use" | "store.not_checked");
        assert_eq!(!finding.causes().is_empty(), ours, "{finding:?}");
        for cause in finding.causes() {
            let owner = cause.module.as_deref().unwrap_or(MODULE_ID);
            let list = lists.iter().find(|list| list.owner == owner).unwrap();
            list.allows(cause).unwrap();
        }
    }
    findings
}

fn codes(finding: &Finding) -> Vec<&str> {
    (finding.causes().iter())
        .map(|cause| cause.code.as_str())
        .collect()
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
    assert_eq!(codes(&findings[0]), ["never_started"]);
    assert_eq!(findings.len(), 1);
    assert!(!home.path().join("cortexkit/cingulate").exists());
    drop(store);
}

const CHILD_ROLE: &str = "CINGULATE_DOCTOR_TEST_CHILD_ROLE";
const CHILD_HOME: &str = "CINGULATE_DOCTOR_TEST_CHILD_HOME";
const CHILD_SQL: &str = "CINGULATE_DOCTOR_TEST_CHILD_SQL";

/// Runs a role when a test below starts this test binary again. In an ordinary
/// test run the variable is unset and this test does nothing.
#[test]
fn store_child_process() {
    let Some(role) = std::env::var_os(CHILD_ROLE) else {
        return;
    };
    let role = role.to_str().unwrap();
    let home = PathBuf::from(std::env::var_os(CHILD_HOME).unwrap());
    match role {
        "hold" => {
            // Keep the lease and store open, with one committed row in the -wal file.
            let (store, _) = ConsentStore::open(&descriptor(&home), NOW).unwrap();
            store
                .enqueue_revoke(
                    "entorhinal",
                    "running-grant",
                    None,
                    NOW - STALE_REVOKE_MS - 10,
                    None,
                    None,
                )
                .unwrap();
            println!("\nready");
            io::stdout().flush().unwrap();
            let mut line = String::new();
            io::stdin().read_line(&mut line).unwrap();
            drop(store);
        }
        "sql" => {
            let sql = std::env::var(CHILD_SQL).unwrap();
            let db = cortexkit_store_types::sqlite_store_path(home.to_str().unwrap(), MODULE_ID);
            let conn = Connection::open(db).unwrap();
            conn.execute_batch(&sql).unwrap();
            println!("\nready");
            io::stdout().flush().unwrap();
            let mut line = String::new();
            io::stdin().read_line(&mut line).unwrap();
            // End without closing or checkpointing the connection.
            std::process::exit(0);
        }
        _ => panic!("unknown child role {role}"),
    }
}

/// A process this test started. Dropping it ends and reaps only that process.
struct TestChild(Child);

impl TestChild {
    fn start(home: &Path, role: &str, sql: Option<&str>) -> Self {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "doctor::tests::store_child_process",
                "--nocapture",
            ])
            .env(CHILD_HOME, home)
            .env(CHILD_ROLE, role)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if let Some(sql) = sql {
            command.env(CHILD_SQL, sql);
        }
        let child = command.spawn().expect("start child process");
        let mut running = Self(child);
        let mut reader = BufReader::new(running.0.stdout.as_mut().unwrap());
        let mut seen = Vec::new();
        let mut ready = false;
        for line in reader.by_ref().lines() {
            let line = line.unwrap();
            if line == "ready" {
                ready = true;
                break;
            }
            seen.push(line);
        }
        if !ready {
            seen.extend(reader.lines().map(|line| line.unwrap()));
            panic!("child process ended before it was ready: {seen:?}");
        }
        running
    }

    fn close_stdin_and_wait(mut self) {
        drop(self.0.stdin.take());
        let status = self.0.wait().unwrap();
        assert!(status.success(), "child process failed: {status}");
    }
}

impl Drop for TestChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Commits `sql` into the `-wal` file from a real child process and ends that
/// process without closing its store.
fn ended_without_closing(home: &Path, sql: &str) {
    TestChild::start(home, "sql", Some(sql)).close_stdin_and_wait();
}

type Snapshot = BTreeMap<PathBuf, (u64, Vec<SystemTime>, Option<Vec<u8>>)>;

/// Every entry's name, size, times and contents, plus the folder's own size and
/// times. Where Windows refuses to read bytes behind another process's byte
/// lock, contents are `None`.
fn snapshot(folder: &Path) -> Snapshot {
    let mut paths: Vec<_> = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.push(folder.into());
    paths
        .into_iter()
        .map(|path| {
            let metadata = fs::metadata(&path).unwrap();
            let mut times = vec![metadata.modified().unwrap()];
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                times.push(
                    SystemTime::UNIX_EPOCH
                        + Duration::new(metadata.ctime() as u64, metadata.ctime_nsec() as u32),
                );
            }
            times.extend(metadata.created());
            let contents = if metadata.is_dir() {
                Some(Vec::new())
            } else {
                match fs::read(&path) {
                    Ok(bytes) => Some(bytes),
                    Err(error) if cfg!(windows) && error.raw_os_error() == Some(33) => None,
                    Err(error) => panic!("{}: {error}", path.display()),
                }
            };
            (path, (metadata.len(), times, contents))
        })
        .collect()
}

#[test]
fn a_store_left_by_an_ended_process_is_checked_with_its_newest_wal_rows() {
    let home = tempfile::tempdir().unwrap();
    // URI delimiters in the folder name must not break the WAL read either.
    let data = home.path().join("data # %");
    let cutoff = NOW - STALE_REVOKE_MS;
    {
        let (store, path) = seed(&data);
        drop(store);
        let db = Connection::open(&path).unwrap();
        revoke(&db, 1, "entorhinal", cutoff - 200, None);
        drop(db);
    }
    let dir = data.join("cortexkit").join(MODULE_ID);
    assert!(
        fs::read_dir(&dir).unwrap().any(|entry| entry
            .unwrap()
            .path()
            .extension()
            .is_some_and(|ext| ext == "lease")),
        "a lease file stays beside the store"
    );
    ended_without_closing(
        &data,
        &format!(
            "INSERT INTO grant_revokes (revoke_id, module, grant_id, requested_at_ms, confirmed_at_ms)
             VALUES ('revoke-2', 'hippocampus', 'grant-2', {}, NULL)",
            cutoff - 100
        ),
    );
    assert!(fs::metadata(dir.join("store.db-wal")).unwrap().len() > 0);
    assert!(dir.join("store.db-shm").exists());

    let before = snapshot(&dir);
    for mode in [Mode::Quick, Mode::Full] {
        let findings = checked(&data, mode);
        assert_eq!(findings.len(), 1, "{mode:?}: {findings:?}");
        let finding = one(&findings, "revokes.stale", Severity::Warning);
        assert_eq!(value(finding, "count"), &EvidenceValue::Count(2));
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
        assert_eq!(snapshot(&dir), before);
    }
}

#[test]
fn a_store_held_by_a_running_process_is_not_read() {
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    drop(store);
    let dir = path.parent().unwrap();

    let child = TestChild::start(home.path(), "hold", None);
    assert!(dir.join("store.db-wal").exists());
    assert!(dir.join("store.db-shm").exists());
    let before = snapshot(dir);
    for mode in [Mode::Quick, Mode::Full] {
        let findings = checked(home.path(), mode);
        assert_eq!(findings.len(), 1, "{mode:?}: {findings:?}");
        let finding = one(&findings, "store.in_use", Severity::Info);
        assert_eq!(finding.summary(), NotRead::InUse.finding().summary());
        assert_eq!(snapshot(dir), before);
    }
    child.close_stdin_and_wait();

    // Once the holder closes the store, its newest row is checked and reported.
    let findings = checked(home.path(), Mode::Quick);
    assert!(!findings.iter().any(|f| f.id().as_str() == "store.in_use"));
    let finding = one(&findings, "revokes.stale", Severity::Warning);
    assert_eq!(value(finding, "count"), &EvidenceValue::Count(1));
}

#[test]
fn the_check_creates_deletes_or_changes_no_file_in_the_folder() {
    let home = tempfile::tempdir().unwrap();
    let before = snapshot(home.path());
    let missing = checked(home.path(), Mode::Quick);
    one(&missing, "store.missing", Severity::Info);
    assert_eq!(snapshot(home.path()), before);

    let (store, path) = seed(home.path());
    drop(store);
    let dir = path.parent().unwrap();

    let before = snapshot(dir);
    for mode in [Mode::Quick, Mode::Full] {
        assert!(checked(home.path(), mode).is_empty());
        assert_eq!(snapshot(dir), before);
    }

    // Without -shm, reading the -wal would create a file or delete the log, so
    // the store must be left untouched and reported as not checked.
    ended_without_closing(
        home.path(),
        "INSERT INTO grant_revokes (revoke_id, module, grant_id, requested_at_ms, confirmed_at_ms)
         VALUES ('revoke-wal', 'entorhinal', 'grant-wal', 1, NULL)",
    );
    assert!(fs::metadata(dir.join("store.db-wal")).unwrap().len() > 0);
    fs::remove_file(dir.join("store.db-shm")).unwrap();
    let before = snapshot(dir);
    for mode in [Mode::Quick, Mode::Full] {
        let findings = checked(home.path(), mode);
        assert_eq!(findings.len(), 1);
        let finding = one(&findings, "store.not_checked", Severity::Info);
        assert_eq!(
            finding.summary(),
            NotRead::LogNeedsWrite.finding().summary()
        );
        assert_eq!(snapshot(dir), before);
    }
}

#[test]
fn a_damaged_store_of_a_stopped_module_is_reported() {
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    drop(store);
    let dir = path.parent().unwrap();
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

    ended_without_closing(
        home.path(),
        "INSERT INTO grant_revokes (revoke_id, module, grant_id, requested_at_ms, confirmed_at_ms)
         VALUES ('revoke-wal', 'entorhinal', 'grant-wal', 1, NULL)",
    );
    assert!(fs::metadata(dir.join("store.db-wal")).unwrap().len() > 0);
    {
        let mut file = OpenOptions::new().write(true).open(&path).unwrap();
        file.seek(SeekFrom::Start((page - 1) * size)).unwrap();
        file.write_all(&[0]).unwrap();
    }

    let before = snapshot(dir);
    let findings = checked(home.path(), Mode::Full);
    let finding = one(&findings, "store.corrupt", Severity::Error);
    assert_eq!(codes(finding), ["database_damaged"]);
    assert!(finding
        .summary()
        .contains("The Approvals page in CortexKit's guide"));
    assert!(!findings.iter().any(|f| f.id().as_str() == "store.in_use"));
    assert_eq!(snapshot(dir), before);
}

#[test]
fn a_store_of_a_newer_version_with_a_wal_is_reported() {
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    drop(store);
    let dir = path.parent().unwrap();

    ended_without_closing(
        home.path(),
        "INSERT INTO cortexkit_schema_version VALUES ('cingulate', 10000, 0);
         UPDATE store_floor SET step=10000;",
    );
    assert!(fs::metadata(dir.join("store.db-wal")).unwrap().len() > 0);

    let before = snapshot(dir);
    for mode in [Mode::Quick, Mode::Full] {
        let findings = checked(home.path(), mode);
        assert_eq!(findings.len(), 1, "{mode:?}: {findings:?}");
        let finding = one(&findings, "store.newer_than_program", Severity::Error);
        assert_eq!(
            value(finding, "stored_version"),
            &EvidenceValue::Version("10000".into())
        );
        assert_eq!(
            value(finding, "newest_known_version"),
            &EvidenceValue::Version(MIGRATIONS.last().unwrap().version.to_string())
        );
        assert_eq!(snapshot(dir), before);
    }
}

#[test]
fn a_lone_shm_file_does_not_mean_the_store_is_in_use() {
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    drop(store);
    let dir = path.parent().unwrap();
    fs::write(dir.join("store.db-shm"), []).unwrap();

    let before = snapshot(dir);
    for mode in [Mode::Quick, Mode::Full] {
        assert!(checked(home.path(), mode).is_empty());
        assert_eq!(snapshot(dir), before);
    }

    // The header check still applies when the store is not in use.
    fs::write(&path, b"not a SQLite header").unwrap();
    for mode in [Mode::Quick, Mode::Full] {
        let findings = checked(home.path(), mode);
        assert_eq!(findings.len(), 1, "{mode:?}: {findings:?}");
        one(&findings, "store.corrupt", Severity::Error);
    }
}

#[test]
fn a_store_that_sqlite_cannot_read_is_reported_by_both_checks() {
    let home = tempfile::tempdir().unwrap();
    let (store, path) = seed(home.path());
    drop(store);
    // The file's header is right, but the list of tables behind it isn't.
    let mut file = OpenOptions::new().write(true).open(&path).unwrap();
    file.seek(SeekFrom::Start(100)).unwrap();
    file.write_all(&[0xff; 64]).unwrap();
    drop(file);
    for mode in [Mode::Quick, Mode::Full] {
        let findings = checked(home.path(), mode);
        assert_eq!(findings.len(), 1, "{mode:?}: {findings:?}");
        one(&findings, "store.corrupt", Severity::Error);
    }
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
    // The newer version left a store that this one can use.
    assert!(checked(home.path(), Mode::Quick).is_empty());
    db.execute("UPDATE store_floor SET step=10000", []).unwrap();
    drop(db);
    let findings = checked(home.path(), Mode::Quick);
    let finding = one(&findings, "store.newer_than_program", Severity::Error);
    assert_eq!(codes(finding), ["database_newer"]);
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
    // On a Mac the usual folder for temporary files has a name that looks like a secret.
    let home = tempfile::tempdir_in("/tmp").unwrap();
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
    assert_eq!(
        finding.causes(),
        [causes::database_open_to_others(dir.to_str())]
    );
}

#[cfg(unix)]
#[test]
fn a_folder_that_looks_like_a_secret_is_left_out_and_the_cause_stays() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir_in("/tmp").unwrap();
    let home = temp.path().join("0123456789abcdef".repeat(4));
    fs::create_dir(&home).unwrap();
    let (store, path) = seed(&home);
    drop(store);
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o720)).unwrap();
    let findings = checked(&home, Mode::Quick);
    let finding = one(&findings, "permissions.not_owner_only", Severity::Warning);
    assert_eq!(finding.causes(), [causes::database_open_to_others(None)]);
}

/// A sentence can't have every folder, but it can do without one.
#[test]
fn a_folder_that_no_sentence_can_have_is_left_out_of_its_cause() {
    let named = |folder: &str| causes::database_open_to_others(Some(folder)).to_json_value();
    assert_eq!(
        named("/home/zoe/data")["values"],
        serde_json::json!({"folder": "/home/zoe/data"})
    );
    for folder in ["x".repeat(401), "/home/a\nb".into()] {
        let cause = named(&folder);
        assert_eq!(cause["code"], "database_open_to_others");
        assert!(cause.get("values").is_none(), "{cause}");
    }
    // The library refuses a cause with a name that looks like a secret, and the finding stays.
    let plain = missing();
    let folder = format!("/home/{}", "0123456789abcdef".repeat(4));
    let secret = causes::database_open_to_others(Some(&folder));
    assert_eq!(because(plain.clone(), vec![secret]), plain);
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
    assert_eq!(
        finding.causes(),
        [
            causes::removals_waiting("entorhinal", 2),
            causes::removals_waiting("hippocampus", 1),
        ]
    );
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
    let first: Vec<_> = (1..=8)
        .map(|i| causes::removals_waiting(&format!("holder-{i:02}"), 1))
        .collect();
    assert_eq!(finding.causes(), first);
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
    assert_eq!(finding.causes(), [causes::permissions_expired(3)]);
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
        .contains("The Approvals page in CortexKit's guide"));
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
