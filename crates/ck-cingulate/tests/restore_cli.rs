use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use cingulate_store::{ConsentStore, Isolation, StorageBackend, StorageDescriptor};
use cortexkit_lease::create_private_dir;
use cortexkit_restore::{answer::read_lines, call::Call};
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use tempfile::TempDir;

#[path = "restore_cli/handler.rs"]
mod handler;
#[cfg(unix)]
#[path = "restore_cli/service.rs"]
mod service;

const EXAMPLE: &str = include_str!("fixtures/restore-v1/restore.json");
const ANSWERS: &str = include_str!("fixtures/restore-v1/answers.jsonl");

struct Setup {
    _tmp: TempDir,
    home: PathBuf,
    folder: PathBuf,
    live: PathBuf,
    source: PathBuf,
    undo: PathBuf,
    handoff: Value,
}

impl Setup {
    fn new(same: bool) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("Users/New Name/data");
        let folder = tmp.path().join("Users/Old Name/backup #%");
        create_private_dir(&folder.join("data")).unwrap();
        let live =
            cortexkit_store_types::sqlite_store_path(home.to_str().unwrap(), "cingulate").into();
        let source = folder.join("data/store.db");
        let undo = folder.join("undo-cingulate");
        let mut handoff: Value = serde_json::from_str(EXAMPLE).unwrap();
        handoff["module"] = json!("cingulate");
        handoff["this_computer"] = json!(same);
        handoff["restore_run"] = json!("restore_1");
        handoff["from_a_later_version"] = json!({"ignore": true});
        handoff["entries"] = json!([
            {"id":"cingulate/store", "path":"data", "read_at_ms":1798286390000_i64, "to":"elsewhere", "format":"sqlite"}
        ]);
        let setup = Self {
            _tmp: tmp,
            home,
            folder,
            live,
            source,
            undo,
            handoff,
        };
        setup.describe(&setup.handoff);
        drop(open(&setup.source));
        setup
    }

    fn describe(&self, handoff: &Value) {
        fs::write(
            self.folder.join("restore.json"),
            serde_json::to_vec(handoff).unwrap(),
        )
        .unwrap();
    }

    fn command<I, S>(&self, args: I, status: i32) -> Vec<Value>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let args: Vec<_> = args
            .into_iter()
            .map(|arg| arg.as_ref().to_owned())
            .collect();
        let call = Call::parse(args.iter().cloned()).unwrap();
        let run = Command::new(env!("CARGO_BIN_EXE_ck-cingulate"))
            .env("XDG_DATA_HOME", &self.home)
            // Never the service of the computer that runs the tests.
            .env("SUBC_CONNECTION_FILE", self.connection_file())
            .arg("restore")
            .args(args)
            .output()
            .unwrap();
        let exit = run.status.code().expect("restore exit code");
        assert_eq!(exit, status, "{run:?}");
        assert_eq!(
            String::from_utf8_lossy(&run.stderr).contains("didn't confirm this restore"),
            !run.stderr.is_empty(),
            "{run:?}"
        );
        read_lines(run.stdout.as_slice(), &call, exit).expect("shared reader accepts the answer");
        let lines: Vec<Value> = String::from_utf8(run.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let (last, progress) = lines.split_last().expect("one answer");
        assert!(last["result"].is_string());
        assert!(progress
            .iter()
            .all(|line| line["progress"].is_object() && line.get("result").is_none()));
        lines
    }

    fn connection_file(&self) -> PathBuf {
        self._tmp.path().join("connection.json")
    }

    fn place(&self, status: i32) -> Vec<Value> {
        self.command([self.folder.as_os_str(), OsStr::new("--json")], status)
    }

    fn check(&self, status: i32) -> Value {
        self.command(
            [
                self.folder.as_os_str(),
                OsStr::new("--check"),
                OsStr::new("--json"),
            ],
            status,
        )
        .pop()
        .unwrap()
    }

    fn here(&self, status: i32) -> Value {
        self.command(["--here", "--json"], status).pop().unwrap()
    }

    fn undo(&self, folder: &Path, status: i32) -> Value {
        self.command(
            [
                OsStr::new("--undo"),
                folder.as_os_str(),
                OsStr::new("--json"),
            ],
            status,
        )
        .pop()
        .unwrap()
    }
}

fn open(path: &Path) -> ConsentStore {
    create_private_dir(path.parent().unwrap()).unwrap();
    ConsentStore::open(&descriptor(path), 0).unwrap().0
}

fn descriptor(path: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "cingulate".into(),
        storage_namespace: "default".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    }
}

fn entry(path: &Path, id: &str, body: &str) {
    Connection::open(path).unwrap().execute(
        "INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES (?1,100,1,?2)",
        params![id, body],
    ).unwrap();
}

fn ids(path: &Path) -> Vec<String> {
    let conn = Connection::open(path).unwrap();
    let mut statement = conn
        .prepare("SELECT elicitation_id FROM answer_history ORDER BY seq")
        .unwrap();
    statement
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn example(index: usize) -> Value {
    serde_json::from_str(ANSWERS.lines().nth(index).unwrap()).unwrap()
}

fn members(actual: &Value, example: &Value) {
    let keys = |value: &Value| {
        value
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(actual), keys(example));
}

#[test]
fn restore_cli_uses_fixture_members_and_another_users_folder() {
    let setup = Setup::new(false);
    entry(&setup.source, "saved-first", "{}");
    entry(&setup.source, "unreadable", "{");
    entry(&setup.source, "saved-last", "{}");
    let source_before = fs::read(&setup.source).unwrap();
    let check = setup.check(0);
    members(&check, &example(0));
    assert_eq!(check["result"], "would_place");
    assert_eq!(check["comes_back"], json!([{"what":"answers","count":2}]));
    assert_eq!(check["here_now"], json!([{"what":"answers","count":0}]));
    assert!(!setup.home.exists());
    assert!(!setup.undo.exists());

    let lines = setup.place(0);
    assert_eq!(
        lines.len(),
        1,
        "no bytes were copied, so no progress was made"
    );
    members(&lines[0], &example(2));
    assert_eq!(lines[0]["result"], "placed");
    assert_eq!(lines[0]["comes_back"], check["comes_back"]);
    assert_eq!(ids(&setup.live), ["saved-first", "saved-last"]);
    assert_eq!(fs::read(&setup.source).unwrap(), source_before);
    let undone = setup.undo(&setup.undo, 0);
    assert_eq!(undone["result"], "undone");
    assert!(!setup.live.exists());
    assert_eq!(setup.undo(&setup.undo, 0), undone);

    let wrong = Command::new(env!("CARGO_BIN_EXE_ck-cingulate"))
        .env("XDG_DATA_HOME", &setup.home)
        .args(["restore", "--check", "--json"])
        .output()
        .unwrap();
    assert_eq!(wrong.status.code(), Some(2));
    assert!(wrong.stdout.is_empty());
    assert!(!wrong.stderr.is_empty());
}

/// The restore can come before Approvals ever ran here. It then makes the store, and
/// Approvals opens only one with the module id and the namespace that the service gives it.
#[test]
fn approvals_opens_the_store_that_a_restore_made() {
    let setup = Setup::new(false);
    entry(&setup.source, "one", "{}");
    assert!(!setup.live.exists());
    setup.place(0);
    drop(open(&setup.live));
    assert_eq!(ids(&setup.live), ["one"]);
}

#[test]
fn restore_twice_keeps_the_first_undo_and_counts_only_new_answers() {
    let setup = Setup::new(false);
    drop(open(&setup.live));
    entry(&setup.live, "already-here", "{}");
    entry(&setup.source, "already-here", "{\"kind\":\"other\"}");
    entry(&setup.source, "new", "{}");
    let baseline = fs::read(&setup.live).unwrap();
    let checked = setup.check(0);
    assert_eq!(checked["comes_back"][0]["count"], 1);
    assert_eq!(checked["here_now"][0]["count"], 1);
    assert_eq!(checked["needs_bytes"], baseline.len() as u64);
    assert_eq!(fs::read(&setup.live).unwrap(), baseline);

    let placed = setup.place(0);
    assert_eq!(placed.len(), 2);
    members(&placed[0], &example(1));
    members(&placed[0]["progress"], &example(1)["progress"]);
    assert_eq!(
        placed.last().unwrap()["sentence"],
        "One answer comes back into the history."
    );
    assert_eq!(ids(&setup.live), ["already-here", "new"]);
    let marker = fs::read(setup.undo.join("undo.json")).unwrap();
    let second = setup.place(0).pop().unwrap();
    members(&second, &example(3));
    assert_eq!(second["result"], "nothing");
    assert_eq!(second["comes_back"][0]["count"], 0);
    assert_eq!(second["here_now"][0]["count"], 2);
    assert_eq!(fs::read(setup.undo.join("undo.json")).unwrap(), marker);
    assert_eq!(ids(&setup.live), ["already-here", "new"]);
    for _ in 0..2 {
        assert_eq!(setup.undo(&setup.undo, 0)["result"], "undone");
        assert_eq!(fs::read(&setup.live).unwrap(), baseline);
    }
}

#[test]
fn manual_undo_preserves_each_cycles_present_files_and_repeats_are_no_ops() {
    let setup = Setup::new(false);
    drop(open(&setup.live));
    entry(&setup.live, "original", "{}");
    entry_at(&setup.source);
    let first = setup.undo.clone();
    let second = setup.folder.join("undo-cingulate-2");
    let mut previous = Vec::new();
    for (undo, new_id) in [(&first, "first-cycle"), (&second, "second-cycle")] {
        let old = fs::read(&setup.live).unwrap();
        let answer = setup.place(0).pop().unwrap();
        assert_eq!(answer["result"], "placed");
        assert_eq!(
            Path::new(answer["undo"].as_str().unwrap())
                .canonicalize()
                .unwrap(),
            undo.canonicalize().unwrap()
        );
        entry(&setup.live, new_id, "{}");
        let mut files = vec![("store.db", fs::read(&setup.live).unwrap())];
        // Undo is a byte copy, so even sidecars that SQLite can't open must be kept.
        for name in ["store.db-wal", "store.db-shm", "store.db-journal"] {
            let bytes = format!("{new_id} {name}\0").into_bytes();
            fs::write(setup.live.with_file_name(name), &bytes).unwrap();
            files.push((name, bytes));
        }
        assert_eq!(setup.undo(undo, 0)["result"], "undone");
        assert_eq!(fs::read(&setup.live).unwrap(), old);
        for (name, _) in files.iter().skip(1) {
            assert!(!setup.live.with_file_name(name).exists());
        }
        previous.push((undo, files));

        entry(&setup.live, &format!("after-{new_id}"), "{}");
        let new_writes = fs::read(&setup.live).unwrap();
        assert_eq!(setup.undo(undo, 0)["result"], "undone");
        assert_eq!(fs::read(&setup.live).unwrap(), new_writes);
        for (folder, snapshot) in &previous {
            for (name, bytes) in snapshot {
                assert_eq!(
                    &fs::read(folder.join("taken-back").join(name)).unwrap(),
                    bytes
                );
            }
        }
    }
}

#[test]
fn named_manual_undo_folder_cannot_be_reused_after_copying_back() {
    let setup = Setup::new(false);
    let mut description = setup.handoff.clone();
    description["undo"] = json!(setup.undo);
    create_private_dir(&setup.undo.join("taken-back")).unwrap();
    setup.describe(&description);
    entry_at(&setup.source);
    assert_eq!(setup.check(1)["code"], "folder_unreadable");
    assert_eq!(setup.place(1).pop().unwrap()["code"], "folder_unreadable");
    assert!(!setup.home.exists());
    assert!(fs::read_dir(setup.undo.join("taken-back"))
        .unwrap()
        .next()
        .is_none());
}

#[test]
fn restore_refuses_bad_handoffs_before_touching_the_destination() {
    let setup = Setup::new(false);
    fs::remove_file(setup.folder.join("restore.json")).unwrap();
    assert_eq!(setup.check(1)["code"], "folder_unreadable");
    let mut bad = setup.handoff.clone();
    bad["module"] = json!("other");
    setup.describe(&bad);
    assert_eq!(setup.check(1)["code"], "other_module");
    bad = setup.handoff.clone();
    bad["format"] = json!("engram-restore/v2");
    setup.describe(&bad);
    assert_eq!(setup.check(1)["code"], "folder_unreadable");
    bad = setup.handoff.clone();
    bad.as_object_mut().unwrap().remove("entries");
    setup.describe(&bad);
    assert_eq!(setup.check(1)["code"], "folder_unreadable");
    for path in [
        "/data",
        "",
        "x/../data",
        "./data",
        "C:data",
        "data\\nested",
        "data:stream",
    ] {
        bad = setup.handoff.clone();
        bad["entries"][0]["path"] = json!(path);
        setup.describe(&bad);
        assert_eq!(setup.check(1)["code"], "folder_unreadable", "{path:?}");
    }
    create_private_dir(&setup.folder.join("other")).unwrap();
    create_private_dir(&setup.folder.join("data/nested")).unwrap();
    for (id, path) in [
        ("cingulate/store", "other"),
        ("other", "data"),
        ("other", "data/nested"),
    ] {
        bad = setup.handoff.clone();
        bad["entries"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":id,"path":path,"read_at_ms":1}));
        setup.describe(&bad);
        assert_eq!(setup.check(1)["code"], "folder_unreadable", "{id}, {path}");
    }
    for i in 0..4096 {
        let name = format!("entry-{i}");
        fs::create_dir(setup.folder.join(&name)).unwrap();
        if i == 0 {
            bad = setup.handoff.clone();
        }
        bad["entries"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":name,"path":name,"read_at_ms":1}));
    }
    assert!(serde_json::to_vec(&bad).unwrap().len() < 1024 * 1024);
    setup.describe(&bad);
    assert_eq!(setup.check(1)["code"], "folder_unreadable");
    bad = setup.handoff.clone();
    bad["unknown_text"] = json!("x".repeat(1024 * 1024));
    setup.describe(&bad);
    assert_eq!(setup.check(1)["code"], "folder_unreadable");
    assert!(!setup.home.exists());
}

#[cfg(unix)]
#[test]
fn restore_refuses_links_in_entries_and_undo_paths() {
    use std::os::unix::fs::symlink;

    let setup = Setup::new(false);
    symlink(setup.folder.join("data"), setup.folder.join("alias")).unwrap();
    let nested = setup.folder.join("data/nested");
    create_private_dir(&nested).unwrap();
    fs::copy(&setup.source, nested.join("store.db")).unwrap();
    for path in ["alias", "alias/nested"] {
        let mut bad = setup.handoff.clone();
        bad["entries"][0]["path"] = json!(path);
        setup.describe(&bad);
        assert_eq!(setup.check(1)["code"], "folder_unreadable");
    }
    let separate = setup._tmp.path().join("undo elsewhere");
    create_private_dir(&separate).unwrap();
    symlink(&separate, &setup.undo).unwrap();
    let mut bad = setup.handoff.clone();
    bad["undo"] = json!(setup.undo);
    setup.describe(&bad);
    assert_eq!(setup.place(1).pop().unwrap()["code"], "folder_unreadable");
    assert_eq!(setup.undo(&setup.undo, 1)["code"], "here_unreadable");
    assert!(!setup.home.exists());
}

#[test]
fn restore_checks_the_entry_digest_in_path_byte_order() {
    use sha2::{Digest, Sha256};

    let setup = Setup::new(false);
    let entry = setup.source.parent().unwrap();
    create_private_dir(&entry.join("a")).unwrap();
    fs::write(entry.join("a/file"), b"content").unwrap();
    fs::write(entry.join("a.txt"), b"before a/file").unwrap();
    entry_at(&setup.source);
    let rows = format!(
        "{:x}  a.txt\n{:x}  a/file\n{:x}  store.db\n",
        Sha256::digest(b"before a/file"),
        Sha256::digest(b"content"),
        Sha256::digest(fs::read(&setup.source).unwrap())
    );
    // The setup store also creates a lease. The backup would omit it.
    for file in fs::read_dir(entry).unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "lease") {
            fs::remove_file(path).unwrap();
        }
    }
    let mut description = setup.handoff.clone();
    description["entries"][0]["digest"] = json!(format!("{:x}", Sha256::digest(rows)));
    setup.describe(&description);
    assert_eq!(setup.check(0)["result"], "would_place");
    fs::write(entry.join("a/file"), b"changed").unwrap();
    assert_eq!(setup.check(1)["code"], "folder_unreadable");
    assert!(!setup.home.exists());
}

fn entry_at(path: &Path) {
    entry(path, "saved", "{}");
}

#[test]
fn restore_refuses_damage_and_a_floor_it_cannot_read() {
    let setup = Setup::new(false);
    entry_at(&setup.source);
    for name in ["store.db-wal", "store.db-journal"] {
        let file = setup.source.with_file_name(name);
        fs::write(&file, "unchecked data").unwrap();
        assert_eq!(setup.check(1)["code"], "folder_unreadable");
        fs::remove_file(file).unwrap();
    }
    fs::write(setup.source.with_file_name("store.db-shm"), "left over").unwrap();
    assert_eq!(setup.check(0)["result"], "would_place");
    fs::remove_file(setup.source.with_file_name("store.db-shm")).unwrap();
    // A page of a table that a restore never reads. Only quick_check sees that it's damaged.
    let sqlite = Connection::open(&setup.source).unwrap();
    let (page, size): (usize, usize) = sqlite
        .query_row(
            "SELECT rootpage, page_size FROM sqlite_master, pragma_page_size \
             WHERE name='elicitation_records'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    drop(sqlite);
    let whole = fs::read(&setup.source).unwrap();
    let mut damaged = whole.clone();
    damaged[(page - 1) * size..page * size].fill(0xff);
    fs::write(&setup.source, damaged).unwrap();
    assert_eq!(setup.check(1)["code"], "folder_unreadable");
    fs::write(&setup.source, whole).unwrap();
    assert_eq!(setup.check(0)["result"], "would_place");
    Connection::open(&setup.source).unwrap().execute_batch(
        "UPDATE cortexkit_schema_version SET version=99 WHERE namespace='cingulate' AND version=45;",
    ).unwrap();
    assert_eq!(setup.check(0)["result"], "would_place");
    Connection::open(&setup.source)
        .unwrap()
        .execute("UPDATE store_floor SET step=99", [])
        .unwrap();
    let refusal = setup.check(1);
    members(&refusal, &example(4));
    assert_eq!(refusal["code"], "update_required");
    fs::write(&setup.source, vec![0; 4096]).unwrap();
    assert_eq!(setup.check(1)["code"], "folder_unreadable");
    assert!(!setup.home.exists());
}

#[test]
fn restore_refuses_an_unconfirmed_run_and_a_missing_destination() {
    let setup = Setup::new(false);
    entry_at(&setup.source);
    for args in [
        vec![setup.folder.as_os_str(), OsStr::new("--check")],
        vec![setup.folder.as_os_str()],
        vec![OsStr::new("--undo"), setup.undo.as_os_str()],
        vec![OsStr::new("--here")],
    ] {
        let args = args
            .into_iter()
            .chain(["--run", "rr_1", "--json"].map(OsStr::new));
        assert_eq!(setup.command(args, 1).pop().unwrap()["code"], "run_unknown");
    }
    let out = Command::new(env!("CARGO_BIN_EXE_ck-cingulate"))
        .env_remove("XDG_DATA_HOME")
        .arg("restore")
        .arg(&setup.folder)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["code"],
        "no_destination"
    );
    assert!(!setup.home.exists());
    assert!(!setup.undo.exists());
}

#[test]
fn restore_uses_the_service_undo_folder_and_undo_never_opens_the_live_store() {
    let setup = Setup::new(false);
    let undo = setup._tmp.path().join("service undo");
    create_private_dir(&undo).unwrap();
    let mut description = setup.handoff.clone();
    description["undo"] = json!(undo);
    setup.describe(&description);
    assert_eq!(setup.undo(&undo, 0)["result"], "nothing");
    assert!(!setup.home.exists());

    drop(open(&setup.live));
    entry(&setup.live, "already-here", "{}");
    entry_at(&setup.source);
    let baseline = fs::read(&setup.live).unwrap();
    fs::write(undo.join("store.db"), "an incomplete copy").unwrap();
    assert_eq!(setup.undo(&undo, 0)["result"], "nothing");
    assert_eq!(fs::read(&setup.live).unwrap(), baseline);
    let answer = setup
        .command(
            [
                setup.folder.as_os_str(),
                OsStr::new("--replace"),
                OsStr::new("--json"),
            ],
            0,
        )
        .pop()
        .unwrap();
    assert_eq!(answer["result"], "placed");
    assert_eq!(
        Path::new(answer["undo"].as_str().unwrap())
            .canonicalize()
            .unwrap(),
        undo.canonicalize().unwrap()
    );
    assert_eq!(ids(&setup.live), ["already-here", "saved"]);
    assert!(!setup.undo.exists());
    assert_eq!(fs::read(undo.join("store.db")).unwrap(), baseline);
    // Even a database SQLite would refuse must be undoable.
    fs::write(&setup.live, "not a database").unwrap();
    assert_eq!(setup.undo(&undo, 0)["result"], "undone");
    assert_eq!(fs::read(&setup.live).unwrap(), baseline);
}

#[test]
fn restore_rejects_an_unsafe_or_damaged_undo_folder() {
    let setup = Setup::new(false);
    entry_at(&setup.source);
    drop(open(&setup.live));
    let baseline = fs::read(&setup.live).unwrap();
    let foreign = setup._tmp.path().join("private");
    create_private_dir(&foreign).unwrap();
    fs::write(foreign.join("my-file"), "leave me here").unwrap();
    let mut description = setup.handoff.clone();
    for path in [
        &foreign,
        setup.live.parent().unwrap(),
        &setup.live.parent().unwrap().join("inside"),
    ] {
        description["undo"] = json!(path);
        setup.describe(&description);
        assert_eq!(setup.place(1).pop().unwrap()["code"], "folder_unreadable");
        assert_eq!(setup.undo(path, 1)["code"], "here_unreadable");
    }
    assert_eq!(
        fs::read_to_string(foreign.join("my-file")).unwrap(),
        "leave me here"
    );
    assert_eq!(fs::read(&setup.live).unwrap(), baseline);

    let relative = setup.folder.join("undo-relative");
    create_private_dir(&relative).unwrap();
    description["undo"] = json!("undo-relative");
    setup.describe(&description);
    setup.place(0);
    let placed = fs::read(&setup.live).unwrap();
    let marker = relative.join("undo.json");
    let valid_marker = fs::read(&marker).unwrap();
    fs::write(&marker, "malformed").unwrap();
    assert_eq!(setup.undo(&relative, 1)["code"], "here_unreadable");
    fs::write(&marker, valid_marker).unwrap();
    let file = relative.join("store.db");
    fs::remove_file(&file).unwrap();
    assert_eq!(setup.undo(&relative, 1)["code"], "here_unreadable");
    fs::write(&file, "too short").unwrap();
    assert_eq!(setup.undo(&relative, 1)["code"], "here_unreadable");
    assert_eq!(fs::read(&setup.live).unwrap(), placed);
}

#[test]
fn a_running_module_refuses_check_place_and_undo() {
    let setup = Setup::new(false);
    entry_at(&setup.source);
    setup.place(0);
    let opened = open(&setup.live);
    assert_eq!(setup.place(1).pop().unwrap()["code"], "in_use");
    assert_eq!(setup.check(1)["code"], "in_use");
    assert_eq!(setup.undo(&setup.undo, 1)["code"], "in_use");
    drop(opened);
    assert_eq!(ids(&setup.live), ["saved"]);
}

#[test]
fn here_counts_the_answers_and_changes_nothing() {
    let setup = Setup::new(false);
    let nothing_here = json!([{"what":"answers","count":0}]);
    assert_eq!(setup.here(0)["here_now"], nothing_here);
    assert!(!setup.home.exists());

    let running = open(&setup.live);
    entry(&setup.live, "one", "{}");
    let found = setup.here(0);
    assert!(found.get("comes_back").is_none());
    assert_eq!(found["result"], "nothing");
    assert_eq!(found["here_now"], json!([{"what":"answers","count":1}]));
    drop(running);
    assert_eq!(setup.here(0), found);
}

#[test]
fn a_backup_takes_the_place_of_a_store_that_cannot_be_read_only_after_a_yes() {
    let unreadable = json!([{"what":"unreadable"}]);
    let setup = Setup::new(true);
    entry_at(&setup.source);
    let source = open(&setup.source);
    source
        .enqueue_grant_revoke("holder", "taken-back", None, 100)
        .unwrap();
    drop(source);

    drop(open(&setup.live));
    let whole = fs::read(&setup.live).unwrap();
    // A header and most pages are fine, but one page isn't.
    let mut one_page = whole.clone();
    let end = one_page.len();
    one_page[end - 4096..].fill(0xff);
    for damaged in [b"not a database".to_vec(), one_page] {
        fs::write(&setup.live, &damaged).unwrap();
        assert_eq!(setup.here(0)["here_now"], unreadable);
        let checked = setup.check(0);
        assert_eq!(checked["result"], "would_place");
        assert_eq!(checked["here_now"], unreadable);
        assert_eq!(checked["comes_back"][0]["count"], 1);

        let refused = setup.place(1).pop().unwrap();
        assert_eq!(refused["code"], "would_delete");
        assert_eq!(refused["here_now"], unreadable);
        assert_eq!(fs::read(&setup.live).unwrap(), damaged);
        assert!(!setup.undo.exists());

        let replace = [
            setup.folder.as_os_str(),
            "--replace".as_ref(),
            "--json".as_ref(),
        ];
        let placed = setup.command(replace, 0).pop().unwrap();
        assert_eq!(placed["result"], "placed");
        assert_eq!(placed["here_now"], unreadable);
        assert_eq!(ids(&setup.live), ["saved"]);
        let here = open(&setup.live);
        assert_eq!(here.grant_revokes_due(i64::MAX).unwrap().len(), 1);
        assert_eq!(
            here.went_back_notice().unwrap().unwrap().to_ms,
            1798286390000
        );
        drop(here);
        assert_eq!(
            setup.here(0)["here_now"],
            json!([{"what":"answers","count":1}])
        );

        assert_eq!(setup.undo(&setup.undo, 0)["result"], "undone");
        assert_eq!(fs::read(&setup.live).unwrap(), damaged);
        fs::remove_dir_all(&setup.undo).unwrap();
    }
}

/// The newest answers are in the log of a database that is gone or empty. They can't be
/// read, so a person has to agree before the backup takes their place.
#[test]
fn a_log_without_its_database_is_data_that_cannot_be_read() {
    let unreadable = json!([{"what":"unreadable"}]);
    let setup = Setup::new(true);
    entry_at(&setup.source);
    drop(open(&setup.live));
    let log = setup.live.with_file_name("store.db-wal");
    for empty in [false, true] {
        let _ = fs::remove_file(&setup.live);
        if empty {
            fs::write(&setup.live, "").unwrap();
        }
        fs::write(&log, [7; 5000]).unwrap();
        assert_eq!(setup.here(0)["here_now"], unreadable);
        assert_eq!(setup.check(0)["here_now"], unreadable);
        assert_eq!(setup.place(1).pop().unwrap()["code"], "would_delete");
        assert_eq!(fs::read(&log).unwrap(), [7; 5000]);

        let replace = [
            setup.folder.as_os_str(),
            "--replace".as_ref(),
            "--json".as_ref(),
        ];
        assert_eq!(setup.command(replace, 0).pop().unwrap()["result"], "placed");
        assert_eq!(ids(&setup.live), ["saved"]);

        assert_eq!(setup.undo(&setup.undo, 0)["result"], "undone");
        assert_eq!(fs::read(&log).unwrap(), [7; 5000]);
        assert_eq!(setup.live.exists(), empty);
        fs::remove_dir_all(&setup.undo).unwrap();
    }
}

/// The power can go between two of the files that a restore removes.
#[test]
fn a_restore_that_was_cut_while_it_removed_a_damaged_store_can_be_finished() {
    let setup = Setup::new(true);
    entry_at(&setup.source);
    drop(open(&setup.live));
    let log = setup.live.with_file_name("store.db-wal");
    fs::write(&setup.live, "not a database").unwrap();
    let replace = [
        setup.folder.as_os_str(),
        "--replace".as_ref(),
        "--json".as_ref(),
    ];
    assert_eq!(setup.command(replace, 0).pop().unwrap()["result"], "placed");

    // What the cut leaves: the copy for the undo is whole, and only the log is still here.
    fs::remove_file(&setup.live).unwrap();
    fs::write(&log, [7; 5000]).unwrap();
    assert_eq!(setup.command(replace, 0).pop().unwrap()["result"], "placed");
    assert_eq!(ids(&setup.live), ["saved"]);

    // The undo still brings back what was there before the first attempt.
    assert_eq!(setup.undo(&setup.undo, 0)["result"], "undone");
    assert_eq!(fs::read(&setup.live).unwrap(), b"not a database");
}

/// The file is a database, but not one of Approvals, so nobody can say what it holds.
#[test]
fn a_store_that_is_not_ours_is_left_alone() {
    let setup = Setup::new(false);
    entry_at(&setup.source);
    create_private_dir(setup.live.parent().unwrap()).unwrap();
    let foreign = Connection::open(&setup.live).unwrap();
    foreign.execute_batch("CREATE TABLE other (id)").unwrap();
    drop(foreign);
    let before = fs::read(&setup.live).unwrap();
    assert_eq!(setup.here(1)["code"], "here_unreadable");
    let replace = [
        setup.folder.as_os_str(),
        "--replace".as_ref(),
        "--json".as_ref(),
    ];
    let refused = setup.command(replace, 1).pop().unwrap();
    assert_eq!(refused["code"], "here_unreadable");
    assert_eq!(fs::read(&setup.live).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn restore_creates_private_files_and_refuses_a_nonprivate_undo_folder() {
    use std::os::unix::fs::PermissionsExt;

    let setup = Setup::new(false);
    entry_at(&setup.source);
    drop(open(&setup.live));
    create_private_dir(&setup.undo).unwrap();
    fs::set_permissions(&setup.undo, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(setup.place(1).pop().unwrap()["code"], "folder_unreadable");
    assert_eq!(setup.undo(&setup.undo, 1)["code"], "here_unreadable");
    fs::remove_dir(&setup.undo).unwrap();
    setup.place(0);
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&setup.undo), 0o700);
    assert_eq!(mode(setup.live.parent().unwrap()), 0o700);
    assert_eq!(mode(&setup.live), 0o600);
    assert_eq!(mode(&setup.undo.join("store.db")), 0o600);
    assert_eq!(mode(&setup.undo.join("undo.json")), 0o600);
    setup.undo(&setup.undo, 0);
    assert_eq!(mode(&setup.live), 0o600);
}

#[test]
fn restore_keeps_newer_device_names_without_bringing_back_cards_or_app_features() {
    let setup = Setup::new(false);
    entry_at(&setup.source);
    drop(open(&setup.live));
    let live = Connection::open(&setup.live).unwrap();
    let source = Connection::open(&setup.source).unwrap();
    live.execute_batch("INSERT INTO device_names VALUES('first','Here first','computer',2),('second','Here second','phone',1)").unwrap();
    source.execute_batch("INSERT INTO device_names VALUES('first','Backup first','phone',1),('second','Backup second','computer',2),('third','Backup third','app',1)").unwrap();
    source.execute_batch(
        "INSERT INTO app_features(device,kind,features_json,seen_at_ms) VALUES('this_computer','desktop','[\"old-feature\"]',1);
         INSERT INTO elicitation_records(elicitation_id,owner,state,settled_at_ms) VALUES('answered-card','test','answered',1);
         INSERT INTO elicitation_answers(elicitation_id,owner,settled_at_ms) VALUES('answered-card','test',1);",
    ).unwrap();
    drop(source);
    drop(live);
    setup.place(0);
    let live = Connection::open(&setup.live).unwrap();
    let names: String = live
        .query_row(
            "SELECT group_concat(name, ', ' ORDER BY fingerprint) FROM device_names",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(names, "Here first, Backup second, Backup third");
    for table in ["app_features", "elicitation_records", "elicitation_answers"] {
        let rows: i64 = live
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 0, "{table}");
    }
    // The names that the backup has are all here now, or newer.
    drop(live);
    assert_eq!(setup.check(0)["result"], "nothing");
}

#[test]
fn restore_rolls_back_history_when_the_merge_fails_later() {
    let setup = Setup::new(false);
    entry_at(&setup.source);
    drop(open(&setup.live));
    Connection::open(&setup.source)
        .unwrap()
        .execute(
            "INSERT INTO device_names VALUES('name','Study','computer',1)",
            [],
        )
        .unwrap();
    Connection::open(&setup.live).unwrap().execute_batch(
        "CREATE TRIGGER stop_restore BEFORE INSERT ON device_names BEGIN SELECT RAISE(FAIL, 'test write failure'); END;",
    ).unwrap();
    let lines = setup.place(1);
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1]["result"], "refused");
    assert_eq!(lines[1]["code"], "here_unreadable");
    assert!(ids(&setup.live).is_empty());
    assert!(setup.undo.join("undo.json").exists());
}
