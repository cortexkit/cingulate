use super::*;

fn hand_call(kind: CallKind) -> Call {
    Call {
        kind,
        run: None,
        json: true,
    }
}

#[test]
fn interrupted_restore_child() {
    let Some(root) = std::env::var_os("CINGULATE_TEST_RESTORE_CRASH") else {
        return;
    };
    let root = Path::new(&root);
    let result = execute(
        &hand_call(CallKind::TakeOver {
            folder: root.join("handoff"),
            replace: false,
        }),
        Some(&root.join("live")),
        ask_run,
        |_| {
            // Exit without unwinding or returning a last answer line.
            std::process::exit(91);
        },
    );
    panic!(
        "the restore did not reach the undo marker: {:?}",
        result.err()
    );
}

#[test]
fn cut_off_after_marker_can_be_undone_and_retried() {
    let area = tempfile::tempdir().unwrap();
    let home = area.path().join("live");
    let live = Live::at(Some(&home)).unwrap();
    drop(ConsentStore::open_for_restore(live.lock().unwrap()).unwrap());
    let saved = fs::read(&live.path).unwrap();
    let folder = area.path().join("handoff");
    let entry = folder.join("entry");
    create_private_dir(&entry).unwrap();
    let source = entry.join("store.db");
    drop(
        ConsentStore::open_for_restore(
            Live::from_descriptor(sqlite_descriptor(&source))
                .unwrap()
                .lock()
                .unwrap(),
        )
        .unwrap(),
    );
    Connection::open(source).unwrap().execute(
        "INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES('new',1,1,'{}')",
        [],
    ).unwrap();
    fs::write(
        folder.join("restore.json"),
        br#"{
      "format":"engram-restore/v1", "module":"cingulate", "run":"backup", "made_at_ms":1,
      "computer":{"name":"Study", "machine_id":"old"}, "this_computer":false,
      "entries":[{"id":"cingulate/store", "path":"entry", "read_at_ms":1}]
    }"#,
    )
    .unwrap();

    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "restore::tests::interrupted_restore_child"])
        .env("CINGULATE_TEST_RESTORE_CRASH", area.path())
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(91), "{status:?}");
    let undo = folder.join("undo-cingulate");
    assert!(undo.join("undo.json").is_file());
    assert_eq!(fs::read(&live.path).unwrap(), saved);
    assert_eq!(
        execute(
            &hand_call(CallKind::Undo {
                folder: undo.clone()
            }),
            Some(&home),
            ask_run,
            |_| Ok(())
        )
        .unwrap()
        .result,
        AnswerResult::Undone
    );
    assert_eq!(fs::read(&live.path).unwrap(), saved);
    let result = execute(
        &hand_call(CallKind::TakeOver {
            folder,
            replace: false,
        }),
        Some(&home),
        ask_run,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(result.comes_back[0].count, 1);
    assert_eq!(result.result, AnswerResult::Placed);
    assert_eq!(
        result.undo,
        Some(
            undo.with_file_name("undo-cingulate-2")
                .canonicalize()
                .unwrap()
        )
    );
}

fn sqlite_descriptor(path: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: MODULE_ID.into(),
        storage_namespace: "default".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    }
}

mod service;
