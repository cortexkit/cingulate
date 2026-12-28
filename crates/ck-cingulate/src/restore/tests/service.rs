use serde_json::{json, Value};

use super::*;

const RUN: &str = "rr_example";

struct Setup {
    root: tempfile::TempDir,
    folder: PathBuf,
    undo: PathBuf,
    home: PathBuf,
    live: Live,
}

impl Setup {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().join("handoff");
        let undo = root.path().join("undo");
        let home = root.path().join("default-home");
        let live = Live::at(Some(&home)).unwrap();
        let backup = folder.join("entry/store.db");
        create_private_dir(&undo).unwrap();
        let source = Live::from_descriptor(sqlite_descriptor(&backup)).unwrap();
        drop(ConsentStore::open_for_restore(source.lock().unwrap()).unwrap());
        Connection::open(&backup).unwrap().execute(
            "INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES('saved',1,1,'{}')",
            [],
        ).unwrap();
        let setup = Self {
            root,
            folder,
            undo,
            home,
            live,
        };
        setup.write_document(true);
        setup
    }

    fn write_document(&self, named_undo: bool) {
        let mut document = json!({
            "format":"engram-restore/v1", "module":"cingulate", "run":"0123456789abcdef0123456789abcdef",
            "restore_run":RUN, "made_at_ms":1, "this_computer":false,
            "computer":{"name":"Study", "machine_id":"old"},
            "entries":[{"id":"cingulate/store", "path":"entry", "read_at_ms":1}]
        });
        if named_undo {
            document["undo"] = json!(self.undo);
        }
        fs::write(
            self.folder.join("restore.json"),
            serde_json::to_vec(&document).unwrap(),
        )
        .unwrap();
    }

    fn reply(&self, phase: &str, plan_names_damage_for: Option<&str>) -> Value {
        let modules = plan_names_damage_for.into_iter().map(|module| json!({
            "module":module, "how":"command", "version":"1.0.0", "lost_here":[{"what":"unreadable"}]
        })).collect::<Vec<_>>();
        let plan = json!({
            "schema":"cortexkit.restore-plan/v1", "this_computer":false, "joined":false,
            "lost":{"name":"Study", "machine_id":"old"}, "here":{"machine_id":"new"},
            "backup":{"account_id":"account","device":"old","manifest_id":"backup","commit_hash":"a".repeat(64),"made_at_ms":1},
            "modules":modules
        });
        self.reply_with(phase, plan)
    }

    fn reply_with(&self, phase: &str, plan: Value) -> Value {
        let digest = Plan::from_value(plan.clone())
            .unwrap()
            .canonical_digest()
            .unwrap();
        json!({
            "op":"restore.run", "run":RUN, "state":"running", "confirmed_at_ms":2,
            "plan_sha256":digest, "plan":plan,
            "step":{"module":"cingulate", "phase":phase, "folder":self.folder.join("."), "undo":self.undo,
                    "document_sha256":cortexkit_restore::folder::restore_json_sha256(&self.folder).unwrap()}
        })
    }

    fn place_kind(&self) -> CallKind {
        CallKind::TakeOver {
            folder: self.folder.clone(),
            replace: false,
        }
    }

    fn check_kind(&self) -> CallKind {
        CallKind::Check {
            folder: self.folder.clone(),
        }
    }

    fn request(&self, kind: CallKind, reply: &Value) -> Answer {
        let call = Call {
            kind,
            run: Some(RUN.into()),
            json: true,
        };
        execute(
            &call,
            Some(&self.home),
            |run| {
                assert_eq!(run, RUN);
                Ok(reply.clone())
            },
            |_| Ok(()),
        )
        .unwrap_or_else(Refusal::answer)
    }
}

#[test]
fn service_rejects_mismatched_or_inactive_steps_before_writing() {
    let setup = Setup::new();
    let other = setup.root.path().join("other");
    create_private_dir(&other).unwrap();
    let valid = setup.reply("place", None);
    for (field, value) in [
        ("/step/module", json!("other")),
        ("/step/phase", json!("check")),
        ("/step/folder", json!(other)),
        ("/step/undo", json!(other)),
        ("/step/document_sha256", json!("0".repeat(64))),
        ("/state", json!("finished")),
        ("/state", json!("stopped")),
        ("/state", json!("expired")),
        ("/run", json!("rr_other")),
        ("/plan_sha256", json!("0".repeat(64))),
    ] {
        let mut reply = valid.clone();
        *reply.pointer_mut(field).unwrap() = value.clone();
        let answer = setup.request(setup.place_kind(), &reply);
        assert_eq!(answer.code, "run_unknown", "{field}: {value}");
        assert!(!setup.home.exists());
        assert!(fs::read_dir(&setup.undo).unwrap().next().is_none());
        assert!(fs::read_dir(&other).unwrap().next().is_none());
    }
    assert_eq!(
        setup.request(setup.place_kind(), &valid).result,
        AnswerResult::Placed
    );
}

/// Otherwise the answers would come back under the name of a computer that the
/// person wasn't asked about.
#[test]
fn a_backup_from_another_source_than_the_plan_names_is_refused() {
    let setup = Setup::new();
    let write = |computer: Option<&str>, same: bool| {
        let path = setup.folder.join("restore.json");
        let mut document: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        document["this_computer"] = json!(same);
        document["computer"] = match computer {
            Some(id) => json!({"name":"Study", "machine_id":id}),
            None => json!({"name":"Study"}),
        };
        fs::write(path, serde_json::to_vec(&document).unwrap()).unwrap();
    };
    let plan = |lost: Option<&str>, same: bool| {
        let mut plan = setup.reply("check", None)["plan"].clone();
        plan["this_computer"] = json!(same);
        match lost {
            Some(id) => plan["lost"]["machine_id"] = json!(id),
            None => drop(plan.as_object_mut().unwrap().remove("lost")),
        }
        setup.reply_with("check", plan)
    };
    for (source, here, lost, same) in [
        (Some("old"), false, None, false),
        (None, false, Some("old"), false),
        (Some("other"), false, Some("old"), false),
        (Some("old"), false, Some("old"), true),
        (Some("old"), true, Some("old"), false),
        (None, true, None, true),
    ] {
        write(source, here);
        let answer = setup.request(setup.check_kind(), &plan(lost, same));
        assert_eq!(
            answer.code, "folder_unreadable",
            "{source:?} {here}, {lost:?} {same}"
        );
    }
    for (source, lost, same) in [
        (Some("old"), Some("old"), false),
        (None, None, false),
        // The lost entry of a computer's own backup is an older one of the same computer.
        (Some("here"), None, true),
        (Some("here"), Some("old"), true),
    ] {
        write(source, same);
        let answer = setup.request(setup.check_kind(), &plan(lost, same));
        assert_eq!(
            answer.result,
            AnswerResult::WouldPlace,
            "{source:?}, {lost:?} {same}"
        );
    }
}

#[test]
fn service_check_and_place_require_both_step_folders() {
    let setup = Setup::new();
    for phase in ["check", "place"] {
        for field in ["folder", "undo"] {
            let mut reply = setup.reply(phase, None);
            reply["step"].as_object_mut().unwrap().remove(field);
            let kind = if phase == "check" {
                setup.check_kind()
            } else {
                setup.place_kind()
            };
            assert_eq!(
                setup.request(kind, &reply).code,
                "run_unknown",
                "{phase} without {field}"
            );
            assert!(!setup.home.exists());
            assert!(fs::read_dir(&setup.undo).unwrap().next().is_none());
        }
    }
}

#[test]
fn service_here_does_not_read_handoffs_and_undo_reads_only_its_own_folder() {
    let setup = Setup::new();
    let here = setup.reply("here", None);
    let place = setup.reply("place", None);
    let mut undo = setup.reply("undo", None);
    let mut here_without_folders = here.clone();
    here_without_folders["step"] = json!({"module":"cingulate", "phase":"here"});
    assert_eq!(
        setup.request(setup.place_kind(), &place).result,
        AnswerResult::Placed
    );
    fs::remove_dir_all(&setup.folder).unwrap();
    for reply in [here, here_without_folders] {
        let here = setup.request(CallKind::Here, &reply);
        assert_eq!(here.result, AnswerResult::Nothing);
        assert_eq!(here.here_now, [HereNow::counted("answers", 1)]);
    }
    let undo_kind = || CallKind::Undo {
        folder: setup.undo.clone(),
    };
    let other = setup.root.path().join("other");
    create_private_dir(&other).unwrap();
    undo["step"]["undo"] = json!(other);
    assert_eq!(setup.request(undo_kind(), &undo).code, "run_unknown");
    assert!(setup.live.path.is_file());
    assert!(setup.undo.join("undo.json").is_file());
    undo["step"]["undo"] = json!(setup.undo.join("."));
    assert_eq!(
        setup.request(undo_kind(), &undo).result,
        AnswerResult::Undone
    );
    assert!(!setup.live.path.exists());
}

#[test]
fn service_requires_its_own_unreadable_row_at_check_and_placement() {
    let setup = Setup::new();
    create_private_dir(setup.live.dir()).unwrap();
    let damaged = b"not a database";
    fs::write(&setup.live.path, damaged).unwrap();
    for module in [None, Some("someone-else")] {
        for (phase, kind) in [("check", setup.check_kind()), ("place", setup.place_kind())] {
            let answer = setup.request(kind, &setup.reply(phase, module));
            assert_eq!(answer.code, "plan_changed", "{phase}: {module:?}");
            assert_eq!(answer.here_now, [HereNow::unreadable_store()]);
            assert_eq!(fs::read(&setup.live.path).unwrap(), damaged);
            assert!(fs::read_dir(&setup.undo).unwrap().next().is_none());
        }
    }
    let check = setup.reply("check", Some(MODULE_ID));
    assert_eq!(
        setup.request(setup.check_kind(), &check).result,
        AnswerResult::WouldPlace
    );
    let place = setup.reply("place", Some(MODULE_ID));
    assert_eq!(
        setup.request(setup.place_kind(), &place).result,
        AnswerResult::Placed
    );
    assert_eq!(fs::read(setup.undo.join("store.db")).unwrap(), damaged);
    assert_ne!(fs::read(&setup.live.path).unwrap(), damaged);
}

#[test]
fn service_uses_the_steps_storage_and_undo_not_the_manual_defaults() {
    let setup = Setup::new();
    setup.write_document(false);
    let path = setup.root.path().join("service-store/store.db");
    let mut reply = setup.reply("place", None);
    reply["step"]["storage"] = json!(sqlite_descriptor(&path));
    let answer = setup.request(setup.place_kind(), &reply);
    assert_eq!(answer.result, AnswerResult::Placed);
    assert_eq!(answer.undo, Some(setup.undo.canonicalize().unwrap()));
    assert!(path.exists());
    assert!(!setup.home.exists());
    assert!(!setup.folder.join("undo-cingulate").exists());
    reply["step"]["phase"] = json!("check");
    assert_eq!(
        setup.request(setup.check_kind(), &reply).result,
        AnswerResult::Nothing
    );
    reply["step"]["phase"] = json!("here");
    assert_eq!(
        setup.request(CallKind::Here, &reply).here_now,
        [HereNow::counted("answers", 1)]
    );
    reply["step"]["phase"] = json!("undo");
    let answer = setup.request(
        CallKind::Undo {
            folder: setup.undo.clone(),
        },
        &reply,
    );
    assert_eq!(answer.result, AnswerResult::Undone);
    assert!(!path.exists());
    assert!(!setup.home.exists());
}

#[test]
fn service_refuses_an_unsupported_storage_path_without_falling_back() {
    let setup = Setup::new();
    let path = setup.root.path().join("another-store/other.db");
    let mut reply = setup.reply("place", None);
    reply["step"]["storage"] = json!(sqlite_descriptor(&path));
    assert_eq!(
        setup.request(setup.place_kind(), &reply).code,
        "no_destination"
    );
    assert!(!path.parent().unwrap().exists());
    assert!(!setup.home.exists());
    assert!(fs::read_dir(&setup.undo).unwrap().next().is_none());
}
