use std::sync::Arc;

use cingulate_store::{
    Confirmation, FleetRecordRef, FleetRevokeRow, HistoryPermission, HistoryPerson,
    PermissionReport, RevokeConfirmation, WentBackMark, WentBackNotice,
};
use ck_cingulate::{
    Clock, Handler, Options, PermissionsCallError, PermissionsCatalog, PermissionsRuntime, Stamp,
    SystemClock,
};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{BindIdentity, ModuleHelloAckBody, Principal, RouteTarget};

use super::*;

async fn handler(setup: &Setup) -> Handler {
    let handler = Handler::new(Options {
        sweep_timer: false,
        data_home: setup.home.to_str().unwrap().into(),
        ..Options::default()
    });
    handler
        .hello_ack(&ModuleHelloAckBody {
            negotiated_ver: 1,
            subc_ops: vec![],
            subc_capabilities: vec![],
            storage: Some(json!(descriptor(&setup.live))),
            machine_id: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
            resume_token: None,
        })
        .await;
    handler
}

async fn app(handler: &Handler, method: &str, params: Value) -> Value {
    let stamp = Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(7, 11),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("fed-phone:device", "surface"),
        )
        .with_principal(Principal::Reserved {
            module_id: "callosum".into(),
        }),
    );
    let request = json!({"method":method,"params":params});
    match handler
        .handle_stamped(&stamp, &serde_json::to_vec(&request).unwrap())
        .await
    {
        HandlerOutcome::Response(bytes) => {
            serde_json::from_slice::<Value>(&bytes).unwrap()["result"].clone()
        }
        other => panic!("{method}: {other:?}"),
    }
}

#[tokio::test]
async fn reported_places_and_scope_only_change_on_restore_to_another_computer() {
    let machine = "0123456789abcdef0123456789abcdef";
    for same in [true, false] {
        let setup = Setup::new(same);
        let mut description = setup.handoff.clone();
        description["computer"] = json!({"machine_id":machine,"name":"Study"});
        setup.describe(&description);
        let source = open(&setup.source);
        let row = json!({"scope_label":"Allow Maps","words":{"scope_label":"as_written"},"holder":{"kind":"operator"}});
        let permission = HistoryPermission {
            exception: None,
            row: Some(&row),
            module: "Garden Tools",
            module_id: "garden",
            all_computers: false,
        };
        let rows = [&row];
        let report = |pressed| PermissionReport {
            id: "save",
            pressed,
            rows: &rows,
            more: 0,
        };
        let by = HistoryPerson {
            place: Some("this_computer"),
            ..HistoryPerson::default()
        };
        source
            .record_given_report(permission, report("plugin_on"), by, 200, false)
            .unwrap();
        source
            .record_removal_report(permission, report("plugin_off"), by, 100)
            .unwrap();
        drop(source);
        let placed = setup.place(0).pop().unwrap();
        assert_eq!(placed["comes_back"][0], json!({"what":"answers","count":2}));

        let handler = handler(&setup).await;
        let reply = app(&handler, "consent.history", json!({})).await;
        let entries = reply["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        let db = Connection::open(&setup.live).unwrap();
        for (one, label) in entries.iter().zip(["Counts on", "Revoked on"]) {
            let details = one["details"].as_array().unwrap();
            if same {
                assert_eq!(
                    details.last().unwrap(),
                    &json!({"label":label,"value":"This computer"})
                );
                assert_eq!(
                    one["answeredBy"],
                    json!({"kind":"person","place":"this_computer"})
                );
                let words = one["words"]["details"].as_array().unwrap();
                assert_eq!(words.last().unwrap()["value"]["code"], "this_computer");
            } else {
                assert_eq!(
                    details.last().unwrap(),
                    &json!({"label":label,"value":"Study"})
                );
                let by = &one["answeredBy"];
                assert!(by.get("place").is_none());
                assert!(by.get("surface").is_none());
                assert!(by["device"].is_string());
                assert_eq!(by["deviceName"], "Study");
                assert!(one.get("words").is_none());
                let raw: String = db
                    .query_row(
                        "SELECT entry_json FROM answer_history WHERE elicitation_id=?1",
                        [one["id"].as_str().unwrap()],
                        |row| row.get(0),
                    )
                    .unwrap();
                let stored: Value = serde_json::from_str(&raw).unwrap();
                assert_eq!(
                    stored["said"]["details"]
                        .as_array()
                        .unwrap()
                        .last()
                        .unwrap()["p"],
                    json!([{"c":"computer","v":{"computer":{"id":machine,"name":"Study"}}}])
                );
            }
        }
    }
}

#[tokio::test]
async fn restored_history_uses_the_old_computer_only_in_composed_fields() {
    let setup = Setup::new(false);
    let machine = "0123456789abcdef0123456789abcdef";
    let token = format!("{{computer:{machine}}}");
    let mut description = setup.handoff.clone();
    description["computer"] = json!({"machine_id":machine,"name":"Stu\u{00ad}dy"});
    setup.describe(&description);
    drop(open(&setup.live));
    entry(&setup.live, "already-here", "{}");
    let other = "abcdef0123456789abcdef0123456789";
    entry(
        &setup.source,
        "saved",
        &json!({"v":1,"kind":"grant","summary":format!("Notes in {token}. For the automation garden, on {token}."),
        "prompt":format!("The person typed {token}"), "details":[
            {"label":"garden", "value":format!("Notes in {token} · Version 3 on {token}")},
            {"label":"Computers", "value":token},
        ],
        "choice":{"id":"allow","effect":"grant"},"answered_by":{"kind":"person","surface":"operator_app"},
        "said":{"summary":{"c":"one_permission"},
                "details":[{"l":{"c":"holder_automation","v":{"automation":"garden"}},
                   "p":[{"c":"subject","v":{"kind":"ability","subject":{"id":"notes","name":"Notes"},"place":"in","resource":{"id":"orchard","name":token}}},
                        {"c":"automation_version","v":{"version":3,"computer":{"id":machine}}}]},
                   {"l":{"c":"computers"},"p":[{"c":"computers","v":{"computers":[{"id":machine}]}}]}]}})
        .to_string(),
    );
    entry(&setup.source, "saved-many", &json!({"v":1,"kind":"grant",
        "summary":"2 permissions, on 2 computers.","details":[
            {"label":format!("{{agent:{machine}}}"),"value":"Notes"},
            {"label":"Computers","value":format!("{token}, {{computer:{other}}}")},
        ],"choice":{"id":"allow"},"answered_by":{"kind":"person"},
        "said":{"summary":{"c":"permissions","v":{"count":2,"computers":[{"id":machine},{"id":other}]}},"details":[
            {"l":{"c":"holder_fonso","v":{"fonso":{"id":machine}}},"p":[{"c":"subject","v":{"kind":"ability","subject":{"id":"notes","name":"Notes"}}}]},
            {"l":{"c":"computers"},"p":[{"c":"computers","v":{"computers":[{"id":machine},{"id":other}]}}]},
        ]}}).to_string());
    entry(&setup.source, "removed", &json!({"v":1,"kind":"permission_removed","summary":"Removed a permission",
        "details":[{"label":"Permission", "value":"This computer"},{"label":"Removed on", "value":"This computer"},
            {"label":"Revoked on", "value":"This computer"}],
        "answered_by":{"kind":"person","surface":"operator_app"},
        "said":{"summary":{"c":"permission_removed"},"details":[{"l":{"c":"permission"}},
            {"l":{"c":"removed_on"},"p":[{"c":"this_computer"}]},
            {"l":{"c":"removed_on"},"p":[{"c":"all_computers"}]},
            {"l":{"c":"revoked_on"},"p":[{"c":"this_computer"}]}]}}).to_string());
    let source = open(&setup.source);
    source
        .enqueue_grant_revoke("holder", "not-for-this-computer", None, 100)
        .unwrap();
    source
        .write_went_back(
            WentBackMark {
                number: 2,
                marked_at_ms: 10,
            },
            Some(WentBackNotice {
                to_ms: 9,
                noticed_at_ms: 10,
            }),
            true,
        )
        .unwrap();
    drop(source);
    Connection::open(&setup.source).unwrap().execute(
        "INSERT INTO answer_history_agents(agent_id,answered_at_ms,seq,by_person,place) \
         SELECT 'cedar',answered_at_ms,seq,by_person,0 FROM answer_history WHERE elicitation_id='saved'",
        [],
    ).unwrap();
    let placed = setup.place(0).pop().unwrap();
    assert_eq!(placed["comes_back"], json!([{"what":"answers","count":3}]));
    let live = open(&setup.live);
    assert!(live.grant_revokes_due(i64::MAX).unwrap().is_empty());
    assert_eq!(live.went_back_state().unwrap().mark, None);
    assert_eq!(live.went_back_notice().unwrap(), None);
    drop(live);

    let db = Connection::open(&setup.live).unwrap();
    let stored = |id: &str| -> Value {
        let raw: String = db
            .query_row(
                "SELECT entry_json FROM answer_history WHERE elicitation_id=?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        serde_json::from_str(&raw).unwrap()
    };
    let said = stored("saved-many")["said"].clone();
    assert_eq!(
        said["summary"]["v"]["computers"],
        json!([{"id":machine,"name":"Study"},{"id":other}])
    );
    assert_eq!(
        stored("saved")["said"]["details"][0]["p"][1]["v"]["computer"],
        json!({"id":machine,"name":"Study"})
    );
    assert_eq!(said["details"][0]["l"]["v"]["fonso"], json!({"id":machine}));
    assert_eq!(
        stored("removed")["said"]["details"][1],
        json!({"l":{"c":"removed_on"},
        "p":[{"c":"computer","v":{"computer":{"id":machine,"name":"Study"}}}]})
    );
    assert_eq!(
        stored("removed")["said"]["details"][3]["p"],
        stored("removed")["said"]["details"][1]["p"]
    );
    assert_eq!(
        stored("removed")["said"]["details"][2]["p"],
        json!([{"c":"all_computers"}])
    );
    assert!(stored("already-here").get("said").is_none());
    drop(db);

    let handler = handler(&setup).await;
    let reply = app(&handler, "consent.history", json!({})).await;
    let entries = reply["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 4);
    assert!(entries.iter().all(|entry| entry.get("said").is_none()));
    let removed = entries
        .iter()
        .find(|entry| entry["kind"] == "permission_removed")
        .unwrap();
    assert_eq!(removed["details"][0]["value"], "This computer");
    assert_eq!(removed["details"][1]["value"], "Study");
    assert_eq!(removed["details"][2]["value"], "Study");
    let granted = entries.iter().find(|entry| entry["id"] == "saved").unwrap();
    assert_eq!(
        granted["summary"],
        format!("Notes in {token}. For the automation garden, on Study.")
    );
    assert_eq!(
        granted["details"][0]["value"],
        format!("Notes in {token} · Version 3 on Study")
    );
    assert_eq!(granted["details"][1]["value"], "Study");
    assert_eq!(
        granted["words"]["summary"]["values"]["computer"]["name"],
        "Study"
    );
    assert_eq!(granted["prompt"], format!("The person typed {token}"));
    assert_eq!(granted["answeredBy"]["deviceName"], "Study");
    assert_eq!(granted["answeredBy"]["deviceKind"], "computer");
    assert_eq!(
        granted["answeredBy"]["device"],
        "7131af79c79d12699b036e34d70ba45c"
    );
    assert!(granted["answeredBy"].get("surface").is_none());
    let by_agent = app(&handler, "consent.history", json!({"agent_id":"cedar"})).await;
    assert_eq!(by_agent["entries"], json!([granted]));
}

const HOLDER: &str = "claustrum";

struct EmptyHolder;

#[async_trait::async_trait]
impl PermissionsRuntime for EmptyHolder {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        Ok(PermissionsCatalog {
            list: serde_json::from_value(json!({"generation":1,"modules":[{
                "module_id":HOLDER, "ready":true, "control_ops":[],
                "roles":[{"role":"management_surface", "operations":[{"name":"permissions.list","kind":"query"}],
                    "config_schema":{},"observability":[],"identity_scope":[],"concurrency":"module_managed"}],
                "capabilities":{"provides":["permissions/v1"],"requires":[],"must_never_reach":[]}
            }]})).unwrap(),
            complete: None,
        })
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        _params: Value,
    ) -> Result<Value, PermissionsCallError> {
        if (module, method) == (HOLDER, "permissions.list") {
            Ok(json!({"grants":[]}))
        } else {
            Err(PermissionsCallError::Unreachable)
        }
    }
}

fn snapshot(module: &str) -> FleetRevokeRow {
    let grant_id = "a".repeat(32);
    let row_key = "3".repeat(64);
    FleetRevokeRow {
        module: module.into(),
        row_id: "old-row".into(),
        grant_id: grant_id.clone(),
        row_key: row_key.clone(),
        row: json!({"id":"old-row","module":module,"subject_label":"Search API","granted_at_ms":1,
            "fleet":{"grant_id":grant_id,"row_key":row_key,"record_digest":"b".repeat(64),"computers":["c".repeat(32)]}}),
        revoke_id: None,
        confirmed: false,
        record: None,
        completion: None,
        fleet_error_code: None,
        requested_at_ms: None,
    }
}

#[tokio::test]
async fn same_computer_replays_the_newest_ids_without_stale_permissions_rows() {
    let setup = Setup::new(true);
    entry_at(&setup.source);
    let base = open(&setup.source);
    let older = base
        .enqueue_grant_revoke(HOLDER, "only-local", None, 100)
        .unwrap()
        .event;
    let revoke = base
        .enqueue_revoke(
            HOLDER,
            "old-row",
            Some(1),
            200,
            Some((&snapshot(HOLDER), true)),
            None,
        )
        .unwrap()
        .event;
    let confirmation = RevokeConfirmation {
        revoke_id: revoke.revoke_id.clone(),
        grant_id: revoke.grant_id.clone(),
        outcome: "revoked".into(),
        applied_at_ms: 201,
        fleet_revoke: Some(FleetRecordRef {
            id: "d".repeat(32),
            digest: "e".repeat(64),
        }),
        fleet_error_code: None,
    };
    base.grant_revoke_published(&revoke, 200).unwrap();
    assert!(matches!(
        base.confirm_grant_revoke(HOLDER, &confirmation, 201)
            .unwrap(),
        Confirmation::Recorded
    ));
    base.save_local_fleet_revoke(&snapshot("snapshot-only-in-backup"), 50)
        .unwrap();
    drop(base);

    let here = open(&setup.live);
    let mark = WentBackMark {
        number: 12,
        marked_at_ms: 50,
    };
    here.write_went_back(mark, None, true).unwrap();
    let stale = here
        .enqueue_revoke(
            HOLDER,
            "old-row",
            Some(1),
            150,
            Some((&snapshot(HOLDER), true)),
            None,
        )
        .unwrap()
        .event;
    let local = here
        .enqueue_grant_revoke(HOLDER, "only-local", None, 300)
        .unwrap()
        .event;
    let local_also = here
        .enqueue_grant_revoke(HOLDER, "old-row", None, 400)
        .unwrap()
        .event;
    here.grant_revoke_published(&local, 300).unwrap();
    here.save_local_fleet_revoke(&snapshot("unrelated"), 70)
        .unwrap();
    drop(here);

    let preview = setup.check(0);
    assert_eq!(
        preview["comes_back"],
        json!([{"what":"answers","count":1},{"what":"removals","count":1}])
    );
    assert_eq!(
        setup.place(0).pop().unwrap()["comes_back"],
        preview["comes_back"]
    );
    let here = open(&setup.live);
    let notice = here.went_back_state().unwrap();
    assert_eq!(notice.mark, Some(mark));
    assert!(notice.file_written);
    assert_eq!(notice.notice.unwrap().to_ms, 1798286390000);
    let due = here.grant_revokes_due(0).unwrap();
    let ids = due
        .iter()
        .map(|pending| pending.event.revoke_id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        ids,
        [&revoke.revoke_id, &local.revoke_id, &local_also.revoke_id]
    );
    assert!(due
        .iter()
        .all(|pending| pending.last_published_at_ms.is_none()));
    assert_eq!(due[0].event, revoke);
    assert_ne!(due[0].event.revoke_id, stale.revoke_id);
    assert_ne!(due[1].event.revoke_id, older.revoke_id);
    let sqlite = Connection::open(&setup.live).unwrap();
    let duplicate = sqlite
        .execute(
            "INSERT INTO grant_revokes(revoke_id,module,grant_id,fleet,requested_at_ms) \
         SELECT 'duplicate-pending',module,grant_id,fleet,requested_at_ms \
         FROM grant_revokes WHERE revoke_id=?1",
            [&revoke.revoke_id],
        )
        .unwrap_err();
    assert_eq!(
        duplicate.sqlite_error_code(),
        Some(rusqlite::ErrorCode::ConstraintViolation)
    );
    drop(sqlite);
    let snapshots = here.fleet_revoke_rows().unwrap();
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].module, "unrelated");
    assert!(matches!(
        here.confirm_grant_revoke(HOLDER, &confirmation, SystemClock.now_ms())
            .unwrap(),
        Confirmation::Recorded
    ));
    assert_eq!(here.grant_revokes_due(i64::MAX).unwrap().len(), 2);
    assert!(matches!(
        here.confirm_grant_revoke(HOLDER, &confirmation, SystemClock.now_ms())
            .unwrap(),
        Confirmation::AlreadyConfirmed
    ));
    drop(here);

    // The holder may have come back from an older copy since then, so a removal that it
    // confirmed goes out again.
    setup.place(0);
    let here = open(&setup.live);
    let due = here.grant_revokes_due(i64::MAX).unwrap();
    assert_eq!(due.len(), 3);
    assert_eq!(due[0].event, revoke);
    assert!(matches!(
        here.confirm_grant_revoke(HOLDER, &confirmation, SystemClock.now_ms())
            .unwrap(),
        Confirmation::Recorded
    ));
    drop(here);

    let handler = handler(&setup).await;
    handler.set_permissions_runtime(Arc::new(EmptyHolder));
    let page = app(&handler, "permissions.list_all", json!({})).await;
    assert_eq!(
        page["modules"],
        json!([{"module":HOLDER,"status":"ok","grants":[]} ])
    );
}

#[tokio::test]
async fn a_long_computer_name_takes_nothing_away_from_an_answer() {
    let setup = Setup::new(false);
    let mut description = setup.handoff.clone();
    let name = "🌻".repeat(64);
    description["computer"] = json!({"machine_id":"old", "name":name});
    setup.describe(&description);
    let prompt = "The person's own words. ".repeat(220);
    let body = json!({"v":1,"kind":"grant","summary":"{computer:old} ".repeat(30),
        "prompt":prompt,"choice":{"id":"allow"},"answered_by":{"kind":"person","surface":"operator_app"}}).to_string();
    assert!(body.len() < 8192);
    entry(&setup.source, "large", &body);
    assert_eq!(setup.place(0).pop().unwrap()["comes_back"][0]["count"], 1);
    let stored: String = Connection::open(&setup.live)
        .unwrap()
        .query_row(
            "SELECT entry_json FROM answer_history WHERE elicitation_id='large'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(stored.len() > 8192);
    let handler = handler(&setup).await;
    let result = app(&handler, "consent.history", json!({})).await;
    let first = &result["entries"][0];
    assert_eq!(first["answeredBy"]["deviceName"], name);
    assert_eq!(first["choice"]["id"], "allow");
    assert_eq!(first["prompt"], prompt);
    assert_eq!(first["summary"], format!("{name} ").repeat(30));
    assert!(first.get("shortened").is_none());
}

/// Older backups don't always say which computer they are from. That is no reason to
/// keep the person's answers from them.
#[tokio::test]
async fn a_backup_that_does_not_identify_its_computer_still_brings_the_answers_back() {
    let setup = Setup::new(false);
    let answer = json!({"v":1,"kind":"permission_removed","summary":"Removed a permission",
        "details":[{"label":"Revoked on","value":"This computer"}],
        "answered_by":{"kind":"person","surface":"operator_app"},
        "said":{"summary":{"c":"permission_removed"},
            "details":[{"l":{"c":"revoked_on"},"p":[{"c":"this_computer"}]}]}});
    let from = [
        ("attic", Some(json!({"name":"Attic"}))),
        ("cellar", Some(json!({"name":"Cellar","machine_id":""}))),
        ("garage", Some(json!({"name":"Garage","machine_id":""}))),
        ("unknown", None),
    ];
    for (id, computer) in from {
        fs::remove_dir_all(setup.source.parent().unwrap()).unwrap();
        create_private_dir(setup.source.parent().unwrap()).unwrap();
        drop(open(&setup.source));
        entry(&setup.source, id, &answer.to_string());
        let mut description = setup.handoff.clone();
        description["computer"] = json!(computer);
        if computer.is_none() {
            description.as_object_mut().unwrap().remove("computer");
        }
        setup.describe(&description);
        assert_eq!(setup.check(0)["comes_back"][0]["count"], 1, "{id}");
        assert_eq!(setup.place(0).pop().unwrap()["result"], "placed", "{id}");
    }
    let handler = handler(&setup).await;
    let reply = app(&handler, "consent.history", json!({})).await;
    let shown = |id: &str| {
        let entries = reply["entries"].as_array().unwrap();
        let entry = entries.iter().find(|entry| entry["id"] == id).unwrap();
        assert!(entry["answeredBy"].get("surface").is_none());
        let by = entry["answeredBy"]["deviceName"].clone();
        assert_eq!(entry["details"][0]["value"], by);
        by
    };
    assert_eq!(shown("attic"), "Attic");
    assert_eq!(shown("cellar"), "Cellar");
    assert_eq!(shown("garage"), "Garage");
    assert_eq!(shown("unknown"), "an earlier computer");
}

/// `ck` asks the running program before it asks the person, also when the program
/// couldn't open its store.
#[tokio::test]
async fn the_running_program_says_what_a_restore_would_find() {
    let ask = |principal| {
        let bind = RouteBindRequest::new(
            RouteHandle::detached(7, 11),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("ck", "restore"),
        );
        let stamp = Stamp::from_bind(&bind.with_principal(principal));
        async move |handler: &Handler| {
            let request = br#"{"method":"restore.here","params":{}}"#;
            handler.handle_stamped(&stamp, request).await
        }
    };
    let setup = Setup::new(false);
    drop(open(&setup.live));
    entry(&setup.live, "one", "{}");
    for (what, damage) in [
        (json!({"what":"answers","count":1}), false),
        (json!({"what":"unreadable"}), true),
    ] {
        if damage {
            fs::write(&setup.live, "not a database").unwrap();
        }
        let handler = handler(&setup).await;
        let HandlerOutcome::Response(reply) = ask(Principal::Direct)(&handler).await else {
            panic!("{what}: no reply");
        };
        cortexkit_restore::run::HereReply::read(&reply).unwrap();
        let reply: Value = serde_json::from_slice(&reply).unwrap();
        assert_eq!(reply["result"], json!({"here_now":[what]}));

        let other = Principal::Reserved {
            module_id: "plexus".into(),
        };
        let refused = ask(other)(&handler).await;
        assert!(
            matches!(refused, HandlerOutcome::Error { .. }),
            "{refused:?}"
        );
    }
}

#[tokio::test]
async fn a_refusal_says_why_the_store_is_not_open() {
    let setup = Setup::new(false);
    drop(open(&setup.live));
    Connection::open(&setup.live)
        .unwrap()
        .execute("UPDATE cortexkit_owner SET module_id='orchard'", [])
        .unwrap();
    let handler = handler(&setup).await;
    let bind = RouteBindRequest::new(
        RouteHandle::detached(7, 11),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new("ck", "restore"),
    );
    let stamp = Stamp::from_bind(&bind.with_principal(Principal::Direct));
    let request = br#"{"method":"restore.here","params":{}}"#;
    let HandlerOutcome::Response(reply) = handler.handle_stamped(&stamp, request).await else {
        panic!("no reply");
    };
    cortexkit_restore::run::HereReply::read(&reply).unwrap();
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    assert_eq!(reply["result"]["refused"]["code"], "here_unreadable");
    let causes = reply["result"]["causes"].as_array().unwrap();
    assert_eq!(causes.len(), 1, "{reply}");
    assert_eq!(causes[0]["code"], "database_foreign", "{reply}");
    assert_eq!(causes[0]["module"], "cortexkit-store", "{reply}");
}
