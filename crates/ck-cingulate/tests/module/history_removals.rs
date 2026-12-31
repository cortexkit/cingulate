use super::*;
use subc_protocol::scope::{ScopeKind, ScopeStamp};

#[path = "history_given.rs"]
mod history_given;

const METHOD: &str = "permissions.report_removed";

fn module() -> Stamp {
    stamp("reserved:plexus")
}

fn row(id: &str, agent: &str, label: &str) -> Value {
    json!({"id":id,"holder":{"kind":"agent","agent_id":agent},"scope_label":label})
}

fn report() -> Value {
    json!({"id":"press-1","removed_at_ms":120,"scope":"all_computers","pressed":"plugin_off",
        "rows":[row("perm-1", "agent-cedar", "Cedar may use Mail")]})
}

async fn send(f: &Fixture, who: &Stamp, params: Value) {
    assert_eq!(
        ok(&f.handler, who, METHOD, params).await,
        json!({"recorded":true})
    );
}

async fn entries(f: &Fixture, filter: Value) -> Vec<Value> {
    ok(&f.handler, &operator(), "consent.history", filter).await["entries"]
        .as_array()
        .unwrap()
        .clone()
}

#[test]
fn report_removed_is_advertised_as_a_module_command_only() {
    let wire = serde_json::to_value(ck_cingulate::manifest()).unwrap();
    assert!(wire["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .contains(&json!("history-removals/v1")));
    assert_eq!(
        wire["operation_titles"][METHOD],
        "Report revoked permissions"
    );
    assert!(ck_cingulate::OPERATIONS.contains(&(METHOD, ManagementOperationKind::Mutate)));
    assert!(
        !wire["provider_declarations"]["callosum"]["phone_operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["name"] == METHOD)
    );
}

#[tokio::test]
async fn report_removed_accepts_only_the_modules_own_route() {
    accepts_only_the_modules_own_route(METHOD, report()).await;
}

async fn accepts_only_the_modules_own_route(method: &str, params: Value) {
    let f = Fixture::open(None).await;
    let session = Stamp {
        scope: Some(
            ScopeStamp::new(
                Principal::Reserved {
                    module_id: "prefrontal".into(),
                },
                "invented-scope",
                1,
                ScopeKind::Head,
            )
            .with_owner_authorized(true),
        ),
        ..module()
    };
    let carried = Stamp {
        carried_agent_id: "agent-cedar".into(),
        ..module()
    };
    let paired = bound_surface(
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        "fed-phone:0123456789abcdef0123456789abcdef",
    );
    for who in [&session, &carried, &paired, &direct()] {
        error(
            &f.handler,
            who,
            method,
            params.clone(),
            "elicitation_requester_refused",
        )
        .await;
    }
    assert!(entries(&f, json!({})).await.is_empty());
    assert_eq!(
        ok(&f.handler, &module(), method, params).await,
        json!({"recorded":true})
    );
    assert_eq!(entries(&f, json!({})).await.len(), 1);
}

#[tokio::test]
async fn report_removed_uses_the_press_time_and_caps_a_future_time() {
    uses_the_press_time_and_caps_a_future_time(METHOD, "removed_at_ms", report()).await;
}

async fn uses_the_press_time_and_caps_a_future_time(method: &str, time: &str, report: Value) {
    let f = Fixture::open(None).await;
    f.clock.set(700);
    assert_eq!(
        ok(&f.handler, &module(), method, report.clone()).await,
        json!({"recorded":true})
    );
    let mut future = report;
    future["id"] = json!("a-future-press");
    future[time] = json!(789);
    assert_eq!(
        ok(&f.handler, &module(), method, future).await,
        json!({"recorded":true})
    );
    assert_eq!(
        entries(&f, json!({}))
            .await
            .iter()
            .map(|one| &one["answeredAtMs"])
            .collect::<Vec<_>>(),
        vec![&json!(700), &json!(120)]
    );
}

#[tokio::test]
async fn report_removed_keeps_the_first_press_and_each_modules_id_space() {
    let f = Fixture::open(None).await;
    send(&f, &module(), report()).await;
    let first = entries(&f, json!({})).await;
    send(&f, &module(), report()).await;
    let mut different = report();
    different["rows"][0]["scope_label"] = json!("Other access");
    send(&f, &module(), different.clone()).await;
    assert_eq!(entries(&f, json!({})).await, first);

    send(&f, &stamp("reserved:cerebellum"), different).await;
    let both = entries(&f, json!({})).await;
    assert_eq!(both.len(), 2);
    assert_ne!(both[0]["id"], both[1]["id"]);
    assert!(both
        .iter()
        .any(|one| one["summary"] == "Revoked · Other access"));
}

#[tokio::test]
async fn report_removed_counts_distinct_permissions_and_finds_every_fonso() {
    let f = Fixture::open(None).await;
    let mut params = report();
    params["rows"] = json!([
        row("first", "agent-cedar", "Cedar may use Mail"),
        row("duplicate", "agent-cedar", "Cedar may use Mail"),
        row("third", "agent-birch", "Birch may use Mail"),
    ]);
    params["rows"][1]["future_member"] = json!(null);
    params["more"] = json!(6);
    send(&f, &module(), params).await;
    let all = entries(&f, json!({})).await;
    assert_eq!(all.len(), 1);
    let one = &all[0];
    assert_eq!(one["summary"], "Revoked · Cedar may use Mail · and 7 more");
    assert_eq!(one["was"], "allow");
    assert_eq!(one["about"], json!(["agent-cedar", "agent-birch"]));
    assert!(one.get("subject").is_none());
    assert_eq!(
        one["details"],
        json!([
            {"label":"Revoked with","value":"Switching the plugin off"},
            {"label":"Permission","value":"Cedar may use Mail"},
            {"label":"Permission","value":"Birch may use Mail"},
            {"label":"Permission","value":"and 6 more"},
            {"label":"Kept by","value":"Service Connections"},
            {"label":"Revoked on","value":"All computers"},
        ])
    );
    for id in ["agent-birch", "agent-cedar"] {
        assert_eq!(entries(&f, json!({"agent_id":id})).await, all);
    }
}

/// The words are the same, but somebody else had it, or it was a denial.
#[tokio::test]
async fn permissions_that_only_read_alike_are_counted_apart() {
    let f = Fixture::open(None).await;
    let mut params = report();
    let mut denial = row("third", "agent-cedar", "Can use Mail.");
    denial["effect"] = json!("deny");
    params["rows"] = json!([
        row("first", "agent-cedar", "Can use Mail."),
        row("second", "agent-birch", "Can use Mail."),
        denial,
    ]);
    send(&f, &module(), params).await;
    let one = &entries(&f, json!({})).await[0];
    assert_eq!(one["summary"], "Revoked · Can use Mail. · and 2 more");
    let labels: Vec<_> = one["details"].as_array().unwrap()[1..4]
        .iter()
        .map(|line| line["label"].as_str().unwrap())
        .collect();
    assert_eq!(labels, ["Permission", "Permission", "Don't allow"]);
}

#[tokio::test]
async fn report_removed_keeps_the_count_when_details_are_shortened() {
    let f = Fixture::open(None).await;
    let mut params = report();
    params["rows"] = json!((0..64)
        .map(|i| {
            let mut row = row(
                "permission",
                "agent-cedar",
                &format!("{i}: {}", "\"".repeat(400)),
            );
            row["words"] = json!({"scope_label":{"code":"example", "values":{"count":i}}});
            row
        })
        .collect::<Vec<_>>());
    params["more"] = json!(6);
    send(&f, &module(), params).await;
    let entry = &entries(&f, json!({})).await[0];
    assert_eq!(entry["shortened"], true);
    assert!(entry.get("words").is_none());
    assert!(entry["summary"]
        .as_str()
        .unwrap()
        .ends_with(" · and 69 more"));
    assert_eq!(entry["subject"]["agentId"], "agent-cedar");
    let details = entry["details"].as_array().unwrap();
    let shown = details
        .iter()
        .filter(|line| line["value"].as_str().unwrap().contains(": \""))
        .count();
    assert!((1..64).contains(&shown));
    assert_eq!(
        details[details.len() - 3]["value"],
        format!("and {} more", 70 - shown)
    );
    assert_eq!(details[details.len() - 2]["label"], "Kept by");
    assert_eq!(details[details.len() - 1]["label"], "Revoked on");
}

#[tokio::test]
async fn unusable_removal_words_never_refuse_a_report_or_translate_part_of_it() {
    let f = Fixture::open(None).await;
    for (i, words) in [
        json!(["not a row"]),
        json!({"scope_label":{"code":1}}),
        json!({"scope_label":{"code":"bad","values":{"text":"look\u{202e}away"}}}),
        // Each value is allowed, all of them together are too large.
        json!({"scope_label":{"code":"large","values":{
            "a":"x".repeat(180),"b":"x".repeat(180),"c":"x".repeat(180),
            "d":"x".repeat(180),"e":"x".repeat(180),"f":"x".repeat(180)}}}),
        json!({"scope_label":{"written":"Different English"}}),
        // Fits by itself, but the row also has a subject label.
        json!({"scope_label":{"code":"notes"}}),
    ]
    .into_iter()
    .enumerate()
    {
        let mut params = report();
        params["id"] = json!(format!("press-{i}"));
        params["rows"][0]["words"] = json!({"scope_label":{"code":"mail"}});
        let mut bad = row("bad", "agent-cedar", "Use notes");
        if words["scope_label"]["code"] == "notes" {
            bad["subject_label"] = json!("Notes");
        }
        bad["words"] = words;
        params["rows"].as_array_mut().unwrap().push(bad);
        send(&f, &module(), params).await;
    }
    let all = entries(&f, json!({})).await;
    assert_eq!(all.len(), 6);
    for entry in all {
        assert_eq!(
            entry["summary"],
            "Revoked · Cedar may use Mail · and 1 more"
        );
        assert_eq!(entry["details"][2]["value"], "Use notes");
        assert!(entry.get("words").is_none());
    }
}

#[tokio::test]
async fn only_approvals_subject_labels_get_words_after_removal() {
    let f = Fixture::open(None).await;
    for (i, holder, label, wanted) in [
        (
            0,
            json!({"kind":"operator"}),
            "You",
            json!({"module":"cingulate","code":"you"}),
        ),
        (
            1,
            json!({"kind":"project","project_root":"/orchard/garden"}),
            "Everyone in garden",
            json!({"module":"cingulate","code":"everyone_in","values":{"project":"garden"}}),
        ),
        (
            2,
            json!({"kind":"operator","label":"You"}),
            "You",
            Value::Null,
        ),
        (
            3,
            json!({"kind":"project","project_root":"/orchard/garden","label":"Everyone in garden"}),
            "Everyone in garden",
            Value::Null,
        ),
    ] {
        let mut params = report();
        params["id"] = json!(format!("press-{i}"));
        params["rows"][0]["holder"] = holder;
        params["rows"][0]["words"] = json!({"scope_label":{"code":"mail"}});
        send(&f, &module(), params).await;
        let all = entries(&f, json!({})).await;
        assert_eq!(all[0]["subject"]["label"], label);
        assert!(all[0]["words"].is_object());
        assert_eq!(all[0]["words"]["subject"]["label"], wanted);
    }
}

#[tokio::test]
async fn report_removed_shows_device_and_verification_but_not_surface_or_unknown_press() {
    let f = Fixture::open(None).await;
    let device = "0123456789abcdef0123456789abcdef";
    let mut params = report();
    params["pressed"] = json!("future_switch");
    params["by"] = json!({"place":"future_place","device":device,"verified":true});
    params["rows"][0]["effect"] = json!("deny");
    params["rows"][0]["subject_label"] = json!("Mail");
    send(
        &f,
        &Stamp {
            operator_app: Some("invented-app".into()),
            ..module()
        },
        params,
    )
    .await;
    let entry = &entries(&f, json!({})).await[0];
    assert_eq!(entry["answeredBy"]["kind"], "person");
    assert_eq!(entry["answeredBy"]["device"], device);
    assert_eq!(entry["was"], "deny");
    assert_eq!(entry["answeredBy"]["verified"], true);
    assert!(entry["answeredBy"].get("surface").is_none());
    assert_eq!(
        entry["summary"],
        "Removed a \"Don't allow\" · Cedar may use Mail"
    );
    assert_eq!(
        entry["details"],
        json!([
            {"label":"About","value":"Mail"},
            {"label":"Permission","value":"Cedar may use Mail"},
            {"label":"Kept by","value":"Service Connections"},
            {"label":"Removed on","value":"All computers"},
        ])
    );
    assert!(!entry.to_string().contains("future_switch"));
}

#[tokio::test]
async fn report_removed_rejects_bad_members_without_writing() {
    rejects_bad_members_without_writing(METHOD, "removed_at_ms", report()).await;
}

async fn rejects_bad_members_without_writing(method: &str, time: &str, report: Value) {
    let f = Fixture::open(None).await;
    for (field, invalid_value) in [
        ("extra", json!(true)),
        ("id", json!("bad.press")),
        ("id", json!("p".repeat(65))),
        ("scope", json!("elsewhere")),
        (time, json!(-1)),
        ("pressed", json!("a".repeat(33))),
        ("pressed", json!(null)),
        ("more", json!(0)),
        ("more", json!(-2)),
        ("more", json!(null)),
        ("by", json!(null)),
        ("by", json!({"verified":false})),
        ("by", json!({"device":"not-a-fingerprint"})),
        ("by", json!({"surface":"anything"})),
        ("by", json!({"place":false})),
        ("rows", json!([])),
        ("rows", json!(vec![row("a", "cedar", "Mail"); 65])),
        (
            "rows",
            json!([{"id":"a","scope_label":"Mail","holder":null}]),
        ),
        ("rows", json!([{"id":"a","holder":{}}])),
        (
            "rows",
            json!([{"id":"a","scope_label":"Mail","holder":{},"effect":null}]),
        ),
    ] {
        let mut params = report.clone();
        params[field] = invalid_value;
        error(&f.handler, &module(), method, params, "invalid_params").await;
    }
    assert!(entries(&f, json!({})).await.is_empty());
}

#[tokio::test]
async fn report_removed_a_failed_write_has_causes_and_can_be_retried() {
    a_failed_write_has_causes_and_can_be_retried(METHOD, report()).await;
}

async fn a_failed_write_has_causes_and_can_be_retried(method: &str, report: Value) {
    let assert_store_error = |reply| match reply {
        HandlerOutcome::ErrorWithDetail { code, detail, .. } => {
            assert_eq!(code, "elicitation_store_error");
            assert!(detail["causes"]
                .as_array()
                .is_some_and(|causes| !causes.is_empty()));
        }
        other => panic!("expected a store error with causes, got {other:?}"),
    };
    let unopened = Fixture::unopened();
    assert_store_error(outcome(&unopened.handler, &module(), method, report.clone()).await);

    let f = Fixture::open(None).await;
    let db = f.db();
    db.execute_batch(
        "CREATE TRIGGER no_history BEFORE INSERT ON answer_history
                      BEGIN SELECT RAISE(ABORT, 'no room for the entry'); END;",
    )
    .unwrap();
    assert_store_error(outcome(&f.handler, &module(), method, report.clone()).await);
    db.execute_batch("DROP TRIGGER no_history").unwrap();
    assert!(entries(&f, json!({})).await.is_empty());
    assert_eq!(
        ok(&f.handler, &module(), method, report).await,
        json!({"recorded":true})
    );
    assert_eq!(entries(&f, json!({})).await.len(), 1);
}

/// What Service Connections sends after real presses in its store.
#[tokio::test]
async fn recorded_removal_reports_read_well_in_the_history() {
    let f = Fixture::open(None).await;
    f.clock.set(1_798_355_420_000);
    let reports = include_str!("../fixtures/service-removal-reports-v1/reports.jsonl");
    for line in reports.lines() {
        let report: Value = serde_json::from_str(line).unwrap();
        assert_eq!(report["method"], METHOD);
        send(&f, &module(), report["params"].clone()).await;
    }
    let entries = entries(&f, json!({})).await;
    let read: Vec<_> = entries
        .iter()
        .rev()
        .enumerate()
        .map(|(i, entry)| {
            let place = if i == 2 {
                "paired_computer"
            } else {
                "this_computer"
            };
            let by = match i {
                // Commands in the terminal that nobody was asked to verify.
                4 | 5 => json!({"kind":"command","place":place}),
                7 => json!({"kind":"person","place":place,"verified":true}),
                _ => json!({"kind":"person","place":place}),
            };
            assert_eq!(entry["answeredBy"], by);
            // The facts of 64 rows don't fit beside their English, which stays whole.
            let summary = entry["summary"].as_str().unwrap();
            let many = summary.ends_with("and 65 more");
            assert_eq!(entry.get("words").is_none(), many, "{summary}");
            assert!(entry.get("shortened").is_none(), "{summary}");
            let details = entry["details"].as_array().unwrap();
            let with = details
                .iter()
                .find(|line| line["label"] == "Revoked with" || line["label"] == "Removed with");
            (
                entry["summary"].as_str().unwrap(),
                with.unwrap()["value"].as_str().unwrap(),
                details.last().unwrap()["value"].as_str().unwrap(),
            )
        })
        .collect();
    let off = "Switching the plugin off";
    let server = "Removing the tool server";
    let terminal = "A command (who ran it isn't known)";
    assert_eq!(
        read,
        [
            ("Revoked · Can use Notes.", off, "This computer"),
            ("Revoked · Can use Notes.", off, "All computers"),
            ("Revoked · Can use Docs. · and 1 more", server, "This computer"),
            (
                "Revoked · Cedar may use “Write note” in Files without asking",
                "Accepting a change to the tool server",
                "This computer"
            ),
            ("Revoked · Can use Notes.", terminal, "This computer"),
            (
                "Revoked · Cedar may use all tools in Notebook without asking",
                terminal,
                "This computer"
            ),
            (
                "Removed a \"Don't allow\" · Cedar may not use any tool in Sites when the destination is site01.example.com · and 65 more",
                server,
                "This computer"
            ),
            (
                "Revoked · agent_0123456789abcdef may use all tools in Notebook without asking",
                "Using the command line",
                "This computer"
            ),
        ]
    );
}

/// What Browser and Computer Use sends when a person only takes calendars or reminder lists
/// away from a Fonso. The labels say how many there were and name none of them. Every
/// recording has the same id, so each one gets a history of its own.
#[tokio::test]
async fn recorded_removals_from_an_ability_say_how_many_and_that_nobody_was_checked() {
    let reports: Vec<Value> = serde_json::from_str(include_str!(
        "../fixtures/service-ability-removals-v1/reports.json"
    ))
    .unwrap();
    let mut read = Vec::new();
    for report in &reports {
        let f = Fixture::open(None).await;
        f.clock.set(1_798_700_000_000);
        assert_eq!(report["method"], METHOD);
        send(&f, &stamp("reserved:cerebellum"), report["params"].clone()).await;
        let [entry] = entries(&f, json!({})).await.try_into().unwrap();
        assert_eq!(
            entry["answeredBy"],
            json!({"kind":"person","place":"this_computer"})
        );
        let details = entry["details"].as_array().unwrap();
        assert!(details.contains(
            &json!({"label":"Revoked with","value":"Keeping fewer choices for the ability"})
        ));
        read.push(entry["summary"].as_str().unwrap().to_owned());
    }
    assert_eq!(
        read,
        [
            "Revoked · Calendar: 1 calendar",
            "Revoked · Calendar: 2 calendars",
            "Revoked · Reminders: 1 reminder list",
            "Revoked · Reminders: 2 reminder lists",
        ]
    );
}

/// Every sentence that two services have for a permission keeps its words in the history,
/// if the row had them. A title that had to be cut in English has the whole one.
#[tokio::test]
async fn the_history_has_the_words_of_every_recorded_row() {
    let f = Fixture::open(None).await;
    f.clock.set(1_798_355_420_000);
    let read = |text: &str| serde_json::from_str::<Value>(text).unwrap();
    let plugins = read(include_str!(
        "../fixtures/service-permission-words-v1/list.json"
    ));
    let chats = read(include_str!(
        "../fixtures/service-chat-permission-words-v1/list.json"
    ));
    let (mut translated, mut cut) = (0, 0);
    for (from, rows) in [
        ("plexus", &plugins["result"]["grants"]),
        ("prefrontal", &chats["grants"]),
    ] {
        for (i, row) in rows.as_array().unwrap().iter().enumerate() {
            let report = json!({"id":format!("press-{i}"),"removed_at_ms":1_798_355_410_000_i64,
                "scope":"this_computer","pressed":"command_line","rows":[row]});
            send(&f, &stamp(&format!("reserved:{from}")), report).await;
            let entry = entries(&f, json!({})).await.remove(0);
            let details = entry["details"].as_array().unwrap();
            let at = details
                .iter()
                .position(|line| line["value"] == row["scope_label"])
                .unwrap_or_else(|| panic!("{row}\n{entry}"));
            let has_words = row["words"].is_object();
            assert_eq!(entry["words"].is_object(), has_words, "{row}\n{entry}");
            if has_words {
                let mut filed = row["words"]["scope_label"].clone();
                attribute(&mut filed, from);
                assert_eq!(entry["words"]["details"][at]["value"], filed);
                if filed == "as_written" {
                    filed = json!({"written":row["scope_label"]});
                }
                assert_eq!(entry["words"]["summary"]["of"][1], filed, "{entry}");
                translated += 1;
                cut += usize::from(entry["summary"].as_str().unwrap().ends_with('…'));
            }
        }
    }
    assert_eq!((translated, cut), (108, 20));
}

/// The count behind a cut line stays readable, in the title and in its words.
#[tokio::test]
async fn a_cut_title_about_several_permissions_keeps_their_number() {
    let f = Fixture::open(None).await;
    f.clock.set(200);
    let long = format!("Cedar may use {}", ["Garden Notes"; 14].join(", "));
    let mut first = row("perm-1", "agent-cedar", &long);
    first["words"] = json!({"scope_label":{"code":"may_use","values":{"plugins":long}}});
    let mut report = report();
    report["rows"] = json!([
        first,
        row("perm-2", "agent-cedar", "Cedar may use Mail"),
        row("perm-3", "agent-cedar", "Cedar may use Docs"),
    ]);
    for one in report["rows"].as_array_mut().unwrap().iter_mut().skip(1) {
        one["words"] = json!({"scope_label":"as_written"});
    }
    send(&f, &module(), report).await;
    let entry = entries(&f, json!({})).await.remove(0);
    let title = entry["summary"].as_str().unwrap();
    assert!(title.starts_with("Revoked · Cedar may use Garden Notes, Garden"));
    assert!(title.ends_with("… · and 2 more"), "{title}");
    assert_eq!(title.chars().count(), 120);
    let words = &entry["words"]["summary"];
    assert_eq!(words["of"][1]["values"]["plugins"], long, "{entry:#}");
    assert_eq!(words["of"][2]["values"], json!({"count":2}));
}

/// A service's phrase names its service only outside of its own replies.
fn attribute(words: &mut Value, module: &str) {
    if words["code"].is_string() && words.get("module").is_none() {
        words["module"] = json!(module);
    }
    if let Some(parts) = words.get_mut("of").and_then(Value::as_array_mut) {
        parts.iter_mut().for_each(|part| attribute(part, module));
    }
}
