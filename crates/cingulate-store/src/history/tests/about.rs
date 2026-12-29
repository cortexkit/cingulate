//! The Fonsos that a card is for when they didn't ask themselves, and finding its
//! entry by each of them.
use super::{
    options::input::{self, email_card, install_card, section, Permission},
    *,
};

/// A module that files a card for itself, not for a session of a Fonso.
fn a_module() -> RequestIdentity {
    RequestIdentity {
        subject: Subject {
            agent_id: None,
            head_agent_id: String::new(),
            label: "Credential Vault".into(),
            via_worker: false,
            worker_title: None,
            federated: None,
        },
        ..identity()
    }
}

fn file(f: &Scratch, from: &RequestIdentity, params: Value) -> String {
    let request = ConsentRequest::decode(params).unwrap();
    let filed = f.db().create(from, request, 1000).unwrap();
    filed.record.elicitation_id
}

/// File a card and decline it. The Fonsos are the same, whatever was chosen.
fn declined(f: &Scratch, from: &RequestIdentity, params: Value, now: i64) -> String {
    let id = file(f, from, params);
    let card = f.db().get_phone(&id, 1001).unwrap().unwrap();
    let mut options = card.request.options.iter();
    let decline = options.find(|option| option.effect == "decline").unwrap();
    f.answer(&id, &decline.id, now).unwrap();
    id
}

fn found(f: &Scratch, agent_id: Option<&str>, by_person: Option<bool>) -> Vec<Value> {
    let filter = HistoryFilter {
        by_person,
        agent_id,
    };
    let page = f.db().history(filter, None, 50).unwrap();
    let names = HistoryNames::default();
    page.entries.into_iter().map(|e| e.show(&names)).collect()
}

/// Every row of the agents' table: the agent, the entry's id, time and answerer,
/// and its place.
fn rows(f: &Scratch) -> Vec<(String, String, i64, bool, Option<i64>)> {
    f.db()
        .read(|conn| {
            let mut query = conn.prepare(
                "SELECT agent_id,(SELECT elicitation_id FROM answer_history AS entry \
                 WHERE entry.seq=named.seq),answered_at_ms,by_person,place \
                 FROM answer_history_agents AS named ORDER BY seq,place",
            )?;
            let rows = query.query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .unwrap()
}

fn sign_in() -> Value {
    let mut card = consent();
    card["options"] = json!([{"id":"later","label":"Not now","effect":"decline"}]);
    card["default"] = json!("later");
    card["sign_in"] = json!({"label":"Add permission…","provider":"slack",
        "id":"oauth:slack:garden","scopes":["chat:write"]});
    card["asked_by"] = json!({"agent_id":"agent-marble"});
    card
}

fn two_fonsos() -> Value {
    sample(
        "bot-grants-served-v1/named-cards.json",
        "/cases/0/file/params",
    )
}

#[test]
fn a_card_that_a_module_filed_names_the_fonsos_it_is_for() {
    let flow = "basal-flow-install-cards-served-v1.2";
    for (what, card, expected) in [
        (
            "several permission records",
            sample("grant-card-batch-v2/two-records.json", "/filing/params"),
            vec!["agent-A"],
        ),
        (
            "several rows",
            two_fonsos(),
            vec!["agent_example_a", "agent_example_b", "agent_example_c"],
        ),
        (
            "alternatives",
            sample(
                "grant-card-alternatives-v1/cases.json",
                "/served/file/params",
            ),
            vec!["agent-A"],
        ),
        (
            "a permission behind an option",
            email_card(Permission::new(1, "plexus", 1000).filed()),
            vec!["agent-cedar"],
        ),
        (
            "permissions behind a list",
            install_card(vec![section("gmail", 1, "plexus", 1000)]),
            vec!["agent-birch", "agent-cedar", "agent-marble"],
        ),
        (
            "the author of an automation",
            sample(
                &format!("{flow}/switch-refile-agent-request.json"),
                "/params",
            ),
            vec!["ag_vector_sample"],
        ),
        (
            "an automation that the person wrote",
            sample(&format!("{flow}/operator-install-request.json"), "/params"),
            vec![],
        ),
        (
            "a spending limit",
            sample(
                "consent-requester-astrocyte-v1/filing-overall-limit.json",
                "/params",
            ),
            vec!["alfa"],
        ),
        (
            "a saved secret",
            sample("secret-use-approval-v1/filer-request.json", "/params"),
            vec!["agent-A"],
        ),
        (
            "a secret for a program",
            sample("local-secret-cards-served-v1.3/sudo-vault-request.json", ""),
            vec!["agent-A"],
        ),
        ("a sign-in", sign_in(), vec!["agent-marble"]),
        ("nobody", consent(), vec![]),
    ] {
        let f = Scratch::new();
        let id = declined(&f, &a_module(), card, 1001);
        let all = found(&f, None, None);
        assert_eq!(all[0]["id"], id, "{what}");
        let mut about = all[0].get("about").cloned().unwrap_or(json!([]));
        if what == "permissions behind a list" {
            about.as_array_mut().unwrap().sort_by_key(Value::to_string);
        }
        assert_eq!(about, json!(expected), "{what}");
        assert_eq!(all[0].get("about").is_none(), expected.is_empty(), "{what}");
        for agent in expected {
            for by_person in [None, Some(true)] {
                assert_eq!(found(&f, Some(agent), by_person), all, "{what}: {agent}");
            }
            assert!(found(&f, Some(agent), Some(false)).is_empty());
        }
    }
}

#[test]
fn a_fonso_that_asked_itself_is_not_named_twice() {
    let f = Scratch::new();
    // The card's own subject is Cedar, and the permission is for Cedar, too.
    declined(
        &f,
        &identity(),
        email_card(Permission::new(1, "plexus", 1000).filed()),
        1001,
    );
    let entry = &found(&f, Some("agent-cedar"), None)[0];
    assert_eq!(entry["subject"]["agentId"], "agent-cedar");
    assert!(entry.get("about").is_none());

    // On a card of a session `scope` is only the filer's note.
    let mut noted = consent();
    noted["scope"] = json!({"agent_id":"agent-marble"});
    declined(&f, &identity(), noted, 1002);
    assert!(found(&f, Some("agent-marble"), None).is_empty());
    assert_eq!(found(&f, Some("agent-cedar"), None).len(), 2);
}

#[test]
fn the_entries_of_one_fonso_stand_in_order_of_time() {
    let f = Scratch::new();
    let card = declined(&f, &a_module(), two_fonsos(), 1005);
    let ask = |call: &str, answer: AccessAnswer, now| {
        let id = f.ask("worker", call, |_| {});
        f.db().access_answer(&id, answer, now).unwrap();
        id
    };
    let by_fonso = ask("own", fonso("deny"), 1003);
    // Written last, but answered first, as after a clock was set back.
    let mut early = consent();
    early["scope"] = json!({"agent_id":"agent_example_a"});
    let early = declined(&f, &a_module(), early, 1001);
    let ids = |agent, by_person| -> Vec<String> {
        let entries = found(&f, Some(agent), by_person);
        let ids = entries.iter().map(|entry| entry["id"].as_str().unwrap());
        ids.map(str::to_owned).collect()
    };
    assert_eq!(ids("agent_example_a", None), [card.as_str(), &early]);
    assert_eq!(ids("agent_example_a", Some(true)), [card.as_str(), &early]);
    assert_eq!(ids("agent_example_b", None), [card.as_str()]);
    assert_eq!(ids("agent-cedar", Some(false)), [by_fonso.as_str()]);
    assert!(ids("agent-cedar", Some(true)).is_empty());
}

/// The texts of an entry are cut at 8 KB, the list of its Fonsos never.
#[test]
fn a_card_for_many_fonsos_names_all_of_them() {
    let f = Scratch::new();
    let fonsos: Vec<_> = (0..45).map(|n| format!("{n:02}")).collect();
    let mut list = section("gmail", 1, "plexus", 1000);
    list["max"] = json!(45);
    list["options"] = (fonsos.iter())
        .map(|name| json!({"id":name,"label":name}))
        .collect();
    // One permission holds at most 16 rows.
    list["grant"]["records"] = (fonsos.chunks(15).zip(1..))
        .map(|(names, id)| {
            let holders = names.iter().map(|name| (name.clone(), input::holder(name)));
            let holders: serde_json::Map<_, _> = holders.collect();
            json!({"grant_id":input::grant_id(id),"holders":holders})
        })
        .collect();
    let id = declined(&f, &a_module(), install_card(vec![list]), 1001);
    let expected: Vec<_> = (0..45).map(|n| format!("agent-{n:02}")).collect();
    let entry = &found(&f, Some("agent-44"), Some(true))[0];
    assert_eq!(entry["about"], json!(expected));
    assert!(f.entry(&id).get("about").is_none());
}

#[test]
fn an_entry_that_goes_takes_its_fonsos_with_it() {
    let f = Scratch::new();
    declined(&f, &a_module(), two_fonsos(), 1001);
    let plan = sample("config-plan-files-v1/phone-approve.json", "/filing/params");
    let plan = f.file(plan);
    f.db()
        .answer_config_plan(
            &plan,
            ConfigPlanAnswer {
                choice: "approve",
                route: Some(ConfigPlanAnswerRoute::Paired(PHONE)),
                statement: Some(&URL_SAFE_NO_PAD.encode(r#"{"v":"ck-config-consent/v3"}"#)),
                signature: Some(SIGNATURE),
                expected_round: 0,
            },
            1002,
        )
        .unwrap();
    let removed = json!({"holder":{"kind":"agent","agent_id":"agent-cedar"},"scope_label":"x"});
    let person = HistoryPerson {
        surface: None,
        device: Some(PHONE),
        place: None,
        verified: true,
    };
    f.db()
        .record_removed_permission(
            HistoryPermission {
                exception: None,
                row: Some(&removed),
                module: "Service Connections",
                module_id: "aft",
                all_computers: false,
            },
            person,
            1003,
        )
        .unwrap();
    assert_eq!(rows(&f).len(), 5);
    assert_eq!(found(&f, Some("agent-cedar"), Some(true)).len(), 2);
    // An answer that didn't count is taken back.
    f.db()
        .report_unverified("owner", &plan, 1, "signature", 1004)
        .unwrap();
    assert_eq!(rows(&f).len(), 4);
    assert_eq!(found(&f, Some("agent-cedar"), None).len(), 1);

    f.db().delete_history(person, 1005).unwrap();
    assert_eq!(rows(&f), []);
}

/// Take the store back to before migration 43.
fn before_43(f: &Scratch) {
    f.sql(&crate::previous_transfer_schema::undo_recovery_transfer_sql());
    f.sql(&format!(
        "DROP TABLE went_back;
         ALTER TABLE grant_card_outbox DROP COLUMN answered_sha256;
         DROP TRIGGER forget_answer_reader;
         DROP INDEX elicitation_records_owner;
         DROP TABLE answer_feed_positions;
         DROP TABLE store_floor;
         DROP TABLE answer_history_agents;
         CREATE INDEX answer_history_agent ON answer_history(agent_id, answered_at_ms, seq);
         DELETE FROM cortexkit_schema_version WHERE namespace='{MIGRATION_NAMESPACE}' AND version>=43"
    ));
}

#[test]
fn entries_from_before_get_the_fonsos_that_are_still_known() {
    let mut f = Scratch::new();
    let kept = declined(&f, &a_module(), two_fonsos(), 1001);
    let batch = || sample("grant-card-batch-v2/two-records.json", "/filing/params");
    let deleted = declined(&f, &a_module(), batch(), 1002);
    let own = declined(&f, &identity(), consent(), 1003);
    let broken = declined(&f, &identity(), consent(), 1004);
    let ask = f.ask("worker", "own", |_| {});
    f.db().access_answer(&ask, fonso("deny"), 1005).unwrap();
    let mut expected = rows(&f);
    // Nothing is left that could name the Fonso of this one.
    expected.retain(|row| row.1 != deleted);
    assert_eq!(expected.len(), 6);

    before_43(&f);
    f.sql(&format!(
        "UPDATE elicitation_records SET record_json=NULL WHERE elicitation_id='{deleted}';
         UPDATE elicitation_records SET record_json='not json' WHERE elicitation_id='{broken}'"
    ));
    f.reopen(1010);
    assert_eq!(rows(&f), expected);
    let entries = found(&f, Some("agent_example_c"), None);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["id"], kept);
    let cedar = found(&f, Some("agent-cedar"), Some(true));
    let ids: Vec<_> = cedar.iter().map(|entry| &entry["id"]).collect();
    assert_eq!(ids, [&broken, &own]);
    let old_index: i64 = f
        .db()
        .read(|conn| {
            Ok(conn.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name='answer_history_agent'",
                [],
                |row| row.get(0),
            )?)
        })
        .unwrap();
    assert_eq!(old_index, 0);
}

/// A command that Approvals wrote into an entry is marked, a filer's text never.
#[test]
fn only_a_command_of_approvals_is_code() {
    let f = Scratch::new();
    let mut claimed = consent();
    claimed["facts"] = json!([{"label":"Command","value":"npm test"}]);
    let claimed = declined(&f, &identity(), claimed, 1001);
    let outside = sample(
        "sandbox-escape-v1/always.json",
        "/file-with-worktrees/params",
    );
    let outside = declined(&f, &identity(), outside, 1002);
    let sudo = sample("local-secret-cards-served-v1.3/sudo-vault-request.json", "");
    let sudo = declined(&f, &identity(), sudo, 1003);
    let ask = f.ask("head", "exec", |_| {});
    f.db()
        .access_answer(&ask, person(None, "deny"), 1004)
        .unwrap();
    for (id, list, expected) in [
        (&claimed, "facts", vec![]),
        (&outside, "details", vec!["Command"]),
        (&sudo, "details", vec!["Command"]),
        (&ask, "facts", vec!["Command"]),
    ] {
        let entries = found(&f, None, None);
        let entry = entries.iter().find(|entry| entry["id"] == *id).unwrap();
        let pairs = entry[list].as_array().unwrap();
        assert!(pairs.iter().all(|pair| pair["code"] != false));
        let code = pairs.iter().filter(|pair| pair["code"] == true);
        let code: Vec<_> = code.map(|pair| pair["label"].as_str().unwrap()).collect();
        assert_eq!(code, expected, "{entry}");
    }
}
