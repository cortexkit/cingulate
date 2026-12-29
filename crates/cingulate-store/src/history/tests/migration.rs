use super::delete::{holds, on_disk};
use super::*;

/// Take the store back to before migration 38.
fn before_38(f: &Scratch) {
    f.sql(&crate::previous_transfer_schema::undo_recovery_transfer_sql());
    f.sql(&format!(
        "DROP TABLE went_back;
         ALTER TABLE grant_card_outbox DROP COLUMN answered_sha256;
         DROP TRIGGER forget_answer_reader;
         DROP INDEX elicitation_records_owner;
         DROP TABLE answer_feed_positions;
         DROP TABLE store_floor;
         ALTER TABLE elicitation_records DROP COLUMN option_grants;
         DROP TABLE answer_history;
         DROP TABLE answer_history_agents;
         DROP TABLE device_names;
         DROP TABLE app_features;
         DROP INDEX access_asks_to_forget;
         ALTER TABLE access_asks DROP COLUMN forget_at_ms;
         DELETE FROM cortexkit_schema_version WHERE namespace='{MIGRATION_NAMESPACE}' AND version>=38"
    ));
}

#[test]
fn answers_from_before_are_taken_over_in_order_of_time() {
    let mut f = Scratch::new();
    // Nobody answered these, or their content is gone.
    let deleted = f.file(consent());
    f.answer(&deleted, "deny", 1001).unwrap();
    f.sql("UPDATE elicitation_records SET record_json=NULL");
    f.file(consent());
    let withdrawn = f.file(consent());
    f.db().withdraw("owner", &withdrawn, 1002).unwrap();
    f.ask("head", "waiting", |_| {});
    let taken_back = f.ask("head", "taken back", |_| {});
    f.db()
        .access_withdraw("reserved:aft", &taken_back, 1002)
        .unwrap();

    // Filed in another order than answered, cards and requests mixed.
    let late = f.ask("head", "late", |_| {});
    let card = f.file(sample(
        "sandbox-escape-v1/always.json",
        "/file-with-worktrees/params",
    ));
    let early = f.ask("worker", "early", |_| {});
    let broken = [f.file(consent()), f.ask("head", "broken", |_| {})];
    let no_json = f.ask("head", "no json", |_| {});
    f.db().access_answer(&early, fonso("deny"), 1003).unwrap();
    f.answer(&card, "run_once", 1004).unwrap();
    f.answer(&broken[0], "allow_once", 1005).unwrap();
    for (id, now) in [(&broken[1], 1005), (&no_json, 1005), (&late, 1006)] {
        f.db()
            .access_answer(id, person(Some("operator_app"), "allow_once"), now)
            .unwrap();
    }
    let mut expected = f.rows();
    expected.retain(|row| [&early, &card, &late].contains(&&row.0));
    assert_eq!(expected.len(), 3);

    before_38(&f);
    f.sql(&format!(
        "UPDATE elicitation_records SET record_json='{{}}' WHERE elicitation_id='{}';
         UPDATE access_asks SET record_json='{{}}' WHERE elicitation_id='{}';
         UPDATE access_asks SET record_json='not json' WHERE elicitation_id='{no_json}';",
        broken[0], broken[1]
    ));
    f.reopen(1010);
    assert_eq!(f.rows(), expected);
    assert_eq!(
        f.entry(&card)["said"]["summary"],
        json!({"c":"run_outside_sandbox"})
    );
    assert_eq!(
        f.entry(&early)["said"]["facts"][0],
        json!({"l":{"c":"action"},"p":[{"c":"runs_command"}]})
    );

    // The migration is over, so the next answer goes on after these.
    let next = f.file(consent());
    f.answer(&next, "deny", 1011).unwrap();
    assert_eq!(f.rows().last().unwrap().0, next);
}

/// Older versions kept the key of a closed card. The update takes it out of the
/// file, not only out of the row.
#[test]
fn a_key_that_the_update_clears_is_gone_from_the_file() {
    let mut f = Scratch::new();
    let id = f.file(consent());
    f.answer(&id, "deny", 1001).unwrap();
    before_38(&f);
    f.sql(&format!(
        "PRAGMA secure_delete=OFF;
         UPDATE elicitation_records SET record_json=NULL,dedup_key='Edelweiss' WHERE elicitation_id='{id}'"
    ));
    assert!(holds(&on_disk(&f), "Edelweiss"));
    f.reopen(1010);
    assert!(!holds(&on_disk(&f), "Edelweiss"));
}

/// Requests from before a member existed simply lack it.
#[test]
fn a_request_from_an_older_version_lacks_what_was_not_recorded() {
    let mut f = Scratch::new();
    let id = f.ask("head", "old", |_| {});
    f.db()
        .access_answer_with_presence(
            &id,
            person(None, "allow_once"),
            Some(PHONE),
            false,
            PersonCheck::NotAsked,
            1001,
        )
        .unwrap();
    before_38(&f);
    f.sql(
        "UPDATE access_asks SET record_json=json_remove(record_json,'$.identity.project',\
         '$.identity.scope_owner','$.attempts[0].device','$.presence','$.answered_uptime_ms')",
    );
    f.reopen(1010);
    let entry = f.entry(&id);
    assert_eq!(entry["answered_by"], json!({"kind":"person"}));
    assert_eq!(
        entry["subject"],
        json!({"agent_id":"agent-cedar","head_agent_id":"agent-cedar","label":"agent-cedar"})
    );
    assert!(!entry.to_string().contains("null"));
}

#[test]
fn a_store_with_thousands_of_requests_is_taken_over_at_once() {
    let mut f = Scratch::new();
    let id = f.ask("worker", "first", |_| {});
    f.db()
        .access_answer(&id, fonso("allow_once"), 1001)
        .unwrap();
    before_38(&f);
    f.sql(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<2999)
         INSERT INTO access_asks(elicitation_id,principal,owner,state,record_json)
             SELECT 'acc_old_'||i,principal,owner,state,
                 json_set(record_json,'$.elicitation_id','acc_old_'||i,'$.settled_at_ms',100000-i)
             FROM n, access_asks WHERE call_key='first'",
    );
    let started = std::time::Instant::now();
    f.reopen(1010);
    println!("opened after {:?}", started.elapsed());
    let rows = f.rows();
    assert_eq!(rows.len(), 3000);
    assert!(rows.windows(2).all(|pair| pair[0].1 < pair[1].1));
}
