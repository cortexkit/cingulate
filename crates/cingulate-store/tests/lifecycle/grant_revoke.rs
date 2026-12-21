use super::{revert_grant_card_groups_migration, Scratch};
use cingulate_store::{
    Confirmation, ConsentStore, FleetRevokeRow, FleetStatusTarget, RevokeCheck, RevokeConfirmation,
    RETENTION_MS,
};
use serde_json::{json, Value};

#[test]
fn delayed_confirmation_after_restore_does_not_clear_new_revoke() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let sequence_before: i64 = scratch
        .sql()
        .query_row(
            "SELECT value FROM cingulate_id_seq WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let first = store
        .enqueue_grant_revoke("plexus", "grant", Some(80), 100)
        .unwrap();
    store
        .grant_revoke_published(&first.event.revoke_id, 101)
        .unwrap();
    drop(store);

    // Restore the two tables to their state before the first revoke was queued.
    let conn = scratch.sql();
    conn.execute("DELETE FROM grant_revokes", []).unwrap();
    conn.execute(
        "UPDATE cingulate_id_seq SET value=?1 WHERE singleton=1",
        [sequence_before],
    )
    .unwrap();
    drop(conn);

    let (store, _) = scratch.open(200);
    let second = store
        .enqueue_grant_revoke("plexus", "grant", Some(180), 200)
        .unwrap();
    let delayed = RevokeConfirmation {
        revoke_id: first.event.revoke_id.clone(),
        grant_id: first.event.grant_id.clone(),
        outcome: "revoked".into(),
        applied_at_ms: 102,
        fleet_revoke: None,
        fleet_error_code: None,
    };
    let confirmation = store.confirm_grant_revoke("plexus", &delayed, 201).unwrap();

    let pending = store.pending_permission_revokes().unwrap();
    assert_eq!(
        pending.len(),
        1,
        "the regranted row's revoke must stay pending"
    );
    assert_eq!(pending[0].requested_at_ms, second.event.requested_at_ms);
    assert_ne!(first.event.revoke_id, second.event.revoke_id);
    assert_eq!(store.grant_revokes_due(201).unwrap(), [second]);
    assert_eq!(confirmation, Confirmation::UnknownRevoke);
}

#[test]
fn production_revoke_id_is_bounded_ascii_with_a_lowercase_hex_suffix() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let revoke = store
        .enqueue_grant_revoke("plexus", "grant", None, 100)
        .unwrap();
    let id = revoke.event.revoke_id;

    assert!(id.is_ascii() && id.len() <= 64, "{id}");
    let (sequence, suffix) = id.strip_prefix("rvk_").unwrap().split_once('_').unwrap();
    assert!(!sequence.is_empty() && sequence.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(suffix.len(), 16, "{id}");
    assert!(suffix
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
}

#[test]
fn checked_revoke_is_kept_across_reopen_and_upgrades_an_unchecked_pending_revoke() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let unchecked = store
        .enqueue_revoke("plexus", "deny", Some(80), 100, None, None)
        .unwrap();
    assert_eq!(unchecked.event.check, None);
    store
        .grant_revoke_published(&unchecked.event.revoke_id, 101)
        .unwrap();
    let checked = store
        .enqueue_revoke(
            "plexus",
            "deny",
            Some(80),
            102,
            None,
            Some(RevokeCheck::Device),
        )
        .unwrap();
    // The same pending revoke now carries the check and is due to be sent
    // again, with its original id and request time.
    assert_eq!(checked.event.revoke_id, unchecked.event.revoke_id);
    assert_eq!(checked.event.requested_at_ms, 100);
    assert_eq!(checked.event.check, Some(RevokeCheck::Device));
    assert_eq!(checked.last_published_at_ms, None);
    assert_eq!(
        serde_json::to_value(&checked.event).unwrap()["check"],
        "device"
    );
    assert!(serde_json::to_value(&unchecked.event)
        .unwrap()
        .get("check")
        .is_none());
    store
        .grant_revoke_published(&checked.event.revoke_id, 103)
        .unwrap();
    drop(store);

    let (store, _) = scratch.open(110);
    // A later request without the check never removes it.
    let again = store
        .enqueue_revoke("plexus", "deny", Some(80), 110, None, None)
        .unwrap();
    assert_eq!(again.event.check, Some(RevokeCheck::Device));
    assert_eq!(again.last_published_at_ms, Some(103));
    // The daily republish reads the check back too.
    assert_eq!(store.grant_revokes_due(103).unwrap(), [again]);
    assert_eq!(
        store.pending_permission_revokes().unwrap()[0].check,
        Some(RevokeCheck::Device)
    );
}

#[test]
fn checked_all_computers_removal_upgrades_or_replaces_an_unchecked_revoke() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let snapshot = FleetRevokeRow {
        module: "plexus".into(),
        row_id: "deny".into(),
        grant_id: "a".repeat(32),
        row_key: "computer|connection:example|*".into(),
        row: serde_json::json!({"id":"deny","effect":"deny"}),
        revoke_id: None,
        record: None,
        completion: None,
        fleet_error_code: None,
    };
    let kept_revoke = || {
        store.fleet_revoke_rows().unwrap()[0]
            .revoke_id
            .clone()
            .unwrap()
    };
    let unchecked = store
        .enqueue_revoke(
            "plexus",
            "deny",
            Some(80),
            100,
            Some((&snapshot, true)),
            None,
        )
        .unwrap();
    store
        .grant_revoke_published(&unchecked.event.revoke_id, 101)
        .unwrap();
    assert_eq!(kept_revoke(), unchecked.event.revoke_id);

    // Still pending without the check: the same revoke gains it and is due again.
    let upgraded = store
        .recheck_fleet_revoke(&snapshot, &unchecked.event.revoke_id, Some(80), 102)
        .unwrap()
        .unwrap();
    assert_eq!(upgraded.event.revoke_id, unchecked.event.revoke_id);
    assert_eq!(upgraded.event.check, Some(RevokeCheck::Device));
    assert_eq!(upgraded.event.fleet, unchecked.event.fleet);
    assert_eq!(upgraded.last_published_at_ms, None);
    // Already checked: nothing more to do.
    assert!(store
        .recheck_fleet_revoke(&snapshot, &unchecked.event.revoke_id, Some(80), 103)
        .unwrap()
        .is_none());

    // The guard kept the denial of an unchecked revoke: a new checked revoke
    // is queued and the kept row moves to it.
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let unchecked = store
        .enqueue_revoke(
            "plexus",
            "deny",
            Some(80),
            100,
            Some((&snapshot, true)),
            None,
        )
        .unwrap();
    let confirm = |revoke_id: &str, outcome: &str| {
        let confirmation = RevokeConfirmation {
            fleet_revoke: None,
            fleet_error_code: None,
            revoke_id: revoke_id.into(),
            grant_id: "deny".into(),
            outcome: outcome.into(),
            applied_at_ms: 104,
        };
        assert_eq!(
            store
                .confirm_grant_revoke("plexus", &confirmation, 104)
                .unwrap(),
            Confirmation::Recorded
        );
    };
    confirm(&unchecked.event.revoke_id, "check_required");
    let fresh = store
        .recheck_fleet_revoke(&snapshot, &unchecked.event.revoke_id, Some(80), 105)
        .unwrap()
        .unwrap();
    assert_ne!(fresh.event.revoke_id, unchecked.event.revoke_id);
    assert_eq!(fresh.event.check, Some(RevokeCheck::Device));
    assert_eq!(fresh.event.fleet, unchecked.event.fleet);
    assert_eq!(fresh.event.requested_at_ms, 105);
    let kept = store.fleet_revoke_rows().unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(
        kept[0].revoke_id.as_deref(),
        Some(fresh.event.revoke_id.as_str())
    );

    // A removal the guard applied is never queued again.
    confirm(&fresh.event.revoke_id, "revoked");
    assert!(store
        .recheck_fleet_revoke(&snapshot, &fresh.event.revoke_id, Some(80), 106)
        .unwrap()
        .is_none());
    assert!(store.pending_permission_revokes().unwrap().is_empty());
}

#[test]
fn revoke_check_migration_keeps_pending_revokes_as_unchecked() {
    let scratch = Scratch::new();
    drop(scratch.open(100));
    let conn = scratch.sql();
    conn.execute_batch(
        "DROP TRIGGER cingulate_change_card_insert;
         DROP TRIGGER cingulate_change_card_update;
         DROP TRIGGER cingulate_change_card_delete;
         ALTER TABLE elicitation_records DROP COLUMN flow_install_fleet_statements;
         ALTER TABLE cingulate_changes DROP COLUMN flow_install_fleet_statements;
          ALTER TABLE grant_revokes DROP COLUMN device_check;
          ALTER TABLE fleet_revoke_rows DROP COLUMN fleet_error_code;
         DELETE FROM cortexkit_schema_version WHERE namespace='cingulate' AND version>=33;
         INSERT INTO grant_revokes(revoke_id,module,grant_id,granted_at_ms,requested_at_ms,last_published_at_ms)
             VALUES ('rvk_7','plexus','deny',80,90,95);",
    )
    .unwrap();
    let migration = include_str!("../../migrations/032_grant_card_variants.sql");
    let triggers = migration
        .find("CREATE TRIGGER cingulate_change_card_insert")
        .unwrap();
    conn.execute_batch(&migration[triggers..]).unwrap();
    drop(conn);

    let (store, _) = scratch.open(100);
    let due = store.grant_revokes_due(95).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].event.revoke_id, "rvk_7");
    assert_eq!(due[0].event.check, None);
    assert_eq!(due[0].last_published_at_ms, Some(95));
    assert_eq!(
        scratch
            .sql()
            .query_row(
                "SELECT MAX(version) FROM cortexkit_schema_version WHERE namespace='cingulate'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        35
    );
}

#[test]
fn grant_revoke_outbox_survives_reopen_and_dedupes_until_confirmation() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let first = store
        .enqueue_grant_revoke("aft", "grt", Some(80), 100)
        .unwrap();
    assert!(first.event.revoke_id.starts_with("rvk_"));
    assert_eq!(
        store.grant_revokes_due(0).unwrap().as_slice(),
        std::slice::from_ref(&first)
    );
    store
        .grant_revoke_published(&first.event.revoke_id, 105)
        .unwrap();
    drop(store);

    let (store, _) = scratch.open(110);
    let deduped = store
        .enqueue_grant_revoke("aft", "grt", Some(108), 110)
        .unwrap();
    assert_eq!(deduped.event, first.event);
    assert_eq!(deduped.last_published_at_ms, Some(105));
    assert!(store.grant_revokes_due(104).unwrap().is_empty());
    assert_eq!(store.grant_revokes_due(105).unwrap(), [deduped]);
    let other = store
        .enqueue_grant_revoke("broca", "grt", None, 110)
        .unwrap();
    assert_ne!(other.event.revoke_id, first.event.revoke_id);

    let mut confirmation = RevokeConfirmation {
        fleet_revoke: None,
        fleet_error_code: None,
        revoke_id: first.event.revoke_id.clone(),
        grant_id: "grt".into(),
        outcome: "future_outcome".into(),
        applied_at_ms: 106,
    };
    assert_eq!(
        store
            .confirm_grant_revoke("aft", &confirmation, 110)
            .unwrap(),
        Confirmation::Recorded
    );
    confirmation.outcome = "not_found".into();
    assert_eq!(
        store
            .confirm_grant_revoke("aft", &confirmation, 111)
            .unwrap(),
        Confirmation::AlreadyConfirmed
    );
    let confirmed: (String, i64, i64) = scratch.sql().query_row(
        "SELECT confirmed_outcome, applied_at_ms, confirmed_at_ms FROM grant_revokes WHERE revoke_id=?1",
        [&first.event.revoke_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).unwrap();
    assert_eq!(confirmed, ("future_outcome".into(), 106, 110));
    let new = store.enqueue_grant_revoke("aft", "grt", None, 112).unwrap();
    assert_ne!(first.event.revoke_id, new.event.revoke_id);
    assert_eq!(store.pending_grant_revokes().unwrap()["aft"]["grt"], 112);

    let until = 110 + 30 * RETENTION_MS;
    store.sweep(until - 1).unwrap();
    assert_eq!(
        store
            .confirm_grant_revoke("aft", &confirmation, until - 1)
            .unwrap(),
        Confirmation::AlreadyConfirmed
    );
    store.sweep(until).unwrap();
    assert_eq!(
        store
            .confirm_grant_revoke("aft", &confirmation, until)
            .unwrap(),
        Confirmation::UnknownRevoke
    );
    assert_eq!(store.grant_revokes_due(until).unwrap(), [other, new]);
}

#[test]
fn fleet_record_wins_over_a_later_fleet_error() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let revoke_id = enqueue_fleet_removal(&store, true);
    let record = json!({"id":"b".repeat(32),"digest":"c".repeat(64)});
    assert_eq!(
        confirm_fleet_removal(&store, &revoke_id, json!({"fleet_revoke":record})),
        Confirmation::Recorded
    );
    assert_eq!(
        confirm_fleet_removal(
            &store,
            &revoke_id,
            json!({"fleet_error":{"code":"signer_removed"}}),
        ),
        Confirmation::AlreadyConfirmed
    );
    let row = store.fleet_revoke_rows().unwrap().pop().unwrap();
    assert_eq!(json!(row.record), record);
    assert_eq!(row.fleet_error_code, None);
}

#[test]
fn fleet_record_replaces_an_earlier_fleet_error() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let revoke_id = enqueue_fleet_removal(&store, true);
    let code = format!("{}1_", "a".repeat(62));
    assert_eq!(
        confirm_fleet_removal(&store, &revoke_id, json!({"fleet_error":{"code":code}})),
        Confirmation::Recorded
    );
    assert!(store.pending_permission_revokes().unwrap().is_empty());
    drop(store);

    let (store, _) = scratch.open(110);
    let row = store.fleet_revoke_rows().unwrap().pop().unwrap();
    assert_eq!(row.fleet_error_code.as_deref(), Some(code.as_str()));
    assert!(row.record.is_none());

    let record = json!({"id":"b".repeat(32),"digest":"c".repeat(64)});
    assert_eq!(
        confirm_fleet_removal(&store, &revoke_id, json!({"fleet_revoke":record})),
        Confirmation::AlreadyConfirmed
    );
    let row = store.fleet_revoke_rows().unwrap().pop().unwrap();
    assert_eq!(json!(row.record), record);
    assert_eq!(row.fleet_error_code, None);
}

#[test]
fn fleet_confirmation_with_both_members_confirms_without_either() {
    for fields in [
        json!({"fleet_error":{"code":"signer_removed"},
               "fleet_revoke":{"id":"b".repeat(32),"digest":"c".repeat(64)}}),
        json!({"fleet_error":{"code":"signer_removed"}, "fleet_revoke":null}),
        json!({"fleet_error":null,
               "fleet_revoke":{"id":"b".repeat(32),"digest":"c".repeat(64)}}),
        json!({"fleet_error":{"code":"signer_removed"}, "fleet_revoke":false}),
    ] {
        assert_plain_fleet_confirmation(true, fields);
    }
}

#[test]
fn fleet_confirmation_with_malformed_error_keeps_plain_confirmation() {
    for error in [
        json!(null),
        json!("signer_removed"),
        json!(["signer_removed"]),
        json!({}),
        json!({"code":42}),
        json!({"code":""}),
        json!({"code":"A"}),
        json!({"code":"x-y"}),
        json!({"code":"é"}),
        json!({"code":"a".repeat(65)}),
    ] {
        assert_plain_fleet_confirmation(true, json!({"fleet_error":error}));
    }
}

#[test]
fn fleet_error_is_ignored_on_a_this_computer_revoke() {
    assert_plain_fleet_confirmation(false, json!({"fleet_error":{"code":"signer_removed"}}));
}

#[test]
fn fleet_error_is_kept_only_after_a_local_removal() {
    for outcome in ["kept_regranted", "check_required", "some_future_outcome"] {
        assert_plain_fleet_confirmation(
            true,
            json!({"outcome":outcome,"fleet_error":{"code":"signer_removed"}}),
        );
    }
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let revoke_id = enqueue_fleet_removal(&store, true);
    assert_eq!(
        confirm_fleet_removal(
            &store,
            &revoke_id,
            json!({"outcome":"not_found","fleet_error":{"code":"signer_removed"}}),
        ),
        Confirmation::Recorded
    );
    let row = store.fleet_revoke_rows().unwrap().pop().unwrap();
    assert_eq!(row.fleet_error_code.as_deref(), Some("signer_removed"));
}

fn assert_plain_fleet_confirmation(all_computers: bool, fields: Value) {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let revoke_id = enqueue_fleet_removal(&store, all_computers);
    assert_eq!(
        confirm_fleet_removal(&store, &revoke_id, fields),
        Confirmation::Recorded
    );
    assert!(store.pending_permission_revokes().unwrap().is_empty());
    let row = store.fleet_revoke_rows().unwrap().pop().unwrap();
    assert_eq!(row.fleet_error_code, None);
    assert!(row.record.is_none());
}

fn enqueue_fleet_removal(store: &ConsentStore, all_computers: bool) -> String {
    let snapshot = FleetRevokeRow {
        module: "plexus".into(),
        row_id: "provider-row".into(),
        grant_id: "a".repeat(32),
        row_key: "computer|connection:example|*".into(),
        row: json!({"id":"provider-row"}),
        revoke_id: None,
        record: None,
        completion: None,
        fleet_error_code: None,
    };
    let event = store
        .enqueue_revoke(
            "plexus",
            "provider-row",
            Some(80),
            100,
            Some((&snapshot, all_computers)),
            None,
        )
        .unwrap()
        .event;
    assert_eq!(event.fleet.is_some(), all_computers);
    event.revoke_id
}

fn confirm_fleet_removal(store: &ConsentStore, revoke_id: &str, fields: Value) -> Confirmation {
    let mut body = json!({
        "revoke_id":revoke_id, "grant_id":"provider-row", "outcome":"revoked", "applied_at_ms":101
    });
    body.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    let event = serde_json::from_value(body).unwrap();
    store.confirm_grant_revoke("plexus", &event, 102).unwrap()
}

#[test]
fn fleet_revoke_completion_keeps_the_first_answers_across_reopen_until_expiry() {
    let scratch = Scratch::new();
    drop(scratch.open(100));
    let conn = scratch.sql();
    revert_grant_card_groups_migration(&conn);
    conn.execute_batch(
        "ALTER TABLE fleet_revoke_rows DROP COLUMN completed_targets_json;
             ALTER TABLE fleet_revoke_rows DROP COLUMN completed_at_ms;
             DELETE FROM cortexkit_schema_version WHERE namespace='cingulate' AND version=25;
             INSERT INTO fleet_revoke_rows VALUES
                 ('plexus','provider-row','grant','key','{}','rvk_1','record','digest');",
    )
    .unwrap();

    let (store, _) = scratch.open(100);
    let row = store.fleet_revoke_rows().unwrap().pop().unwrap();
    assert_eq!(row.record.as_ref().unwrap().id, "record");
    assert!(row.completion.is_none());
    assert!(row.fleet_error_code.is_none());
    let mut target = FleetStatusTarget {
        machine_id: "target".into(),
        state: "applied".into(),
        reason: None,
        result_at_ms: Some(90),
        revision: Some(1),
    };
    store
        .complete_fleet_revoke_row(&row, 100, std::slice::from_ref(&target))
        .unwrap()
        .unwrap();
    target.result_at_ms = Some(105);
    store
        .complete_fleet_revoke_row(&row, 110, &[target])
        .unwrap()
        .unwrap();
    drop(store);

    let (store, _) = scratch.open(100 + RETENTION_MS - 1);
    let row = store.fleet_revoke_rows().unwrap().pop().unwrap();
    let completion = row.completion.unwrap();
    assert_eq!(completion.at_ms, 100);
    assert_eq!(completion.targets[0].result_at_ms, Some(90));
    store.sweep(100 + RETENTION_MS).unwrap();
    assert!(store.fleet_revoke_rows().unwrap().is_empty());
}
