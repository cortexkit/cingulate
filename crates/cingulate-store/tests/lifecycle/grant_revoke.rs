use super::{revert_grant_card_groups_migration, Scratch};
use cingulate_store::{
    Confirmation, ConsentStore, FleetRevokeRow, FleetStatusTarget, PendingRevoke, RevokeCheck,
    RevokeConfirmation, MIGRATIONS, MIGRATION_NAMESPACE, RETENTION_MS,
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
    store.grant_revoke_published(&first.event, 101).unwrap();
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
    assert_eq!(
        pending[0].event.requested_at_ms,
        second.event.requested_at_ms
    );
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
    store.grant_revoke_published(&unchecked.event, 101).unwrap();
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
    // The receipt for the event without the check can arrive only now.
    store.grant_revoke_published(&unchecked.event, 102).unwrap();
    assert_eq!(store.grant_revokes_due(0).unwrap().len(), 1);
    store.grant_revoke_published(&checked.event, 103).unwrap();
    assert!(store.grant_revokes_due(0).unwrap().is_empty());
    drop(store);

    let (store, _) = scratch.open(110);
    // A later request without the check never removes it.
    let again = store
        .enqueue_revoke("plexus", "deny", Some(80), 110, None, None)
        .unwrap();
    assert_eq!(again.event.check, Some(RevokeCheck::Device));
    assert_eq!(again.last_published_at_ms, Some(103));
    // The event keeps its request time; the newest one is read beside it.
    let unconfirmed = store.pending_permission_revokes().unwrap();
    assert_eq!(unconfirmed[0].event.requested_at_ms, 100);
    assert_eq!(unconfirmed[0].last_requested_at_ms, 110);
    // The daily republish reads the check back too.
    assert_eq!(store.grant_revokes_due(103).unwrap(), [again]);
    assert_eq!(
        store.pending_permission_revokes().unwrap()[0].event.check,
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
        confirmed: false,
        record: None,
        completion: None,
        fleet_error_code: None,
        requested_at_ms: None,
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
    store.grant_revoke_published(&unchecked.event, 101).unwrap();
    assert_eq!(kept_revoke(), unchecked.event.revoke_id);

    // Still pending without the check: the same revoke gains it and is due again.
    let upgraded = store
        .repeat_fleet_revoke(
            &snapshot,
            &unchecked.event.revoke_id,
            Some(80),
            102,
            Some(RevokeCheck::Device),
            false,
        )
        .unwrap()
        .unwrap();
    assert_eq!(upgraded.event.revoke_id, unchecked.event.revoke_id);
    assert_eq!(upgraded.event.check, Some(RevokeCheck::Device));
    assert_eq!(upgraded.event.fleet, unchecked.event.fleet);
    assert_eq!(upgraded.last_published_at_ms, None);
    // Already checked: nothing more to do.
    assert!(store
        .repeat_fleet_revoke(
            &snapshot,
            &unchecked.event.revoke_id,
            Some(80),
            103,
            Some(RevokeCheck::Device),
            false,
        )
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
        .repeat_fleet_revoke(
            &snapshot,
            &unchecked.event.revoke_id,
            Some(80),
            105,
            Some(RevokeCheck::Device),
            false,
        )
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

    // A removal that has its signed record is never queued again.
    let recorded: RevokeConfirmation = serde_json::from_value(json!({
        "revoke_id":fresh.event.revoke_id, "grant_id":"deny", "outcome":"revoked",
        "applied_at_ms":106,
        "fleet_revoke":{"id":"b".repeat(32),"digest":"c".repeat(64)},
    }))
    .unwrap();
    store
        .confirm_grant_revoke("plexus", &recorded, 106)
        .unwrap();
    assert!(store
        .repeat_fleet_revoke(
            &snapshot,
            &fresh.event.revoke_id,
            Some(80),
            107,
            Some(RevokeCheck::Device),
            false,
        )
        .unwrap()
        .is_none());
    assert!(store.pending_permission_revokes().unwrap().is_empty());
}

#[test]
fn an_all_computers_removal_confirmed_without_a_record_is_queued_again_on_request() {
    // `None` stands for a revoke whose own row was deleted 30 days after its confirmation.
    for outcome in [
        Some("not_found"),
        Some("kept_regranted"),
        Some("future"),
        None,
    ] {
        let scratch = Scratch::new();
        let (store, _) = scratch.open(100);
        let first = enqueue_fleet_removal(&store, true);
        let kept = || store.fleet_revoke_rows().unwrap().pop().unwrap();
        let repeat = |revoke_id: &str| {
            store
                .repeat_fleet_revoke(&kept(), revoke_id, Some(80), 200, None, false)
                .unwrap()
        };
        assert!(!kept().confirmed);
        assert!(repeat(&first).is_none(), "the first removal is on its way");

        let fields = json!({"outcome":outcome.unwrap_or("not_found")});
        confirm_fleet_removal(&store, &first, fields);
        if outcome.is_none() {
            scratch
                .sql()
                .execute("DELETE FROM grant_revokes", [])
                .unwrap();
        }
        assert!(kept().confirmed && kept().record.is_none());
        let fresh = repeat(&first).unwrap().event;
        assert_ne!(fresh.revoke_id, first);
        assert_eq!((fresh.requested_at_ms, fresh.check), (200, None));
        assert_eq!(fresh.fleet.unwrap().grant_id, "a".repeat(32));
        assert_eq!(kept().revoke_id.as_deref(), Some(fresh.revoke_id.as_str()));
        assert!(!kept().confirmed);
        // A second request made from the same old page adds nothing.
        assert!(repeat(&first).is_none());
        assert_eq!(store.pending_permission_revokes().unwrap().len(), 1);
    }
}

#[test]
fn an_all_computers_removal_with_the_guards_own_error_is_not_queued_again() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let first = enqueue_fleet_removal(&store, true);
    confirm_fleet_removal(
        &store,
        &first,
        json!({"fleet_error":{"code":"signer_refused"}}),
    );
    let kept = store.fleet_revoke_rows().unwrap().pop().unwrap();
    let repeat = |listed| store.repeat_fleet_revoke(&kept, &first, Some(80), 200, None, listed);
    assert!(repeat(false).unwrap().is_none());
    // The guard has the permission again, for example after a restore.
    let fresh = repeat(true).unwrap().unwrap().event;
    assert_ne!(fresh.revoke_id, first);
    let kept = store.fleet_revoke_rows().unwrap().pop().unwrap();
    assert_eq!(kept.revoke_id, Some(fresh.revoke_id));
    assert!(kept.fleet_error_code.is_none());
}

#[test]
fn revoke_check_migration_keeps_pending_revokes_as_unchecked() {
    let scratch = Scratch::new();
    drop(scratch.open(100));
    let conn = scratch.sql();
    crate::revert_long_running_store_migration(&conn);
    conn.execute_batch(
        "DROP TRIGGER cingulate_change_card_insert;
         DROP TRIGGER cingulate_change_card_update;
         DROP TRIGGER cingulate_change_card_delete;
         ALTER TABLE elicitation_records DROP COLUMN flow_install_fleet_statements;
         ALTER TABLE cingulate_changes DROP COLUMN flow_install_fleet_statements;
          ALTER TABLE grant_revokes DROP COLUMN device_check;
          ALTER TABLE grant_revokes DROP COLUMN renewed_at_ms;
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
        i64::from(MIGRATIONS.last().unwrap().version)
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
    store.grant_revoke_published(&first.event, 105).unwrap();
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
        applied_at_ms: 110,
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
    assert_eq!(confirmed, ("future_outcome".into(), 110, 110));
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
            json!({"fleet_error":{"code":"signer_refused"}}),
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
        json!({"fleet_error":{"code":"signer_refused"},
               "fleet_revoke":{"id":"b".repeat(32),"digest":"c".repeat(64)}}),
        json!({"fleet_error":{"code":"signer_refused"}, "fleet_revoke":null}),
        json!({"fleet_error":null,
               "fleet_revoke":{"id":"b".repeat(32),"digest":"c".repeat(64)}}),
        json!({"fleet_error":{"code":"signer_refused"}, "fleet_revoke":false}),
    ] {
        assert_plain_fleet_confirmation(true, fields);
    }
}

#[test]
fn fleet_confirmation_with_malformed_error_keeps_plain_confirmation() {
    for error in [
        json!(null),
        json!("signer_refused"),
        json!(["signer_refused"]),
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
    assert_plain_fleet_confirmation(false, json!({"fleet_error":{"code":"signer_refused"}}));
}

#[test]
fn fleet_error_is_kept_only_after_a_local_removal() {
    for outcome in ["kept_regranted", "check_required", "some_future_outcome"] {
        assert_plain_fleet_confirmation(
            true,
            json!({"outcome":outcome,"fleet_error":{"code":"signer_refused"}}),
        );
    }
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let revoke_id = enqueue_fleet_removal(&store, true);
    assert_eq!(
        confirm_fleet_removal(
            &store,
            &revoke_id,
            json!({"outcome":"not_found","fleet_error":{"code":"signer_refused"}}),
        ),
        Confirmation::Recorded
    );
    let row = store.fleet_revoke_rows().unwrap().pop().unwrap();
    assert_eq!(row.fleet_error_code.as_deref(), Some("signer_refused"));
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
        confirmed: false,
        record: None,
        completion: None,
        fleet_error_code: None,
        requested_at_ms: None,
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

fn renewed_confirmation(
    revoke_id: &str,
    grant_id: &str,
    outcome: &str,
    applied_at_ms: i64,
) -> RevokeConfirmation {
    RevokeConfirmation {
        revoke_id: revoke_id.into(),
        grant_id: grant_id.into(),
        outcome: outcome.into(),
        applied_at_ms,
        fleet_revoke: None,
        fleet_error_code: None,
    }
}

fn queued_replacement(confirmation: Confirmation) -> PendingRevoke {
    match confirmation {
        Confirmation::ReplacementQueued(replacement) => replacement,
        other => panic!("expected a replacement revoke, got {other:?}"),
    }
}

#[test]
fn kept_regranted_after_renewal_queues_a_replacement_for_the_newest_request() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let first = store
        .enqueue_grant_revoke("plexus", "grant", Some(80), 100)
        .unwrap();
    store.grant_revoke_published(&first.event, 101).unwrap();
    let renewed = store
        .enqueue_grant_revoke("plexus", "grant", Some(180), 200)
        .unwrap();
    assert_eq!(renewed.event, first.event);
    assert_eq!(renewed.last_published_at_ms, Some(101));
    assert_eq!(
        scratch
            .sql()
            .query_row(
                "SELECT renewed_at_ms FROM grant_revokes WHERE revoke_id=?1",
                [&first.event.revoke_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        200
    );

    // kept_regranted never covers a later request, even when the holder's
    // confirmation timestamp is later than that request.
    let confirmation = renewed_confirmation(&first.event.revoke_id, "grant", "kept_regranted", 300);
    let replacement = queued_replacement(
        store
            .confirm_grant_revoke("plexus", &confirmation, 301)
            .unwrap(),
    );
    assert_ne!(replacement.event.revoke_id, first.event.revoke_id);
    assert_eq!(replacement.event.module, "plexus");
    assert_eq!(replacement.event.grant_id, "grant");
    assert_eq!(replacement.event.requested_at_ms, 200);
    assert_eq!(replacement.event.granted_at_ms, None);
    assert_eq!(replacement.event.check, None);
    assert_eq!(replacement.event.fleet, None);
    assert_eq!(replacement.last_published_at_ms, None);
    assert_eq!(
        store.pending_grant_revokes().unwrap()["plexus"]["grant"],
        200
    );
    assert_eq!(store.grant_revokes_due(200).unwrap(), [replacement]);
}

#[test]
fn stale_confirmation_after_two_renewals_uses_the_newest_request_time() {
    for outcome in ["revoked", "not_found", "future_outcome"] {
        let scratch = Scratch::new();
        let (store, _) = scratch.open(100);
        let first = store
            .enqueue_grant_revoke("plexus", "grant", Some(80), 100)
            .unwrap();
        store
            .enqueue_grant_revoke("plexus", "grant", Some(180), 200)
            .unwrap();
        let newest = store
            .enqueue_grant_revoke("plexus", "grant", Some(280), 300)
            .unwrap();
        assert_eq!(newest.event, first.event);
        // A clock that steps back must not forget the newest request.
        store
            .enqueue_grant_revoke("plexus", "grant", Some(280), 220)
            .unwrap();

        let confirmation = renewed_confirmation(&first.event.revoke_id, "grant", outcome, 250);
        let replacement = queued_replacement(
            store
                .confirm_grant_revoke("plexus", &confirmation, 301)
                .unwrap(),
        );
        assert_eq!(replacement.event.requested_at_ms, 300, "{outcome}");
        assert_eq!(replacement.event.granted_at_ms, None, "{outcome}");
        assert_eq!(store.grant_revokes_due(300).unwrap(), [replacement]);
    }
}

#[test]
fn renewed_confirmation_covers_at_or_after_the_newest_request() {
    for outcome in ["revoked", "not_found", "future_outcome"] {
        for applied_at_ms in [200, 201] {
            let scratch = Scratch::new();
            let (store, _) = scratch.open(100);
            let first = store
                .enqueue_grant_revoke("plexus", "grant", None, 100)
                .unwrap();
            store
                .enqueue_grant_revoke("plexus", "grant", None, 200)
                .unwrap();
            let confirmation =
                renewed_confirmation(&first.event.revoke_id, "grant", outcome, applied_at_ms);
            assert_eq!(
                store
                    .confirm_grant_revoke("plexus", &confirmation, 202)
                    .unwrap(),
                Confirmation::Recorded,
                "{outcome} at {applied_at_ms}"
            );
            assert!(store.pending_permission_revokes().unwrap().is_empty());
        }
    }

    // Without a later request these outcomes keep their existing behavior,
    // regardless of the holder's application time. A reuse at the same clock
    // reading is not a later request either.
    for outcome in ["kept_regranted", "check_required"] {
        let scratch = Scratch::new();
        let (store, _) = scratch.open(100);
        let first = store
            .enqueue_grant_revoke("plexus", "grant", None, 100)
            .unwrap();
        store
            .enqueue_grant_revoke("plexus", "grant", None, 100)
            .unwrap();
        let confirmation = renewed_confirmation(&first.event.revoke_id, "grant", outcome, 1);
        assert_eq!(
            store
                .confirm_grant_revoke("plexus", &confirmation, 101)
                .unwrap(),
            Confirmation::Recorded
        );
        assert!(store.pending_permission_revokes().unwrap().is_empty());
    }
}

#[test]
fn renewal_that_adds_the_check_replaces_check_required_with_a_checked_revoke() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let first = store
        .enqueue_revoke("plexus", "deny", Some(80), 100, None, None)
        .unwrap();
    store.grant_revoke_published(&first.event, 101).unwrap();
    let renewed = store
        .enqueue_revoke(
            "plexus",
            "deny",
            Some(80),
            200,
            None,
            Some(RevokeCheck::Device),
        )
        .unwrap();
    assert_eq!(renewed.event.revoke_id, first.event.revoke_id);
    assert_eq!(renewed.event.requested_at_ms, 100);
    assert_eq!(renewed.event.check, Some(RevokeCheck::Device));
    assert_eq!(renewed.last_published_at_ms, None);

    let confirmation = renewed_confirmation(&first.event.revoke_id, "deny", "check_required", 200);
    let replacement = queued_replacement(
        store
            .confirm_grant_revoke("plexus", &confirmation, 201)
            .unwrap(),
    );
    assert_eq!(replacement.event.requested_at_ms, 200);
    assert_eq!(replacement.event.check, Some(RevokeCheck::Device));
    assert_eq!(replacement.event.granted_at_ms, None);
    assert_eq!(replacement.last_published_at_ms, None);
}

#[test]
fn renewed_fleet_revoke_is_confirmed_without_a_replacement() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let snapshot = FleetRevokeRow {
        module: "plexus".into(),
        row_id: "provider-row".into(),
        grant_id: "a".repeat(32),
        row_key: "computer|connection:example|*".into(),
        row: json!({"id":"provider-row"}),
        revoke_id: None,
        confirmed: false,
        record: None,
        completion: None,
        fleet_error_code: None,
        requested_at_ms: None,
    };
    let first = store
        .enqueue_revoke(
            "plexus",
            "provider-row",
            Some(80),
            100,
            Some((&snapshot, true)),
            None,
        )
        .unwrap();
    let renewed = store
        .enqueue_revoke(
            "plexus",
            "provider-row",
            Some(180),
            200,
            Some((&snapshot, true)),
            None,
        )
        .unwrap();
    assert_eq!(renewed.event, first.event);

    let confirmation = renewed_confirmation(
        &first.event.revoke_id,
        "provider-row",
        "check_required",
        100,
    );
    assert_eq!(
        store
            .confirm_grant_revoke("plexus", &confirmation, 201)
            .unwrap(),
        Confirmation::Recorded
    );
    assert!(store.pending_permission_revokes().unwrap().is_empty());
    assert_eq!(
        scratch
            .sql()
            .query_row("SELECT COUNT(*) FROM grant_revokes", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        1
    );
}

#[test]
fn repeated_or_unmatched_confirmation_never_queues_another_replacement() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let first = store
        .enqueue_grant_revoke("plexus", "grant", None, 100)
        .unwrap();
    store
        .enqueue_grant_revoke("plexus", "grant", None, 200)
        .unwrap();
    let confirmation = renewed_confirmation(&first.event.revoke_id, "grant", "kept_regranted", 300);
    queued_replacement(
        store
            .confirm_grant_revoke("plexus", &confirmation, 301)
            .unwrap(),
    );
    let count = || {
        scratch
            .sql()
            .query_row("SELECT COUNT(*) FROM grant_revokes", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap()
    };
    assert_eq!(count(), 2);
    assert_eq!(
        store
            .confirm_grant_revoke("plexus", &confirmation, 302)
            .unwrap(),
        Confirmation::AlreadyConfirmed
    );
    assert_eq!(count(), 2);

    let unknown = renewed_confirmation("rvk_unknown", "grant", "revoked", 1);
    assert_eq!(
        store.confirm_grant_revoke("plexus", &unknown, 303).unwrap(),
        Confirmation::UnknownRevoke
    );
    assert_eq!(
        store
            .confirm_grant_revoke("broca", &confirmation, 304)
            .unwrap(),
        Confirmation::WrongModule
    );
    let wrong_grant = renewed_confirmation(&first.event.revoke_id, "other", "revoked", 1);
    assert_eq!(
        store
            .confirm_grant_revoke("plexus", &wrong_grant, 305)
            .unwrap(),
        Confirmation::WrongGrant
    );
    assert_eq!(count(), 2);
}

#[test]
fn failed_replacement_id_rolls_back_the_confirmation_for_bus_redelivery() {
    let scratch = Scratch::new();
    let (mut store, _) = scratch.open(100);
    let first = store
        .enqueue_grant_revoke("plexus", "grant", None, 100)
        .unwrap();
    store
        .enqueue_grant_revoke("plexus", "grant", None, 200)
        .unwrap();
    let sequence_before: i64 = scratch
        .sql()
        .query_row(
            "SELECT value FROM cingulate_id_seq WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    store.set_revoke_id_source(std::sync::Arc::new(|| {
        Err(cingulate_store::Error::Sqlite(
            rusqlite::Error::QueryReturnedNoRows,
        ))
    }));
    let confirmation = renewed_confirmation(&first.event.revoke_id, "grant", "revoked", 199);
    store
        .confirm_grant_revoke("plexus", &confirmation, 201)
        .unwrap_err();

    let persisted: (Option<i64>, Option<String>, Option<i64>) = scratch
        .sql()
        .query_row(
            "SELECT confirmed_at_ms,confirmed_outcome,applied_at_ms FROM grant_revokes WHERE revoke_id=?1",
            [&first.event.revoke_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(persisted, (None, None, None));
    assert_eq!(
        store.pending_grant_revokes().unwrap()["plexus"]["grant"],
        100
    );
    assert_eq!(
        scratch
            .sql()
            .query_row(
                "SELECT value FROM cingulate_id_seq WHERE singleton=1",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        sequence_before
    );

    // The confirmation reader negatively acknowledges store errors. Repeating
    // the same delivery after the ID source recovers therefore records it and
    // commits the replacement together.
    store.set_revoke_id_source(std::sync::Arc::new(|| Ok(7)));
    let replacement = queued_replacement(
        store
            .confirm_grant_revoke("plexus", &confirmation, 202)
            .unwrap(),
    );
    assert_eq!(replacement.event.revoke_id, "rvk_2_0000000000000007");
    assert_eq!(replacement.event.requested_at_ms, 200);
}

#[test]
fn renewal_migration_opens_version_35_revokes_as_not_renewed() {
    let scratch = Scratch::new();
    let old = cortexkit_store::open_sqlite(&scratch.descriptor).unwrap();
    old.with_conn(|conn| {
        conn.create_scalar_function(
            "cingulate_migration14_normalize_audit",
            1,
            rusqlite::functions::FunctionFlags::SQLITE_UTF8,
            |ctx| ctx.get::<String>(0),
        )
    })
    .unwrap();
    old.migrate(MIGRATION_NAMESPACE, &MIGRATIONS[..35]).unwrap();
    old.with_conn(|conn| {
        conn.execute(
            "INSERT INTO grant_revokes(revoke_id,module,grant_id,granted_at_ms,requested_at_ms,last_published_at_ms) \
             VALUES ('rvk_old','plexus','grant',80,100,101)",
            [],
        )
    })
    .unwrap();
    drop(old);

    let (store, _) = scratch.open(102);
    let due = store.grant_revokes_due(101).unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].event.revoke_id, "rvk_old");
    assert_eq!(due[0].event.requested_at_ms, 100);
    let confirmation = renewed_confirmation("rvk_old", "grant", "kept_regranted", 1);
    assert_eq!(
        store
            .confirm_grant_revoke("plexus", &confirmation, 103)
            .unwrap(),
        Confirmation::Recorded
    );
    assert!(store.pending_permission_revokes().unwrap().is_empty());
    assert_eq!(
        scratch
            .sql()
            .query_row(
                "SELECT renewed_at_ms FROM grant_revokes WHERE revoke_id='rvk_old'",
                [],
                |row| row.get::<_, Option<i64>>(0),
            )
            .unwrap(),
        None
    );
    assert_eq!(
        scratch
            .sql()
            .query_row(
                "SELECT MAX(version) FROM cortexkit_schema_version WHERE namespace=?1",
                [MIGRATION_NAMESPACE],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        i64::from(MIGRATIONS.last().unwrap().version)
    );
}
