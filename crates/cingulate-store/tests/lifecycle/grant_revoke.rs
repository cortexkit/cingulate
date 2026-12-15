use super::{revert_grant_card_groups_migration, Scratch};
use cingulate_store::{Confirmation, FleetStatusTarget, RevokeConfirmation, RETENTION_MS};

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
