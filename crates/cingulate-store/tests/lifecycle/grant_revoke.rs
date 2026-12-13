use super::Scratch;
use cingulate_store::{Confirmation, RevokeConfirmation, RETENTION_MS};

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
