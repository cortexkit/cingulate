#[path = "support/grant_card.rs"]
mod grant_card;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use std::fs;

use serde_json::json;

#[tokio::test]
async fn grant_card_served_vectors_match_live_handler() {
    let root = support::corpus(grant_card::CORPUS);
    for (name, bytes) in grant_card::generate().await {
        assert_eq!(fs::read(root.join(name)).unwrap(), bytes, "{name}");
    }
}

#[tokio::test]
async fn grant_card_outbox_insert_failure_rolls_back_approval() {
    let f = grant_card::fixture().await;
    let issuer = grant_card::filer("plexus");
    let id = f
        .request(&issuer, grant_card::filing("plexus", grant_card::DELIVERY))
        .await;
    f.sql()
        .execute_batch(
            "CREATE TRIGGER refuse_grant_outbox BEFORE INSERT ON grant_card_outbox \
             BEGIN SELECT RAISE(ABORT, 'outbox insert refused'); END;",
        )
        .unwrap();
    let error = f
        .call(
            &grant_card::phone(),
            "consent.answer",
            grant_card::approval(&id, &"56".repeat(32), &[0xA5; 256]),
        )
        .await
        .unwrap_err();
    assert_eq!(error["code"], "elicitation_store_error");
    assert_eq!(error["message"], "outbox insert refused");
    assert_eq!(f.stored_record(&id).state, cingulate_store::State::Pending);
    let answers = f.ok(&issuer, "consent.answers", json!({"since":0})).await;
    assert_eq!(answers["records"], json!([]));
}

#[tokio::test]
async fn grant_card_watch_hides_removal_after_pruning() {
    use cingulate_store::RETENTION_MS;
    use grant_card::{filer, fixture, phone, DELIVERY, FEATURE};
    use subc_client_rs::HandlerOutcome;
    use watch_pending::Watch;

    let f = fixture().await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let issuer = filer("plexus");
    let id = f
        .request(&issuer, grant_card::filing("plexus", DELIVERY))
        .await;
    f.clock.set(DELIVERY as i64);
    f.call(&issuer, "consent.get", json!({"elicitation_id":id}))
        .await
        .unwrap();
    f.clock.set(DELIVERY as i64 + RETENTION_MS);
    f.call(&phone(), "consent.list_pending", json!({}))
        .await
        .unwrap();

    let cursor = json!({"instance":watch_pending::INSTANCE,"version":1});
    let mut visible = Watch::open(
        &f.handler,
        &phone(),
        json!({"cursor":cursor,"clientFeatures":[FEATURE]}),
    );
    assert_eq!(visible.next_value().await["elicitation_id"], id);
    let mut hidden = Watch::open(&f.handler, &phone(), json!({"cursor":cursor}));
    hidden.quiet().await;
    visible.unsubscribe();
    hidden.unsubscribe();
    assert!(matches!(visible.outcome().await, HandlerOutcome::Streamed));
    assert!(matches!(hidden.outcome().await, HandlerOutcome::Streamed));
}
