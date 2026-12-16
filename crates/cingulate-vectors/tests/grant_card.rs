#[path = "support/claustrum_bot_grants_switch.rs"]
mod claustrum_bot_grants_switch;
#[path = "support/grant_card.rs"]
mod grant_card;
#[path = "support/grant_card_v2.rs"]
mod grant_card_v2;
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
async fn grant_card_v2_served_vectors_match_live_handler() {
    let root = support::corpus(grant_card_v2::CORPUS);
    for (name, bytes) in grant_card_v2::generate().await {
        assert_eq!(fs::read(root.join(name)).unwrap(), bytes, "{name}");
    }
}

#[tokio::test]
async fn grant_card_v2_1_served_vectors_match_live_handler() {
    let root = support::corpus(grant_card_v2::CORPUS_VAULT);
    for (name, bytes) in grant_card_v2::generate_vault().await {
        assert_eq!(fs::read(root.join(name)).unwrap(), bytes, "{name}");
    }
}

#[tokio::test]
async fn grant_card_v2_2_served_vectors_match_live_handler() {
    let root = support::corpus(grant_card_v2::CORPUS_V22);
    for (name, bytes) in grant_card_v2::generate_v22().await {
        assert_eq!(fs::read(root.join(name)).unwrap(), bytes, "{name}");
    }
}

#[tokio::test]
async fn grant_card_v2_3_served_vectors_match_live_handler() {
    let root = support::corpus(grant_card_v2::CORPUS_V23);
    for (name, bytes) in grant_card_v2::generate_v23().await {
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

#[tokio::test]
async fn grant_card_v2_watch_keeps_pruned_ids_hidden_from_old_grant_readers() {
    use cingulate_store::RETENTION_MS;
    use grant_card::{filer, fixture, phone, DELIVERY, FEATURE};
    use grant_card_v2::GROUPS_FEATURE;
    use subc_client_rs::HandlerOutcome;
    use watch_pending::Watch;

    let f = fixture().await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let issuer = filer("claustrum");
    let id = f.request(&issuer, grant_card_v2::use_groups()).await;
    f.clock.set(DELIVERY as i64);
    let feed = f.ok(&issuer, "consent.answers", json!({"since":0})).await;
    assert_eq!(feed["records"][0]["elicitation_id"], id);
    f.ok(&issuer, "consent.ack", json!({"cursor":feed["cursor"]}))
        .await;
    f.clock.set(DELIVERY as i64 + RETENTION_MS);
    f.ok(&phone(), "consent.list_pending", json!({})).await;
    assert_eq!(
        f.sql()
            .query_row(
                "SELECT count(*) FROM elicitation_records WHERE elicitation_id=?1",
                [&id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        0
    );

    let cursor = json!({"instance":watch_pending::INSTANCE,"version":1});
    let mut visible = Watch::open(
        &f.handler,
        &phone(),
        json!({"cursor":cursor,"clientFeatures":[FEATURE,GROUPS_FEATURE]}),
    );
    let removed = visible.next_value().await;
    assert_eq!(removed["type"], "removed");
    assert_eq!(removed["elicitation_id"], id);
    let mut old = Watch::open(
        &f.handler,
        &phone(),
        json!({"cursor":cursor,"clientFeatures":[FEATURE]}),
    );
    let later = f
        .request(
            &filer("plexus"),
            grant_card::filing("plexus", DELIVERY + RETENTION_MS as u64 + 600_000),
        )
        .await;
    let item = old.next_value().await;
    assert_eq!(item["type"], "changed");
    assert_eq!(item["card"]["elicitationId"], later);
    for watch in [visible, old] {
        watch.unsubscribe();
        assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
    }
}
