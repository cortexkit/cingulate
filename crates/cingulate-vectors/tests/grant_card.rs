#[path = "support/claustrum_bot_grants_switch.rs"]
mod claustrum_bot_grants_switch;
#[path = "support/claustrum_grant_subject_names.rs"]
mod claustrum_grant_subject_names;
#[path = "support/grant_card.rs"]
mod grant_card;
#[path = "support/grant_card_secrets.rs"]
mod grant_card_secrets;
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
async fn grant_card_secrets_served_vectors_match_live_handler() {
    let root = support::corpus(grant_card_secrets::CORPUS);
    for (name, bytes) in grant_card_secrets::generate().await {
        assert_eq!(fs::read(root.join(name)).unwrap(), bytes, "{name}");
    }
}

/// Settings cards alone have rounds, and an app may send the round with every
/// answer.
#[tokio::test]
async fn a_permission_card_ignores_the_expected_round() {
    for choice in ["decline", "approve"] {
        let f = grant_card::fixture().await;
        let id = f
            .request(
                &grant_card::filer("plexus"),
                grant_card::filing("plexus", grant_card::DELIVERY),
            )
            .await;
        let mut answer = if choice == "approve" {
            grant_card::approval(&id, &"56".repeat(32), &grant_card::p256_shape())
        } else {
            grant_card::answer(&id, choice)
        };
        answer["expectedRound"] = json!(0);
        let reply = f
            .ok(&grant_card::phone(), "consent.answer", answer.clone())
            .await;
        assert_eq!(reply["ok"], true, "{choice}: {reply}");
        answer["extra"] = json!(0);
        let error = f
            .call(&grant_card::phone(), "consent.answer", answer)
            .await
            .unwrap_err();
        assert_eq!(error["code"], "elicitation_invalid_answer", "{choice}");
    }
}

#[tokio::test]
async fn grouped_automation_grants_require_all_three_features() {
    use grant_card::{filer, fixture, phone, FEATURE};
    use grant_card_secrets::SECRETS_FEATURE;
    use grant_card_v2::GROUPS_FEATURE;

    let f = fixture().await;
    let id = f
        .request(&filer("claustrum"), grant_card_secrets::grouped_filing())
        .await;
    let all = [FEATURE, GROUPS_FEATURE, SECRETS_FEATURE];
    let operator = phone();
    for missing in all {
        let features = all
            .into_iter()
            .filter(|feature| *feature != missing)
            .collect::<Vec<_>>();
        let list = f
            .ok(
                &operator,
                "consent.list_pending",
                json!({"clientFeatures":features}),
            )
            .await;
        assert_eq!(list["records"], json!([]), "without {missing}");
        let get = f
            .call(
                &operator,
                "consent.get",
                json!({"elicitationId":id,"clientFeatures":features}),
            )
            .await
            .unwrap_err();
        assert_eq!(get["code"], "elicitation_not_found", "without {missing}");
        let answer = f
            .call(
                &operator,
                "consent.answer",
                json!({"elicitationId":id,"choiceId":"decline","clientFeatures":features}),
            )
            .await
            .unwrap_err();
        assert_eq!(
            answer["code"], "elicitation_grant_card_required",
            "without {missing}"
        );
    }
    let list = f
        .ok(
            &operator,
            "consent.list_pending",
            json!({"clientFeatures":all}),
        )
        .await;
    assert_eq!(list["records"][0]["elicitationId"], id);
    let reply = f
        .ok(
            &operator,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"decline","clientFeatures":all}),
        )
        .await;
    assert_eq!(reply["ok"], true);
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

async fn conflict(f: &support::Fixture, filer: &ck_cingulate::Stamp, filing: serde_json::Value) {
    let error = f.call(filer, "consent.request", filing).await.unwrap_err();
    assert_eq!(error["code"], "elicitation_request_conflict", "{error}");
}

#[tokio::test]
async fn a_grant_filed_again_returns_its_open_card_and_any_other_overlap_is_refused() {
    use ck_cingulate::Clock as _;
    use grant_card::{approval, filer, filing, fixture, phone, DELIVERY, FEATURE};
    let f = fixture().await;
    let guard = filer("plexus");
    let grant = filing("plexus", DELIVERY);
    let mut keyed = grant.clone();
    keyed["dedup_key"] = json!("setup");

    let id = f.request(&guard, grant.clone()).await;
    assert_eq!(f.request(&guard, grant.clone()).await, id);
    conflict(&f, &guard, keyed.clone()).await;

    // Declined, withdrawn and expired cards leave their record free.
    f.ok(
        &phone(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"decline","clientFeatures":[FEATURE]}),
    )
    .await;
    let withdrawn = f.request(&guard, keyed.clone()).await;
    assert_ne!(withdrawn, id);
    assert_eq!(f.request(&guard, keyed.clone()).await, withdrawn);
    f.ok(
        &guard,
        "consent.withdraw",
        json!({"elicitation_id":withdrawn}),
    )
    .await;
    let mut short = grant.clone();
    short["expires_in_ms"] = json!(5_000);
    let expired = f.request(&guard, short).await;
    f.clock.set(f.clock.now_ms() + 5_000);
    let id = f.request(&guard, grant.clone()).await;
    assert_ne!(id, expired);
    assert_eq!(
        f.stored_record(&expired).state,
        cingulate_store::State::Expired
    );

    let approve = approval(&id, &"56".repeat(32), &[0xA5; 256]);
    assert_eq!(f.ok(&phone(), "consent.answer", approve).await["ok"], true);
    conflict(&f, &guard, grant).await;
    conflict(&f, &guard, keyed).await;
}

#[tokio::test]
async fn a_batch_cannot_repeat_a_record_of_another_card() {
    let vectors: serde_json::Value = serde_json::from_slice(
        &fs::read(support::corpus("grant-card-batch-v2").join("six-records.json")).unwrap(),
    )
    .unwrap();
    let mut batch = vectors["filing"]["params"].clone();
    // Without a dedup key, an open card is found again by its records; without
    // display names, a shorter batch carries no dangling name for a removed record.
    batch.as_object_mut().unwrap().remove("dedup_key");
    batch["grant"]
        .as_object_mut()
        .unwrap()
        .remove("subject_names");
    let guard = grant_card::filer("claustrum");
    let single = json!({"kind":"grant","grant":batch["grant"]["records"][1]});

    let f = grant_card::fixture().await;
    f.clock.set(1_794_355_300_123);
    let id = f.request(&guard, batch.clone()).await;
    assert_eq!(f.request(&guard, batch.clone()).await, id);
    let mut reordered = batch.clone();
    reordered["grant"]["records"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert_eq!(f.request(&guard, reordered).await, id);
    let mut shorter = batch.clone();
    shorter["grant"]["records"].as_array_mut().unwrap().pop();
    conflict(&f, &guard, shorter).await;
    conflict(&f, &guard, single.clone()).await;

    let f = grant_card::fixture().await;
    f.clock.set(1_794_355_300_123);
    f.request(&guard, single).await;
    conflict(&f, &guard, batch).await;
}

#[tokio::test]
async fn a_grant_card_with_a_payload_this_version_refuses_does_not_hide_the_others() {
    use grant_card::{filer, filing, fixture, phone, DELIVERY, FEATURE};
    let f = fixture().await;
    let refused = f
        .request(&filer("plexus"), filing("plexus", DELIVERY))
        .await;
    f.sql()
        .execute(
            "UPDATE elicitation_records SET \
             record_json=json_set(record_json,'$.request.grant.payload_b64url','e30')",
            [],
        )
        .unwrap();
    let shown = f
        .request(&filer("claustrum"), filing("claustrum", DELIVERY))
        .await;
    let features = json!({"clientFeatures":[FEATURE]});
    let list = f.ok(&phone(), "consent.list_pending", features).await;
    assert_eq!(list["records"].as_array().unwrap().len(), 1, "{list}");
    assert_eq!(list["records"][0]["elicitationId"], shown);
    let error = f
        .call(
            &phone(),
            "consent.get",
            json!({"elicitationId":refused,"clientFeatures":[FEATURE]}),
        )
        .await
        .unwrap_err();
    assert_eq!(error["code"], "elicitation_not_found");
}

/// Older versions let two cards with the same record wait side by side.
#[tokio::test]
async fn the_second_approval_of_one_record_is_refused_without_a_database_error() {
    use grant_card::{approval, filer, filing, fixture, phone, DELIVERY, FEATURE};
    let f = fixture().await;
    let guard = filer("plexus");
    let hide = |hidden: bool| {
        f.sql()
            .execute("UPDATE elicitation_records SET grant_card=?1", [!hidden])
            .unwrap();
    };
    let first = f.request(&guard, filing("plexus", DELIVERY)).await;
    hide(true);
    let second = f.request(&guard, filing("plexus", DELIVERY)).await;
    hide(false);
    assert_ne!(first, second);
    let approve = |id: &str| approval(id, &"56".repeat(32), &[0xA5; 256]);
    f.ok(&phone(), "consent.answer", approve(&first)).await;
    let error = f
        .call(&phone(), "consent.answer", approve(&second))
        .await
        .unwrap_err();
    assert_eq!(error["code"], "elicitation_request_conflict");
    let message = error["message"].as_str().unwrap();
    assert!(
        message.contains("already approved on another card"),
        "{message}"
    );
    assert_eq!(
        f.stored_record(&second).state,
        cingulate_store::State::Pending
    );
    let declined = f
        .ok(
            &phone(),
            "consent.answer",
            json!({"elicitationId":second,"choiceId":"decline","clientFeatures":[FEATURE]}),
        )
        .await;
    assert_eq!(declined["ok"], true);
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
    assert_pruned_id_hidden(grant_card_v2::use_groups(), grant_card_v2::GROUPS_FEATURE).await;
}

#[tokio::test]
async fn grant_card_secrets_watch_keeps_pruned_ids_hidden_from_old_grant_readers() {
    assert_pruned_id_hidden(
        grant_card_secrets::simple_filing(),
        grant_card_secrets::SECRETS_FEATURE,
    )
    .await;
}

async fn assert_pruned_id_hidden(filing: serde_json::Value, feature: &str) {
    use cingulate_store::RETENTION_MS;
    use grant_card::{filer, fixture, phone, DELIVERY, FEATURE};
    use subc_client_rs::HandlerOutcome;
    use watch_pending::Watch;

    let f = fixture().await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let issuer = filer("claustrum");
    let id = f.request(&issuer, filing).await;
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
        json!({"cursor":cursor,"clientFeatures":[FEATURE,feature]}),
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
