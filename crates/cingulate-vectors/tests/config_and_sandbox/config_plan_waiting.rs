use crate::config_plan;
use crate::config_plan_local;
use crate::config_plan_waiting;
use crate::support;
use crate::whole_corpus;

use serde_json::{json, Value};

#[tokio::test]
async fn config_plan_waiting_served_vectors_and_checksums() {
    let root = support::corpus(config_plan_waiting::CORPUS);
    whole_corpus::check(&root, config_plan_waiting::generate(&root).await);
}

/// An app that finds no deadline shows no countdown. A null or a made-up time
/// would be read as one.
#[tokio::test]
async fn a_waiting_settings_card_names_no_deadline() {
    let sample = config_plan_waiting::waiting_card().await;
    for reads in ["operator_reads", "operator_reads_asked_again"] {
        let reads = sample[reads].as_array().unwrap();
        assert_eq!(reads.len(), 9, "three reads on each of three routes");
        for read in reads {
            let card = match read["method"].as_str().unwrap() {
                "consent.list_pending" => &read["reply"]["result"]["records"][0],
                "consent.get" => &read["reply"]["result"],
                _ => &read["item"]["card"],
            };
            assert_eq!(card["state"], "pending", "{read}");
            for member in ["expiresAtMs", "expiresInMs"] {
                assert_eq!(card.get(member), None::<&Value>, "{member} in {read}");
            }
        }
    }
    assert_eq!(sample["report"]["reply"]["result"]["round"], 1);
}

#[tokio::test]
async fn a_replaced_settings_card_leads_to_the_one_that_asks_now() {
    let sample = config_plan_waiting::replaced_card().await;
    let id = |index: usize| &sample["filings"][index]["reply"]["result"]["elicitation_id"];
    // An open page hears that its card is over before it hears of the next one.
    let seen: Vec<_> = sample["open_page"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            let card = &item["card"];
            json!([card["elicitationId"], card["state"], card["replaces"]])
        })
        .collect();
    let expected = [
        json!([id(0), "pending", null]),
        json!([id(0), "withdrawn", null]),
        json!([id(1), "pending", [id(0)]]),
        json!([id(1), "withdrawn", [id(0)]]),
        json!([id(2), "pending", [id(1), id(0)]]),
    ];
    assert_eq!(seen, expected);
    let listed = &sample["list_now"]["reply"]["result"]["records"];
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert_eq!(listed[0]["replaces"], json!([id(1), id(0)]));
    let first = &sample["first_card_now"]["reply"]["result"];
    assert_eq!(first["state"], "withdrawn");
}

#[tokio::test]
async fn the_key_finds_a_reopened_plan_before_a_newer_withdrawn_one() {
    let mut f = support::Fixture::open(None).await;
    let filer = config_plan::filer();
    let key = json!({"dedup_key":config_plan_local::DEDUP_KEY});
    let first = f.request(&filer, config_plan_waiting::filing()).await;
    let answer = config_plan_local::signed_answer(&first, "approve", false);
    assert_eq!(
        f.ok(&config_plan::phone(), "consent.answer", answer).await["ok"],
        true
    );
    let mut changed = config_plan_waiting::filing();
    changed["config_plan"]["base_revision"] = json!("43");
    let second = f.request(&filer, changed).await;
    assert_ne!(first, second);
    f.ok(&filer, "consent.withdraw", json!({"elicitation_id":second}))
        .await;
    assert_eq!(
        f.ok(&filer, "consent.get", key.clone()).await["elicitation_id"],
        second
    );
    f.ok(
        &filer,
        "consent.report_unverified",
        json!({"elicitation_id":first,"answer_seq":1,"code":"signature"}),
    )
    .await;

    for restart in [false, true] {
        if restart {
            f.restart(None).await;
        }
        let by_id = f
            .ok(&filer, "consent.get", json!({"elicitation_id":first}))
            .await;
        assert_eq!(by_id["state"], "pending");
        assert_eq!(f.ok(&filer, "consent.get", key.clone()).await, by_id);
    }
}

#[tokio::test]
async fn the_key_does_not_find_a_reopened_plan_that_expires_with_the_read() {
    let f = support::Fixture::open(None).await;
    let filer = config_plan::filer();
    let mut filing = config_plan_waiting::filing();
    filing["expires_in_ms"] = json!(60_000);
    let first = f.request(&filer, filing.clone()).await;
    let answer = config_plan_local::signed_answer(&first, "approve", false);
    assert_eq!(
        f.ok(&config_plan::phone(), "consent.answer", answer).await["ok"],
        true
    );
    filing["config_plan"]["base_revision"] = json!("43");
    let second = f.request(&filer, filing).await;
    f.ok(&filer, "consent.withdraw", json!({"elicitation_id":second}))
        .await;
    f.ok(
        &filer,
        "consent.report_unverified",
        json!({"elicitation_id":first,"answer_seq":1,"code":"signature"}),
    )
    .await;
    let key = json!({"dedup_key":config_plan_local::DEDUP_KEY});
    let read = f.ok(&filer, "consent.get", key.clone()).await;
    assert_eq!(read["elicitation_id"], first);
    f.clock.set(support::NOW + 60_000);
    for _ in 0..2 {
        let read = f.ok(&filer, "consent.get", key.clone()).await;
        assert_eq!(read["elicitation_id"], second);
    }
}

#[tokio::test]
async fn a_requester_finds_only_its_own_newest_card_by_key() {
    let f = support::Fixture::open(None).await;
    let filer = config_plan::filer();
    let by_key = |key: &str| json!({"dedup_key":key});
    let id_of = |record: Value| record["elicitation_id"].as_str().unwrap().to_owned();

    // Another module with the same key has a card of its own.
    let mut other = support::app_body();
    other["dedup_key"] = json!(config_plan_local::DEDUP_KEY);
    let others = f.request(&support::owner(), other).await;
    let refusal = f
        .call(&filer, "consent.get", by_key(config_plan_local::DEDUP_KEY))
        .await
        .unwrap_err();
    assert_eq!(refusal["code"], "elicitation_not_found");

    let first = f.request(&filer, config_plan_waiting::filing()).await;
    let mut changed = config_plan_waiting::filing();
    changed["config_plan"]["base_revision"] = json!("43");
    let second = f.request(&filer, changed).await;
    assert_ne!(first, second);
    let found = f
        .ok(&filer, "consent.get", by_key(config_plan_local::DEDUP_KEY))
        .await;
    assert_eq!(id_of(found), second);
    f.ok(&filer, "consent.withdraw", json!({"elicitation_id":second}))
        .await;
    let settled = f
        .ok(&filer, "consent.get", by_key(config_plan_local::DEDUP_KEY))
        .await;
    assert_eq!(id_of(settled), second);
    let own = f
        .ok(
            &support::owner(),
            "consent.get",
            by_key(config_plan_local::DEDUP_KEY),
        )
        .await;
    assert_eq!(id_of(own), others);

    let both = json!({"elicitation_id":second,"dedup_key":config_plan_local::DEDUP_KEY});
    for wrong in [both, json!({"dedup_key":7}), json!({})] {
        let refusal = f.call(&filer, "consent.get", wrong).await.unwrap_err();
        assert_eq!(refusal["code"], "elicitation_invalid_request");
    }
    let phone = f
        .call(
            &config_plan::phone(),
            "consent.get",
            by_key(config_plan_local::DEDUP_KEY),
        )
        .await
        .unwrap_err();
    assert_eq!(phone["code"], "elicitation_invalid_request");
}
