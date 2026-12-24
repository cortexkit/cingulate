//! A permission can end before its card does, and an answer can be sent again
//! after the card's end.

#[allow(dead_code)]
#[path = "support/grant_card.rs"]
mod grant_card;
#[allow(dead_code)]
#[path = "support/grant_card_v2.rs"]
mod grant_card_v2;
#[allow(dead_code)]
#[path = "support/grant_variants.rs"]
mod grant_variants;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use grant_variants::{
    alternatives::{hour_or_lasting, FEATURE},
    features, fixture, guards, outbox, signature, ISSUED,
};
use serde_json::{json, Value};

const DAY_MS: u64 = 86_400_000;
const HOUR_ENDS: u64 = ISSUED + 3_600_000;

fn filing(records: &[Value]) -> Value {
    json!({"kind":"grant","dedup_key":"same-secret","grant":{"alternatives":records}})
}

fn approval(card: &str, record: &Value) -> Value {
    let signature = signature(record, [7; 32]);
    json!({"elicitationId":card,"clientFeatures":features(FEATURE),
        "choiceId":format!("grant:{}", signature["grant_id"].as_str().unwrap()),
        "grantSignatures":[signature]})
}

#[tokio::test]
async fn an_hour_that_is_over_is_refused_and_the_card_stays_open() {
    let f = fixture().await;
    let phone = grant_card::phone();
    let records = hour_or_lasting(ISSUED + DAY_MS);
    let card = f.request(&guards(), filing(&records)).await;
    f.clock.set(HOUR_ENDS as i64);

    let refused = f
        .call(&phone, "consent.answer", approval(&card, &records[0]))
        .await
        .unwrap_err();
    assert_eq!(refused["code"], "elicitation_expired", "{refused}");
    assert_eq!(
        f.stored_record(&card).state,
        cingulate_store::State::Pending
    );
    assert!(outbox(&f).is_empty());

    let answer = approval(&card, &records[1]);
    let reply = f.ok(&phone, "consent.answer", answer).await;
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(outbox(&f).len(), 1);
}

#[tokio::test]
async fn an_ended_permission_gets_no_new_card_but_its_open_card_is_found_again() {
    let f = fixture().await;
    let records = hour_or_lasting(ISSUED + DAY_MS);
    let card = f.request(&guards(), filing(&records)).await;
    f.clock.set(HOUR_ENDS as i64);
    assert_eq!(f.request(&guards(), filing(&records)).await, card);

    let f = fixture().await;
    f.clock.set(HOUR_ENDS as i64 - 1);
    let in_time = f
        .request(&guards(), json!({"kind":"grant","grant":records[0]}))
        .await;
    let withdraw = json!({"elicitation_id":in_time});
    f.ok(&guards(), "consent.withdraw", withdraw).await;
    f.clock.set(HOUR_ENDS as i64);
    for (body, path) in [
        (json!({"kind":"grant","grant":records[0]}), "grant"),
        (
            json!({"kind":"grant","grant":{"alternatives":[records[1],records[0]]}}),
            "grant.alternatives[1]",
        ),
    ] {
        let refused = f
            .call(&guards(), "consent.request", body)
            .await
            .unwrap_err();
        assert_eq!(refused["code"], "elicitation_invalid_request", "{refused}");
        assert_eq!(
            refused["message"],
            format!("elicitation_invalid_request: {path}.payload_b64url.expires_at_ms: has passed")
        );
    }
}

#[tokio::test]
async fn an_approval_sent_again_after_the_cards_end_reads_what_was_decided() {
    let f = fixture().await;
    let phone = grant_card::phone();
    let records = hour_or_lasting(ISSUED + DAY_MS);
    let approved = f.request(&guards(), filing(&records)).await;
    let answer = approval(&approved, &records[0]);
    f.ok(&phone, "consent.answer", answer.clone()).await;
    let [_, lasting] = hour_or_lasting(ISSUED + DAY_MS - 1);
    let unanswered = f
        .request(
            &guards(),
            json!({"kind":"grant","grant":{"alternatives":[lasting]}}),
        )
        .await;

    // Both the card and the approved hour are over.
    f.clock.set((ISSUED + DAY_MS) as i64);
    let again = f.ok(&phone, "consent.answer", answer).await;
    assert_eq!(again["alreadyAnswered"], true, "{again}");
    let other = f
        .ok(&phone, "consent.answer", approval(&approved, &records[1]))
        .await;
    assert_eq!(other["code"], "conflict", "{other}");
    assert_eq!(outbox(&f).len(), 1);

    let late = f
        .call(&phone, "consent.answer", approval(&unanswered, &lasting))
        .await
        .unwrap_err();
    assert_eq!(late["code"], "elicitation_expired", "{late}");
}
