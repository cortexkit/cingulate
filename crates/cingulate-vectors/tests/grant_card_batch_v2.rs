//! Batch cards approved with one signature for all of their records.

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

use grant_variants::batch::v2::{
    generate,
    list_signature::{self, digest, outbox, refused, verify_container, Device},
    routes, Card, CORPUS,
};
use serde_json::json;

#[tokio::test]
async fn batch_list_vectors_match_real_handler() {
    list_signature::check(CORPUS, &generate().await);
}

#[tokio::test]
async fn one_signature_covers_the_smallest_and_the_largest_card() {
    for count in [2, 32] {
        for device in [Device::p256(7), Device::rsa()] {
            let card = Card::many(count);
            let (f, id) = card.file().await;
            let answer = card.approve(&id, &device, &card.digests());
            let operator = grant_card::paired_desktop();
            let reply = f.ok(&operator, "consent.answer", answer.clone()).await;
            assert_eq!(reply["ok"], true, "{count}: {reply}");
            let vault = grant_card::filer("claustrum");
            let read = f.ok(&vault, "consent.get", json!({"elicitation_id":id}));
            let read = read.await;
            let containers = read["grant_containers"].as_array().unwrap();
            assert_eq!(containers.len(), count);
            for (container, entry) in containers.iter().zip(card.records()) {
                let container = &container["container_b64url"];
                verify_container(container, entry, &answer["grantListSignature"], &device);
            }
        }
    }
}

/// A full card leaves no room for another digest, and a list that is itself
/// well formed still has to match the card.
#[tokio::test]
async fn a_list_holds_exactly_the_records_of_a_large_card() {
    let device = Device::p256(7);
    let phone = grant_card::phone();
    let foreign = digest(b"not on this card");
    let full = Card::many(32);
    let (f, id) = full.file().await;
    let digests = full.digests();
    let message = "grantListSignature.digests must hold the digest of every record";
    refused(
        &f,
        &phone,
        full.approve(&id, &device, &digests[1..]),
        message,
    )
    .await;
    let replaced = [&digests[1..], std::slice::from_ref(&foreign)].concat();
    refused(&f, &phone, full.approve(&id, &device, &replaced), message).await;
    let extra = [&digests[..], &[foreign]].concat();
    let message = "grantListSignature.digests holds a digest that is not of a record";
    refused(&f, &phone, full.approve(&id, &device, &extra), message).await;
}

/// Repeating the same list returns `alreadyAnswered`; another signature over
/// the same list is another answer and conflicts.
#[tokio::test]
async fn a_second_answer_must_repeat_the_first_one() {
    for (route, operator, device) in routes() {
        let card = Card::two();
        let (f, id) = card.file().await;
        let first = card.approve(&id, &device, &card.digests());
        assert_eq!(
            f.ok(&operator, "consent.answer", first.clone()).await["ok"],
            true
        );
        let stored = outbox(&f);
        let other = card.approve(&id, &Device::p256(99), &card.digests());
        let reply = f.ok(&operator, "consent.answer", other).await;
        assert_eq!(reply["code"], "conflict", "{route}: {reply}");
        let again = f.ok(&operator, "consent.answer", first).await;
        assert_eq!(again["alreadyAnswered"], true, "{route}: {again}");
        assert_eq!(outbox(&f), stored);
    }
}

/// Per-record `grantSignatures` is refused on a pending batch card on every
/// approving route, with the card left pending and nothing queued.
#[tokio::test]
async fn per_record_signatures_are_refused_on_a_pending_batch_card() {
    let card = Card::two();
    for (route, operator, _) in routes() {
        let (f, id) = card.file().await;
        let body = card.approve_each(&id, 7);
        let refusal = refused(&f, &operator, body, "grantListSignature").await;
        assert!(
            refusal["error"]["message"]
                .as_str()
                .unwrap()
                .contains("app has to be updated"),
            "{route}: {refusal}"
        );
    }
}

/// Settings cards alone have rounds, and an app may send the round with every
/// answer.
#[tokio::test]
async fn a_card_with_several_records_ignores_the_expected_round() {
    let device = Device::p256(7);
    for choice in ["decline", "approve"] {
        let card = Card::two();
        let (f, id) = card.file().await;
        let mut answer = card.approve(&id, &device, &card.digests());
        if choice == "decline" {
            answer["choiceId"] = json!(choice);
            answer.as_object_mut().unwrap().remove("grantListSignature");
        }
        answer["expectedRound"] = json!(0);
        let reply = f.ok(&grant_card::phone(), "consent.answer", answer).await;
        assert_eq!(reply["ok"], true, "{choice}: {reply}");
    }
}
