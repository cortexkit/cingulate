//! Cards that a requester closes because the person stopped the Fonso.

use super::*;

async fn close(f: &Fixture, id: &str) -> Value {
    ok(
        &f.handler,
        &direct(),
        "consent.withdraw",
        json!({"elicitation_id": id, "reason": "person_stopped"}),
    )
    .await
}

async fn app_get(f: &Fixture, id: &str) -> Value {
    ok(
        &f.handler,
        &paired_phone(),
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await
}

#[tokio::test]
async fn an_ordinary_card_says_that_the_person_stopped_it_and_takes_no_later_yes() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&direct(), body()).await;
    let closed = close(&f, &id).await;
    assert_eq!(closed["state"], "withdrawn");
    assert_eq!(closed["withdrawn_reason"], "person_stopped");
    let card = app_get(&f, &id).await;
    assert_eq!(card["state"], "withdrawn");
    assert_eq!(card["withdrawnReason"], "person_stopped");

    let late = f.answer(&id, "allow_once").await;
    assert_eq!(late["ok"], false);
    assert_eq!(late["elicitation"]["withdrawnReason"], "person_stopped");
    assert_eq!(f.get(&id).await, closed);
    assert_eq!(close(&f, &id).await, closed);
}

#[tokio::test]
async fn a_stop_never_changes_an_answer_or_an_expiry() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&direct(), body()).await;
    assert_eq!(f.answer(&id, "allow_once").await["ok"], true);
    let answered = f.get(&id).await;
    assert_eq!(answered["state"], "answered");
    assert_eq!(close(&f, &id).await, answered);

    let mut short = body();
    short["expires_in_ms"] = json!(10);
    let id = f.request(&direct(), short).await;
    f.clock.set(1_010);
    let expired = close(&f, &id).await;
    assert_eq!(expired["state"], "expired");
    assert!(expired.get("withdrawn_reason").is_none());
}
