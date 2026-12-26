use crate::{grant_card, grant_variants, secret_use, support::Fixture, vault_late_answers};
use serde_json::json;

#[tokio::test]
async fn vault_late_answers_match_the_live_handler() {
    grant_variants::write_files(
        vault_late_answers::CORPUS,
        vault_late_answers::generate().await,
        true,
    );
}

#[tokio::test]
async fn the_request_for_a_saved_key_can_be_filed_again() {
    let module = secret_use::filer("aft", Some("agent-A"));
    let filing = || secret_use::body("approval");
    let answer = |id: &str, choice: &str| json!({"elicitationId":id, "choiceId":choice, "clientFeatures":["secret-use-approval"]});
    let notices = |f: &Fixture| -> i64 {
        let answered = "SELECT count(*) FROM access_notices WHERE purpose='consent_answered'";
        f.sql().query_row(answered, [], |row| row.get(0)).unwrap()
    };

    // A new call waits for the card again, so it gets the answer itself.
    let f = grant_variants::fixture().await;
    f.clock.set(secret_use::NOW);
    let first = f.request(&module, filing()).await;
    let reference = json!({"elicitation_id":first});
    f.ok(&module, "consent.detach", reference.clone()).await;
    assert_eq!(f.request(&module, filing()).await, first);
    f.ok(
        &grant_card::desktop(),
        "consent.answer",
        answer(&first, "allow"),
    )
    .await;
    assert_eq!(notices(&f), 0);
    assert_eq!(f.request(&module, filing()).await, first);

    // The module took the card back, so nobody has answered yet.
    let f = grant_variants::fixture().await;
    f.clock.set(secret_use::NOW);
    let first = f.request(&module, filing()).await;
    let reference = json!({"elicitation_id":first});
    f.ok(&module, "consent.withdraw", reference.clone()).await;
    let second = f.request(&module, filing()).await;
    assert_ne!(second, first);
    let old = f.ok(&module, "consent.get", reference).await;
    assert_eq!(old["state"], "withdrawn");
    f.ok(
        &grant_card::desktop(),
        "consent.answer",
        answer(&second, "decline"),
    )
    .await;
    assert_eq!(
        f.request(&module, filing()).await,
        second,
        "a no stays a no"
    );
}
