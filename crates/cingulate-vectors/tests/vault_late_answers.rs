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
#[path = "support/secret_use.rs"]
mod secret_use;
mod support;
#[path = "support/vault_late_answers.rs"]
mod vault_late_answers;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

#[tokio::test]
async fn vault_late_answers_match_the_live_handler() {
    grant_variants::write_files(
        vault_late_answers::CORPUS,
        vault_late_answers::generate().await,
        true,
    );
}
