#[path = "../tests/support/automation_cards.rs"]
mod automation_cards;
#[allow(dead_code)]
#[path = "../tests/support/flow_card_structure.rs"]
mod flow_card_structure;
#[allow(dead_code)]
#[path = "../tests/support/list_signature.rs"]
mod list_signature;
#[allow(dead_code)]
#[path = "../tests/support/phone.rs"]
mod phone;
#[path = "../tests/support/mod.rs"]
mod support;
#[allow(dead_code)]
#[path = "../tests/support/watch_pending.rs"]
mod watch_pending;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    list_signature::write_or_check(automation_cards::CORPUS, automation_cards::generate().await);
}
