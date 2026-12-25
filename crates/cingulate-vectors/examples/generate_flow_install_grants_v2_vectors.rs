#[allow(dead_code)]
#[path = "../tests/support/flow_install_grants.rs"]
mod flow_install_grants;
#[allow(dead_code)]
#[path = "../tests/support/grant_card.rs"]
mod grant_card;
#[allow(dead_code)]
#[path = "../tests/support/grant_card_v2.rs"]
mod grant_card_v2;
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

use flow_install_grants::v2;

#[tokio::main]
async fn main() {
    v2::list_signature::write_or_check(v2::CORPUS, v2::generate().await);
}
