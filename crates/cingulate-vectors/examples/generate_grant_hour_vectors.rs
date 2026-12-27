#[allow(dead_code)]
#[path = "../tests/support/grant_card.rs"]
mod grant_card;
#[allow(dead_code)]
#[path = "../tests/support/grant_card_v2.rs"]
mod grant_card_v2;
#[path = "../tests/support/grant_hour.rs"]
mod grant_hour;
#[allow(dead_code)]
#[path = "../tests/support/grant_secrets_input.rs"]
mod grant_secrets_input;
#[allow(dead_code)]
#[path = "../tests/support/grant_variants.rs"]
mod grant_variants;
#[allow(dead_code)]
#[path = "../tests/support/list_signature.rs"]
mod list_signature;
#[allow(dead_code)]
#[path = "../tests/support/phone.rs"]
mod phone;
#[allow(dead_code)]
#[path = "../tests/support/secret_sign_in.rs"]
mod secret_sign_in;
#[path = "../tests/support/secret_use.rs"]
mod secret_use;
#[path = "../tests/support/secret_use_envelope.rs"]
mod secret_use_envelope;
#[path = "../tests/support/mod.rs"]
mod support;
#[allow(dead_code)]
#[path = "../tests/support/watch_pending.rs"]
mod watch_pending;

#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    assert!(args.is_empty() || args == ["--check"]);
    secret_use_envelope::finish_corpus(
        grant_hour::CORPUS,
        grant_hour::generate().await,
        !args.is_empty(),
    );
}
