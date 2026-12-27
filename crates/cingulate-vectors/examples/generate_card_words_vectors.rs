#[path = "../tests/support/card_words.rs"]
mod card_words;
#[allow(dead_code)]
#[path = "../tests/support/list_signature.rs"]
mod list_signature;
#[allow(dead_code)]
#[path = "../tests/support/option_grant_input.rs"]
mod option_grant_input;
#[path = "../tests/support/mod.rs"]
mod support;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    list_signature::write_or_check(card_words::CORPUS, card_words::generate().await);
}
