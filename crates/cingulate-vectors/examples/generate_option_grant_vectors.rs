#[allow(dead_code)]
#[path = "../tests/support/list_signature.rs"]
mod list_signature;
#[path = "../tests/support/option_grant.rs"]
mod option_grant;
#[path = "../tests/support/option_grant_input.rs"]
mod option_grant_input;
#[path = "../tests/support/mod.rs"]
mod support;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    list_signature::write_or_check(option_grant::CORPUS, option_grant::generate().await);
}
