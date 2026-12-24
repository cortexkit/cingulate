#[allow(dead_code)]
#[path = "support/list_signature.rs"]
mod list_signature;
#[path = "support/option_grant.rs"]
mod option_grant;
#[path = "support/option_grant_input.rs"]
mod option_grant_input;
mod support;

#[tokio::test]
async fn option_grant_samples_match_the_live_handler() {
    list_signature::check(option_grant::CORPUS, &option_grant::generate().await);
}
