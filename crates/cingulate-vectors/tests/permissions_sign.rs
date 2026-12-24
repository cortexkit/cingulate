#[allow(dead_code)]
#[path = "support/list_signature.rs"]
mod list_signature;
#[path = "support/permissions_sign.rs"]
mod permissions_sign;
mod support;

#[tokio::test]
async fn permissions_sign_samples_match_the_live_handler() {
    list_signature::check(
        permissions_sign::CORPUS,
        &permissions_sign::generate().await,
    );
}
