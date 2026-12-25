use crate::list_signature;
use crate::permissions_sign;

#[tokio::test]
async fn permissions_sign_samples_match_the_live_handler() {
    list_signature::check(
        permissions_sign::CORPUS,
        &permissions_sign::generate().await,
    );
}
