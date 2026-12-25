use crate::list_signature;
use crate::option_grant;

#[tokio::test]
async fn option_grant_samples_match_the_live_handler() {
    list_signature::check(option_grant::CORPUS, &option_grant::generate().await);
}
