use crate::consent_sign_in;
use crate::support;
use crate::whole_corpus;

#[tokio::test]
async fn consent_sign_in_samples_match_the_live_handler() {
    whole_corpus::check(
        &support::corpus(consent_sign_in::CORPUS),
        consent_sign_in::generate().await,
    );
}
