use crate::consent_sign_in_v2;
use crate::support;
use crate::whole_corpus;

#[tokio::test]
async fn consent_sign_in_v2_samples_match_the_live_handler() {
    for (corpus, files) in [
        (
            consent_sign_in_v2::CORPUS,
            consent_sign_in_v2::generate().await,
        ),
        (
            consent_sign_in_v2::ASKED_BY_CORPUS,
            consent_sign_in_v2::generate_asked_by().await,
        ),
    ] {
        whole_corpus::check(&support::corpus(corpus), files);
    }
}
