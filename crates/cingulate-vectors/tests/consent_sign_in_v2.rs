#[path = "support/consent_sign_in_v2.rs"]
mod consent_sign_in_v2;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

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
        let root = support::corpus(corpus);
        for (name, bytes) in files {
            let recorded = std::fs::read(root.join(&name))
                .unwrap_or_else(|error| panic!("{corpus}/{name}: {error}"));
            assert!(
                recorded == bytes,
                "{corpus}/{name} differs from the live handler"
            );
        }
    }
}
