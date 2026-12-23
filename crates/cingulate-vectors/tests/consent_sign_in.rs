#[path = "support/consent_sign_in.rs"]
mod consent_sign_in;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

#[tokio::test]
async fn consent_sign_in_samples_match_the_live_handler() {
    let root = support::corpus(consent_sign_in::CORPUS);
    for (name, bytes) in consent_sign_in::generate().await {
        let recorded =
            std::fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(recorded == bytes, "{name} differs from the live handler");
    }
}
