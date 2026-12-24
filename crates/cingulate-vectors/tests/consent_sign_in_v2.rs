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
    let root = support::corpus(consent_sign_in_v2::CORPUS);
    for (name, bytes) in consent_sign_in_v2::generate().await {
        let recorded =
            std::fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(recorded == bytes, "{name} differs from the live handler");
    }
}
