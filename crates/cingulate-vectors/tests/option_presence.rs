#[path = "support/option_presence.rs"]
mod option_presence;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/transient_preview.rs"]
mod transient_preview;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

#[tokio::test]
async fn option_presence_samples_match_the_live_handler() {
    let root = support::corpus(option_presence::CORPUS);
    for (name, bytes) in option_presence::generate().await {
        let recorded =
            std::fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(recorded == bytes, "{name} differs from the live handler");
    }
}
