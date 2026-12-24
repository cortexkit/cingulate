#[path = "support/flow_secrets.rs"]
mod flow_secrets;
#[allow(dead_code)]
#[path = "support/grant_card.rs"]
mod grant_card;
#[allow(dead_code)]
#[path = "support/grant_card_v2.rs"]
mod grant_card_v2;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
#[path = "support/secret_rule_port.rs"]
mod secret_rule_port;
#[path = "support/secret_use.rs"]
mod secret_use;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use secret_rule_port::{
    call, install_filing, install_uses, payload_with, permission_filing, permission_fixture, routes,
};
use serde_json::json;

#[tokio::test]
async fn secret_rule_port_samples_match_the_live_handler() {
    let root = support::corpus(secret_rule_port::CORPUS);
    for (name, bytes) in secret_rule_port::generate().await {
        let recorded =
            std::fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(recorded == bytes, "{name} differs from the live handler");
    }
}

#[tokio::test]
async fn a_permission_card_whose_port_changed_does_not_match_its_record() {
    let mut filing = permission_filing(&payload_with(|_| {}));
    let changed = payload_with(|destination| {
        destination["use"]["rules"][3]["port"] = json!(9443);
    });
    // The record keeps the digest of the payload with port 8443.
    filing["grant"]["payload_b64url"] =
        permission_filing(&changed)["grant"]["payload_b64url"].clone();
    let fixture = permission_fixture().await;
    let filed = call(
        &fixture,
        &grant_card::filer("claustrum"),
        "consent.request",
        filing,
    )
    .await;
    let message = filed["reply"]["error"]["message"].as_str().unwrap();
    assert!(message.contains("payload_digest_mismatch"), "{message}");
}

#[tokio::test]
async fn an_envelope_for_one_port_does_not_approve_another() {
    let shown = install_filing(install_uses());
    let mut other = install_uses();
    other[1]["port"] = json!(9443);
    let fixture = secret_use::fixture().await;
    let id = fixture
        .request(&grant_card::filer("basal"), install_filing(other))
        .await;
    let (_, phone) = routes().into_iter().next().unwrap();
    let answer = flow_secrets::answer(&id, &flow_secrets::envelope(&shown));
    let refused = call(&fixture, &phone, "consent.answer", answer).await;
    assert!(refused["reply"].get("error").is_some(), "{refused}");
    assert_eq!(
        fixture.stored_record(&id).state,
        cingulate_store::State::Pending
    );
}
