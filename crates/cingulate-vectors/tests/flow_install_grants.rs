#[path = "support/flow_install_grants.rs"]
mod flow_install_grants;
#[allow(dead_code)]
#[path = "support/grant_card.rs"]
mod grant_card;
#[allow(dead_code)]
#[path = "support/grant_card_v2.rs"]
mod grant_card_v2;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use flow_install_grants::v2::{
    self,
    list_signature::{digest, outbox, Device},
};
use serde_json::json;

#[tokio::test]
async fn flow_install_grants_vectors_match_real_handler() {
    let manifest = serde_json::to_value(ck_cingulate::manifest()).unwrap();
    assert!(manifest["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .contains(&json!("flow-install-grants/v1")));
    assert!(manifest["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .contains(&json!("flow-install-fleet-statements/v1")));
    flow_install_grants::check(&flow_install_grants::generate().await);
}

#[tokio::test]
async fn install_list_vectors_match_real_handler() {
    v2::list_signature::check(v2::CORPUS, &v2::generate().await);
}

/// The envelope belongs to the signed list, so another envelope is another
/// answer although every record is the same.
#[tokio::test]
async fn a_changed_envelope_digest_is_a_different_answer() {
    let [_, (_, card), ..] = v2::cards();
    let device = Device::p256(7);
    let phone = grant_card::phone();
    let (f, id) = card.file().await;
    let approve =
        |envelope: String| card.approve(&id, &device, &[&card.digests()[..], &[envelope]].concat());
    let first = approve(card.vault_envelope(&device).unwrap().sha256());
    let stored = f.ok(&phone, "consent.answer", first.clone()).await;
    assert_eq!(stored["ok"], true, "{stored}");
    let queued = outbox(&f);
    let other = approve(digest(b"another envelope"));
    let other = f.ok(&phone, "consent.answer", other).await;
    assert_eq!(other["code"], "conflict", "{other}");
    let again = f.ok(&phone, "consent.answer", first).await;
    assert_eq!(again["alreadyAnswered"], true, "{again}");
    assert_eq!(outbox(&f), queued);
}

/// While the apps change over, a card with a connection also takes one
/// signature for each record. The vault's part then has its own signature.
#[tokio::test]
async fn cards_with_a_connection_still_take_one_signature_for_each_record() {
    for (name, card) in v2::cards() {
        for (route, operator, scalar) in v2::routes() {
            let (f, id) = card.file().await;
            let answer = card.approve_each(&id, scalar);
            let reply = f.ok(&operator, "consent.answer", answer).await;
            assert_eq!(reply["ok"], true, "{name} on {route}: {reply}");
            assert_eq!(outbox(&f).len(), card.digests().len());
        }
    }
}
