#[path = "support/consent_requester_engram.rs"]
mod consent_requester_engram;
mod support;

use serde_json::json;
use support::{stamp, Fixture};

use consent_requester_engram::{assert_requester_card, filing, requester};

#[tokio::test]
async fn engram_files_only_consent_without_a_subject_agent() {
    let fixture = Fixture::open(None).await;
    let requester = requester();
    let id = fixture.request(&requester, filing()).await;
    let card = fixture
        .ok(&requester, "consent.get", json!({"elicitation_id": id}))
        .await;
    assert_requester_card(&card, &id);
    assert_eq!(card["state"], "pending");

    let mut install = filing();
    install["kind"] = json!("flow_install");
    install["flow_install"] = json!({"flow": "backup.join"});
    let refusal = fixture
        .call(&requester, "consent.request", install)
        .await
        .unwrap_err();
    assert_eq!(refusal["code"], "elicitation_requester_refused");
    assert!(refusal["message"]
        .as_str()
        .unwrap()
        .contains("reserved:engram"));
}

#[tokio::test]
async fn another_module_cannot_read_wait_for_or_withdraw_engrams_card() {
    let fixture = Fixture::open(None).await;
    let requester = requester();
    let id = fixture.request(&requester, filing()).await;
    let other = stamp("reserved:astrocyte");
    for (method, params) in [
        ("consent.get", json!({"elicitation_id": id})),
        ("consent.await", json!({"elicitation_id": id, "timeout_ms": 0})),
        ("consent.withdraw", json!({"elicitation_id": id})),
    ] {
        let refusal = fixture.call(&other, method, params).await.unwrap_err();
        assert_eq!(refusal["code"], "elicitation_not_owner", "{method}");
    }
    let card = fixture
        .ok(&requester, "consent.get", json!({"elicitation_id": id}))
        .await;
    assert_eq!(card["state"], "pending");
}

#[test]
fn manifest_declares_engram_requester_capability() {
    let capabilities = ck_cingulate::manifest().capabilities.unwrap();
    assert!(capabilities
        .provides
        .iter()
        .any(|capability| capability == "card-requester-engram/v1"));
}
