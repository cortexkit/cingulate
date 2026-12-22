#[path = "support/consent_requester_engram.rs"]
mod consent_requester_engram;
#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use std::{collections::BTreeSet, fs};

use ck_cingulate::Stamp;
use serde_json::json;
use sha2::{Digest, Sha256};
use support::{stamp, Fixture, ANSWERED};

use consent_requester_engram::{
    assert_person_card, assert_requester_card, filing, requester, CORPUS,
};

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
        (
            "consent.await",
            json!({"elicitation_id": id, "timeout_ms": 0}),
        ),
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

#[tokio::test]
async fn engram_vectors_regenerate_byte_for_byte() {
    let root = support::corpus(CORPUS);
    let mut generated = consent_requester_engram::generate().await;
    generated.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).expect("corpus README"),
    );
    let sums: String = generated
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    generated.insert("SHA256SUMS".into(), sums.into_bytes());

    let actual: BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        actual,
        generated.keys().cloned().collect(),
        "corpus file coverage"
    );
    for (name, bytes) in generated {
        assert_eq!(
            fs::read(root.join(&name)).unwrap(),
            bytes,
            "served vector differs: {name}"
        );
    }
}

#[tokio::test]
async fn engram_card_and_answer_survive_reopening_the_store() {
    let mut fixture = Fixture::open(None).await;
    let requester = requester();
    let id = fixture.request(&requester, filing()).await;
    let phone = Stamp::from_bind(&support::answer_routes::phone_bind());
    fixture.clock.set(ANSWERED);
    let approved = fixture
        .ok(
            &phone,
            "consent.answer",
            json!({
                "elicitationId": id,
                "choiceId": "allow",
                "userPresence": "verified"
            }),
        )
        .await;
    assert_eq!(approved["ok"], true, "{approved}");
    let before = fixture
        .ok(&requester, "consent.get", json!({"elicitation_id": id}))
        .await;
    assert_requester_card(&before, &id);
    assert_eq!(before["presence"], "verified");

    fixture.restart(None).await;

    let after = fixture
        .ok(&requester, "consent.get", json!({"elicitation_id": id}))
        .await;
    assert_eq!(after, before, "reopening preserves the card and its answer");
    let phone_get = fixture
        .ok(&phone, "consent.get", json!({"elicitationId": id}))
        .await;
    assert_person_card(&phone_get, &id);
    assert_eq!(phone_get["state"], "answered");
}
