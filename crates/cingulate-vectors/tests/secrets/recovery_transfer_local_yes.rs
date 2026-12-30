//! Replays the vault's recording of a yes that it signed itself for the Alfonso on the
//! same computer.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};

use crate::recovery_transfer::*;

const LOCAL: [&str; 3] = [FEATURE, "served-time", "vault-recovery-transfer-local"];

fn recorded() -> Value {
    serde_json::from_str(include_str!(
        "../fixtures/vault-recovery-transfer-local-yes-v1/cases.json"
    ))
    .unwrap()
}

#[tokio::test]
async fn the_two_questions_tell_who_can_give_the_key() {
    let recorded = recorded();
    let [phones, desktop] = [0, 1].map(|i| recorded["feature_questions"][i]["params"].clone());
    let device = phones["devices"][0].as_str().unwrap();
    for (features, lacks) in [
        (LOCAL.as_slice(), json!([])),
        (
            FEATURES.as_slice(),
            json!(["vault-recovery-transfer-local"]),
        ),
    ] {
        let f = fixture().await;
        for question in [&phones, &desktop] {
            let reply = f
                .ok(&vault(), "consent.app_features", question.clone())
                .await;
            assert_eq!(reply, json!({"apps":[]}), "nobody has looked yet");
        }
        let looks = json!({"clientFeatures":features});
        f.ok(&local(), "consent.list_pending", looks.clone()).await;
        f.ok(
            &paired("phone", device, "production"),
            "consent.list_pending",
            looks,
        )
        .await;
        assert_eq!(
            f.ok(&vault(), "consent.app_features", phones.clone()).await,
            json!({"apps":[{"kind":"phone","lacks":[]}]})
        );
        assert_eq!(
            f.ok(&vault(), "consent.app_features", desktop.clone())
                .await,
            json!({"apps":[{"kind":"desktop","lacks":lacks}]})
        );
    }
}

#[tokio::test]
async fn a_yes_with_the_vaults_own_key_reaches_the_vault_unchanged() {
    let recorded = recorded();
    let allowed = recorded["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case"] == "allowed")
        .unwrap();
    let statement = &allowed["request"]["params"]["statement_b64url"];
    let bytes = URL_SAFE_NO_PAD.decode(statement.as_str().unwrap()).unwrap();
    let facts: Value = serde_json::from_slice(&bytes).unwrap();

    let f = fixture().await;
    f.clock.set(facts["issued_at_ms"].as_i64().unwrap());
    let id = file(
        &f,
        json!({"kind":"vault_recovery_transfer", "dedup_key":facts["request_id"],
            "vault_recovery_transfer":{"statement_b64url":statement, "eligible_devices":[],
                "local_desktop":true}}),
    )
    .await;
    let signed = &allowed["body"]["result"];
    let mut yes = answer(&id, "allow", &LOCAL);
    yes["envelope_b64url"] = signed["envelope_b64url"].clone();
    // The two numbers of the signature without their ASN.1 form.
    yes["signature_b64url"] = json!(URL_SAFE_NO_PAD.encode([7; 64]));
    let refused = raw(&f, &local(), "consent.answer", yes.clone()).await;
    assert_eq!(refused["code"], "elicitation_invalid_answer", "{refused}");

    yes["signature_b64url"] = signed["signature_b64url"].clone();
    let answered = f.ok(&local(), "consent.answer", yes).await;
    assert_eq!(answered["ok"], true, "{answered}");
    let read = f
        .ok(&vault(), "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(read["answered_choice_id"], "allow");
    assert_eq!(read["answered_route"], json!({"kind":"local_desktop"}));
    for member in ["envelope_b64url", "signature_b64url"] {
        assert_eq!(read[member], signed[member], "{member}");
    }
}
