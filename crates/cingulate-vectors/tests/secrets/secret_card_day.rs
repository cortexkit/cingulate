//! Replays the vault's recording of a saved-key card that waits for a day, with the
//! times that stand in it.

use crate::{
    secret_use::{fixture, DEVICE},
    secret_use_envelope::{operator, paired_desktop, vault},
};
use serde_json::{json, Value};

const FEATURES: [&str; 2] = ["secret-use-approval", "secret-use-envelope"];

#[tokio::test]
async fn a_yes_counts_for_a_day_and_its_permission_starts_with_the_yes() {
    let cases: Value =
        serde_json::from_str(include_str!("../fixtures/secret-card-day-v1/cases.json")).unwrap();
    let cases = cases["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for case in cases {
        let name = case["case"].as_str().unwrap();
        let answer = &case["answer"];
        let filed_at = case["filing"]["at_ms"].as_i64().unwrap();
        let answered_at = answer["at_ms"].as_i64().unwrap();
        let end = case["statement"]["request_expires_at_ms"].as_i64().unwrap();
        assert_eq!(end - filed_at, 86_400_000, "{name}");
        for app in [operator(), paired_desktop(DEVICE)] {
            for (at, counts) in [(answered_at, true), (end, false)] {
                let f = fixture().await;
                f.clock.set(filed_at);
                let id = f.request(&vault(), case["filing"]["params"].clone()).await;
                let read = json!({"elicitationId":id, "clientFeatures":FEATURES});
                f.clock.set(answered_at);
                let card = f.ok(&app, "consent.get", read).await;
                assert_eq!(card["state"], "pending", "{name}");
                assert_eq!(card["expiresAtMs"], end, "{name}");

                f.clock.set(at);
                let params = json!({
                    "elicitationId":id, "choiceId":answer["answered_choice_id"],
                    "clientFeatures":FEATURES, "envelope_b64url":answer["envelope_b64url"],
                    "signature_b64url":answer["signature_b64url"]
                });
                let reply = f.call(&app, "consent.answer", params).await;
                if !counts {
                    assert!(
                        reply.as_ref().map_or(true, |reply| reply["ok"] == false),
                        "{name}: {reply:?}"
                    );
                    continue;
                }
                assert_eq!(reply.unwrap()["ok"], true, "{name}");
                let read = f
                    .ok(&vault(), "consent.get", json!({"elicitation_id":id}))
                    .await;
                assert_eq!(read["answered_choice_id"], "allow");
                assert_eq!(
                    read["secret_use_envelope_b64url"],
                    answer["envelope_b64url"]
                );
                assert_eq!(
                    read["secret_use_answer"]["duration"],
                    answer["envelope"]["duration"]
                );
            }
        }
    }
}
