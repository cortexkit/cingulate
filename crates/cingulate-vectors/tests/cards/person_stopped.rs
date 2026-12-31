use std::fs;

use serde_json::{json, Value};

use crate::{person_stopped, support::corpus};

#[tokio::test]
async fn person_stopped_samples_match_the_live_handler() {
    let root = corpus(person_stopped::CORPUS);
    for (name, bytes) in person_stopped::generate().await {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

#[tokio::test]
async fn every_kind_of_card_tells_every_app_and_takes_no_later_answer() {
    let files = person_stopped::generate().await;
    let cases: Value = serde_json::from_slice(&files["cases.json"]).unwrap();
    assert_eq!(cases.as_object().unwrap().len(), 4);
    for (name, case) in cases.as_object().unwrap() {
        let result = |part: &str| &case[part]["reply"]["result"];
        for part in ["withdraw", "requester_get"] {
            assert_eq!(
                result(part)["withdrawn_reason"],
                "person_stopped",
                "{name} {part}"
            );
        }
        for part in ["desktop_get", "paired_app_get", "phone_get"] {
            assert_eq!(result(part)["state"], "withdrawn", "{name} {part}");
            assert_eq!(
                result(part)["withdrawnReason"],
                "person_stopped",
                "{name} {part}"
            );
        }
        assert_ne!(result("later_answer")["ok"], true, "{name}");
        assert_eq!(case["consent_answered_notices"], json!([]), "{name}");
    }
}
