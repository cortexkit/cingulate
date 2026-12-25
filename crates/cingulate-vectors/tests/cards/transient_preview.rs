use crate::support;
use crate::transient_preview;

use std::fs;

use serde_json::Value;

#[tokio::test]
async fn transient_preview_samples_match_the_live_handler() {
    let root = support::corpus(transient_preview::CORPUS);
    for (name, bytes) in transient_preview::generate().await {
        let recorded = fs::read(root.join(&name)).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(recorded == bytes, "{name} differs from the live handler");
    }
}

#[test]
fn recorded_samples_never_echo_text_or_challenges_outside_preview_open() {
    let root = support::corpus(transient_preview::CORPUS);
    let phone: Value = serde_json::from_slice(&fs::read(root.join("phone.json")).unwrap()).unwrap();
    let challenge = phone["preview_open"]["reply"]["result"]["challenge"]
        .as_str()
        .unwrap();
    let expected: String = transient_preview::sample_challenge(1)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(challenge, expected);
    for step in ["list", "get", "approve", "requester_get", "decline"] {
        let reply = phone[step]["reply"].to_string();
        assert!(!reply.contains("Café"), "{step}");
        assert!(!reply.contains(challenge), "{step}");
    }
}
