#[path = "support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "support/permissions.rs"]
mod served_permissions;

use serde_json::{json, Value};
use std::fs;

#[tokio::test]
async fn deny_revoke_vectors_match_the_real_handler() {
    let root = deny_revoke::corpus();
    for (name, generated) in deny_revoke::generate().await {
        assert_eq!(fs::read(root.join(name)).unwrap(), generated, "{name}");
    }
}

fn operation(case: &Value) -> &str {
    case["operator_confirm"]["operation"].as_str().unwrap()
}

#[tokio::test]
async fn only_allow_rows_keep_the_declared_revoke_confirmation() {
    let cases = deny_revoke::cases().await;
    for (route, _) in deny_revoke::routes() {
        let allow = &cases[&format!("revoke-allow-{route}")];
        assert_eq!(allow["operator_confirm"]["kind"], "operation");
        assert_eq!(operation(allow), deny_revoke::REVOKE, "{route}");
        assert_eq!(
            allow["operator_confirm"]["summary"],
            "Revoke this permission in Service Connections"
        );
        assert_eq!(allow["reply"], json!({"outcome":"revoked"}));
        assert!(allow["published"][0].get("check").is_none(), "{route}");

        for row in ["deny", "unknown-effect"] {
            let case = &cases[&format!("revoke-{row}-{route}")];
            assert_eq!(case["operator_confirm"]["kind"], "operation");
            assert_eq!(operation(case), deny_revoke::UNBLOCK, "{row} {route}");
            assert_eq!(case["reply"], json!({"outcome":"revoked"}));
            assert_eq!(case["published"].as_array().unwrap().len(), 1);
            assert_eq!(case["published"][0]["check"], "device", "{row} {route}");
        }
    }
    assert_eq!(
        cases["revoke-deny-phone"]["operator_confirm"]["summary"],
        "Remove the \"Don't allow\" rule \"Sending email to example.test\" for Alf in Service Connections"
    );
}

#[tokio::test]
async fn declined_or_failed_device_check_calls_publishes_and_queues_nothing() {
    let cases = deny_revoke::cases().await;
    for name in ["revoke-deny-check-declined", "revoke-deny-check-failed"] {
        let case = &cases[name];
        assert_eq!(operation(case), deny_revoke::UNBLOCK);
        assert_eq!(
            case["reply"],
            json!({"outcome":"refused","code":"operator_confirmation_declined"}),
            "{name}"
        );
        assert_eq!(case["published"], json!([]), "{name}");
        // Only the read that classified the row reached the holder.
        assert_eq!(
            case["provider_calls"],
            json!([{"module":"plexus","method":"permissions.list","params":{}}]),
            "{name}"
        );
    }
}

#[tokio::test]
async fn unreadable_holder_and_mixed_batch_get_one_device_check() {
    let cases = deny_revoke::cases().await;
    let unreadable = &cases["revoke-inventory-read-failed"];
    assert_eq!(operation(unreadable), deny_revoke::UNBLOCK);
    assert_eq!(
        unreadable["operator_confirm"]["summary"],
        "Remove a permission Approvals couldn't read in Service Connections"
    );
    assert_eq!(unreadable["reply"], json!({"outcome":"pending"}));
    assert_eq!(unreadable["published"][0]["check"], "device");

    let batch = &cases["targets-allow-and-deny"];
    assert_eq!(operation(batch), deny_revoke::UNBLOCK);
    let published = batch["published"].as_array().unwrap();
    assert_eq!(published.len(), 2);
    for event in published {
        let checked = event["grant_id"] == "plxr_deny";
        assert_eq!(event.get("check").is_some(), checked, "{event}");
    }
    for name in ["targets-long-labels-shortened", "targets-too-long-counted"] {
        let summary = cases[name]["operator_confirm"]["summary"].as_str().unwrap();
        assert!(summary.chars().count() <= 200, "{name}: {summary}");
    }
    assert_eq!(
        cases["targets-too-long-counted"]["operator_confirm"]["summary"],
        "Revoke 5 permissions on this computer, including 4 \"Don't allow\" rules in Service Connections"
    );
}
