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

    let unreadable = &cases["targets-inventory-read-failed"];
    assert_eq!(operation(unreadable), deny_revoke::UNBLOCK);
    assert_eq!(
        unreadable["operator_confirm"]["summary"],
        "Revoke 1 permission on this computer, including a permission Approvals couldn't read in Service Connections"
    );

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

#[tokio::test]
async fn missing_id_keeps_the_device_check_and_names_the_stale_listing() {
    let cases = deny_revoke::cases().await;
    let single = &cases["revoke-id-not-listed"];
    assert_eq!(operation(single), deny_revoke::UNBLOCK);
    assert_eq!(
        single["operator_confirm"]["summary"],
        "Remove a permission that Service Connections no longer lists"
    );
    assert_eq!(single["reply"], json!({"outcome":"already_gone"}));
    assert_eq!(single["published"][0]["check"], "device");

    let targets = &cases["targets-id-not-listed"];
    assert_eq!(operation(targets), deny_revoke::UNBLOCK);
    assert_eq!(
        targets["operator_confirm"]["summary"],
        "Revoke 1 permission on this computer, including a permission that Service Connections no longer lists"
    );
    assert_eq!(targets["reply"]["results"][0]["outcome"], "already_gone");
    assert_eq!(targets["published"][0]["check"], "device");

    let declined = &cases["revoke-id-not-listed-check-declined"];
    assert_eq!(operation(declined), deny_revoke::UNBLOCK);
    assert_eq!(
        declined["reply"],
        json!({"outcome":"refused","code":"operator_confirmation_declined"})
    );
    assert_eq!(declined["published"], json!([]));
}

#[tokio::test]
async fn checked_all_computers_removal_resends_a_revoke_the_guard_may_have_kept() {
    let cases = deny_revoke::cases().await;
    // Still pending without the check: the same revoke is sent again with it.
    let pending = &cases["all-computers-unchecked-revoke-pending"];
    assert_eq!(operation(pending), deny_revoke::UNBLOCK);
    assert_eq!(pending["reply"]["results"][0]["outcome"], "pending");
    let published = pending["published"].as_array().unwrap();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0]["revoke_id"], "rvk_older");
    assert_eq!(published[0]["check"], "device");
    assert_eq!(published[0]["fleet"], pending["earlier_revoke"]["fleet"]);
    assert_eq!(pending["kept_row_revoke_id"], "rvk_older");

    // The guard answered the unchecked revoke `check_required`: a new checked
    // revoke is published and the kept row moves to it.
    let fresh = &cases["all-computers-after-check-required"];
    assert_eq!(fresh["earlier_confirmation"]["outcome"], "check_required");
    assert_eq!(fresh["reply"]["results"][0]["outcome"], "pending");
    let published = fresh["published"].as_array().unwrap();
    assert_eq!(published.len(), 1);
    assert_ne!(published[0]["revoke_id"], "rvk_older");
    assert_eq!(published[0]["check"], "device");
    assert_eq!(published[0]["fleet"], fresh["earlier_revoke"]["fleet"]);
    assert_eq!(fresh["kept_row_revoke_id"], published[0]["revoke_id"]);
}
