#[path = "support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "support/permissions_save_unconfirmed.rs"]
mod save_unconfirmed;
#[path = "support/permissions.rs"]
mod served_permissions;

use save_unconfirmed::{cases, record, single_params, ID, MESSAGE, MODULE, ROW_KEY};
use serde_json::{json, Value};
use served_permissions::NOW_MS;
use std::fs;

#[tokio::test]
async fn save_unconfirmed_vectors_match_the_real_handler() {
    let root = save_unconfirmed::corpus();
    for (name, generated) in save_unconfirmed::generate().await {
        assert_eq!(fs::read(root.join(name)).unwrap(), generated, "{name}");
    }
}

#[tokio::test]
async fn save_unconfirmed_reaches_each_operator_route_in_both_forms() {
    let cases = cases().await;
    for route in ["phone", "paired-desktop", "local-desktop"] {
        assert_eq!(
            cases[&format!("revoke-{route}")]["reply"],
            json!({"outcome":"pending","message":MESSAGE}),
            "{route} single reply"
        );
        assert_eq!(
            cases[&format!("targets-{route}")]["reply"],
            json!({"results":[{"module":MODULE,"id":ID,"row_key":ROW_KEY,
                "outcome":"pending","message":MESSAGE}]}),
            "{route} target result"
        );
    }
    assert_eq!(
        cases["invalid-message"]["reply"],
        json!({"outcome":"pending"})
    );
}

#[tokio::test]
async fn save_unconfirmed_keeps_the_row_pending_until_the_feed_confirms() {
    let cases = cases().await;
    let sequence = &cases["sequence-local-desktop"];
    let original = &sequence["inventory_before_revoke"]["modules"][0]["grants"][0];
    assert_eq!(original["id"], ID);
    assert!(original.get("revoke_pending").is_none());

    let first = &sequence["revoke"];
    let repeated = &sequence["repeated_revoke"];
    let pending = json!({"outcome":"pending","message":MESSAGE});
    assert_eq!(first["reply"], pending);
    assert_eq!(repeated["reply"], pending);
    assert_eq!(first["published"].as_array().unwrap().len(), 1);
    assert_eq!(repeated["published"], first["published"]);
    let mut pending_row = original.clone();
    pending_row["revoke_pending"] = json!({"requested_at_ms":NOW_MS});
    assert_eq!(
        sequence["inventory_revoke_pending"]["modules"][0]["grants"],
        json!([pending_row])
    );

    assert_eq!(sequence["confirmation"]["outcome"], "revoked");
    assert_eq!(
        sequence["confirmation"]["revoke_id"],
        first["published"][0]["revoke_id"]
    );
    assert_eq!(
        sequence["inventory_after_confirmation"]["modules"][0]["grants"],
        json!([])
    );
    assert_eq!(
        sequence["last_revoke"]["reply"],
        json!({"outcome":"already_gone"})
    );
}

#[tokio::test]
async fn cerebellum_recorded_save_unconfirmed_reply_is_served_unchanged() {
    let recording: Value = serde_json::from_slice(include_bytes!(
        "inputs/permissions-save-unconfirmed-v1/withdrawals-unconfirmed.json"
    ))
    .unwrap();
    let entry = &recording[0];
    assert_eq!(entry["request"]["method"], "permissions.revoke");
    assert_eq!(entry["response"]["outcome"], "save_unconfirmed");
    let message = entry["response"]["message"].as_str().unwrap();
    let (_, bind) = deny_revoke::routes()
        .into_iter()
        .find(|(route, _)| *route == "local-desktop")
        .unwrap();
    let sample = record(bind, single_params(), entry["response"].clone()).await;
    assert_eq!(
        sample["reply"],
        json!({"outcome":"pending","message":message})
    );
}
