#[path = "support/permissions_fleet.rs"]
mod fleet;
#[path = "support/permissions.rs"]
mod served_permissions;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};

#[tokio::test]
async fn fleet_permissions_handler_matches_served_vectors() {
    for (name, actual) in fleet::served_cases().await {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../test-vectors/permissions-fleet-v1/{name}.json"
        ));
        let bytes = std::fs::read(path).unwrap_or_else(|error| panic!("{name}: {error}"));
        let expected: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(actual, expected, "{name}");
    }
}

#[test]
fn approved_card_and_permissions_vectors_share_the_fleet_grant_identity() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/grant-card-v1/cases.json"
    ))
    .unwrap();
    let approval = &vectors["approvals"]["p256"];
    let card = &approval["approve"]["reply"]["result"]["elicitation"]["grant"]["card"];
    let encoded = approval["requester-get"]["reply"]["result"]["grant_container_b64url"]
        .as_str()
        .unwrap();
    let bytes = URL_SAFE_NO_PAD.decode(encoded).unwrap();
    let container: std::collections::BTreeMap<&str, &RawValue> =
        serde_json::from_slice(&bytes).unwrap();
    let record_bytes = container["record"].get();
    let record: Value = serde_json::from_str(record_bytes).unwrap();
    let record_digest = format!("{:x}", Sha256::digest(record_bytes.as_bytes()));
    let machine_ids = |computers: &Value| {
        json!(computers
            .as_array()
            .unwrap()
            .iter()
            .map(|computer| &computer["machine_id"])
            .collect::<Vec<_>>())
    };
    assert_eq!(card["expert"]["grant_id"], record["id"]);
    assert_eq!(machine_ids(&card["computers"]), record["computers"]);

    let case: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/permissions-fleet-v1/served-list-approved-grant-card.json"
    ))
    .unwrap();
    let provider_fleet = &case["provider_row"]["fleet"];
    assert_eq!(
        provider_fleet,
        &json!({
            "grant_id":record["id"], "record_digest":record_digest,
            "row_key":card["rows"][0]["row_key"], "computers":record["computers"]
        })
    );
    let joined = &case["reply"]["modules"][0]["grants"][0]["fleet"];
    for key in ["grant_id", "record_digest", "row_key"] {
        assert_eq!(joined[key], provider_fleet[key]);
    }
    assert_eq!(
        machine_ids(&joined["computers"]),
        provider_fleet["computers"]
    );
}

#[tokio::test]
async fn fleet_status_batches_and_drops_only_malformed_metadata() {
    fleet::assert_batching_and_malformed_rows().await;
}

#[tokio::test]
async fn retained_fleet_row_module_matches_enclosing_provider() {
    fleet::assert_kept_row_module_matches_provider().await;
}

#[tokio::test]
async fn replacement_after_preflight_does_not_revoke_after_confirmation() {
    fleet::assert_replacement_during_confirmation().await;
}

#[tokio::test]
async fn replacement_drops_completed_removal_before_retention_expires() {
    fleet::assert_replacement_drops_completed_removal().await;
}

#[tokio::test]
async fn fleet_local_marker_uses_only_the_daemon_hello_machine() {
    fleet::assert_local_marker_comes_from_hello().await;
}
