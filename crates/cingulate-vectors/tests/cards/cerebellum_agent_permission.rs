use crate::cerebellum_agent_permission;

use std::{collections::BTreeSet, fs};

use serde_json::Value;
use sha2::{Digest, Sha256};

const FILES: [&str; 16] = [
    "README.md",
    "SHA256SUMS",
    "head-app-control-phone-get.json",
    "head-app-control-request-reply.json",
    "head-takeover-phone-get.json",
    "head-takeover-request-reply.json",
    "head-website-public-in-call-phone-get.json",
    "head-website-public-in-call-request-reply.json",
    "list-pending.json",
    "requests/SHA256SUMS",
    "requests/head-app-control.json",
    "requests/head-takeover.json",
    "requests/head-website-public-in-call.json",
    "requests/worker-app-control.json",
    "worker-app-control-phone-get.json",
    "worker-app-control-request-reply.json",
];

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn read_json(name: &str) -> Value {
    serde_json::from_slice(&fs::read(cerebellum_agent_permission::corpus().join(name)).unwrap())
        .unwrap()
}

async fn regenerate() -> std::collections::BTreeMap<String, Vec<u8>> {
    let root = cerebellum_agent_permission::corpus();
    let mut files = cerebellum_agent_permission::generate().await;
    // This historical corpus predates creation-order lists. Verify the live
    // reply against its original cards in the new order, then retain the old
    // list bytes and manifest as an unchanged historical snapshot.
    let historical = fs::read(root.join("list-pending.json")).unwrap();
    let mut creation_order: Value = serde_json::from_slice(&historical).unwrap();
    creation_order["result"]["records"]
        .as_array_mut()
        .unwrap()
        .sort_by(|a, b| {
            (
                a["createdAtMs"].as_i64().unwrap(),
                a["elicitationId"].as_str().unwrap(),
            )
                .cmp(&(
                    b["createdAtMs"].as_i64().unwrap(),
                    b["elicitationId"].as_str().unwrap(),
                ))
        });
    assert_eq!(
        files["list-pending.json"],
        serde_json::to_vec(&creation_order).unwrap(),
        "live list must use creation order without changing card bytes or revision"
    );
    files.insert("list-pending.json".into(), historical);
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{}  {name}\n", sha256(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}

#[tokio::test]
async fn cerebellum_agent_permission_vectors_preserve_historical_bytes_and_serve_creation_order() {
    let generated = regenerate().await;
    assert_eq!(
        generated
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        FILES.iter().copied().collect::<BTreeSet<_>>()
    );
    for (name, bytes) in generated {
        assert_eq!(
            fs::read(cerebellum_agent_permission::corpus().join(&name)).unwrap(),
            bytes,
            "served vector differs: {name}"
        );
    }
}

fn assert_phone_card(card: &Value, id: &str, via_worker: bool) {
    assert_eq!(card["elicitationId"], id);
    assert_eq!(card["state"], "pending");
    assert_eq!(card["requesterName"], "Browser and Computer Use");
    assert_eq!(card["subject"]["agentId"], "agent-alf");
    assert_eq!(card["subject"]["headAgentId"], "agent-alf");
    assert_eq!(card["subject"]["label"], "ALF");
    assert_eq!(
        card["subject"]["viaWorker"].as_bool().unwrap_or(false),
        via_worker
    );
    assert!(card["options"]
        .as_array()
        .unwrap()
        .iter()
        .any(|option| option["group"] == "danger"));
}

#[test]
fn phone_projections_keep_subject_requester_and_danger_options() {
    for (index, kind) in [
        "head-app-control",
        "head-takeover",
        "head-website-public-in-call",
        "worker-app-control",
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("el_{}", index + 1);
        let get = read_json(&format!("{kind}-phone-get.json"));
        assert_phone_card(&get["result"], &id, kind == "worker-app-control");
    }

    let records = read_json("list-pending.json")["result"]["records"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(records.len(), 4);
    for (index, kind) in [
        "head-app-control",
        "head-takeover",
        "head-website-public-in-call",
        "worker-app-control",
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("el_{}", index + 1);
        let card = records
            .iter()
            .find(|card| card["elicitationId"] == id)
            .unwrap_or_else(|| panic!("missing {id} in phone list"));
        assert_phone_card(card, &id, kind == "worker-app-control");
    }
}
