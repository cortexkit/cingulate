#[path = "support/permissions_deny_revoke.rs"]
mod deny_revoke;
#[path = "support/permissions_incomplete.rs"]
mod permissions_incomplete;
#[path = "support/permissions.rs"]
mod served_permissions;

use std::{collections::BTreeMap, fs};

use permissions_incomplete::{
    corpus, too_long_message, INCOMPLETE_FEATURE, LAST_READ_FEATURE, MESSAGE, MODULE, OTHER_MODULE,
    ROW_ID,
};
use serde_json::{json, Value};
use served_permissions::NOW_MS;
use sha2::{Digest, Sha256};

fn module_entry<'a>(reply: &'a Value, module: &str) -> &'a Value {
    reply["modules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["module"] == module)
        .unwrap()
}

/// The `version` rule: SHA-256 of RFC 8785 `modules`, without `last_read.read_at_ms`.
fn hashed_version(reply: &Value) -> String {
    let mut modules = reply["modules"].clone();
    for entry in modules.as_array_mut().unwrap() {
        if let Some(last_read) = entry.get_mut("last_read").and_then(Value::as_object_mut) {
            last_read.remove("read_at_ms");
        }
    }
    format!("{:x}", Sha256::digest(serde_jcs::to_vec(&modules).unwrap()))
}

fn load_samples() -> BTreeMap<String, Value> {
    let root = corpus();
    let mut samples = BTreeMap::new();
    for entry in fs::read_dir(&root).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if let Some(stem) = name.strip_suffix(".json") {
            let value: Value =
                serde_json::from_slice(&fs::read(root.join(&name)).unwrap()).unwrap();
            assert_eq!(value["tag"], "permissions-incomplete-v1");
            samples.insert(stem.to_owned(), value);
        }
    }
    samples
}

#[tokio::test]
async fn incomplete_samples_replay_byte_for_byte() {
    let root = corpus();
    for (name, bytes) in permissions_incomplete::generate().await {
        assert_eq!(fs::read(root.join(name)).unwrap(), bytes, "{name}");
    }
}

#[test]
fn live_lists_project_incomplete_only_with_the_feature_and_hash_it() {
    for name in ["incomplete-phone", "incomplete-local-desktop"] {
        let samples = load_samples();
        let sample = &samples[name];
        let with = &sample["with_feature"]["reply"];
        let without = &sample["without_feature"]["reply"];

        let cerebellum = module_entry(with, MODULE);
        assert_eq!(cerebellum["status"], "ok");
        assert_eq!(cerebellum["incomplete"], true);
        assert_eq!(cerebellum["grants"].as_array().unwrap().len(), 2);
        assert_eq!(cerebellum["grants"][0]["subject_label"], "Edit events");
        assert_eq!(
            cerebellum["grants"][0]["scope_label"],
            "The calendar “A calendar” (An account)"
        );
        let plexus = module_entry(with, OTHER_MODULE);
        assert_eq!(plexus["status"], "ok");
        assert!(plexus.get("incomplete").is_none());
        assert_eq!(with["version"], hashed_version(with));

        for entry in without["modules"].as_array().unwrap() {
            assert!(entry.get("incomplete").is_none(), "{name}");
        }
        assert_eq!(
            module_entry(without, MODULE)["grants"],
            cerebellum["grants"]
        );
        assert_eq!(without["version"], hashed_version(without));
        assert_ne!(without["version"], with["version"]);
    }
}

#[test]
fn last_read_carries_incomplete_only_when_both_features_are_declared() {
    let samples = load_samples();
    let sample = &samples["stopped-phone"];
    let both = &sample["stopped_with_both_features"]["reply"];
    let last_only = &sample["stopped_with_last_read_only"]["reply"];
    let plain = &sample["stopped_without_features"]["reply"];

    let cerebellum = module_entry(both, MODULE);
    assert_eq!(cerebellum["status"], "unreachable");
    assert!(cerebellum.get("grants").is_none());
    assert!(cerebellum.get("incomplete").is_none());
    assert_eq!(cerebellum["last_read"]["incomplete"], true);
    assert_eq!(
        cerebellum["last_read"]["grants"].as_array().unwrap().len(),
        2
    );
    assert_eq!(both["version"], hashed_version(both));

    let last_only_entry = module_entry(last_only, MODULE);
    assert!(last_only_entry["last_read"].get("incomplete").is_none());
    assert_eq!(
        last_only_entry["last_read"]["grants"],
        cerebellum["last_read"]["grants"]
    );
    assert_eq!(
        last_only_entry["last_read"]["read_at_ms"],
        cerebellum["last_read"]["read_at_ms"]
    );
    assert_eq!(last_only["version"], hashed_version(last_only));
    assert_ne!(last_only["version"], both["version"]);

    assert_eq!(
        module_entry(plain, MODULE).clone(),
        json!({"module":MODULE,"status":"unreachable"})
    );
    assert_eq!(module_entry(both, OTHER_MODULE)["status"], "ok");
}

#[test]
fn recovery_clears_incomplete_everywhere() {
    let samples = load_samples();
    let sample = &samples["recovered"];
    let incomplete = &sample["incomplete_list"]["reply"];
    assert_eq!(module_entry(incomplete, MODULE)["incomplete"], true);
    assert_eq!(
        module_entry(incomplete, MODULE)["grants"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let after = &sample["after_recovery"]["reply"];
    let without = &sample["after_recovery_without_feature"]["reply"];
    let entry = module_entry(after, MODULE);
    assert_eq!(entry["status"], "ok");
    assert!(entry.get("incomplete").is_none());
    assert_eq!(entry["grants"].as_array().unwrap().len(), 3);
    assert_eq!(after, without);
    assert_ne!(after["version"], incomplete["version"]);

    let stopped = &sample["stopped_after_recovery"]["reply"];
    let stopped_entry = module_entry(stopped, MODULE);
    assert_eq!(stopped_entry["status"], "unreachable");
    assert!(stopped_entry["last_read"].get("incomplete").is_none());
    assert_eq!(
        stopped_entry["last_read"]["grants"], entry["grants"],
        "last_read holds the complete read"
    );
    assert_eq!(stopped_entry["last_read"]["read_at_ms"], NOW_MS + 2_000);
    assert_eq!(stopped["version"], hashed_version(stopped));
}

#[test]
fn since_version_upgrade_returns_full_list_then_unchanged() {
    let samples = load_samples();
    let sample = &samples["since-version-upgrade"];
    let saved = &sample["saved_without_feature"]["reply"];
    assert!(module_entry(saved, MODULE).get("incomplete").is_none());

    assert_eq!(
        sample["upgrade_request"]["request"]["since_version"],
        saved["version"]
    );
    assert_eq!(
        sample["upgrade_request"]["request"]["clientFeatures"],
        json!([INCOMPLETE_FEATURE])
    );
    let upgraded = &sample["upgrade_request"]["reply"];
    assert!(upgraded.get("unchanged").is_none());
    assert_eq!(module_entry(upgraded, MODULE)["incomplete"], true);
    assert_eq!(upgraded["version"], hashed_version(upgraded));
    assert_ne!(upgraded["version"], saved["version"]);

    assert_eq!(
        sample["then_unchanged"]["request"]["since_version"],
        upgraded["version"]
    );
    assert_eq!(
        sample["then_unchanged"]["reply"],
        json!({"version":upgraded["version"],"unchanged":true})
    );
}

#[test]
fn revoked_messages_pass_unchanged_and_overlong_are_dropped() {
    assert_eq!(MESSAGE.chars().count(), 149);
    assert_eq!(too_long_message().chars().count(), 201);
    let samples = load_samples();

    let single = &samples["revoked-message"];
    assert!(single["request"].get("clientFeatures").is_none());
    assert_eq!(single["request"], json!({"module":MODULE,"id":ROW_ID}));
    assert_eq!(
        single["reply"],
        json!({"outcome":"revoked","message":MESSAGE})
    );

    let targets = &samples["revoked-targets-message"];
    assert_eq!(targets["request"]["targets"].as_array().unwrap().len(), 1);
    assert_eq!(
        targets["reply"],
        json!({"results":[{"module":MODULE,"id":ROW_ID,"outcome":"revoked","message":MESSAGE}]})
    );

    let long_single = &samples["revoked-long-message"];
    assert_eq!(long_single["reply"], json!({"outcome":"revoked"}));
    let long_targets = &samples["revoked-targets-long-message"];
    assert_eq!(
        long_targets["reply"],
        json!({"results":[{"module":MODULE,"id":ROW_ID,"outcome":"revoked"}]})
    );

    for name in [
        "revoked-message",
        "revoked-targets-message",
        "revoked-long-message",
        "revoked-targets-long-message",
    ] {
        let case = &samples[name];
        assert_eq!(case["method"], "permissions.revoke");
        assert!(case["operator_confirm"].is_object(), "{name}");
        assert_eq!(
            case["daemon_answer"],
            json!({"result":"confirmed"}),
            "{name}"
        );
    }
}

#[test]
fn samples_name_only_the_features_declared_in_requests() {
    let samples = load_samples();
    for name in ["incomplete-phone", "incomplete-local-desktop"] {
        assert_eq!(
            samples[name]["with_feature"]["request"]["clientFeatures"],
            json!([INCOMPLETE_FEATURE])
        );
        assert!(samples[name]["without_feature"]["request"]
            .get("clientFeatures")
            .is_none());
    }
    assert_eq!(
        samples["stopped-phone"]["stopped_with_last_read_only"]["request"]["clientFeatures"],
        json!([LAST_READ_FEATURE])
    );
}
