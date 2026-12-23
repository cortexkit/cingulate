#[allow(dead_code)]
#[path = "support/phone.rs"]
mod phone;
#[path = "support/served_time.rs"]
mod served_time;
mod support;
#[allow(dead_code)]
#[path = "support/watch_pending.rs"]
mod watch_pending;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

use serde_json::Value;
use sha2::{Digest, Sha256};
use support::corpus;

const FILES: [&str; 4] = [
    "README.md",
    "SHA256SUMS",
    "phone-consent.json",
    "phone-tool-permission.json",
];

fn recorded(name: &str, file: &str) -> Value {
    let bytes = fs::read(corpus(name).join(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
    serde_json::from_slice(&bytes).unwrap()
}

fn has_key(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(map) => map.contains_key(key) || map.values().any(|v| has_key(v, key)),
        Value::Array(items) => items.iter().any(|v| has_key(v, key)),
        _ => false,
    }
}

fn strip_served_at(mut card: Value) -> Value {
    card.as_object_mut()
        .expect("a card is an object")
        .remove("servedAtMs");
    card
}

#[tokio::test]
async fn served_time_samples_regenerate_byte_for_byte() {
    let root = corpus(served_time::CORPUS);
    let generated = served_time::generate().await;
    for (name, bytes) in &generated {
        assert_eq!(
            fs::read(root.join(name)).unwrap_or_else(|e| panic!("{name}: {e}")),
            *bytes,
            "served vector differs from the live handler: {name}"
        );
    }
    let mut all: BTreeMap<String, Vec<u8>> = generated;
    all.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let mut expected_sums = String::new();
    for (name, bytes) in &all {
        expected_sums.push_str(&format!("{:x}  {name}\n", Sha256::digest(bytes)));
    }
    assert_eq!(
        fs::read_to_string(root.join("SHA256SUMS")).unwrap(),
        expected_sums,
        "SHA256SUMS lists sorted file digests"
    );
    let actual: BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        actual,
        FILES.iter().map(|s| s.to_string()).collect(),
        "corpus holds exactly the documented files"
    );
}

#[test]
fn phone_consent_and_tool_permission_steps_carry_the_clock_at_each_step() {
    for (file, kind, id_prefix) in [
        ("phone-consent.json", "consent", "el_"),
        ("phone-tool-permission.json", "tool_permission", "acc_"),
    ] {
        let doc = recorded(served_time::CORPUS, file);
        let id = doc["file"]["reply"]["result"]["elicitation_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(id.starts_with(id_prefix), "{file}: filed id {id}");

        let list_records = doc["list"]["reply"]["result"]["records"]
            .as_array()
            .unwrap();
        assert_eq!(list_records.len(), 1, "{file}: list holds the one card");
        assert_eq!(list_records[0]["kind"], kind);
        assert_eq!(list_records[0]["servedAtMs"], 15_000);

        let get_card = &doc["get"]["reply"]["result"];
        assert_eq!(get_card["kind"], kind);
        assert_eq!(get_card["servedAtMs"], 20_000);

        assert_eq!(doc["watch_item"]["type"], "changed");
        assert_eq!(doc["watch_item"]["card"]["kind"], kind);
        assert_eq!(doc["watch_item"]["card"]["servedAtMs"], 10_000);

        let answer = &doc["answer"]["reply"]["result"];
        assert_eq!(answer["ok"], true, "{file}: the first answer is accepted");
        assert_eq!(answer["alreadyAnswered"], false);
        assert_eq!(answer["elicitation"]["state"], "answered");
        assert_eq!(answer["elicitation"]["servedAtMs"], 30_000);

        let conflict = &doc["conflict"]["reply"]["result"];
        assert_eq!(conflict["ok"], false);
        assert_eq!(conflict["code"], "conflict");
        assert_eq!(conflict["elicitation"]["servedAtMs"], 40_000);

        // Each step read the clock again rather than reusing a stored value.
        let times = [
            doc["watch_item"]["card"]["servedAtMs"].as_i64().unwrap(),
            list_records[0]["servedAtMs"].as_i64().unwrap(),
            get_card["servedAtMs"].as_i64().unwrap(),
            answer["elicitation"]["servedAtMs"].as_i64().unwrap(),
            conflict["elicitation"]["servedAtMs"].as_i64().unwrap(),
        ];
        assert!(times.windows(2).all(|w| w[0] < w[1]), "{file}: {times:?}");

        if kind == "consent" {
            let already = &doc["already_answered"]["reply"]["result"];
            assert_eq!(already["ok"], true);
            assert_eq!(already["alreadyAnswered"], true);
            assert_eq!(already["elicitation"]["servedAtMs"], 35_000);
        } else {
            assert!(doc.get("already_answered").is_none());
        }
    }
}

#[test]
fn remaining_time_is_expires_at_ms_minus_served_at_ms_on_cards_with_an_end() {
    let doc = recorded(served_time::CORPUS, "phone-consent.json");
    let list_card = &doc["list"]["reply"]["result"]["records"][0];
    let get_card = &doc["get"]["reply"]["result"];
    assert_eq!(list_card["expiresAtMs"], 610_000);
    assert_eq!(get_card["expiresAtMs"], 610_000);
    let list_left =
        list_card["expiresAtMs"].as_i64().unwrap() - list_card["servedAtMs"].as_i64().unwrap();
    let get_left =
        get_card["expiresAtMs"].as_i64().unwrap() - get_card["servedAtMs"].as_i64().unwrap();
    assert_eq!(list_left, 595_000);
    assert_eq!(get_left, 590_000);

    // A tool_permission card still gets servedAtMs, and keeps its lack of expiry.
    let tool = recorded(served_time::CORPUS, "phone-tool-permission.json");
    assert_eq!(tool["get"]["reply"]["result"]["servedAtMs"], 20_000);
    assert!(tool["get"]["reply"]["result"].get("expiresAtMs").is_none());
}

#[test]
fn watch_card_is_the_get_projection_apart_from_its_own_served_at_ms() {
    for file in ["phone-consent.json", "phone-tool-permission.json"] {
        let doc = recorded(served_time::CORPUS, file);
        let watched = strip_served_at(doc["watch_item"]["card"].clone());
        let fetched = strip_served_at(doc["get"]["reply"]["result"].clone());
        assert_eq!(watched, fetched, "{file}: card content is identical");
        assert_ne!(
            doc["watch_item"]["card"]["servedAtMs"], doc["get"]["reply"]["result"]["servedAtMs"],
            "{file}: a later read stamps a later computer time"
        );
    }
}

#[test]
fn replies_without_the_feature_and_requester_reads_never_carry_served_time() {
    for file in ["phone-consent.json", "phone-tool-permission.json"] {
        let doc = recorded(served_time::CORPUS, file);
        assert!(doc["get_without_feature"]["params"]
            .get("clientFeatures")
            .is_none());
        let plain_get = &doc["get_without_feature"]["reply"]["result"];
        assert!(!has_key(plain_get, "servedAtMs"));
        assert_eq!(
            plain_get,
            &strip_served_at(doc["get"]["reply"]["result"].clone()),
            "{file}: get without the feature is unchanged"
        );

        // Both requester reads name served-time in their params, proving that
        // the filing module's own interface never serves it.
        for key in ["requester_get", "requester_await"] {
            assert_eq!(doc[key]["route"], "requester");
            assert_eq!(
                doc[key]["params"]["clientFeatures"],
                serde_json::json!(["served-time"])
            );
            let reply = &doc[key]["reply"]["result"];
            assert!(
                !has_key(reply, "servedAtMs"),
                "{file}: {key} must omit servedAtMs"
            );
        }
    }
}
