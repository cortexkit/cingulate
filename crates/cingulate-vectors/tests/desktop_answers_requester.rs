#[allow(dead_code)]
#[path = "support/desktop_answers_requester.rs"]
mod desktop_answers_requester;
#[path = "support/manifest_binding.rs"]
mod manifest_binding;
#[path = "support/secret_use.rs"]
mod secret_use;
mod support;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

use serde_json::Value;
use sha2::{Digest, Sha256};
use support::corpus;

fn recorded(file: &str) -> Value {
    let bytes = fs::read(corpus(desktop_answers_requester::CORPUS).join(file))
        .unwrap_or_else(|error| panic!("{file}: {error}"));
    serde_json::from_slice(&bytes).unwrap()
}

fn step_result<'a>(doc: &'a Value, key: &str) -> &'a Value {
    doc[key]["reply"]
        .get("result")
        .unwrap_or_else(|| panic!("{key} has no result: {}", doc[key]))
}

fn three_records(doc: &Value) -> [&Value; 3] {
    [
        step_result(doc, "requester_await"),
        step_result(doc, "requester_get"),
        &doc["requester_answers"]["row"],
    ]
}

#[tokio::test]
async fn desktop_answers_requester_samples_regenerate_byte_for_byte() {
    let root = corpus(desktop_answers_requester::CORPUS);
    let generated = desktop_answers_requester::generate().await;
    let mut all: BTreeMap<String, Vec<u8>> = generated.clone();
    all.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let expected_sums: String = all
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    assert_eq!(
        fs::read_to_string(root.join("SHA256SUMS")).unwrap(),
        expected_sums,
        "SHA256SUMS lists sorted digests of every other file"
    );

    let actual: BTreeSet<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let expected: BTreeSet<String> = desktop_answers_requester::JSON_FILES
        .iter()
        .map(|name| (*name).to_owned())
        .chain(["README.md".to_owned(), "SHA256SUMS".to_owned()])
        .collect();
    assert_eq!(
        actual, expected,
        "corpus holds exactly the documented files"
    );
    for (name, bytes) in &generated {
        assert_eq!(
            fs::read(root.join(name)).unwrap_or_else(|e| panic!("{name}: {e}")),
            *bytes,
            "{name} differs from the live handler"
        );
    }
}

#[test]
fn every_json_file_is_listed_and_summed() {
    let root = corpus(desktop_answers_requester::CORPUS);
    let sums = fs::read_to_string(root.join("SHA256SUMS")).unwrap();
    let listed: Vec<&str> = sums
        .lines()
        .map(|line| line.split_once("  ").expect("sha256sum line").1)
        .collect();
    assert_eq!(
        listed.len(),
        desktop_answers_requester::JSON_FILES.len() + 1
    );
    assert!(listed.contains(&"README.md"));
    for name in desktop_answers_requester::JSON_FILES {
        assert!(listed.contains(&name), "{name} missing from SHA256SUMS");
    }
}

#[test]
fn desktop_vault_answers_carry_no_device_or_envelope_binding_in_requester_reads() {
    for name in desktop_answers_requester::JSON_FILES {
        if name.starts_with("backup-join")
            || name.ends_with("phone-allow.json")
            || name.starts_with("expired-")
        {
            continue;
        }
        let doc = recorded(name);
        let choice = doc["app_answer"]["request"]["params"]["choiceId"]
            .as_str()
            .unwrap()
            .to_owned();
        let answer = step_result(&doc, "app_answer");
        assert_eq!(answer["ok"], true, "{name}");
        assert_eq!(answer["elicitation"]["answeredSurface"], "operator_app");
        assert!(answer["elicitation"].get("answeredDevice").is_none());
        assert_eq!(doc["app_answer"]["route"], "local_desktop");
        assert_eq!(doc["filing"]["route"], "requester");

        for record in three_records(&doc) {
            assert_eq!(record["state"], "answered", "{name}");
            assert_eq!(record["answered_choice_id"], choice, "{name}");
            assert_eq!(record["answered_surface"], "operator_app", "{name}");
            assert!(record.get("answered_device").is_none(), "{name}: {record}");
            assert!(
                record.get("secret_use_answer").is_none(),
                "{name}: {record}"
            );
            if record["kind"] == "manifest_binding" {
                assert!(record.get("manifest_binding_answer").is_none(), "{name}");
            }
        }
        assert_eq!(
            doc["requester_answers"]["reply"]["result"]["records"][0],
            doc["requester_answers"]["row"],
            "{name}: row is the single consent.answers entry"
        );
    }
}

#[test]
fn flow_install_files_reuse_vault_declared_filing_and_choices() {
    let source: Value = serde_json::from_slice(include_bytes!(
        "../../../test-vectors/flow-install-grants-v1/vault-declared.json"
    ))
    .unwrap();
    let routes = &source["routes"]["local-desktop"];
    let filing_params = &routes["file"]["params"];
    assert_eq!(source["requester"], "reserved:basal");

    for (file, choice) in [
        ("flow-install-secrets-allow.json", "approve"),
        ("flow-install-secrets-decline.json", "decline"),
    ] {
        let doc = recorded(file);
        assert_eq!(&doc["filing"]["request"]["params"], filing_params, "{file}");
        assert!(doc["filing"]["request"]["params"]["binding"].is_object());
        assert!(doc["filing"]["request"]["params"]["dedup_key"].is_string());
        assert_eq!(
            doc["filing"]["request"]["params"]["flow_install"]["flow_id"],
            "daily-fetch"
        );
        assert_eq!(doc["app_answer"]["request"]["params"]["choiceId"], choice);
        assert_eq!(doc["app_answer"]["route"], "local_desktop");
        if choice == "approve" {
            assert_eq!(
                doc["app_answer"]["request"]["params"], routes["approve"]["params"],
                "{file}: desktop approval params come from vault-declared"
            );
        } else {
            assert_eq!(
                doc["app_answer"]["request"]["params"], routes["decline"]["answer"]["params"],
                "{file}: desktop decline params come from vault-declared"
            );
        }

        for record in three_records(&doc) {
            assert_eq!(record["state"], "answered", "{file}");
            assert_eq!(record["answered_choice_id"], choice, "{file}");
            assert_eq!(record["answered_surface"], "operator_app", "{file}");
            assert!(record.get("answered_device").is_none(), "{file}");
            assert!(record.get("secret_use_answer").is_none(), "{file}");
            assert_eq!(record["binding"], filing_params["binding"], "{file}");
            assert_eq!(record["dedup_key"], filing_params["dedup_key"], "{file}");
            if choice == "approve" {
                assert_eq!(
                    record["grant_containers"].as_array().map(Vec::len),
                    Some(1),
                    "{file}: an approved grant entry returns its container"
                );
            } else {
                assert!(record.get("grant_containers").is_none(), "{file}");
            }
        }
    }
}

#[test]
fn paired_phone_secret_answer_exposes_device_and_secret_use_answer() {
    let doc = recorded("secret-use-api-key-phone-allow.json");
    assert_eq!(doc["app_answer"]["route"], "phone");
    for record in three_records(&doc) {
        assert_eq!(record["state"], "answered");
        assert_eq!(record["answered_choice_id"], "allow");
        assert_eq!(
            record["answered_device"],
            "11111111111111111111111111111111"
        );
        assert!(record.get("answered_surface").is_none());
        assert_eq!(record["secret_use_answer"]["decision"], "allow");
        assert_eq!(record["secret_use_answer"]["duration"], "hour");
        assert_eq!(
            record["secret_use_answer"]["items"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(record["secret_use_answer"]["items"][0]["decision"], "allow");
    }
}

#[test]
fn expired_card_never_reads_as_an_allow() {
    let doc = recorded("expired-secret-use-api-key.json");
    assert_eq!(
        doc["app_answer"]["reply"]["error"]["code"],
        "elicitation_expired"
    );
    for record in three_records(&doc) {
        assert_eq!(record["state"], "expired");
        assert!(record.get("answered_choice_id").is_none());
        assert!(record.get("answered_surface").is_none());
        assert!(record.get("answered_device").is_none());
        assert!(record.get("secret_use_answer").is_none());
    }
}

#[test]
fn backup_join_desktop_answers_record_presence_only_after_a_confirmed_check() {
    let allow = recorded("backup-join-allow.json");
    assert_eq!(
        allow["operator_confirm"],
        serde_json::json!({
            "op": "operator.confirm",
            "summary": "Approve the request shown in Alfonso",
            "route_channel": 17,
            "route_epoch": 1,
        })
    );
    for record in three_records(&allow) {
        assert_eq!(record["state"], "answered");
        assert_eq!(record["answered_choice_id"], "allow");
        assert_eq!(record["answered_surface"], "operator_app");
        assert_eq!(record["presence"], "verified");
        assert_eq!(
            record["binding"],
            allow["filing"]["request"]["params"]["binding"]
        );
    }

    let decline = recorded("backup-join-decline.json");
    assert!(decline["operator_confirm"].is_null());
    for record in three_records(&decline) {
        assert_eq!(record["state"], "answered");
        assert_eq!(record["answered_choice_id"], "deny");
        assert_eq!(record["answered_surface"], "operator_app");
        assert!(record.get("presence").is_none(), "{record}");
        assert_eq!(
            record["binding"],
            decline["filing"]["request"]["params"]["binding"]
        );
    }
}
