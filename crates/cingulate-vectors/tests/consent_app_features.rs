#[path = "support/consent_app_features.rs"]
mod consent_app_features;
mod support;

use std::{collections::BTreeSet, fs};

use serde_json::{json, Value};

#[tokio::test(flavor = "current_thread")]
async fn the_samples_are_what_the_handler_replies() {
    let root = support::corpus(consent_app_features::CORPUS);
    let files = consent_app_features::generate().await;
    let recorded: BTreeSet<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(recorded, files.keys().cloned().collect());
    for (name, bytes) in files {
        assert!(
            fs::read(root.join(&name)).unwrap() == bytes,
            "{name} differs from the live handler"
        );
    }
}

fn steps(file: &str) -> Vec<Value> {
    let path = support::corpus(consent_app_features::CORPUS).join(file);
    let file: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    file["steps"].as_array().unwrap().clone()
}

/// What the README promises about the answers.
#[test]
fn the_answers_show_each_case() {
    let desktop = json!({"kind": "desktop", "lacks": []});
    let laptop = json!({"kind": "other_computer", "lacks": []});
    let updated = json!({"kind": "phone", "lacks": []});
    let phone =
        json!({"kind": "phone", "lacks": ["grant-card-alternatives"], "name": "Zoe's device"});
    for (file, story, apps) in [
        ("nobody-yet.json", "nobody yet", json!([])),
        ("desktop-alone.json", "Alfonso alone", json!([desktop])),
        (
            "phone-updated.json",
            "the phone lacks a feature",
            json!([phone, desktop]),
        ),
        (
            "phone-updated.json",
            "after the phone was updated",
            json!([updated, desktop]),
        ),
        (
            "phone-unpaired.json",
            "three apps",
            json!([desktop, laptop, phone]),
        ),
        (
            "phone-unpaired.json",
            "after the phone was unpaired",
            json!([desktop, laptop]),
        ),
    ] {
        let steps = steps(file);
        let step = steps.iter().find(|step| step["story"] == story).unwrap();
        assert_eq!(step["reply"]["result"], json!({"apps": apps}), "{story}");
    }
}

#[test]
fn the_refusals_have_the_code_of_their_reason() {
    for step in steps("refusals.json") {
        let code = match step["story"].as_str().unwrap() {
            "a wrong parameter" => "elicitation_invalid_request",
            "not a module on its own route" => "elicitation_requester_refused",
            _ => "consent_unavailable",
        };
        assert_eq!(step["reply"]["code"], code, "{step}");
    }
}
