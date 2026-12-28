use std::{collections::BTreeMap, fs, path::Path};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{config_plan, config_plan_desktop, config_plan_local, support, watch_pending};

pub const CORPUS: &str = "config-plan-filed-v1";
pub const FEATURES: [&str; 2] = ["config-plan", "config-plan-files"];

/// Each card's file here and the filing as Connected Devices builds it.
pub const FILINGS: [(&str, &str); 7] = [
    (
        "own-file.json",
        include_str!("../fixtures/settings-cards-v1/a-module-settings.json"),
    ),
    (
        "service-settings.json",
        include_str!("../fixtures/settings-cards-v1/service-settings.json"),
    ),
    (
        "project-file.json",
        include_str!("../fixtures/settings-cards-v1/project-settings.json"),
    ),
    (
        "project-file-with-decline-does.json",
        include_str!("../fixtures/settings-cards-v1/project-settings-with-decline-does.json"),
    ),
    (
        "own-file-with-decline-does.json",
        include_str!("../fixtures/settings-cards-v1/a-module-settings-with-decline-does.json"),
    ),
    (
        "service-settings-with-decline-does.json",
        include_str!("../fixtures/settings-cards-v1/service-settings-with-decline-does.json"),
    ),
    (
        "program-before-write.json",
        include_str!("../fixtures/settings-cards-v1/program-before-write.json"),
    ),
];

fn routes() -> [(&'static str, Stamp); 3] {
    [
        ("phone", config_plan::phone()),
        ("paired_desktop", config_plan_desktop::desktop()),
        ("local_desktop", config_plan_desktop::local_desktop()),
    ]
}

/// What an app sends for this plan. The signature is a placeholder: Connected Devices,
/// not Approvals, verifies it.
fn answer(route: &str, id: &str, choice: &str, plan: &Value) -> Value {
    let mut params = json!({
        "elicitationId":id,"choiceId":choice,"expectedRound":0,"clientFeatures":FEATURES,
    });
    if choice == "approve" {
        let mut statement = config_plan::statement(id, choice, 0, route == "local_desktop");
        statement["plan_digest"] = plan["plan_digest"].clone();
        statement["base_revision"] = plan["base_revision"].clone();
        if route == "paired_desktop" {
            statement["device_fingerprint"] = json!(config_plan_desktop::DEVICE);
        }
        params["statement"] = json!(URL_SAFE_NO_PAD.encode(statement.to_string()));
        params["signature_b64url"] = json!(config_plan::SIGNATURE);
    }
    params
}

async fn file(f: &support::Fixture, params: &Value) -> (Value, String) {
    let filed = f
        .ok(&config_plan::filer(), "consent.request", params.clone())
        .await;
    let id = filed["elicitation_id"].as_str().unwrap().to_owned();
    (
        json!({"method":"consent.request","params":params,"reply":{"result":filed}}),
        id,
    )
}

/// The card on every route, and both answers on every route, each on a store of its own.
pub async fn card(params: Value) -> Value {
    let f = support::Fixture::open(None).await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let (filing, id) = file(&f, &params).await;
    let reads = config_plan_local::operator_reads_with(&f, &id, &FEATURES).await;
    let older = json!({"elicitationId":id,"clientFeatures":["config-plan"]});
    let older_app = f
        .ok(&config_plan::phone(), "consent.get", older.clone())
        .await;
    let mut answers = Vec::new();
    for (route, stamp) in routes() {
        for choice in ["approve", "decline"] {
            let f = support::Fixture::open(None).await;
            let (_, id) = file(&f, &params).await;
            let sent = answer(route, &id, choice, &params["config_plan"]);
            let answered = f.ok(&stamp, "consent.answer", sent.clone()).await;
            let read = json!({"elicitation_id":id});
            let filer = config_plan::filer();
            let requester = f.ok(&filer, "consent.get", read.clone()).await;
            let history = f.ok(&stamp, "consent.history", json!({})).await;
            answers.push(json!({
                "route":route,
                "answer":{"method":"consent.answer","params":sent,"reply":{"result":answered}},
                "requester_read":{"method":"consent.get","params":read,"reply":{"result":requester}},
                "history":{"method":"consent.history","params":{},"reply":{"result":history}},
            }));
        }
    }
    json!({
        "filing":filing,
        "operator_reads":reads,
        "app_without_config_plan_files":{
            "route":"phone","method":"consent.get","params":older,"reply":{"result":older_app}
        },
        "answers":answers,
    })
}

pub async fn generate(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for (name, filing) in FILINGS {
        let sample = card(serde_json::from_str(filing).unwrap()).await;
        files.insert(name.to_owned(), config_plan_local::pretty(sample));
    }
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}
