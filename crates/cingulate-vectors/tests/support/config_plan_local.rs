use std::{collections::BTreeMap, fs, path::Path};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{config_plan, config_plan_desktop, support};

pub const CORPUS: &str = "config-plan-local-v1";

pub fn filing() -> Value {
    let mut params = config_plan::body();
    let plan = params["config_plan"].as_object_mut().unwrap();
    plan.remove("other_sections");
    plan.insert(
        "plan_digest".into(),
        json!(format!("sha256:{}", "ab".repeat(32))),
    );
    params
}

pub fn signed_answer(id: &str, choice: &str, local_statement: bool) -> Value {
    let mut statement = config_plan::statement(id, choice, 0, local_statement);
    statement["plan_digest"] = filing()["config_plan"]["plan_digest"].clone();
    json!({
        "elicitationId":id,"choiceId":choice,"expectedRound":0,"clientFeatures":["config-plan"],
        "statement":URL_SAFE_NO_PAD.encode(statement.to_string()),
        "signature_b64url":config_plan::SIGNATURE,
    })
}

pub async fn generate(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for (name, choice, local_route, local_statement) in [
        ("local-approve", "approve", true, true),
        ("local-decline", "decline", true, true),
        ("paired-approve", "approve", false, false),
        ("paired-kind-on-local-route", "approve", true, false),
        ("local-kind-on-paired-route", "approve", false, true),
    ] {
        let f = support::Fixture::open(None).await;
        let filed = f
            .ok(&config_plan::filer(), "consent.request", filing())
            .await;
        let id = filed["elicitation_id"].as_str().unwrap();
        let stamp = if local_route {
            config_plan_desktop::local_desktop()
        } else if local_statement {
            config_plan_desktop::desktop()
        } else {
            config_plan::phone()
        };
        let params = signed_answer(id, choice, local_statement);
        let reply = f.call(&stamp, "consent.answer", params.clone()).await;
        let mut requester_reads = Vec::new();
        let reply = if local_route == local_statement {
            let reply = reply.unwrap();
            assert_eq!(reply["ok"], true);
            assert_eq!(reply["elicitation"]["answeredChoiceId"], choice);
            if local_route {
                assert_eq!(reply["elicitation"]["answeredSurface"], "operator_app");
                assert!(reply["elicitation"].get("answeredDevice").is_none());
            } else {
                assert_eq!(reply["elicitation"]["answeredDevice"], "a".repeat(32));
                assert!(reply["elicitation"].get("answeredSurface").is_none());
            }
            for (method, read_params) in [
                ("consent.get", json!({"elicitation_id":id})),
                ("consent.await", json!({"elicitation_id":id,"timeout_ms":0})),
            ] {
                let record = f
                    .ok(&config_plan::filer(), method, read_params.clone())
                    .await;
                assert_eq!(record["statement"], params["statement"]);
                assert_eq!(record["signature_b64url"], params["signature_b64url"]);
                if local_route {
                    assert_eq!(record["answered_surface"], "operator_app");
                    assert!(record.get("answered_device").is_none());
                } else {
                    assert_eq!(record["answered_device"], "a".repeat(32));
                    assert!(record.get("answered_surface").is_none());
                }
                requester_reads
                    .push(json!({"method":method,"params":read_params,"reply":{"result":record}}));
            }
            json!({"result":reply})
        } else {
            let refusal = reply.unwrap_err();
            let expected = if local_route {
                "config_plan statement on the local Desktop route must have v = ck-config-consent-local/v1"
            } else {
                "config_plan statement on the paired route must have v = ck-config-consent/v3"
            };
            assert_eq!(refusal["code"], "elicitation_config_plan_required");
            assert!(refusal["message"].as_str().unwrap().ends_with(expected));
            let record = f.stored_record(id);
            assert_eq!(record.state, cingulate_store::State::Pending);
            assert_eq!(record.answer_seq, Some(0));
            json!({"error":refusal})
        };
        let mut sample = json!({
            "filing":{"method":"consent.request","params":filing(),"reply":{"result":filed}},
            "answer":{"method":"consent.answer","params":params,"reply":reply},
        });
        if !requester_reads.is_empty() {
            sample["requester_reads"] = json!(requester_reads);
        }
        files.insert(format!("{name}.json"), pretty(sample));
    }

    let manifest = serde_json::to_value(ck_cingulate::manifest()).unwrap();
    let provides: Vec<_> = manifest["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|value| **value == "config-plan-local/v1")
        .collect();
    assert_eq!(provides.len(), 1);
    files.insert(
        "capability.json".into(),
        pretty(json!({"capabilities":{"provides":provides}})),
    );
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

fn pretty(value: Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
    bytes.push(b'\n');
    bytes
}
