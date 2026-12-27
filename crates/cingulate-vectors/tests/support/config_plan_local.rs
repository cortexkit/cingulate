use std::{collections::BTreeMap, fs, path::Path};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;

use crate::{config_plan, config_plan_desktop, support, watch_pending};

pub const CORPUS: &str = "config-plan-local-v1";
pub const DEDUP_KEY: &str =
    "config-plan:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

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

pub fn dedup_filing() -> Value {
    let mut params = filing();
    params["dedup_key"] = json!(DEDUP_KEY);
    params
}

/// Capture the three operator projections of one pending card on every route
/// that can read config-plan filings. Each watch starts at the empty cursor and
/// is closed after its initial item, so the recording contains no live updates.
pub async fn pending_operator_reads(f: &support::Fixture, id: &str) -> Value {
    operator_reads_with(f, id, &["config-plan"]).await
}

/// The same reads by an app that declares `features`.
pub async fn operator_reads_with(f: &support::Fixture, id: &str, features: &[&str]) -> Value {
    let mut reads = Vec::new();
    for (route, stamp) in [
        ("phone", config_plan::phone()),
        ("paired_desktop", config_plan_desktop::desktop()),
        ("local_desktop", config_plan_desktop::local_desktop()),
    ] {
        let params = json!({"clientFeatures":features});
        let listed = f.ok(&stamp, "consent.list_pending", params.clone()).await;
        assert_eq!(listed["records"].as_array().unwrap().len(), 1);
        assert_eq!(listed["records"][0]["elicitationId"], id);
        reads.push(json!({
            "route":route,"method":"consent.list_pending","params":params,
            "reply":{"result":listed},
        }));

        let params = json!({"elicitationId":id,"clientFeatures":features});
        let record = f.ok(&stamp, "consent.get", params.clone()).await;
        assert_eq!(record["elicitationId"], id);
        reads.push(json!({
            "route":route,"method":"consent.get","params":params,
            "reply":{"result":record},
        }));

        let params = json!({
            "cursor":{"instance":watch_pending::INSTANCE,"version":0},
            "clientFeatures":features,
        });
        let mut watch = watch_pending::Watch::open(&f.handler, &stamp, params.clone());
        let item = watch.next_value().await;
        assert_eq!(item["card"]["elicitationId"], id);
        watch.unsubscribe();
        assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
        reads.push(json!({
            "route":route,"method":"consent.watch_pending","params":params,"item":item,
        }));
    }
    Value::Array(reads)
}

/// Record a lost-reply repeat while the keyed card is pending, all operator
/// reads, and the same trusted-local approval used by the unkeyed sample.
pub async fn dedup_key_case() -> Value {
    let f = support::Fixture::open(None).await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let filing = dedup_filing();
    let filed = f
        .ok(&config_plan::filer(), "consent.request", filing.clone())
        .await;
    let id = filed["elicitation_id"].as_str().unwrap().to_owned();
    let repeated = f
        .ok(&config_plan::filer(), "consent.request", filing.clone())
        .await;
    assert_eq!(repeated, filed);

    let operator_reads = pending_operator_reads(&f, &id).await;
    let answer = signed_answer(&id, "approve", true);
    let answered = f
        .ok(
            &config_plan_desktop::local_desktop(),
            "consent.answer",
            answer.clone(),
        )
        .await;
    assert_eq!(answered["ok"], true);
    assert_eq!(answered["elicitation"]["answeredChoiceId"], "approve");
    assert_eq!(answered["elicitation"]["answeredSurface"], "operator_app");

    let mut requester_reads = Vec::new();
    for (method, read_params) in [
        ("consent.get", json!({"elicitation_id":id.clone()})),
        (
            "consent.await",
            json!({"elicitation_id":id.clone(),"timeout_ms":0}),
        ),
    ] {
        let record = f
            .ok(&config_plan::filer(), method, read_params.clone())
            .await;
        assert_eq!(record["statement"], answer["statement"]);
        assert_eq!(record["signature_b64url"], answer["signature_b64url"]);
        assert_eq!(record["answered_surface"], "operator_app");
        assert!(record.get("answered_device").is_none());
        requester_reads.push(json!({
            "method":method,"params":read_params,"reply":{"result":record},
        }));
    }

    json!({
        "filing":{"method":"consent.request","params":filing.clone(),"reply":{"result":filed}},
        "repeat":{"method":"consent.request","params":filing,"reply":{"result":repeated}},
        "operator_reads":operator_reads,
        "answer":{"method":"consent.answer","params":answer,"reply":{"result":answered}},
        "requester_reads":requester_reads,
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

    files.insert("dedup-key.json".into(), pretty(dedup_key_case().await));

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

pub fn pretty(value: Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
    bytes.push(b'\n');
    bytes
}
