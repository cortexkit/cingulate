use std::{collections::BTreeMap, fs, path::Path};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;

use crate::{config_plan, config_plan_local, support, watch_pending};

pub const CORPUS: &str = "config-plan-waiting-v1";
const THREE_DAYS_MS: i64 = 3 * 86_400_000;

pub fn filing() -> Value {
    let mut params = config_plan_local::dedup_filing();
    params.as_object_mut().unwrap().remove("expires_in_ms");
    params
}

/// Record a settings card that nobody answers for three days: what the apps read
/// in that time, the answer, what the requester reads, and the card that asks
/// again after the requester couldn't verify the answer.
pub async fn waiting_card() -> Value {
    let f = support::Fixture::open(None).await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let filer = config_plan::filer();
    let filed = f.ok(&filer, "consent.request", filing()).await;
    let id = filed["elicitation_id"].as_str().unwrap().to_owned();
    f.clock.set(support::NOW + THREE_DAYS_MS);
    let repeated = f.ok(&filer, "consent.request", filing()).await;
    assert_eq!(repeated["elicitation_id"], id);
    let operator_reads = config_plan_local::pending_operator_reads(&f, &id).await;

    let answer = config_plan_local::signed_answer(&id, "approve", false);
    let answered = f
        .ok(&config_plan::phone(), "consent.answer", answer.clone())
        .await;
    assert_eq!(answered["ok"], true);
    let read = json!({"elicitation_id":id, "timeout_ms":0});
    let awaited = f.ok(&filer, "consent.await", read.clone()).await;
    assert_eq!(awaited["statement"], answer["statement"]);

    let report = json!({"elicitation_id":id, "answer_seq":1, "code":"time"});
    let reported = f
        .ok(&filer, "consent.report_unverified", report.clone())
        .await;
    let asked_again = config_plan_local::pending_operator_reads(&f, &id).await;

    json!({
        "filing":{"method":"consent.request","params":filing(),"reply":{"result":filed}},
        "repeat":{"method":"consent.request","params":filing(),"reply":{"result":repeated}},
        "operator_reads":operator_reads,
        "answer":{"method":"consent.answer","params":answer,"reply":{"result":answered}},
        "requester_read":{"method":"consent.await","params":read,"reply":{"result":awaited}},
        "report":{
            "method":"consent.report_unverified","params":report,"reply":{"result":reported},
        },
        "operator_reads_asked_again":asked_again,
    })
}

/// Record a card that gives way to a new one twice, because another setting was
/// changed each time before the person answered.
pub async fn replaced_card() -> Value {
    let f = support::Fixture::open(None).await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let phone = config_plan::phone();
    let subscription = json!({
        "cursor":{"instance":watch_pending::INSTANCE,"version":0},
        "clientFeatures":["config-plan"],
    });
    let mut watch = watch_pending::Watch::open(&f.handler, &phone, subscription.clone());
    let mut items = Vec::new();
    let mut filings: Vec<Value> = Vec::new();
    for revision in ["42", "43", "44"] {
        let mut params = filing();
        params["config_plan"]["base_revision"] = json!(revision);
        let filed = f
            .ok(&config_plan::filer(), "consent.request", params.clone())
            .await;
        while items
            .last()
            .is_none_or(|item: &Value| item["card"]["elicitationId"] != filed["elicitation_id"])
        {
            items.push(watch.next_value().await);
        }
        filings.push(json!({
            "method":"consent.request","params":params,"reply":{"result":filed},
        }));
    }
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
    let id = |index: usize| filings[index]["reply"]["result"]["elicitation_id"].clone();
    let list = json!({"clientFeatures":["config-plan"]});
    let listed = f.ok(&phone, "consent.list_pending", list.clone()).await;
    let params = config_plan::get(id(0).as_str().unwrap());
    let first = f.ok(&phone, "consent.get", params.clone()).await;
    json!({
        "filings":filings,
        "open_page":{
            "method":"consent.watch_pending","params":subscription,"items":items,
        },
        "list_now":{"method":"consent.list_pending","params":list,"reply":{"result":listed}},
        "first_card_now":{"method":"consent.get","params":params,"reply":{"result":first}},
    })
}

/// Record a requester that stopped before it read the reply to its filing. It
/// finds the card by the key: while it is open, and after the person answered.
pub async fn found_by_key() -> Value {
    let f = support::Fixture::open(None).await;
    let filer = config_plan::filer();
    let by_key = json!({"dedup_key":config_plan_local::DEDUP_KEY});
    let nothing = f
        .call(&filer, "consent.get", by_key.clone())
        .await
        .unwrap_err();
    let id = f.request(&filer, filing()).await;
    let open = f.ok(&filer, "consent.get", by_key.clone()).await;
    let answer = config_plan_local::signed_answer(&id, "approve", false);
    f.ok(&config_plan::phone(), "consent.answer", answer).await;
    let answered = f.ok(&filer, "consent.get", by_key.clone()).await;
    let read = |reply: Value| json!({"method":"consent.get","params":by_key,"reply":reply});
    json!({
        "before_the_filing":read(json!({"error":nothing})),
        "open":read(json!({"result":open})),
        "answered":read(json!({"result":answered})),
    })
}

pub async fn generate(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let waiting = config_plan_local::pretty(waiting_card().await);
    let replaced = config_plan_local::pretty(replaced_card().await);
    let by_key = config_plan_local::pretty(found_by_key().await);
    let readme = fs::read(root.join("README.md")).unwrap();
    let mut files = BTreeMap::from([
        ("waiting-card.json".to_owned(), waiting),
        ("replaced-card.json".to_owned(), replaced),
        ("found-by-key.json".to_owned(), by_key),
        ("README.md".to_owned(), readme),
    ]);
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}
