use std::{collections::BTreeMap, fs};

use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;
use subc_protocol::scope::ScopeKind;

use crate::{
    sandbox,
    support::{answer_routes, app_body, corpus, worker, Fixture},
};

pub const CORPUS: &str = "consent-person-stopped-v1";

fn file_question() -> Value {
    json!({"kind":"tool_permission", "call_key":"example-write", "tool":"write", "operation":"write",
        "paths":["/Users/alice/Work/orchard/inventory.txt"], "pattern":"/Users/alice/Work/orchard/**",
        "reason":"Update the orchard inventory.", "args_hash":"example-hash"})
}

async fn call(f: &Fixture, route: &Stamp, method: &str, params: Value) -> Value {
    let request = json!({"method":method, "params":params});
    let bytes = serde_json::to_vec(&request).unwrap();
    let reply = match f.handler.handle_stamped(route, &bytes).await {
        HandlerOutcome::Response(bytes) => serde_json::from_slice::<Value>(&bytes).unwrap(),
        HandlerOutcome::Error { code, message } => json!({"error":{"code":code,"message":message}}),
        outcome => panic!("{method}: {outcome:?}"),
    };
    json!({"request":request, "reply":reply})
}

/// One card, closed by its requester, as the requester and each app then read it.
async fn stopped(f: &Fixture, filer: &Stamp, filing: Value, choice: &str, detach: bool) -> Value {
    let filed = call(f, filer, "consent.request", filing).await;
    let id = filed["reply"]["result"]["elicitation_id"].clone();
    let mut case = json!({"filing":filed});
    if detach {
        case["detach"] = call(f, filer, "consent.detach", json!({"elicitation_id":id})).await;
    }
    let reason = json!({"elicitation_id":id, "reason":"person_stopped"});
    case["withdraw"] = call(f, filer, "consent.withdraw", reason).await;
    case["requester_get"] = call(f, filer, "consent.get", json!({"elicitation_id":id})).await;
    let features = json!([sandbox::FEATURE]);
    for (name, bind) in [
        ("desktop_get", answer_routes::local_bind()),
        ("paired_app_get", answer_routes::paired_bind()),
        ("phone_get", answer_routes::phone_bind()),
    ] {
        let get = json!({"elicitationId":id, "clientFeatures":features});
        case[name] = call(f, &Stamp::from_bind(&bind), "consent.get", get).await;
    }
    let answer = json!({"elicitationId":id, "choiceId":choice, "clientFeatures":features});
    let phone = Stamp::from_bind(&answer_routes::phone_bind());
    case["later_answer"] = call(f, &phone, "consent.answer", answer).await;
    let to_the_chat: Vec<_> = f
        .queued_notices()
        .into_iter()
        .filter(|notice| notice["elicitation_id"] == id && notice["purpose"] == "consent_answered")
        .collect();
    case["consent_answered_notices"] = json!(to_the_chat);
    case
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let f = Fixture::open(None).await;
    let service = worker::stamp("cerebellum", ScopeKind::Head);
    let code_tools = sandbox::filer("aft");
    let cases = BTreeMap::from([
        (
            "ordinary_card",
            stopped(&f, &service, app_body(), "allow_once", false).await,
        ),
        (
            "ordinary_card_after_detach",
            stopped(&f, &service, app_body(), "allow_once", true).await,
        ),
        (
            "file_question",
            stopped(&f, &code_tools, file_question(), "allow_once", false).await,
        ),
        (
            "command_outside_the_sandbox",
            stopped(
                &f,
                &code_tools,
                sandbox::filing("example-command"),
                "allow_once",
                false,
            )
            .await,
        ),
    ]);
    let mut bytes = serde_json::to_vec_pretty(&cases).unwrap();
    bytes.push(b'\n');
    let mut files = BTreeMap::from([
        (
            "README.md".to_owned(),
            fs::read(corpus(CORPUS).join("README.md")).unwrap(),
        ),
        ("cases.json".to_owned(), bytes),
    ]);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".to_owned(), sums.into_bytes());
    files
}
