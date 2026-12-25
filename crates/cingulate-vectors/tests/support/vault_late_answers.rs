use std::collections::BTreeMap;

use rusqlite::OptionalExtension;
use serde_json::{json, Value};

use crate::{
    grant_card::{self, capture, refused, DELIVERY, NOW},
    grant_variants::{self, alternatives, guards},
    secret_use,
    support::Fixture,
};

pub const CORPUS: &str = "vault-late-answers-v1";
/// The time at which the filing that `worker` uses was recorded.
const WORKER_NOW: i64 = 1_700_000_000_000;

/// The body that Cingulate queues for the chat, or `null`.
fn notice(f: &Fixture) -> Value {
    f.sql()
        .query_row(
            "SELECT body_json FROM access_notices WHERE purpose='consent_answered'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .unwrap()
        .map_or(Value::Null, |body| serde_json::from_str(&body).unwrap())
}

fn id(file: &Value) -> &str {
    file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing failed: {file}"))
}

async fn read(f: &Fixture, id: &str) -> Value {
    capture(f, &guards(), "consent.get", json!({"elicitation_id":id})).await
}

async fn detach(f: &Fixture, id: &str) -> Value {
    capture(f, &guards(), "consent.detach", json!({"elicitation_id":id})).await
}

/// The person picks the lasting permission on a phone.
async fn allow(f: &Fixture, file: &Value) -> Value {
    let entry = &file["params"]["grant"]["alternatives"][2];
    let signature = grant_variants::signature(entry, [7; 32]);
    let choice = format!("grant:{}", signature["grant_id"].as_str().unwrap());
    let answer = json!({
        "elicitationId":id(file), "clientFeatures":grant_variants::features(alternatives::FEATURE),
        "choiceId":choice, "grantSignatures":[signature],
    });
    let answered = capture(f, &grant_card::phone(), "consent.answer", answer).await;
    assert_eq!(answered["reply"]["result"]["ok"], true, "{answered}");
    answered
}

async fn answered_after() -> Value {
    let f = grant_variants::fixture().await;
    let file = capture(&f, &guards(), "consent.request", alternatives::filing()).await;
    let detached = detach(&f, id(&file)).await;
    assert_eq!(detached["reply"]["result"]["detached"], true);
    assert_eq!(notice(&f), Value::Null);
    let answer = allow(&f, &file).await;
    let read = read(&f, id(&file)).await;
    let notice = notice(&f);
    assert_eq!(notice["asker"], json!({"scope_ref":"H","scope_epoch":1}));
    assert_eq!(notice["fields"]["choice_label"], "Until you revoke it");
    json!({"file":file,"detach":detached,"answer":answer,"requester_get":read,"notice":notice})
}

async fn answered_before() -> Value {
    let f = grant_variants::fixture().await;
    let file = capture(&f, &guards(), "consent.request", alternatives::filing()).await;
    let answer = allow(&f, &file).await;
    let detached = detach(&f, id(&file)).await;
    let card = &detached["reply"]["result"];
    assert_eq!(card["state"], "answered");
    assert_eq!(card.get("detached"), None);
    assert!(card["grant_container_b64url"].is_string());
    assert_eq!(notice(&f), Value::Null);
    json!({"file":file,"answer":answer,"detach":detached,"notice":null})
}

async fn expired_after() -> Value {
    let f = grant_variants::fixture().await;
    let file = capture(&f, &guards(), "consent.request", alternatives::filing()).await;
    let detached = detach(&f, id(&file)).await;
    let deadline = detached["reply"]["result"]["expires_at_ms"]
        .as_i64()
        .unwrap();
    assert!(deadline > NOW as i64);
    f.clock.set(deadline);
    let read = read(&f, id(&file)).await;
    assert_eq!(read["reply"]["result"]["state"], "expired");
    let notice = notice(&f);
    assert_eq!(notice["fields"]["outcome"], "expired");
    json!({"file":file,"detach":detached,"requester_get":read,"notice":notice})
}

/// A `secret_use` card that a worker's call led to. The worker hears of it, not
/// the Fonso that it works for.
async fn worker() -> Value {
    let f = grant_variants::fixture().await;
    f.clock.set(WORKER_NOW);
    let filing: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/secret-use-fleet-statements-v1/vault-worker-filing.json"
    ))
    .unwrap();
    let file = capture(&f, &guards(), "consent.request", filing["params"].clone()).await;
    let detached = detach(&f, id(&file)).await;
    let answer = json!({
        "elicitationId":id(&file), "choiceId":"decline",
        "clientFeatures":["secret-use-approval", "secret-use-envelope"],
    });
    let answer = capture(&f, &grant_card::desktop(), "consent.answer", answer).await;
    assert_eq!(answer["reply"]["result"]["ok"], true, "{answer}");
    let notice = notice(&f);
    assert_eq!(notice["asker"], json!({"scope_ref":"W1","scope_epoch":7}));
    assert_eq!(notice["fields"]["requester"], "claustrum");
    json!({"file":file,"detach":detached,"answer":answer,"notice":notice})
}

/// While permissions count only on their own computer, the module that fills in a saved
/// key files the card itself, on the route of the chat that asked.
async fn filed_by_a_module() -> Value {
    let f = grant_variants::fixture().await;
    f.clock.set(secret_use::NOW);
    let module = secret_use::filer("aft", Some("agent-A"));
    let filing = secret_use::body("approval");
    let file = capture(&f, &module, "consent.request", filing).await;
    let detach = json!({"elicitation_id":id(&file)});
    let detached = capture(&f, &module, "consent.detach", detach).await;
    assert_eq!(detached["reply"]["result"]["detached"], true);
    let answer = json!({
        "elicitationId":id(&file), "choiceId":"allow",
        "clientFeatures":["secret-use-approval"],
    });
    let answer = capture(&f, &grant_card::desktop(), "consent.answer", answer).await;
    assert_eq!(answer["reply"]["result"]["ok"], true, "{answer}");
    let notice = notice(&f);
    assert_eq!(notice["asker"], json!({"scope_ref":"H","scope_epoch":7}));
    assert_eq!(notice["fields"]["requester"], "aft");
    assert_eq!(notice["fields"]["choice_id"], "allow");
    json!({"file":file,"detach":detached,"answer":answer,"notice":notice})
}

/// A permission for a bot belongs to no chat, so nobody could be told.
async fn without_a_chat() -> Value {
    let f = grant_variants::fixture().await;
    let filing = grant_card::filing("claustrum", DELIVERY);
    let file = capture(&f, &guards(), "consent.request", filing).await;
    let detached = detach(&f, id(&file)).await;
    refused(&detached, "elicitation_requester_refused", "saved secret");
    json!({"file":file,"detach":detached})
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    grant_card::vector_files(
        CORPUS,
        json!({
            "kind":CORPUS,
            "answered_after":answered_after().await,
            "answered_before":answered_before().await,
            "expired_after":expired_after().await,
            "worker":worker().await,
            "filed_by_a_module":filed_by_a_module().await,
            "without_a_chat":without_a_chat().await,
        }),
    )
}
