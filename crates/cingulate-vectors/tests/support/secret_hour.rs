//! The card of a worker that offers an hour which counts from the person's yes. It goes
//! through the real handler. A main agent's card has a permission of its own for this,
//! see `grant_hour`.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};

use crate::{
    secret_use::{DEVICE, NOW},
    secret_use_envelope::{
        answer_for_duration, capture, local_desktop, operator, paired_desktop, statement_filing,
        vault, vault_filing, vault_fixture, vault_worker_statement,
    },
};

pub const CORPUS: &str = "secret-hour-v1";
pub const FEATURE: &str = "secret-hour";
const HOUR_MS: i64 = 3_600_000;

fn features(hour: bool) -> Value {
    let mut features = vec![
        "grant-card",
        "grant-card-groups",
        "grant-card-secrets",
        "grant-card-alternatives",
        "secret-use-approval",
        "secret-use-envelope",
    ];
    features.extend(hour.then_some(FEATURE));
    json!(features)
}

/// The person allows it for an hour. A paired device signs the envelope. The Desktop on
/// the vault's own computer asks the vault itself and sends only the choice.
fn hour(route: &str, id: &str, statement: &Value) -> Value {
    let mut params = json!({"elicitationId":id,"choiceId":"allow","clientFeatures":features(true)});
    if route != "local-desktop" {
        let signed = answer_for_duration(id, &statement_filing(statement), "hour", true);
        for member in ["envelope_b64url", "signature_b64url"] {
            params[member] = signed[member].clone();
        }
    }
    params
}

async fn card(route: &str, statement: &Value) -> Value {
    let app = match route {
        "paired-phone" => operator(),
        "paired-desktop" => paired_desktop(DEVICE),
        _ => local_desktop(),
    };
    let f = vault_fixture().await;
    let file = capture(&f, &vault(), "consent.request", vault_filing(statement)).await;
    let id = file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing failed: {file}"));
    let read = json!({"elicitationId":id,"clientFeatures":features(true)});
    let get = capture(&f, &app, "consent.get", read).await;

    // An older app can still say no.
    let mut old = hour(route, id, statement);
    old["clientFeatures"] = features(false);
    let refused = capture(&f, &app, "consent.answer", old).await;
    let error = &refused["reply"]["error"];
    assert_eq!(error["code"], "elicitation_invalid_choice", "{refused}");
    assert!(error["message"].as_str().unwrap().contains(FEATURE));

    let params = hour(route, id, statement);
    if let Some(envelope) = params["envelope_b64url"].as_str() {
        let envelope: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(envelope).unwrap()).unwrap();
        let time = |member: &str| envelope[member].as_i64().unwrap();
        assert_eq!(time("issued_at_ms"), NOW);
        assert_eq!(time("grant_expires_at_ms"), NOW + HOUR_MS);
    }
    let answered = capture(&f, &app, "consent.answer", params).await;
    assert_eq!(answered["reply"]["result"]["ok"], true, "{answered}");
    let requester_get = capture(&f, &vault(), "consent.get", json!({"elicitation_id":id})).await;
    json!({"file":file,"get":get,"app_without_the_feature":refused,
        "answer":answered,"requester_get":requester_get})
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut statement = vault_worker_statement();
    statement["durations"] = json!(["once", "hour", "session"]);
    let mut routes = serde_json::Map::new();
    for route in ["paired-phone", "paired-desktop", "local-desktop"] {
        routes.insert(route.into(), card(route, &statement).await);
    }
    let mut bytes = serde_json::to_vec_pretty(&Value::Object(routes)).unwrap();
    bytes.push(b'\n');
    BTreeMap::from([("worker-card.json".to_owned(), bytes)])
}
