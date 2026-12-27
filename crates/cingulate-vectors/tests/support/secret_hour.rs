//! Cards that offer an hour which counts from the person's yes: the card for a lasting
//! permission and the one for a worker. Both go through the real handler.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    secret_sign_in::{self, alternative, delivered_until, login_statement, only_use, payload},
    secret_use::{DEVICE, NOW},
    secret_use_envelope::{
        answer_for_duration, capture, flat_fleet_statements, fleet_signature, local_desktop,
        operator, paired_desktop, statement_filing, vault, vault_filing, vault_fixture,
        vault_worker_statement,
    },
};

pub const CORPUS: &str = "secret-hour-v1";
pub const FEATURE: &str = "secret-hour";
const DURATIONS: [&str; 3] = ["once", "hour", "session"];
const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;

fn features(hour: bool, signs_in: bool) -> Value {
    let mut features = vec![
        "grant-card",
        "grant-card-groups",
        "grant-card-secrets",
        "grant-card-alternatives",
        "secret-use-approval",
        "secret-use-envelope",
    ];
    features.extend(hour.then_some(FEATURE));
    features.extend(signs_in.then_some(secret_sign_in::FEATURE));
    json!(features)
}

fn encoded(object: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(object).unwrap())
}

fn decoded(object: &Value) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(object.as_str().unwrap()).unwrap()).unwrap()
}

/// The lasting permission without and with the workers.
fn lasting(statement: &Value) -> [Value; 2] {
    [("37", false), ("38", true)].map(|(id, workers)| {
        alternative(
            statement,
            json!([only_use()]),
            &id.repeat(16),
            workers,
            None,
        )
    })
}

/// The permission that ends an hour after the question.
fn prepared_hour(statement: &Value) -> Value {
    let end = Some(NOW + 3_600_000);
    alternative(statement, json!([only_use()]), &"39".repeat(16), false, end)
}

/// The card of a main agent: three choices for this computer and two
/// lasting permissions.
fn main_agent() -> (Value, Value) {
    let [(_, mut statement, _), ..] = flat_fleet_statements();
    statement["durations"] = json!(DURATIONS);
    let filing = json!({"kind":"grant","grant":{
        "alternatives":lasting(&statement),
        "local_choices":DURATIONS,
        "local_statement_b64url":encoded(&statement),
    }});
    (statement, filing)
}

fn worker() -> (Value, Value) {
    let mut statement = vault_worker_statement();
    statement["durations"] = json!(DURATIONS);
    let filing = vault_filing(&statement);
    (statement, filing)
}

/// The card of a login that also covers the sign-in, open for a day. A yes in its last
/// hour still has to reach the other computers, so the lasting permissions can be
/// delivered for a week.
fn waiting_login() -> (Value, Value) {
    let mut statement = login_statement();
    statement["durations"] = json!(DURATIONS);
    statement["request_expires_at_ms"] = json!(NOW + DAY_MS);
    let lasting = [("40", false), ("41", true)].map(|(id, workers)| {
        let id = id.repeat(16);
        let actions = json!([secret_sign_in::sign_in()]);
        let payload = payload(&statement, actions, &id, workers, None);
        delivered_until(NOW + 7 * DAY_MS, &payload, &id)
    });
    let filing = json!({"kind":"grant","dedup_key":statement["request_id"],"grant":{
        "alternatives":lasting,
        "local_choices":DURATIONS,
        "local_statement_b64url":encoded(&statement),
    }});
    (statement, filing)
}

fn id(file: &Value) -> &str {
    file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing failed: {file}"))
}

/// The person presses "For an hour". A paired device signs the envelope. The Desktop on
/// the vault's own computer asks the vault itself and sends only the choice.
fn hour(route: &str, id: &str, statement: &Value, grant: bool, waited_ms: i64) -> Value {
    let choice = if grant { "hour" } else { "allow" };
    let features = features(true, statement["sign_in"] == true);
    let mut params = json!({"elicitationId":id,"choiceId":choice,"clientFeatures":features});
    if route == "local-desktop" {
        return params;
    }
    let mut signed = answer_for_duration(id, &statement_filing(statement), "hour", true);
    if waited_ms != 0 {
        let mut envelope = decoded(&signed["envelope_b64url"]);
        for member in ["issued_at_ms", "grant_expires_at_ms"] {
            envelope[member] = json!(envelope[member].as_i64().unwrap() + waited_ms);
        }
        signed["envelope_b64url"] = json!(encoded(&envelope));
        signed["signature_b64url"] = fleet_signature(&signed["envelope_b64url"]);
    }
    for member in ["envelope_b64url", "signature_b64url"] {
        params[member] = signed[member].clone();
    }
    if grant {
        let envelope = URL_SAFE_NO_PAD
            .decode(signed["envelope_b64url"].as_str().unwrap())
            .unwrap();
        params["secretUseAnswer"] = json!({
            "decision":"allow","duration":"hour",
            "items":[{"request_id":statement["request_id"],"decision":"allow"}],
            "envelope_sha256":format!("{:x}", Sha256::digest(envelope)),
        });
    }
    params
}

async fn card(route: &str, (statement, filing): &(Value, Value), waited_ms: i64) -> Value {
    let grant = filing["kind"] == "grant";
    let signs_in = statement["sign_in"] == true;
    let app = match route {
        "paired-phone" => operator(),
        "paired-desktop" => paired_desktop(DEVICE),
        _ => local_desktop(),
    };
    let f = vault_fixture().await;
    let file = capture(&f, &vault(), "consent.request", filing.clone()).await;
    let id = id(&file).to_owned();
    f.clock.set(NOW + waited_ms);
    let read = |hour| json!({"elicitationId":id,"clientFeatures":features(hour, signs_in)});
    let get = capture(&f, &app, "consent.get", read(true)).await;
    if grant {
        let options = get["reply"]["result"]["options"].as_array().unwrap();
        let labels: Vec<_> = options.iter().map(|option| &option["label"]).collect();
        let expected = [
            "Once",
            "For an hour",
            "For a day",
            "Until you revoke it",
            "Until you revoke it",
            "Decline",
        ];
        assert_eq!(json!(labels), json!(expected));
    }

    // An older app can still say no.
    let mut old = hour(route, &id, statement, grant, waited_ms);
    old["clientFeatures"] = features(false, signs_in);
    let refused = capture(&f, &app, "consent.answer", old).await;
    let error = &refused["reply"]["error"];
    assert_eq!(error["code"], "elicitation_invalid_choice", "{refused}");
    assert!(error["message"].as_str().unwrap().contains(FEATURE));

    // The hour starts with the yes and not with the question.
    let params = hour(route, &id, statement, grant, waited_ms);
    if let Some(envelope) = params["envelope_b64url"].as_str() {
        let envelope = decoded(&json!(envelope));
        let time = |member: &str| envelope[member].as_i64().unwrap();
        assert_eq!(time("issued_at_ms"), NOW + waited_ms);
        assert_eq!(time("grant_expires_at_ms") - time("issued_at_ms"), HOUR_MS);
    }
    let answered = capture(&f, &app, "consent.answer", params).await;
    assert_eq!(answered["reply"]["result"]["ok"], true, "{answered}");
    let requester_get = capture(&f, &vault(), "consent.get", json!({"elicitation_id":id})).await;
    json!({"file":file,"get":get,"app_without_the_feature":refused,
        "answer":answered,"requester_get":requester_get})
}

/// A card never shows two different hours.
async fn both_hours() -> Value {
    let (statement, mut filing) = main_agent();
    filing["grant"]["alternatives"] = json!([prepared_hour(&statement)]);
    let f = vault_fixture().await;
    let file = capture(&f, &vault(), "consent.request", filing).await;
    let error = &file["reply"]["error"];
    assert_eq!(error["code"], "elicitation_invalid_request", "{file}");
    assert!(error["message"]
        .as_str()
        .unwrap()
        .starts_with("grant.local_choices:"));
    file
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    let mut write = |name: &str, value: Value| {
        let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
        bytes.push(b'\n');
        files.insert(name.to_owned(), bytes);
    };
    for (name, filed, waited_ms) in [
        ("main-agent-card.json", main_agent(), 0),
        ("worker-card.json", worker(), 0),
        // The person answers in the card's last hour.
        ("waiting-login-card.json", waiting_login(), 23 * HOUR_MS),
    ] {
        let mut routes = serde_json::Map::new();
        for route in ["paired-phone", "paired-desktop", "local-desktop"] {
            routes.insert(route.into(), card(route, &filed, waited_ms).await);
        }
        write(name, routes.into());
    }
    write("refusal.json", both_hours().await);
    files
}
