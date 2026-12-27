//! Cards on which a yes to a saved login also covers pressing the website's
//! sign-in button: the card for a lasting permission and the one for a worker.
//! Both go through the real handler.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{permission_lines, GrantPayload, Name, Names, RecordFacts};
use ck_cingulate::Stamp;
use cortexkit_fleet_records::{Computers, Grant, Record};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    grant_variants::signature,
    secret_use::{DEVICE, NOW},
    secret_use_envelope::{
        answer_for_duration, capture, flat_fleet_statements, local_desktop, machine_id, operator,
        paired_desktop, statement_filing, vault, vault_filing, vault_fixture,
        vault_worker_statement, AGENT_NAME,
    },
};

pub const CORPUS: &str = "secret-sign-in-v1";
pub const FEATURE: &str = "secret-sign-in";
/// What `permission_lines` of `cingulate-grant` says about the lasting permission.
pub const LINE: &str =
    "Cedar may sign in to https://login.example.test with the secret example-login.";
const GRANT_ID: &str = "37373737373737373737373737373737";
/// The key of the Desktop on the vault's own computer. The paired devices sign with
/// the one key of `secret_use_envelope`.
const LOCAL_KEY: [u8; 32] = [8; 32];

/// The features that an app names for both cards, before and with this one.
fn features(sign_in: bool) -> Value {
    let mut features = vec![
        "grant-card",
        "grant-card-groups",
        "grant-card-secrets",
        "grant-card-alternatives",
        "secret-use-approval",
        "secret-use-envelope",
    ];
    features.extend(sign_in.then_some(FEATURE));
    json!(features)
}

pub fn login_statement() -> Value {
    let [_, _, (_, mut statement, _)] = flat_fleet_statements();
    statement["secret"]["name"] = json!("example-login");
    statement["sign_in"] = json!(true);
    statement
}

/// The same login for a worker. A worker has no lasting permission, so its card
/// has only the statement.
fn worker_statement() -> Value {
    let login = login_statement();
    let mut statement = vault_worker_statement();
    for member in ["secret", "use", "sign_in"] {
        statement[member] = login[member].clone();
    }
    statement
}

fn action(id: &str, label: &str, digest: &str) -> Value {
    json!({"id":id,"effect":"send","label":label,"definition_digest":digest})
}

pub fn sign_in() -> Value {
    action(
        "sign_in",
        "Sign in with this login",
        "18f85fd642e8000935c22e19afc493f765493d0dd3716156e5cb804914ec1630",
    )
}

pub fn only_use() -> Value {
    action(
        "use",
        "Use this secret",
        "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe",
    )
}

/// The payload as the vault writes it. The library that would refuse the wrong
/// ones isn't asked here, so that the refusals come from Approvals.
pub fn payload(
    statement: &Value,
    actions: Value,
    grant_id: &str,
    workers: bool,
    expires_at_ms: Option<i64>,
) -> Vec<u8> {
    serde_jcs::to_vec(&json!({
        "kind":"grant-payload/v2",
        "grant_id":grant_id,
        "issuer":"claustrum",
        "decision":"use",
        "rows":[{
            "holder":{"kind":"agent","agent_id":statement["agent_id"],"workers":workers},
            "subject":{"kind":"secret","id":statement["secret"]["name"],"destination":{
                "kind":statement["secret"]["kind"],"use":statement["use"],
            }},
            "actions":actions,
        }],
        "computers":[machine_id()],
        "expires_at_ms":expires_at_ms,
        "replaces":[],
    }))
    .unwrap()
}

/// One permission that a card offers beside its local choices.
pub fn alternative(
    statement: &Value,
    actions: Value,
    grant_id: &str,
    workers: bool,
    expires_at_ms: Option<i64>,
) -> Value {
    let payload = payload(statement, actions, grant_id, workers, expires_at_ms);
    delivered_until(NOW + 600_000, &payload, grant_id)
}

/// A payload with the record that has to reach the other computers until then.
pub fn delivered_until(deliver_until_ms: i64, payload: &[u8], grant_id: &str) -> Value {
    let record = Record::Grant(Grant {
        id: grant_id.into(),
        fleet_id: "12".repeat(16),
        issuer: "claustrum".into(),
        computers: Computers::Listed(vec![machine_id()]),
        payload_digest: format!("{:x}", Sha256::digest(payload)),
        issued_at_ms: NOW as u64,
        deliver_until_ms: deliver_until_ms as u64,
    });
    json!({
        "record_b64url":URL_SAFE_NO_PAD.encode(record.canonical_bytes().unwrap()),
        "payload_b64url":URL_SAFE_NO_PAD.encode(payload),
    })
}

fn card_filing(statement: &Value, actions: Value) -> Value {
    json!({"kind":"grant","grant":{
        "alternatives":[alternative(statement, actions, GRANT_ID, false, None)],
        "local_choices":["once","session"],
        "local_statement_b64url":URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(statement).unwrap()),
    }})
}

fn routes() -> [(&'static str, Stamp); 3] {
    [
        ("paired-phone", operator()),
        ("paired-desktop", paired_desktop(DEVICE)),
        ("local-desktop", local_desktop()),
    ]
}

fn id(file: &Value) -> &str {
    file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing failed: {file}"))
}

/// The answer that the route sends for one choice. The local Desktop asks the vault
/// itself before a "Once", so Approvals gets only the choice from it.
fn answer(route: &str, id: &str, filing: &Value, choice: &str) -> Value {
    let mut params = json!({"elicitationId":id,"choiceId":choice,"clientFeatures":features(true)});
    if choice == "decline" {
        return params;
    }
    let local = route == "local-desktop";
    if choice.starts_with("grant:") {
        let key = if local { LOCAL_KEY } else { [7; 32] };
        let entry = &filing["grant"]["alternatives"][0];
        params["grantSignatures"] = json!([signature(entry, key)]);
    } else if !local {
        let statement = filing["grant"].get("local_statement_b64url").map_or_else(
            || filing.clone(),
            |statement| {
                let bytes = URL_SAFE_NO_PAD.decode(statement.as_str().unwrap()).unwrap();
                statement_filing(&serde_json::from_slice(&bytes).unwrap())
            },
        );
        let signed = answer_for_duration(id, &statement, "once", true);
        for member in ["envelope_b64url", "signature_b64url"] {
            params[member] = signed[member].clone();
        }
        if choice == "once" {
            let envelope = signed["envelope_b64url"].as_str().unwrap();
            let envelope = URL_SAFE_NO_PAD.decode(envelope).unwrap();
            let request_id = &statement["secret_use"]["items"][0]["request_id"];
            params["secretUseAnswer"] = json!({
                "decision":"allow","duration":"once",
                "items":[{"request_id":request_id,"decision":"allow"}],
                "envelope_sha256":format!("{:x}", Sha256::digest(envelope)),
            });
        }
    }
    params
}

/// The card on one route, every answer to it, and an app without the feature.
async fn card(route: &str, operator: &Stamp, filing: &Value, choices: &[&str]) -> Value {
    let f = vault_fixture().await;
    let file = capture(&f, &vault(), "consent.request", filing.clone()).await;
    let id = id(&file).to_owned();
    let read = |sign_in| json!({"elicitationId":id,"clientFeatures":features(sign_in)});
    let get = capture(&f, operator, "consent.get", read(true)).await;
    assert_eq!(get["reply"]["result"]["state"], "pending", "{get}");

    let before = f.rows();
    let old_get = capture(&f, operator, "consent.get", read(false)).await;
    let mut allow = answer(route, &id, filing, choices[0]);
    allow["clientFeatures"] = features(false);
    let old_allow = capture(&f, operator, "consent.answer", allow).await;
    let error = &old_allow["reply"]["error"];
    assert_eq!(error["code"], "elicitation_invalid_choice", "{old_allow}");
    assert!(error["message"].as_str().unwrap().contains(FEATURE));
    assert_eq!(f.rows(), before, "{route}: the card changed");
    let mut decline = answer(route, &id, filing, "decline");
    decline["clientFeatures"] = features(false);
    let old_decline = capture(&f, operator, "consent.answer", decline).await;
    assert_eq!(old_decline["reply"]["result"]["ok"], true, "{old_decline}");

    let mut answers = serde_json::Map::new();
    for choice in choices {
        let f = vault_fixture().await;
        assert_eq!(f.request(&vault(), filing.clone()).await, id);
        let params = answer(route, &id, filing, choice);
        let answered = capture(&f, operator, "consent.answer", params.clone()).await;
        assert_eq!(answered["reply"]["result"]["ok"], true, "{answered}");
        let requester_get =
            capture(&f, &vault(), "consent.get", json!({"elicitation_id":id})).await;
        let result = &requester_get["reply"]["result"];
        assert_eq!(result["answered_choice_id"], *choice);
        assert_eq!(
            result.get("grant_container_b64url").is_some(),
            choice.starts_with("grant:")
        );
        assert_eq!(
            result.get("secret_use_envelope_b64url"),
            params.get("envelope_b64url")
        );
        let name = if choice.starts_with("grant:") {
            "until-you-revoke-it"
        } else {
            choice
        };
        answers.insert(
            name.into(),
            json!({"answer":answered,"requester_get":requester_get}),
        );
    }
    json!({"file":file,"get":get,"answers":answers,
        "app_without_the_feature":{"get":old_get,"allow":old_allow,"decline":old_decline}})
}

/// The filings that Approvals refuses, and what stands in the message.
pub fn wrong_filings() -> Vec<(&'static str, Value, &'static str)> {
    let login = login_statement();
    let changed = |change: &dyn Fn(&mut Value)| {
        let mut statement = login.clone();
        change(&mut statement);
        statement
    };
    let without = changed(&|s| drop(s.as_object_mut().unwrap().remove("sign_in")));
    let denied = changed(&|s| s["sign_in"] = json!(false));
    let api_key = changed(&|s| {
        s["secret"]["kind"] = json!("agent_api_key");
        s["use"] =
            json!({"host":"api.example.test","path_prefix":"","location":"authorization_bearer"});
    });
    let mut key_without = api_key.clone();
    key_without.as_object_mut().unwrap().remove("sign_in");
    let actions = "grant.alternatives[0].payload_b64url.rows[0].actions";
    vec![
        (
            "only-the-row-signs-in",
            card_filing(&without, json!([sign_in()])),
            "grant.local_statement_b64url.sign_in",
        ),
        (
            "only-the-statement-signs-in",
            card_filing(&login, json!([only_use()])),
            "grant.local_statement_b64url.sign_in",
        ),
        (
            "both-actions-in-one-row",
            card_filing(&login, json!([sign_in(), only_use()])),
            actions,
        ),
        (
            "row-for-an-api-key",
            card_filing(&key_without, json!([sign_in()])),
            actions,
        ),
        (
            "statement-says-false",
            card_filing(&denied, json!([only_use()])),
            "grant.local_statement_b64url",
        ),
        (
            "worker-statement-for-an-api-key",
            vault_filing(&api_key),
            "",
        ),
    ]
}

async fn refusals() -> Value {
    let mut cases = serde_json::Map::new();
    for (name, filing, expected) in wrong_filings() {
        let f = vault_fixture().await;
        let file = capture(&f, &vault(), "consent.request", filing).await;
        let message = file["reply"]["error"]["message"]
            .as_str()
            .unwrap_or_else(|| panic!("{name}: {file}"));
        assert!(message.contains(expected), "{name}: {message}");
        assert!(f.rows().iter().all(Vec::is_empty), "{name}");
        cases.insert(name.into(), file);
    }
    cases.into()
}

fn sentence(filing: &Value) -> String {
    let encoded = &filing["grant"]["alternatives"][0]["payload_b64url"];
    let bytes = URL_SAFE_NO_PAD.decode(encoded.as_str().unwrap()).unwrap();
    let facts = RecordFacts {
        id: GRANT_ID,
        computers: &[machine_id()],
        payload_digest: &format!("{:x}", Sha256::digest(&bytes)),
        issued_at_ms: NOW,
    };
    let payload = GrantPayload::decode(&bytes, facts).unwrap();
    let mut names = Names::default();
    names.agents.insert(
        "agent-A".into(),
        Name {
            name: AGENT_NAME.into(),
            source: "registry".into(),
        },
    );
    permission_lines(&payload, &names).remove(0)
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let filing = card_filing(&login_statement(), json!([sign_in()]));
    let line = sentence(&filing);
    assert_eq!(line, LINE);
    let worker = vault_filing(&worker_statement());
    let lasting = format!("grant:{GRANT_ID}");
    let mut permission = serde_json::Map::new();
    let mut statement = serde_json::Map::new();
    for (route, operator) in routes() {
        let choices = ["once", &lasting, "decline"];
        permission.insert(
            route.into(),
            card(route, &operator, &filing, &choices).await,
        );
        statement.insert(
            route.into(),
            card(route, &operator, &worker, &["allow", "decline"]).await,
        );
    }
    permission.insert("permission_line".into(), json!(line));
    [
        ("permission-card.json", permission.into()),
        ("worker-card.json", statement.into()),
        ("refusals.json", refusals().await),
    ]
    .into_iter()
    .map(|(name, value): (&str, Value)| {
        let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
        bytes.push(b'\n');
        (name.into(), bytes)
    })
    .collect()
}
