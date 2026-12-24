//! Cards for saved API keys whose rules name a port or an IP address: a
//! permission card, which signs a grant payload, and an automation's install
//! card, which carries the vault's statements. Both go through the real handler.

use std::{collections::BTreeMap, sync::Arc};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{
    Action, Decision, Effect, GrantInput, GrantPayload, Holder, RowInput, SecretDestination,
    SecretKind, Subject, SubjectKind,
};
use cingulate_statements::{Body, Destination, Statement};
use ck_cingulate::Stamp;
use cortexkit_fleet_records::{Computers, Grant, Record};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{
    flow_secrets,
    grant_card::{self, DELIVERY, NOW},
    grant_card_v2::sign_scalar,
    secret_use,
    support::{answer_routes, Fixture},
};

pub const CORPUS: &str = "secret-rule-port-v1";
/// What every app shows for the permission card's rules.
pub const LINE: &str =
    "Sent only to 192.0.2.10, [2001:db8::1]:8443/v1, api.example.com/v1, nas.home.example:8443";
/// What every app shows for the one rule of each of the install card's keys.
pub const INSTALL_TEXTS: [&str; 2] = ["api.example.com/v1", "nas.home.example:8443"];
const COMPUTERS: [&str; 2] = [
    "10000000000000000000000000000000",
    "20000000000000000000000000000000",
];
const LOCATION: &str = "header:x-api-key";

fn rules() -> Value {
    json!({"rules":[
        {"host":"192.0.2.10","path_prefix":""},
        {"host":"2001:db8::1","path_prefix":"/v1","port":8443},
        {"host":"api.example.com","path_prefix":"/v1"},
        {"host":"nas.home.example","path_prefix":"","port":8443},
    ],"location":LOCATION})
}

fn one_host(host: &str, port: Value) -> Value {
    json!({"host":host,"path_prefix":"","port":port,"location":LOCATION})
}

/// A wrong use, the member of the grant payload that names it, and the reason
/// that a statement's refusal gives.
struct Refused {
    name: &'static str,
    kind: &'static str,
    written: Value,
    member: &'static str,
    reason: &'static str,
}

fn refused_uses() -> Vec<Refused> {
    let nas = |port: Value| one_host("nas.home.example", port);
    let refused = |name, written, member, reason| Refused {
        name,
        kind: "agent_api_key",
        written,
        member,
        reason,
    };
    let port =
        "use.port must be a whole number from 1 to 65535 and must be left out when it is 443";
    vec![
        refused("port-443", nas(json!(443)), "port", port),
        refused("port-0", nas(json!(0)), "port", port),
        refused("port-65536", nas(json!(65_536)), "port", port),
        refused("port-string", nas(json!("8443")), "port", port),
        refused("port-null", nas(Value::Null), "port", port),
        refused(
            "port-443-in-a-rule",
            json!({"rules":[
                {"host":"api.example.com","path_prefix":"/v1"},
                {"host":"nas.home.example","path_prefix":"","port":443},
            ],"location":LOCATION}),
            "rules[1].port",
            "use.rules port must be a whole number from 1 to 65535 and must be left out when it is 443",
        ),
        // The rule without a port stands for 443, so it comes first.
        refused(
            "rules-in-wrong-order",
            json!({"rules":[
                {"host":"nas.home.example","path_prefix":"","port":8443},
                {"host":"nas.home.example","path_prefix":""},
            ],"location":LOCATION}),
            "rules[1]",
            "use.rules must be strictly ascending by host, then path_prefix, then port",
        ),
        refused(
            "address-in-another-spelling",
            one_host("2001:db8:0:0:0:0:0:1", json!(8443)),
            "host",
            "use.host must be nonempty and contain no wildcard",
        ),
        Refused {
            name: "port-on-an-origin",
            kind: "site_login",
            written: json!({"origin":"https://nas.home.example","port":8443}),
            member: "port",
            reason: "invalid flow secret statements",
        },
    ]
}

/// The canonical bytes of a payload that lets an agent use one key.
fn payload() -> Vec<u8> {
    let input = GrantInput {
        grant_id: "36".repeat(16),
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows: vec![RowInput {
            holder: Holder::Agent {
                agent_id: "agent-A".into(),
                workers: Some(false),
            },
            subject: Subject {
                kind: SubjectKind::Secret,
                id: "home-server-key".into(),
                destination: Some(SecretDestination {
                    kind: SecretKind::AgentApiKey,
                    r#use: rules(),
                    machine_id: None,
                }),
            },
            actions: vec![Action {
                id: "use".into(),
                effect: Effect::Send,
                label: "Use this secret".into(),
                definition_digest:
                    "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe".into(),
            }],
            groups: vec![],
            methods: None,
            resource: None,
        }],
        computers: COMPUTERS.map(str::to_owned).to_vec(),
        expires_at_ms: None,
        replaces: vec![],
    };
    GrantPayload::encode(input, NOW as i64 - 1_000)
        .unwrap()
        .canonical_bytes()
        .to_vec()
}

/// `payload` with other members in its destination, which the encoder itself
/// would refuse to write.
pub fn payload_with(change: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut value: Value = serde_json::from_slice(&payload()).unwrap();
    change(&mut value["rows"][0]["subject"]["destination"]);
    serde_jcs::to_vec(&value).unwrap()
}

fn record(payload: &[u8]) -> Record {
    Record::Grant(Grant {
        id: "36".repeat(16),
        fleet_id: "12".repeat(16),
        issuer: "claustrum".into(),
        computers: Computers::Listed(COMPUTERS.map(str::to_owned).to_vec()),
        payload_digest: format!("{:x}", Sha256::digest(payload)),
        issued_at_ms: NOW - 1_000,
        deliver_until_ms: DELIVERY,
    })
}

pub fn permission_filing(payload: &[u8]) -> Value {
    json!({"kind":"grant","grant":{
        "record_b64url":URL_SAFE_NO_PAD.encode(record(payload).canonical_bytes().unwrap()),
        "payload_b64url":URL_SAFE_NO_PAD.encode(payload),
    }})
}

pub fn install_filing(uses: [Value; 2]) -> Value {
    let mut body = flow_secrets::body();
    for (index, (name, mut written)) in ["example-key", "home-server-key"]
        .into_iter()
        .zip(uses)
        .enumerate()
    {
        flow_secrets::alter_statement(&mut body, index, |statement| {
            statement["secret"]["name"] = json!(name);
            if written.get("location").is_some() {
                written["methods"] = json!(["GET"]);
            } else {
                statement["secret"]["kind"] = json!("site_login");
            }
            // Only version 3 writes a list of rules.
            if written.get("rules").is_some() {
                statement["v"] = json!("ck-secret-flow-statement/v3");
            }
            statement["use"] = written;
        });
    }
    body
}

pub fn install_uses() -> [Value; 2] {
    [
        json!({"host":"api.example.com","path_prefix":"/v1","location":LOCATION}),
        one_host("nas.home.example", json!(8443)),
    ]
}

/// The rules of an install card's keys, as an app reads and writes them out.
fn install_texts(filing: &Value) -> Vec<String> {
    let entries = filing["flow_install"]["secrets"].as_array().unwrap();
    entries
        .iter()
        .flat_map(|entry| {
            let statement =
                Statement::decode_b64url(entry["statement_b64url"].as_str().unwrap()).unwrap();
            let Body::FlowSecret(body) = statement.body() else {
                panic!("{statement:?}")
            };
            let Destination::ApiKey { rules, .. } = &body.destination else {
                panic!("{statement:?}")
            };
            rules.iter().map(|rule| rule.text()).collect::<Vec<_>>()
        })
        .collect()
}

pub fn routes() -> [(&'static str, Stamp); 3] {
    [
        ("paired-phone", answer_routes::phone_bind()),
        ("paired-desktop", answer_routes::paired_bind()),
        ("local-desktop", answer_routes::local_bind()),
    ]
    .map(|(name, bind)| (name, Stamp::from_bind(&bind)))
}

pub async fn permission_fixture() -> Fixture {
    let fixture = grant_card::fixture().await;
    fixture
        .handler
        .set_permissions_runtime(Arc::new(grant_card::NameRead::Named));
    fixture
}

pub async fn call(fixture: &Fixture, stamp: &Stamp, method: &str, params: Value) -> Value {
    let reply = match fixture.call(stamp, method, params.clone()).await {
        Ok(result) => json!({"result":result}),
        Err(error) => json!({"error":error}),
    };
    json!({"method":method,"params":params,"reply":reply})
}

/// Answer the only card and read the outcome as the module that filed it.
async fn settle(fixture: &Fixture, filer: &Stamp, operator: &Stamp, params: Value) -> Value {
    let id = params["elicitationId"].clone();
    let choice = params["choiceId"].clone();
    let answer = call(fixture, operator, "consent.answer", params).await;
    assert_eq!(answer["reply"]["result"]["ok"], true, "{answer}");
    let requester_get = call(fixture, filer, "consent.get", json!({"elicitation_id":id})).await;
    assert_eq!(
        requester_get["reply"]["result"]["answered_choice_id"],
        choice
    );
    json!({"answer":answer,"requester_get":requester_get})
}

pub const PERMISSION_FEATURES: [&str; 2] = ["grant-card", "grant-card-secrets"];

async fn permission_card(operator: &Stamp, scalar: u8) -> Value {
    let filer = grant_card::filer("claustrum");
    let payload = payload();
    let filing = permission_filing(&payload);
    let fixture = permission_fixture().await;
    let file = call(&fixture, &filer, "consent.request", filing.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{file}"))
        .to_owned();
    let read = json!({"elicitationId":id,"clientFeatures":PERMISSION_FEATURES});
    let get = call(&fixture, operator, "consent.get", read.clone()).await;
    let subject = &get["reply"]["result"]["grant"]["card"]["rows"][0]["subject"];
    assert_eq!(subject["destination_line"], LINE);
    assert_eq!(subject["destination"]["use"], rules());

    let (signer, public_key, signature) = sign_scalar(&record(&payload), [scalar; 32]);
    let mut approval = grant_card::approval(&id, &signer, &signature);
    approval["clientFeatures"] = json!(PERMISSION_FEATURES);
    let approve = settle(&fixture, &filer, operator, approval).await;
    let container = approve["requester_get"]["reply"]["result"]["grant_container_b64url"]
        .as_str()
        .unwrap();
    grant_card::assert_container(
        &URL_SAFE_NO_PAD.decode(container).unwrap(),
        &filing,
        &signer,
        &signature,
    );

    let fixture = permission_fixture().await;
    assert_eq!(fixture.request(&filer, filing).await, id);
    let mut declined = read;
    declined["choiceId"] = json!("decline");
    let decline = settle(&fixture, &filer, operator, declined).await;
    json!({"signer_public_key_sec1_b64url":public_key,"file":file,"get":get,
        "approve":approve,"decline":decline})
}

/// The desktop on the vault's own computer approves without an envelope: it tells
/// the vault about the approval itself, and this answer only closes the card.
fn install_approval(id: &str, filing: &Value, route: &str) -> Value {
    let mut params = flow_secrets::answer(id, &flow_secrets::envelope(filing));
    if route == "local-desktop" {
        params.as_object_mut().unwrap().remove("envelope_b64url");
    }
    params
}

async fn install_card(operator: &Stamp, route: &str) -> Value {
    let filer = grant_card::filer("basal");
    let filing = install_filing(install_uses());
    let fixture = secret_use::fixture().await;
    let file = call(&fixture, &filer, "consent.request", filing.clone()).await;
    let id = file["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{file}"))
        .to_owned();
    let get = call(
        &fixture,
        operator,
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":["secret-use-approval"]}),
    )
    .await;
    assert_eq!(
        get["reply"]["result"]["flowInstall"],
        filing["flow_install"]
    );
    let approval = install_approval(&id, &filing, route);
    let approve = settle(&fixture, &filer, operator, approval).await;

    let fixture = secret_use::fixture().await;
    assert_eq!(fixture.request(&filer, filing).await, id);
    let decline = settle(&fixture, &filer, operator, flow_secrets::decline(&id)).await;
    json!({"file":file,"get":get,"approve":approve,"decline":decline})
}

async fn refusals() -> Value {
    let mut cases = serde_json::Map::new();
    for refused in refused_uses() {
        let name = refused.name;
        let payload = payload_with(|destination| {
            *destination = json!({"kind":refused.kind,"use":refused.written});
        });
        let fixture = permission_fixture().await;
        let permission = call(
            &fixture,
            &grant_card::filer("claustrum"),
            "consent.request",
            permission_filing(&payload),
        )
        .await;
        let error = &permission["reply"]["error"];
        assert_eq!(error["code"], "elicitation_invalid_request", "{name}");
        let message = error["message"].as_str().unwrap();
        let member = format!("rows[0].subject.destination.use.{}", refused.member);
        assert!(message.ends_with(&member), "{name}: {message}");
        assert!(fixture.rows().iter().all(Vec::is_empty), "{name}");

        let [ordinary, _] = install_uses();
        let fixture = secret_use::fixture().await;
        let install = call(
            &fixture,
            &grant_card::filer("basal"),
            "consent.request",
            install_filing([ordinary, refused.written]),
        )
        .await;
        let error = &install["reply"]["error"];
        assert_eq!(error["code"], "elicitation_invalid_flow_secrets", "{name}");
        let message = error["message"].as_str().unwrap();
        assert!(message.ends_with(refused.reason), "{name}: {message}");
        assert!(fixture.rows().iter().all(Vec::is_empty), "{name}");
        cases.insert(
            name.into(),
            json!({"permission_card":permission,"install_card":install}),
        );
    }
    cases.into()
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let texts = install_texts(&install_filing(install_uses()));
    assert_eq!(texts, INSTALL_TEXTS);
    let mut permission = serde_json::Map::new();
    let mut install = serde_json::Map::new();
    for ((route, operator), scalar) in routes().into_iter().zip([7, 9, 8]) {
        permission.insert(route.into(), permission_card(&operator, scalar).await);
        install.insert(route.into(), install_card(&operator, route).await);
    }
    install.insert("rule_texts".into(), json!(texts));
    [
        ("permission-card.json", permission.into()),
        ("install-card.json", install.into()),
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
