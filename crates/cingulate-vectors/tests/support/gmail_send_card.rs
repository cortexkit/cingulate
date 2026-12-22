use std::{collections::BTreeMap, sync::Arc};

use ck_cingulate::{ScopeLife, Stamp};
use serde_json::{json, Value};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    scope::{
        FederatedAttributes, FederatedPeerClass, ParentState, RemoteClaim, ScopeAttributes,
        ScopeKind, ScopeStamp,
    },
    BindIdentity, RouteTarget,
};

use crate::{
    mail_send_card::{capture, pretty, result, CedarResolver},
    support::{worker, Fixture},
    transient_preview,
};

pub const CORPUS: &str = "gmail-send-card-served-v1";
const RECORDING: &[u8] = include_bytes!("../inputs/email-send-v1.3/calls.json");

fn filing(carrier: &str) -> Value {
    let recording: Value = serde_json::from_slice(RECORDING).unwrap();
    let filing = recording["consent_request"][carrier].clone();
    assert_eq!(filing["method"], "consent.request");
    assert!(filing["params"].is_object());
    filing
}

async fn file(f: &Fixture, requester: &Stamp, filing: &Value) -> (Vec<u8>, Value, String) {
    let request = pretty(filing);
    let response = match f.handler.handle_stamped(requester, &request).await {
        HandlerOutcome::Response(bytes) => bytes,
        other => panic!("filing: {other:?}"),
    };
    let reply: Value = serde_json::from_slice(&response).unwrap();
    let id = reply["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("filing refused: {reply}"))
        .to_owned();
    (request, reply, id)
}

/// A Service Connections call arriving from a paired computer. The daemon owns
/// the federated scope and its subject facts; the filing body supplies neither.
fn federated_requester() -> Stamp {
    let peer = "a".repeat(32);
    let facts = FederatedAttributes::new(
        FederatedPeerClass::Computer,
        peer.clone(),
        "pairing-invented-1".into(),
        "Juniper".into(),
    )
    .with_remote_claim(Some(RemoteClaim::agent("Sage")));
    let scope = ScopeStamp::new(
        worker::principal("callosum"),
        "claim-invented-1",
        1,
        ScopeKind::Federated,
    )
    .with_attributes(ScopeAttributes::new().with_federated(Some(facts)))
    .with_parent_state(Some(ParentState::Linked));
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new(format!("fed-computer:{peer}"), "invented-session"),
        )
        .with_principal(worker::principal("plexus"))
        .with_scope(scope),
    )
}

async fn local() -> BTreeMap<String, Vec<u8>> {
    let f = transient_preview::fixture_with(Arc::new(CedarResolver)).await;
    f.handler
        .set_access_runtime(worker::Runtime::new(Ok(ScopeLife::Live(worker::head()))));
    let requester = worker::stamp("plexus", ScopeKind::Head);
    let filing = filing("local");
    let (filing_bytes, reply, id) = file(&f, &requester, &filing).await;
    let features = json!(["transient-preview", "transient-preview-once"]);
    let params = json!({"elicitationId":id, "clientFeatures":features});
    let list = capture(
        &f,
        "phone",
        &transient_preview::phone(),
        "consent.list_pending",
        json!({"clientFeatures":features}),
    )
    .await;
    let phone_get = capture(
        &f,
        "phone",
        &transient_preview::phone(),
        "consent.get",
        params.clone(),
    )
    .await;
    assert_eq!(result(&list)["records"], json!([result(&phone_get)]));
    let old_get = capture(
        &f,
        "phone",
        &transient_preview::phone(),
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":["transient-preview"]}),
    )
    .await;
    assert_eq!(result(&phone_get)["subject"]["agentId"], "agent-alf");
    assert_eq!(result(&phone_get)["subject"]["label"], "Cedar");
    assert_eq!(result(&phone_get)["scope"], filing["params"]["scope"]);
    assert_eq!(result(&phone_get)["options"], filing["params"]["options"]);
    assert_eq!(result(&phone_get)["transientPreview"]["complete"], true);
    assert!(result(&old_get)["options"][0].get("once").is_none());
    assert!(result(&old_get)["transientPreview"]
        .get("complete")
        .is_none());
    let desktop = capture(
        &f,
        "paired_desktop",
        &transient_preview::paired_desktop(),
        "consent.get",
        params.clone(),
    )
    .await;
    assert_eq!(result(&desktop), result(&phone_get));
    let local = capture(
        &f,
        "local_desktop",
        &transient_preview::local_desktop(),
        "consent.get",
        params.clone(),
    )
    .await;
    assert_eq!(result(&local), result(&phone_get));
    let open = capture(
        &f,
        "phone",
        &transient_preview::phone(),
        "consent.preview_open",
        params,
    )
    .await;
    assert_eq!(
        result(&open)["text"],
        filing["params"]["transient_preview"]["text"]
    );
    assert_eq!(result(&open)["label"], "What it sends");
    let challenge = result(&open)["challenge"].as_str().unwrap();
    let answer = capture(&f, "phone", &transient_preview::phone(), "consent.answer", json!({"elicitationId":id,"clientFeatures":features,"choiceId":"approve","previewChallenge":challenge})).await;
    assert_eq!(result(&answer)["ok"], true);
    let requester_get = capture(
        &f,
        "requester",
        &requester,
        "consent.get",
        json!({"elicitation_id":id}),
    )
    .await;
    assert_eq!(result(&requester_get)["subject"]["label"], "Cedar");
    assert_eq!(result(&requester_get)["subject"]["agent_id"], "agent-alf");
    assert_eq!(result(&requester_get)["scope"], filing["params"]["scope"]);

    let mut files = BTreeMap::new();
    files.insert("filing.json".into(), filing_bytes);
    for (name, value) in [
        ("filing-reply.json", reply),
        ("phone-list.json", list),
        ("phone-get.json", phone_get),
        ("phone-get-preview-only.json", old_get),
        ("paired-desktop-get.json", desktop),
        ("local-desktop-get.json", local),
        ("phone-preview-open.json", open),
        ("phone-answer.json", answer),
        ("requester-get.json", requester_get),
    ] {
        files.insert(name.into(), pretty(&value));
    }
    files
}

/// File a card in a fresh store and record its filing, the pending card on each
/// operator route and the opened preview.
async fn pending_card(
    prefix: &str,
    f: &Fixture,
    requester: &Stamp,
    filing: &Value,
) -> (BTreeMap<String, Vec<u8>>, Value) {
    let (filing_bytes, reply, id) = file(f, requester, filing).await;
    let features = json!(["transient-preview", "transient-preview-once"]);
    let params = json!({"elicitationId":id, "clientFeatures":features});
    let phone_get = capture(
        f,
        "phone",
        &transient_preview::phone(),
        "consent.get",
        params.clone(),
    )
    .await;
    assert_eq!(result(&phone_get)["options"], filing["params"]["options"]);
    assert_eq!(result(&phone_get)["transientPreview"]["complete"], true);
    let desktop = capture(
        f,
        "paired_desktop",
        &transient_preview::paired_desktop(),
        "consent.get",
        params.clone(),
    )
    .await;
    assert_eq!(result(&desktop), result(&phone_get));
    let local = capture(
        f,
        "local_desktop",
        &transient_preview::local_desktop(),
        "consent.get",
        params.clone(),
    )
    .await;
    assert_eq!(result(&local), result(&phone_get));
    let open = capture(
        f,
        "phone",
        &transient_preview::phone(),
        "consent.preview_open",
        params,
    )
    .await;
    assert_eq!(
        result(&open)["text"],
        filing["params"]["transient_preview"]["text"]
    );
    assert_eq!(result(&open)["label"], "What it sends");

    let mut files = BTreeMap::new();
    files.insert(format!("{prefix}-filing.json"), filing_bytes);
    for (name, value) in [
        ("filing-reply", &reply),
        ("phone-get", &phone_get),
        ("paired-desktop-get", &desktop),
        ("local-desktop-get", &local),
        ("phone-preview-open", &open),
    ] {
        files.insert(format!("{prefix}-{name}.json"), pretty(value));
    }
    (files, result(&phone_get).clone())
}

/// The same local call with one recipient and empty `Cc` and `Bcc` lines.
async fn single_recipient() -> BTreeMap<String, Vec<u8>> {
    let f = transient_preview::fixture_with(Arc::new(CedarResolver)).await;
    f.handler
        .set_access_runtime(worker::Runtime::new(Ok(ScopeLife::Live(worker::head()))));
    let filing = filing("local_single_recipient");
    let requester = worker::stamp("plexus", ScopeKind::Head);
    let (files, card) = pending_card("single-recipient", &f, &requester, &filing).await;
    assert_eq!(card["scope"], filing["params"]["scope"]);
    assert_eq!(card["subject"]["label"], "Cedar");
    files
}

async fn federated() -> BTreeMap<String, Vec<u8>> {
    let f = transient_preview::fixture_with(Arc::new(CedarResolver)).await;
    let filing = filing("paired");
    assert!(filing["params"].get("scope").is_none());
    let (files, card) = pending_card("federated", &f, &federated_requester(), &filing).await;
    assert!(card.get("scope").is_none());
    assert_eq!(card["subject"]["label"], "Juniper · Sage");
    assert_eq!(
        card["prompt"],
        "“Juniper” says Fonso Sage wants to make changes in Gmail (Send message)"
    );
    files
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut files = local().await;
    files.append(&mut single_recipient().await);
    files.append(&mut federated().await);
    files
}
