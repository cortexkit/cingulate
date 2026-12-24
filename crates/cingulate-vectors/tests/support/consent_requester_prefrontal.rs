#![allow(dead_code)]
//! Handler-generated samples for Agent Coordination's card asking whether an
//! installed module (`key-guard`, invented) may work in the person's chats.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use ck_cingulate::{Handler, Stamp};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer},
    HandlerOutcome, RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    scope::{ScopeAttributes, ScopeKind, ScopeStamp},
    BindIdentity, FrameType, Principal, RouteTarget,
};

use crate::support::{answer_routes, stamp, Fixture, ANSWERED};

pub const CORPUS: &str = "consent-requester-prefrontal-v1";
pub const STORE_INSTANCE: &str = "0123456789abcdef0123456789abcdef";
const PRINCIPAL: &str = "reserved:prefrontal";
const CORE_ALIAS: &str = "reserved:prefrontal-core";

pub fn corpus() -> PathBuf {
    crate::support::corpus(CORPUS)
}

pub fn requester() -> Stamp {
    stamp(PRINCIPAL)
}

/// The filing for `key-guard`, with no `expires_in_ms` (no deadline) and
/// card-level `require_presence: true` on every allowing choice.
pub fn filing() -> Value {
    json!({
        "kind": "consent",
        "title": "Allow \"key-guard\" in your chats?",
        "prompt": "Until you answer, key-guard isn't used in any chat.",
        "target": {"kind": "module", "label": "key-guard"},
        "facts": [
            {"label": "Module", "value": "key-guard"},
            {"label": "Program", "value": "/Users/zoe/modules/key-guard/bin/key-guard"},
            {"label": "Your messages", "value": "Can read them and change them before the model sees them"},
            {"label": "Tool calls", "value": "Can stop a tool call before it runs (only bash)"},
            {"label": "If it isn't running", "value": "Your messages wait"}
        ],
        "options": [
            {"id": "allow", "label": "Allow", "effect": "grant"},
            {"id": "deny", "label": "Don't allow", "effect": "decline"}
        ],
        "default": "deny",
        "urgency": "normal",
        "on_expiry": "deny",
        "late_execution": "execute",
        "material_damage": true,
        "require_presence": true,
        "no_answer": "key-guard isn't used in any chat.",
        "scope": {"operation": "chat_module", "module_id": "key-guard"},
        "dedup_key": "chat-module:key-guard"
    })
}

pub fn assert_person_card(card: &Value, id: &str, principal: &str, body: &Value) {
    assert_eq!(card["elicitationId"], id);
    assert_eq!(card["requesterLabel"], principal);
    assert_eq!(card["requesterName"], "Agent Coordination");
    assert_eq!(card["subject"], json!({"label": "Agent Coordination"}));
    assert_eq!(card["title"], body["title"]);
    assert_eq!(card["prompt"], body["prompt"]);
    assert_eq!(card["facts"], body["facts"]);
    assert_eq!(card["target"], body["target"]);
    assert_eq!(card["scope"], body["scope"]);
    assert_eq!(card["default"], "deny");
    assert_eq!(card["requirePresence"], true);
    assert!(
        card.get("expiresAtMs").is_none() && card.get("expiresInMs").is_none(),
        "no-expiry card grew a deadline: {card}"
    );
}

pub fn assert_requester_card(card: &Value, id: &str, principal: &str, body: &Value) {
    assert_eq!(card["elicitation_id"], id);
    assert_eq!(card["requester_label"], principal);
    assert_eq!(card["subject"], json!({"label": "Agent Coordination"}));
    assert!(card.get("requesterName").is_none());
    assert_eq!(card["title"], body["title"]);
    assert_eq!(card["facts"], body["facts"]);
    assert_eq!(card["scope"], body["scope"]);
    assert!(card.get("expires_at_ms").is_none() && card.get("expires_in_ms").is_none());
}

fn request_envelope(method: &str, params: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"method": method, "params": params})).unwrap()
}

/// Capture an in-process management call without changing its response bytes.
async fn capture(
    files: &mut BTreeMap<String, Vec<u8>>,
    handler: &Handler,
    route: &Stamp,
    name: &str,
    method: &str,
    params: Value,
) -> Value {
    let request = request_envelope(method, params);
    files.insert(format!("{name}-request.json"), request.clone());
    match tokio::time::timeout(
        Duration::from_secs(5),
        handler.handle_stamped(route, &request),
    )
    .await
    .unwrap_or_else(|_| panic!("{name}: module did not reply"))
    {
        HandlerOutcome::Response(bytes) => {
            let envelope: Value = serde_json::from_slice(&bytes).unwrap();
            files.insert(format!("{name}-reply.json"), bytes);
            json!({"result": envelope["result"].clone()})
        }
        HandlerOutcome::Error { code, message } => {
            let refusal = json!({"code": code, "message": message});
            files.insert(
                format!("{name}-refusal.json"),
                serde_json::to_vec(&refusal).unwrap(),
            );
            json!({"error": refusal})
        }
        other => panic!("{name}: unexpected outcome {other:?}"),
    }
}

/// Capture a call routed through the daemon harness, including its raw reply.
async fn capture_daemon(
    files: &mut BTreeMap<String, Vec<u8>>,
    daemon: &mut ModuleHarness,
    route: RouteHandle,
    name: &str,
    method: &str,
    params: Value,
) -> Value {
    let request = request_envelope(method, params);
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        let correlation = daemon.send_request(route, request.clone()).await;
        daemon.read_reply(route, correlation).await
    })
    .await
    .unwrap_or_else(|_| panic!("{name}: module did not reply"));
    assert_eq!(reply.header.ty, FrameType::Response, "{name}: {reply:?}");
    let envelope: Value = serde_json::from_slice(&reply.body).unwrap();
    files.insert(format!("{name}-request.json"), request);
    files.insert(format!("{name}-reply.json"), reply.body.to_vec());
    json!({"result": envelope["result"].clone()})
}

async fn scenario() -> Fixture {
    let fixture = Fixture::open(None).await;
    fixture.pin_store_instance(STORE_INSTANCE);
    fixture
}

async fn file_on(
    files: &mut BTreeMap<String, Vec<u8>>,
    fixture: &Fixture,
    name: &str,
    route: &Stamp,
    body: Value,
) -> String {
    let filed = capture(
        files,
        &fixture.handler,
        route,
        name,
        "consent.request",
        body,
    )
    .await;
    filed["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{name} was not filed: {filed}"))
        .to_owned()
}

fn assert_checked_allow(reply: &Value, id: &str, principal: &str, body: &Value) {
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    let card = &reply["result"]["elicitation"];
    assert_person_card(card, id, principal, body);
    assert_eq!(card["state"], "answered");
    assert_eq!(card["answeredChoiceId"], "allow");
    assert_eq!(card["presence"], "verified");
}

fn assert_requester_allow(get: &Value, answers: &Value, id: &str, principal: &str, body: &Value) {
    let card = &get["result"];
    assert_requester_card(card, id, principal, body);
    assert_eq!(card["state"], "answered");
    assert_eq!(card["answered_choice_id"], "allow");
    assert_eq!(card["presence"], "verified");
    assert_eq!(answers["result"]["records"].as_array().unwrap().len(), 1);
    assert_eq!(answers["result"]["records"][0], *card);
}

async fn record_phone_approval(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let prefix = "phone-approval";
    let body = filing();
    let phone = Stamp::from_bind(&answer_routes::phone_bind());
    let paired = Stamp::from_bind(&answer_routes::paired_bind());
    let local = Stamp::from_bind(&answer_routes::local_bind());

    let id = file_on(
        files,
        &fixture,
        &format!("{prefix}-filing"),
        &requester(),
        body.clone(),
    )
    .await;
    assert_eq!(id, "el_1");

    let listed = capture(
        files,
        &fixture.handler,
        &phone,
        &format!("{prefix}-phone-list"),
        "consent.list_pending",
        json!({}),
    )
    .await;
    assert_eq!(listed["result"]["records"].as_array().unwrap().len(), 1);
    let phone_card = listed["result"]["records"][0].clone();
    assert_person_card(&phone_card, &id, PRINCIPAL, &body);

    for (name, route) in [
        ("phone-get", &phone),
        ("paired-get", &paired),
        ("desktop-get", &local),
    ] {
        let served = capture(
            files,
            &fixture.handler,
            route,
            &format!("{prefix}-{name}"),
            "consent.get",
            json!({"elicitationId": id}),
        )
        .await;
        assert_person_card(&served["result"], &id, PRINCIPAL, &body);
        assert_eq!(served["result"], phone_card, "{name}");
    }

    let refused = capture(
        files,
        &fixture.handler,
        &phone,
        &format!("{prefix}-phone-answer-without-check"),
        "consent.answer",
        json!({"elicitationId": id, "choiceId": "allow"}),
    )
    .await;
    assert_eq!(refused["result"]["ok"], false, "{refused}");
    assert_eq!(refused["result"]["code"], "elicitation_presence_required");
    assert_eq!(refused["result"]["elicitation"]["state"], "pending");

    fixture.clock.set(ANSWERED);
    let approved = capture(
        files,
        &fixture.handler,
        &phone,
        &format!("{prefix}-phone-answer"),
        "consent.answer",
        json!({
            "elicitationId": id,
            "choiceId": "allow",
            "userPresence": "verified"
        }),
    )
    .await;
    assert_checked_allow(&approved, &id, PRINCIPAL, &body);
    assert_eq!(
        approved["result"]["elicitation"]["answeredDevice"],
        answer_routes::DEVICE
    );

    let requester_get = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    let answers = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-requester-answers"),
        "consent.answers",
        json!({"since": 0}),
    )
    .await;
    assert_requester_allow(&requester_get, &answers, &id, PRINCIPAL, &body);
    assert_eq!(
        requester_get["result"]["answered_device"],
        answer_routes::DEVICE
    );
}

/// Capture the one `operator.confirm` request from a harness run, asserting
/// that it was the only one.
fn capture_only_confirm(daemon: &ModuleHarness) -> Vec<u8> {
    let prompts: Vec<_> = daemon.confirm_requests().collect();
    assert_eq!(prompts.len(), 1, "one presence check: {prompts:?}");
    let prompt_frame = daemon
        .observed_frames()
        .iter()
        .find(|frame| {
            frame.header.channel == 0
                && frame.header.ty == FrameType::Request
                && frame.header.corr == prompts[0].0
        })
        .expect("observed operator.confirm request frame");
    let value: Value = serde_json::from_slice(&prompt_frame.body).unwrap();
    assert_eq!(value["op"], "operator.confirm");
    prompt_frame.body.to_vec()
}

async fn record_paired_approval(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let prefix = "paired-approval";
    let body = filing();
    let mut daemon =
        ModuleHarness::start(|_| fixture.handler.clone(), [OperatorAnswer::Confirmed]).await;
    let paired_route = daemon.bind_route(answer_routes::paired_bind()).await;
    let id = file_on(
        files,
        &fixture,
        &format!("{prefix}-filing"),
        &requester(),
        body.clone(),
    )
    .await;
    assert_eq!(id, "el_1");

    let card = capture_daemon(
        files,
        &mut daemon,
        paired_route,
        &format!("{prefix}-paired-get"),
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await;
    assert_person_card(&card["result"], &id, PRINCIPAL, &body);

    fixture.clock.set(ANSWERED);
    let approved = capture_daemon(
        files,
        &mut daemon,
        paired_route,
        &format!("{prefix}-paired-answer"),
        "consent.answer",
        json!({"elicitationId": id, "choiceId": "allow"}),
    )
    .await;
    assert_checked_allow(&approved, &id, PRINCIPAL, &body);

    let confirm = capture_only_confirm(&daemon);
    assert_eq!(
        serde_json::from_slice::<Value>(&confirm).unwrap()["summary"],
        body["title"]
    );
    files.insert(format!("{prefix}-operator-confirm.json"), confirm);

    let requester_get = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_requester_card(&requester_get["result"], &id, PRINCIPAL, &body);
    assert_eq!(requester_get["result"]["presence"], "verified");
    assert_eq!(requester_get["result"]["answered_choice_id"], "allow");
    daemon.shutdown().await;
}

async fn record_desktop_approval(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let prefix = "desktop-approval";
    let body = filing();
    let mut daemon =
        ModuleHarness::start(|_| fixture.handler.clone(), [OperatorAnswer::Confirmed]).await;
    let local_route = daemon.bind_route(answer_routes::local_bind()).await;
    let id = file_on(
        files,
        &fixture,
        &format!("{prefix}-filing"),
        &requester(),
        body.clone(),
    )
    .await;
    assert_eq!(id, "el_1");

    let card = capture_daemon(
        files,
        &mut daemon,
        local_route,
        &format!("{prefix}-desktop-get"),
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await;
    assert_person_card(&card["result"], &id, PRINCIPAL, &body);

    fixture.clock.set(ANSWERED);
    let approved = capture_daemon(
        files,
        &mut daemon,
        local_route,
        &format!("{prefix}-desktop-answer"),
        "consent.answer",
        json!({"elicitationId": id, "choiceId": "allow"}),
    )
    .await;
    assert_checked_allow(&approved, &id, PRINCIPAL, &body);
    assert_eq!(
        approved["result"]["elicitation"]["answeredSurface"],
        "operator_app"
    );

    let confirm = capture_only_confirm(&daemon);
    assert_eq!(
        serde_json::from_slice::<Value>(&confirm).unwrap()["summary"],
        "Approve the request shown in Alfonso"
    );
    files.insert(format!("{prefix}-operator-confirm.json"), confirm);

    let requester_get = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    let answers = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-requester-answers"),
        "consent.answers",
        json!({"since": 0}),
    )
    .await;
    assert_requester_allow(&requester_get, &answers, &id, PRINCIPAL, &body);
    assert_eq!(requester_get["result"]["answered_surface"], "operator_app");
    daemon.shutdown().await;
}

async fn record_decline(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let prefix = "decline";
    let body = filing();
    let id = file_on(
        files,
        &fixture,
        &format!("{prefix}-filing"),
        &requester(),
        body.clone(),
    )
    .await;
    fixture.clock.set(ANSWERED);
    let declined = capture(
        files,
        &fixture.handler,
        &Stamp::from_bind(&answer_routes::phone_bind()),
        &format!("{prefix}-phone-answer"),
        "consent.answer",
        json!({"elicitationId": id, "choiceId": "deny"}),
    )
    .await;
    assert_eq!(declined["result"]["ok"], true, "{declined}");
    let card = &declined["result"]["elicitation"];
    assert_person_card(card, &id, PRINCIPAL, &body);
    assert_eq!(card["state"], "answered");
    assert_eq!(card["answeredChoiceId"], "deny");
    assert!(card.get("presence").is_none());

    let requester_get = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_requester_card(&requester_get["result"], &id, PRINCIPAL, &body);
    assert_eq!(requester_get["result"]["answered_choice_id"], "deny");
    assert!(requester_get["result"].get("presence").is_none());
}

async fn record_replacement(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let prefix = "replace";
    let body = filing();
    let first = file_on(
        files,
        &fixture,
        &format!("{prefix}-first-filing"),
        &requester(),
        body.clone(),
    )
    .await;
    assert_eq!(first, "el_1");

    let phone = Stamp::from_bind(&answer_routes::phone_bind());
    let before = capture(
        files,
        &fixture.handler,
        &phone,
        &format!("{prefix}-phone-get-before"),
        "consent.get",
        json!({"elicitationId": first}),
    )
    .await;
    assert_person_card(&before["result"], &first, PRINCIPAL, &body);

    let mut changed = filing();
    assert_eq!(changed["facts"][3]["label"], "Tool calls");
    changed["facts"][3]["value"] = json!("Can stop a tool call before it runs (all tools)");
    let filed = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-filing"),
        "consent.request",
        changed.clone(),
    )
    .await;
    let second = filed["result"]["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        second, "el_2",
        "changed text under one dedup_key gets a new id"
    );

    let old_get = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-old-requester-get"),
        "consent.get",
        json!({"elicitation_id": first}),
    )
    .await;
    assert_eq!(old_get["result"]["state"], "withdrawn");
    assert!(old_get["result"].get("answered_choice_id").is_none());

    let new_get = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-new-requester-get"),
        "consent.get",
        json!({"elicitation_id": second}),
    )
    .await;
    assert_requester_card(&new_get["result"], &second, PRINCIPAL, &changed);
    assert_eq!(new_get["result"]["dedup_key"], body["dedup_key"]);
    assert_eq!(new_get["result"]["state"], "pending");

    let listed = capture(
        files,
        &fixture.handler,
        &phone,
        &format!("{prefix}-phone-list"),
        "consent.list_pending",
        json!({}),
    )
    .await;
    let records = listed["result"]["records"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    assert_person_card(&records[0], &second, PRINCIPAL, &changed);
}

async fn record_withdrawal(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let prefix = "withdraw";
    let body = filing();
    let id = file_on(
        files,
        &fixture,
        &format!("{prefix}-filing"),
        &requester(),
        body.clone(),
    )
    .await;
    assert_eq!(id, "el_1");
    let withdrawn = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-withdraw"),
        "consent.withdraw",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_requester_card(&withdrawn["result"], &id, PRINCIPAL, &body);
    assert_eq!(withdrawn["result"]["state"], "withdrawn");
    assert!(withdrawn["result"].get("answered_choice_id").is_none());

    let after = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_eq!(after["result"]["state"], "withdrawn");
}

async fn record_core_alias(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let prefix = "core-alias";
    let body = filing();
    let requester = stamp(CORE_ALIAS);
    let id = file_on(
        files,
        &fixture,
        &format!("{prefix}-filing"),
        &requester,
        body.clone(),
    )
    .await;
    assert_eq!(id, "el_1");

    let own = capture(
        files,
        &fixture.handler,
        &requester,
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_requester_card(&own["result"], &id, CORE_ALIAS, &body);

    let phone = Stamp::from_bind(&answer_routes::phone_bind());
    let served = capture(
        files,
        &fixture.handler,
        &phone,
        &format!("{prefix}-phone-get"),
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await;
    assert_person_card(&served["result"], &id, CORE_ALIAS, &body);
}

/// Option-level `require_presence` on every allowing option is also admitted.
async fn record_option_presence_filing(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let mut body = filing();
    body.as_object_mut().unwrap().remove("require_presence");
    body["options"][0]["require_presence"] = json!(true);
    let id = file_on(
        files,
        &fixture,
        "option-presence-filing",
        &requester(),
        body,
    )
    .await;
    assert_eq!(id, "el_1");
}

fn head_scope_route(principal: &str, agent: Option<&str>) -> Stamp {
    let mut attributes = ScopeAttributes::new();
    if let Some(agent) = agent {
        attributes = attributes.with_agent_id(Some(agent.to_owned()));
    }
    let scope = ScopeStamp::new(
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        "head:chat",
        1,
        ScopeKind::Head,
    )
    .with_attributes(attributes)
    .with_owner_authorized(true);
    let module = principal.strip_prefix("reserved:").unwrap();
    let bind = RouteBindRequest::new(
        RouteHandle::detached(31, 4),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new("module-harness", "chat-session"),
    )
    .with_principal(Principal::Reserved {
        module_id: module.to_owned(),
    })
    .with_scope(scope);
    Stamp::from_bind(&bind)
}

pub fn refusal_route(name: &str) -> Stamp {
    match name {
        "refuse-scope-with-agent" => head_scope_route(PRINCIPAL, Some("agent-alf")),
        "refuse-scope-no-agent" => head_scope_route(PRINCIPAL, None),
        "refuse-carried-agent" => Stamp {
            carried_agent_id: "agent-alf".into(),
            ..requester()
        },
        "refuse-core-scope-before-decode" | "refuse-core-scope" => {
            head_scope_route(CORE_ALIAS, Some("agent-alf"))
        }
        _ => requester(),
    }
}

async fn record_refusals(files: &mut BTreeMap<String, Vec<u8>>) {
    async fn refuse(files: &mut BTreeMap<String, Vec<u8>>, name: &str, body: Value, code: &str) {
        let fixture = scenario().await;
        let before = fixture.rows();
        let refused = capture(
            files,
            &fixture.handler,
            &refusal_route(name),
            name,
            "consent.request",
            body,
        )
        .await;
        assert_eq!(refused["error"]["code"], code, "{name}: {refused}");
        assert_eq!(fixture.rows(), before, "{name}: refusal wrote records");
    }

    for name in [
        "refuse-scope-with-agent",
        "refuse-scope-no-agent",
        "refuse-carried-agent",
    ] {
        refuse(files, name, filing(), "elicitation_requester_refused").await;
    }

    // Refused from the route stamp even though the body would fail decoding.
    refuse(
        files,
        "refuse-core-scope-before-decode",
        json!({"kind": "consent", "options": "bad"}),
        "elicitation_requester_refused",
    )
    .await;

    let mut wrong_kind = filing();
    wrong_kind["kind"] = json!("flow_decision");
    wrong_kind["flow_decision"] = json!({"decision": "example"});
    wrong_kind["options"] = json!([
        {"id": "approve", "label": "Approve", "effect": "choose"},
        {"id": "deny", "label": "Don't allow", "effect": "decline"}
    ]);
    refuse(
        files,
        "refuse-wrong-kind",
        wrong_kind,
        "elicitation_requester_refused",
    )
    .await;

    let mut no_presence = filing();
    no_presence
        .as_object_mut()
        .unwrap()
        .remove("require_presence");
    refuse(
        files,
        "refuse-no-presence",
        no_presence,
        "elicitation_invalid_request",
    )
    .await;

    let mut false_presence = filing();
    false_presence["require_presence"] = json!(false);
    refuse(
        files,
        "refuse-presence-false",
        false_presence,
        "elicitation_invalid_request",
    )
    .await;

    // The only allowing option lacks require_presence.
    let mut option_missing = filing();
    option_missing
        .as_object_mut()
        .unwrap()
        .remove("require_presence");
    refuse(
        files,
        "refuse-option-without-presence",
        option_missing,
        "elicitation_invalid_request",
    )
    .await;

    // One of two allowing options lacks require_presence.
    let mut one_of_two = filing();
    one_of_two
        .as_object_mut()
        .unwrap()
        .remove("require_presence");
    one_of_two["options"][0]["require_presence"] = json!(true);
    one_of_two["options"].as_array_mut().unwrap().insert(
        1,
        json!({"id": "allow_all", "label": "Always allow", "effect": "grant"}),
    );
    refuse(
        files,
        "refuse-second-allow-option-without-presence",
        one_of_two,
        "elicitation_invalid_request",
    )
    .await;

    // A session scope also refuses on the second spelling with a valid body.
    refuse(
        files,
        "refuse-core-scope",
        filing(),
        "elicitation_requester_refused",
    )
    .await;
}

/// Content files (everything except `README.md` and `SHA256SUMS`).
pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    files.insert(
        "filing.json".into(),
        request_envelope("consent.request", filing()),
    );
    record_phone_approval(&mut files).await;
    record_paired_approval(&mut files).await;
    record_desktop_approval(&mut files).await;
    record_decline(&mut files).await;
    record_replacement(&mut files).await;
    record_withdrawal(&mut files).await;
    record_core_alias(&mut files).await;
    record_option_presence_filing(&mut files).await;
    record_refusals(&mut files).await;
    files
}

/// Complete corpus map, including `README.md` and `SHA256SUMS`.
pub async fn full_files() -> BTreeMap<String, Vec<u8>> {
    let root = corpus();
    let mut files = generate().await;
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).expect("corpus README"),
    );
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}

/// Write every generated file (never `README.md`), or check exact bytes and
/// file coverage without writing when `check` is true.
pub async fn write_or_check(check: bool) -> usize {
    let root = corpus();
    if !check {
        fs::create_dir_all(&root).unwrap();
    }
    let files = full_files().await;
    if check {
        assert_corpus_coverage(&root, &files);
    }
    for (name, bytes) in &files {
        let path = root.join(name);
        if check {
            assert_eq!(
                fs::read(&path).unwrap(),
                *bytes,
                "{} differs",
                path.display()
            );
        } else if name != "README.md" && fs::read(&path).ok().as_deref() != Some(bytes.as_slice()) {
            fs::write(&path, bytes).unwrap();
        }
    }
    files.len()
}

pub fn assert_corpus_coverage(root: &Path, files: &BTreeMap<String, Vec<u8>>) {
    let actual: BTreeSet<_> = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        actual,
        files.keys().cloned().collect::<BTreeSet<_>>(),
        "corpus file coverage"
    );
}
