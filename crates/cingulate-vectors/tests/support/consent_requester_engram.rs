use std::{collections::BTreeMap, time::Duration};

use ck_cingulate::{Handler, Stamp};
use serde_json::{json, Value};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer},
    HandlerOutcome, RouteHandle,
};
use subc_protocol::FrameType;

use crate::{
    support::{answer_routes, stamp, Fixture, ANSWERED, NOW},
    watch_pending::{self, Watch},
};

pub const CORPUS: &str = "consent-requester-engram-v1";
pub const REQUEST: &str = "0123456789abcdef0123456789abcdef";
pub const COMPUTER: &str = "fedcba9876543210fedcba9876543210";
pub const STORE_INSTANCE: &str = "0123456789abcdef0123456789abcdef";

pub fn requester() -> Stamp {
    stamp("reserved:engram")
}

/// The Backup and Restore filing for one named computer joining the backup.
pub fn filing() -> Value {
    json!({
        "kind": "consent",
        "title": "Use your backups on another computer",
        "prompt": "Let Laptop use your backups?",
        "target": {"kind": "computer", "label": "Laptop"},
        "facts": [
            {"label": "Computer", "value": "Laptop"},
            {"label": "What it can read", "value": "Everything in all your backups, from all your computers"},
            {"label": "This computer", "value": "Studio keeps backing up as before"}
        ],
        "options": [
            {
                "id": "allow",
                "label": "Let it use my backups",
                "effect": "grant",
                "detail": "Laptop starts backing up too, and your storage limit then counts for both"
            },
            {"id": "deny", "label": "Don't allow", "effect": "decline"}
        ],
        "default": "deny",
        "urgency": "normal",
        "on_expiry": "deny",
        "late_execution": "execute",
        "material_damage": true,
        "require_presence": true,
        "expires_in_ms": 86400000,
        "no_answer": "Laptop can't use your backups. You can ask again.",
        "scope": {"operation": "backup.join"},
        "dedup_key": REQUEST,
        "binding": {"request": REQUEST, "computer": COMPUTER}
    })
}

/// The private binding and subject agent never enter a person's card.
pub fn assert_person_card(card: &Value, id: &str) {
    assert_eq!(card["elicitationId"], id);
    assert_eq!(card["requesterLabel"], "reserved:engram");
    assert_eq!(card["requesterName"], "Backup and Restore");
    assert!(
        card.get("binding").is_none(),
        "private binding leaked: {card}"
    );
    assert!(
        card["subject"].get("agentId").is_none(),
        "agent leaked: {card}"
    );
    assert!(
        card["subject"].get("agent_id").is_none(),
        "agent leaked: {card}"
    );
    assert_eq!(card["target"], filing()["target"]);
    assert_eq!(card["scope"], filing()["scope"]);
    assert_eq!(card["default"], "deny");
    assert_eq!(card["requirePresence"], true);
}

pub fn assert_requester_card(card: &Value, id: &str) {
    assert_eq!(card["elicitation_id"], id);
    assert_eq!(card["requester_label"], "reserved:engram");
    assert_eq!(card["binding"], filing()["binding"]);
    assert!(
        card["subject"].get("agent_id").is_none(),
        "agent leaked: {card}"
    );
    assert_eq!(card["target"], filing()["target"]);
    assert_eq!(card["scope"], filing()["scope"]);
}

fn request_envelope(method: &str, params: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"method": method, "params": params})).unwrap()
}

/// Capture an in-process management call without changing its response bytes.
/// The returned value is normalized only to make assertions concise.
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
        // Keep only the code and message in these samples; the frame can also have a detail.
        HandlerOutcome::Error { code, message }
        | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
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

async fn file_card(
    files: &mut BTreeMap<String, Vec<u8>>,
    fixture: &Fixture,
    prefix: &str,
) -> String {
    let filed = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-filing"),
        "consent.request",
        filing(),
    )
    .await;
    let id = filed["result"]["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(id, "el_1", "{prefix}: each scenario uses a fresh store");
    id
}

fn assert_phone_approval(reply: &Value, id: &str) {
    assert_eq!(reply["result"]["ok"], true, "{reply}");
    let card = &reply["result"]["elicitation"];
    assert_person_card(card, id);
    assert_eq!(card["state"], "answered");
    assert_eq!(card["answeredChoiceId"], "allow");
    assert_eq!(card["presence"], "verified");
    assert_eq!(card["answeredDevice"], answer_routes::DEVICE);
}

async fn record_phone_approval(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let prefix = "phone-approval";
    let phone = Stamp::from_bind(&answer_routes::phone_bind());
    let paired = Stamp::from_bind(&answer_routes::paired_bind());
    let local = Stamp::from_bind(&answer_routes::local_bind());

    files.insert(
        format!("{prefix}-phone-watch-request.json"),
        watch_pending::request(json!({})),
    );
    let mut watch = Watch::open(&fixture.handler, &phone, json!({}));
    files.insert(
        format!("{prefix}-phone-watch-reread.json"),
        watch.next().await,
    );
    let id = file_card(files, &fixture, prefix).await;

    let repeated = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-repeat-filing"),
        "consent.request",
        filing(),
    )
    .await;
    assert_eq!(repeated["result"]["elicitation_id"], id);

    let watch_bytes = watch.next().await;
    let watch_item: Value = serde_json::from_slice(&watch_bytes).unwrap();
    assert_eq!(watch_item["type"], "changed");
    assert_person_card(&watch_item["card"], &id);
    files.insert(format!("{prefix}-phone-watch.json"), watch_bytes);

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
    assert_person_card(&phone_card, &id);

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
        assert_person_card(&served["result"], &id);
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
    assert_person_card(&refused["result"]["elicitation"], &id);

    let still_open = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-open-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_requester_card(&still_open["result"], &id);
    assert_eq!(still_open["result"]["state"], "pending");
    assert!(still_open["result"].get("presence").is_none());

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
    assert_phone_approval(&approved, &id);

    let requester_get = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_requester_card(&requester_get["result"], &id);
    assert_eq!(requester_get["result"]["state"], "answered");
    assert_eq!(requester_get["result"]["answered_choice_id"], "allow");
    assert_eq!(requester_get["result"]["presence"], "verified");

    let answers = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-requester-answers"),
        "consent.answers",
        json!({"since": 0}),
    )
    .await;
    assert_eq!(answers["result"]["records"].as_array().unwrap().len(), 1);
    assert_eq!(answers["result"]["records"][0], requester_get["result"]);
    assert_eq!(answers["result"]["records"][0]["presence"], "verified");
    assert_eq!(
        answers["result"]["records"][0]["binding"],
        filing()["binding"]
    );

    let mut answer_watched = false;
    for _ in 0..3 {
        let item = watch.next_value().await;
        if item["type"] == "changed" {
            assert_person_card(&item["card"], &id);
        }
        if item["card"]["state"] == "answered" {
            answer_watched = true;
            break;
        }
    }
    assert!(answer_watched, "the answer must reach the phone watch");
    watch.unsubscribe();
    let (_, outcome) = watch.drain().await;
    assert!(matches!(outcome, HandlerOutcome::Streamed));
}

async fn record_paired_approval(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let prefix = "paired-approval";
    let mut daemon =
        ModuleHarness::start(|_| fixture.handler.clone(), [OperatorAnswer::Confirmed]).await;
    let paired_route = daemon.bind_route(answer_routes::paired_bind()).await;
    let id = file_card(files, &fixture, prefix).await;

    let card = capture_daemon(
        files,
        &mut daemon,
        paired_route,
        &format!("{prefix}-paired-get"),
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await;
    assert_person_card(&card["result"], &id);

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
    assert_phone_approval(&approved, &id);

    let prompts: Vec<_> = daemon.confirm_requests().collect();
    assert_eq!(prompts.len(), 1, "one paired Desktop presence check");
    let prompt_frame = daemon
        .observed_frames()
        .iter()
        .find(|frame| {
            frame.header.channel == 0
                && frame.header.ty == FrameType::Request
                && frame.header.corr == prompts[0].0
        })
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&prompt_frame.body).unwrap(),
        json!({
            "op": "operator.confirm",
            "summary": filing()["title"],
            "route_channel": 19,
            "route_epoch": 3
        })
    );
    files.insert(
        format!("{prefix}-operator-confirm.json"),
        prompt_frame.body.to_vec(),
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
    assert_requester_card(&requester_get["result"], &id);
    assert_eq!(requester_get["result"]["presence"], "verified");
    assert_eq!(requester_get["result"]["answered_choice_id"], "allow");
    daemon.shutdown().await;
}

async fn record_decline(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let prefix = "decline";
    let id = file_card(files, &fixture, prefix).await;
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
    assert_person_card(card, &id);
    assert_eq!(card["state"], "answered");
    assert_eq!(card["answeredChoiceId"], "deny");
    assert!(card.get("presence").is_none(), "a decline needs no check");

    let requester_get = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_requester_card(&requester_get["result"], &id);
    assert_eq!(requester_get["result"]["answered_choice_id"], "deny");
    assert!(requester_get["result"].get("presence").is_none());
}

async fn record_deadline(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let prefix = "deadline";
    let id = file_card(files, &fixture, prefix).await;
    let expires = NOW + filing()["expires_in_ms"].as_i64().unwrap();

    fixture.clock.set(expires - 1);
    let before = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-before-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_requester_card(&before["result"], &id);
    assert_eq!(before["result"]["state"], "pending");

    fixture.clock.set(expires);
    let after = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_requester_card(&after["result"], &id);
    assert_eq!(after["result"]["state"], "expired");
    assert_eq!(after["result"]["expires_at_ms"], expires);
    assert!(after["result"].get("answered_choice_id").is_none());
    assert!(after["result"].get("presence").is_none());
}

async fn record_withdrawals(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let prefix = "withdraw-open";
    let id = file_card(files, &fixture, prefix).await;
    let withdrawn = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-withdraw"),
        "consent.withdraw",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_requester_card(&withdrawn["result"], &id);
    assert_eq!(withdrawn["result"]["state"], "withdrawn");
    assert!(withdrawn["result"].get("answered_choice_id").is_none());

    let fixture = scenario().await;
    let prefix = "withdraw-answered";
    let id = file_card(files, &fixture, prefix).await;
    fixture.clock.set(ANSWERED);
    let approved = capture(
        files,
        &fixture.handler,
        &Stamp::from_bind(&answer_routes::phone_bind()),
        &format!("{prefix}-phone-answer"),
        "consent.answer",
        json!({
            "elicitationId": id,
            "choiceId": "allow",
            "userPresence": "verified"
        }),
    )
    .await;
    assert_phone_approval(&approved, &id);
    let before = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_requester_card(&before["result"], &id);
    assert_eq!(before["result"]["state"], "answered");

    let kept = capture(
        files,
        &fixture.handler,
        &requester(),
        &format!("{prefix}-withdraw"),
        "consent.withdraw",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_eq!(kept, before, "withdrawal cannot erase an existing answer");
    assert_eq!(kept["result"]["presence"], "verified");
    assert_eq!(kept["result"]["binding"], filing()["binding"]);
}

async fn record_wrong_kind(files: &mut BTreeMap<String, Vec<u8>>) {
    let fixture = scenario().await;
    let mut install = filing();
    install["kind"] = json!("flow_install");
    install["flow_install"] = json!({"flow": "backup.join"});
    let refused = capture(
        files,
        &fixture.handler,
        &requester(),
        "wrong-kind-filing",
        "consent.request",
        install,
    )
    .await;
    assert_eq!(refused["error"]["code"], "elicitation_requester_refused");
    assert!(refused["error"]["message"]
        .as_str()
        .unwrap()
        .contains("reserved:engram"));
}

/// Generate every served frame from the real handler and deterministic scratch stores.
pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    files.insert(
        "filing.json".into(),
        request_envelope("consent.request", filing()),
    );
    record_phone_approval(&mut files).await;
    record_paired_approval(&mut files).await;
    record_decline(&mut files).await;
    record_deadline(&mut files).await;
    record_withdrawals(&mut files).await;
    record_wrong_kind(&mut files).await;
    files
}
