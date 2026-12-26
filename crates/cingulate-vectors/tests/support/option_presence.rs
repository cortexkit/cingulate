//! Served samples for a choice that asks for "Verify it's you" by itself: an
//! email card whose "Send" stays one press beside a lasting permission.

use std::{collections::BTreeMap, time::Duration};

use ck_cingulate::Handler;
use serde_json::{json, Value};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal},
    HandlerOutcome, RouteBindRequest, RouteHandle,
};
use subc_protocol::FrameType;

use crate::{
    support::{answer_routes, owner},
    transient_preview::{filing, fixture, TEXT},
};

pub const CORPUS: &str = "option-presence-v1";
const ALWAYS: &str = "always_exact";
const ALWAYS_LABEL: &str = "Always allow emails to zoe@example.com";

fn new_features() -> Value {
    json!([
        "transient-preview",
        "transient-preview-once",
        "option-presence"
    ])
}

fn old_features() -> Value {
    json!(["transient-preview", "transient-preview-once"])
}

fn email_filing() -> Value {
    let mut body = filing("Email", TEXT);
    body["title"] = json!("Send email with Gmail");
    body["prompt"] = json!("Send this email with Gmail?");
    body["scope"] = json!({"operation": "gmail.send"});
    body["target"] = json!({"kind": "app", "label": "Gmail"});
    body["facts"] = json!([]);
    body["transient_preview"]["complete"] = json!(true);
    body["options"] = json!([
        {"id": "approve", "label": "Send", "effect": "grant", "once": true},
        {"id": ALWAYS, "label": ALWAYS_LABEL, "effect": "grant", "require_presence": true},
        {"id": "deny", "label": "Don't send", "effect": "decline"}
    ]);
    body
}

fn exchange(route: &str, method: &str, params: Value, reply: Value) -> Value {
    json!({"route": route, "method": method, "params": params, "reply": reply})
}

async fn requester(handler: &Handler, method: &str, params: Value) -> Value {
    let request = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
    let reply = match handler.handle_stamped(&owner(), &request).await {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        // Keep only the code and message in these samples; the frame can also have a detail.
        HandlerOutcome::Error { code, message }
        | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
            json!({"error": {"code": code, "message": message}})
        }
        other => panic!("{method}: unexpected outcome {other:?}"),
    };
    exchange("requester", method, params, reply)
}

/// One app on its own route, answered by the real handler through a daemon double.
struct App {
    name: &'static str,
    daemon: ModuleHarness,
    route: RouteHandle,
}

impl App {
    async fn call(&mut self, method: &str, params: Value) -> Value {
        let request = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), async {
            let corr = self.daemon.send_request(self.route, request).await;
            self.daemon.read_reply(self.route, corr).await
        })
        .await
        .unwrap_or_else(|_| panic!("{method}: module did not reply"));
        assert_eq!(reply.header.ty, FrameType::Response, "{method}: {reply:?}");
        exchange(
            self.name,
            method,
            params,
            serde_json::from_slice(&reply.body).unwrap(),
        )
    }

    /// The questions sent to the daemon since the start, in order.
    fn confirms(&self) -> Vec<Value> {
        let asked: Vec<_> = self
            .daemon
            .confirm_requests()
            .map(|(corr, _)| corr)
            .collect();
        self.daemon
            .observed_frames()
            .iter()
            .filter(|frame| {
                frame.header.channel == 0
                    && frame.header.ty == FrameType::Request
                    && asked.contains(&frame.header.corr)
            })
            .map(|frame| serde_json::from_slice(&frame.body).unwrap())
            .collect()
    }
}

fn result(case: &Value) -> &Value {
    case["reply"]
        .get("result")
        .unwrap_or_else(|| panic!("{case}"))
}

fn option_ids(card: &Value) -> Vec<&str> {
    card["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|option| option["id"].as_str().unwrap())
        .collect()
}

async fn walkthrough(name: &'static str, bind: RouteBindRequest) -> Value {
    let phone = name == "phone";
    let fixture = fixture().await;
    let handler = fixture.handler.clone();
    let served = handler.clone();
    let mut daemon = ModuleHarness::start(
        |_| served,
        [
            OperatorAnswer::Refused {
                refusal: OperatorRefusal::Declined,
                reason: "declined".into(),
            },
            OperatorAnswer::Confirmed,
        ],
    )
    .await;
    // The daemon double opens the store again, so file only now.
    let route = daemon.bind_route(bind).await;
    let filed = requester(&handler, "consent.request", email_filing()).await;
    let id = result(&filed)["elicitation_id"].clone();
    let mut app = App {
        name,
        daemon,
        route,
    };

    let read = |features: Value| json!({"elicitationId": id, "clientFeatures": features});
    let list = app
        .call(
            "consent.list_pending",
            json!({"clientFeatures": new_features()}),
        )
        .await;
    let get = app.call("consent.get", read(new_features())).await;
    assert_eq!(result(&list)["records"], json!([result(&get)]));
    assert_eq!(option_ids(result(&get)), ["approve", ALWAYS, "deny"]);
    assert_eq!(result(&get)["options"][1]["require_presence"], true);
    assert!(result(&get).get("requirePresence").is_none());

    let old_list = app
        .call(
            "consent.list_pending",
            json!({"clientFeatures": old_features()}),
        )
        .await;
    let old_get = app.call("consent.get", read(old_features())).await;
    assert_eq!(option_ids(result(&old_get)), ["approve", "deny"]);
    let open = app.call("consent.preview_open", read(new_features())).await;
    let challenge = result(&open)["challenge"].clone();
    let answer = |choice: &str, features: Value| {
        json!({"elicitationId": id, "choiceId": choice, "clientFeatures": features,
            "previewChallenge": challenge})
    };
    let old_answer = app
        .call("consent.answer", answer(ALWAYS, old_features()))
        .await;
    assert_eq!(
        result(&old_answer)["code"],
        "elicitation_choice_not_offered"
    );
    assert!(app.confirms().is_empty());

    // The phone runs its own check and says so. For a Desktop, Approvals asks
    // the daemon; its first answer here is a decline.
    let unchecked = app
        .call("consent.answer", answer(ALWAYS, new_features()))
        .await;
    assert_eq!(result(&unchecked)["ok"], false);
    assert_eq!(result(&unchecked)["code"], "elicitation_presence_required");
    assert_eq!(result(&unchecked)["elicitation"]["state"], "pending");
    let mut params = answer(ALWAYS, new_features());
    if phone {
        params["userPresence"] = json!("verified");
    }
    let accepted = app.call("consent.answer", params).await;
    assert_eq!(result(&accepted)["ok"], true, "{accepted}");
    let settled = app.call("consent.get", read(new_features())).await;
    let old_settled = app.call("consent.get", read(old_features())).await;
    for card in [
        &result(&accepted)["elicitation"],
        result(&settled),
        result(&old_settled),
    ] {
        assert_eq!(card["answeredChoiceId"], ALWAYS);
        assert_eq!(card["presence"], "verified");
        assert_eq!(option_ids(card), ["approve", ALWAYS, "deny"]);
        assert!(card["options"][1].get("require_presence").is_none());
    }
    let read_back = requester(&handler, "consent.get", json!({"elicitation_id": id})).await;
    assert_eq!(result(&read_back)["answered_choice_id"], ALWAYS);
    assert_eq!(result(&read_back)["presence"], "verified");
    let confirms = app.confirms();
    assert_eq!(confirms.len(), if phone { 0 } else { 2 });
    for confirm in &confirms {
        assert_eq!(confirm["summary"], ALWAYS_LABEL);
    }
    app.daemon.shutdown().await;
    json!({
        "file": filed, "list": list, "get": get,
        "old_reader_list": old_list, "old_reader_get": old_get,
        "preview_open": open, "old_reader_answer_refused": old_answer,
        "answer_without_check_refused": unchecked, "answer": accepted,
        "operator_confirms": confirms,
        "settled_get": settled, "old_reader_settled_get": old_settled,
        "requester_get": read_back,
    })
}

/// "Send" on the same card asks for nothing on any route.
async fn send_without_check(name: &'static str, bind: RouteBindRequest) -> Value {
    let fixture = fixture().await;
    let handler = fixture.handler.clone();
    let served = handler.clone();
    let mut daemon = ModuleHarness::start(|_| served, []).await;
    // The daemon double opens the store again, so file only now.
    let route = daemon.bind_route(bind).await;
    let filed = requester(&handler, "consent.request", email_filing()).await;
    let id = result(&filed)["elicitation_id"].clone();
    let mut app = App {
        name,
        daemon,
        route,
    };
    let params = json!({"elicitationId": id, "clientFeatures": new_features()});
    let open = app.call("consent.preview_open", params.clone()).await;
    let mut params = params;
    params["choiceId"] = json!("approve");
    params["previewChallenge"] = result(&open)["challenge"].clone();
    let answer = app.call("consent.answer", params).await;
    assert_eq!(result(&answer)["ok"], true, "{answer}");
    let read_back = requester(&handler, "consent.get", json!({"elicitation_id": id})).await;
    assert_eq!(result(&read_back)["answered_choice_id"], "approve");
    assert!(result(&read_back).get("presence").is_none());
    assert!(app.confirms().is_empty());
    app.daemon.shutdown().await;
    json!({"file": filed, "preview_open": open, "answer": answer, "requester_get": read_back})
}

async fn filing_refusals() -> Value {
    let handler = fixture().await.handler.clone();
    let mut refusals = serde_json::Map::new();
    let mut cases: Vec<(&str, Value)> = Vec::new();
    for (name, value) in [("false", json!(false)), ("not_boolean", json!("true"))] {
        let mut body = email_filing();
        body["options"][1]["require_presence"] = value;
        cases.push((name, body));
    }
    let mut body = email_filing();
    body["options"][2]["require_presence"] = json!(true);
    cases.push(("on_decline", body));
    let mut body = email_filing();
    body["kind"] = json!("package");
    body.as_object_mut().unwrap().remove("transient_preview");
    body["options"][0].as_object_mut().unwrap().remove("once");
    cases.push(("on_other_kind", body));
    for (name, body) in cases {
        let case = requester(&handler, "consent.request", body).await;
        assert_eq!(
            case["reply"]["error"]["code"], "elicitation_invalid_request",
            "{name}"
        );
        refusals.insert(name.into(), case);
    }
    Value::Object(refusals)
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    [
        (
            "phone.json",
            walkthrough("phone", answer_routes::phone_bind()).await,
        ),
        (
            "paired-desktop.json",
            walkthrough("paired_desktop", answer_routes::paired_bind()).await,
        ),
        (
            "local-desktop.json",
            walkthrough("local_desktop", answer_routes::local_bind()).await,
        ),
        (
            "send-without-check.json",
            json!({
                "phone": send_without_check("phone", answer_routes::phone_bind()).await,
                "paired_desktop":
                    send_without_check("paired_desktop", answer_routes::paired_bind()).await,
                "local_desktop":
                    send_without_check("local_desktop", answer_routes::local_bind()).await,
            }),
        ),
        ("filing-refusals.json", filing_refusals().await),
    ]
    .into_iter()
    .map(|(name, value)| {
        let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
        bytes.push(b'\n');
        (name.into(), bytes)
    })
    .collect()
}
