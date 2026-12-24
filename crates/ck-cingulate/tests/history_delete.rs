//! Deleting the history of answers always asks for "Verify it's you".
use std::{
    sync::atomic::{AtomicU16, Ordering},
    time::Duration,
};

use ck_cingulate::{Handler, Options, MODULE_ID};
use serde_json::{json, Value};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal},
    RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, FrameType, Principal, RouteTarget,
};

const PHONE: &str = "48ec112eb467c1045fbd00e05cc64f67";

fn bind(harness: &str, principal: &str) -> RouteBindRequest {
    let principal = match principal {
        "direct" => Principal::Direct,
        module => Principal::Reserved {
            module_id: module.into(),
        },
    };
    // The daemon gives every route a channel of its own.
    static CHANNEL: AtomicU16 = AtomicU16::new(1);
    RouteBindRequest::new(
        RouteHandle::detached(CHANNEL.fetch_add(1, Ordering::Relaxed), 29),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new(harness, "test-session"),
    )
    .with_principal(principal)
}

fn phone(build: Option<&str>) -> RouteBindRequest {
    bind(&format!("fed-phone:{PHONE}"), "callosum")
        .with_peer(RouteBindPeer::new().with_peer_build(build.map(str::to_owned)))
}

fn desktops() -> [RouteBindRequest; 2] {
    let app = OperatorApp::new("alfonso-desktop", 5);
    [
        bind("local-desktop", "direct")
            .with_peer(RouteBindPeer::new().with_operator_app(Some(app))),
        bind("fed-app:fedca9876543210bfedca9876543210b", "callosum"),
    ]
}

async fn call(
    daemon: &mut ModuleHarness,
    route: RouteHandle,
    method: &str,
    params: Value,
) -> Value {
    let body = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        let corr = daemon.send_request(route, body).await;
        daemon.read_reply(route, corr).await
    })
    .await
    .expect("a reply");
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    match reply.header.ty {
        FrameType::Response => body["result"].clone(),
        _ => body,
    }
}

/// File a card, decline it, and try to delete the history from `caller`. Returns
/// the reply, what is in the history then, and the questions that were asked.
async fn delete(
    caller: RouteBindRequest,
    params: Value,
    answers: Vec<OperatorAnswer>,
) -> (Value, Vec<Value>, Vec<Value>) {
    let scratch = tempfile::tempdir().unwrap();
    let handler = Handler::new(Options {
        data_home: scratch.path().to_str().unwrap().into(),
        sweep_timer: false,
        ..Options::default()
    });
    let mut daemon = ModuleHarness::start(|_| handler, answers).await;
    let requester = daemon.bind_route(bind("terminal", "direct")).await;
    let phone = daemon.bind_route(phone(Some("production"))).await;
    let card: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
    ))
    .unwrap();
    let filed = call(&mut daemon, requester, "consent.request", card).await;
    let params_of_answer = json!({"elicitationId":filed["elicitation_id"],"choiceId":"deny"});
    let answered = call(&mut daemon, phone, "consent.answer", params_of_answer).await;
    assert_eq!(answered["ok"], true, "{answered}");

    let caller = daemon.bind_route(caller).await;
    let reply = call(&mut daemon, caller, "consent.history_delete", params).await;
    let page = call(&mut daemon, phone, "consent.history", json!({})).await;
    daemon.shutdown().await;
    let asked: Vec<_> = daemon.confirm_requests().map(|(corr, _)| corr).collect();
    let questions = daemon
        .observed_frames()
        .iter()
        .filter(|frame| frame.header.ty == FrameType::Request && asked.contains(&frame.header.corr))
        .filter(|frame| frame.header.channel == 0)
        .map(|frame| serde_json::from_slice(&frame.body).unwrap())
        .collect();
    (
        reply,
        page["entries"].as_array().unwrap().clone(),
        questions,
    )
}

fn kinds(entries: &[Value]) -> Vec<&str> {
    let kinds = entries.iter().map(|entry| entry["kind"].as_str().unwrap());
    kinds.collect()
}

#[tokio::test]
async fn a_phone_sends_the_mark_of_its_own_check() {
    let verified = json!({"userPresence":"verified"});
    let (reply, left, asked) = delete(phone(Some("production")), verified.clone(), vec![]).await;
    assert_eq!(reply, json!({"deleted":1}));
    assert_eq!(kinds(&left), ["history_deleted"]);
    assert_eq!(left[0]["summary"], "History deleted");
    let by = json!({"kind":"person","device":PHONE,"verified":true});
    assert_eq!(left[0]["answeredBy"], by);
    assert!(asked.is_empty());

    // Without the mark, and from a build that can't vouch for it.
    for (caller, params) in [
        (phone(Some("production")), json!({})),
        (phone(Some("production")), json!({"userPresence":"tap"})),
        (phone(Some("development")), verified.clone()),
        (phone(None), verified),
    ] {
        let (reply, left, asked) = delete(caller, params, vec![]).await;
        assert_eq!(reply["code"], "elicitation_presence_required", "{reply}");
        assert_eq!(kinds(&left), ["consent"]);
        assert!(asked.is_empty());
    }
}

#[tokio::test]
async fn a_desktop_is_asked_by_the_computer_in_hand() {
    for desktop in desktops() {
        let yes = vec![OperatorAnswer::Confirmed];
        let (reply, left, asked) = delete(desktop.clone(), json!({}), yes).await;
        assert_eq!(reply, json!({"deleted":1}));
        assert_eq!(kinds(&left), ["history_deleted"]);
        assert_eq!(left[0]["answeredBy"]["verified"], true);
        assert_eq!(asked.len(), 1);
        let question = "Delete the history of answers on this computer?";
        assert_eq!(asked[0]["summary"], question);
        // Naming an operation would let the daemon answer without a check.
        assert!(asked[0].get("operation").is_none(), "{}", asked[0]);

        let no = vec![OperatorAnswer::Refused {
            refusal: OperatorRefusal::Declined,
            reason: "declined".into(),
        }];
        // The mark of a phone counts for nothing here.
        let params = json!({"userPresence":"verified"});
        let (reply, left, _) = delete(desktop, params, no).await;
        assert_eq!(reply["code"], "elicitation_presence_required", "{reply}");
        assert_eq!(kinds(&left), ["consent"]);
    }
}

#[tokio::test]
async fn nobody_else_may_delete_it() {
    for caller in [
        bind("terminal", "direct"),
        bind("aft", "aft"),
        bind("core", "prefrontal-core"),
        bind(&format!("fed-sim:{PHONE}"), "callosum"),
    ] {
        let params = json!({"userPresence":"verified"});
        let (reply, left, asked) = delete(caller, params, vec![]).await;
        assert_eq!(reply["code"], "elicitation_operator_required", "{reply}");
        assert_eq!(kinds(&left), ["consent"]);
        assert!(asked.is_empty());
    }
}
