use std::time::Duration;

use ck_cingulate::{Handler, Options, MODULE_ID};
use serde_json::{json, Value};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal},
    RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Frame, FrameType, Principal, RouteTarget,
};
use tempfile::TempDir;

struct Fixture {
    daemon: ModuleHarness,
    aft: RouteHandle,
    id: String,
    _scratch: TempDir,
}

fn bind(channel: u16, epoch: u32, harness: &str, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(channel, epoch),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new(harness, "test-session"),
    )
    .with_principal(principal)
}

impl Fixture {
    async fn start(answers: impl IntoIterator<Item = OperatorAnswer>) -> Self {
        let scratch = tempfile::tempdir().unwrap();
        let handler = Handler::new(Options {
            data_home: scratch.path().to_str().unwrap().into(),
            sweep_timer: false,
            ..Options::default()
        });
        let mut daemon = ModuleHarness::start(|_| handler, answers).await;
        let scope = serde_json::from_value(json!({
            "owner": {"kind":"reserved", "module_id":"prefrontal"},
            "ref": "test-head",
            "scope_epoch": 1,
            "kind": "head",
            "attributes": {"agent_id":"test-agent"},
            "owner_authorized": true
        }))
        .unwrap();
        let aft = daemon
            .bind_route(
                bind(
                    3,
                    5,
                    "aft",
                    Principal::Reserved {
                        module_id: "aft".into(),
                    },
                )
                .with_scope(scope),
            )
            .await;
        let filed = result(
            call(
                &mut daemon,
                aft,
                "consent.request",
                json!({"kind":"sandbox_escape", "sandbox_escape":{
                    "call_key":"test-command", "command":"printf 'garden inventory'",
                    "cwd":"/example", "shell":"/bin/sh", "escapes_level":"standard",
                    "background":false, "reason":"Show the inventory", "expires_in_ms":600_000
                }}),
            )
            .await,
        );
        Self {
            daemon,
            aft,
            id: filed["elicitation_id"].as_str().unwrap().into(),
            _scratch: scratch,
        }
    }

    async fn desktop(&mut self) -> RouteHandle {
        self.daemon
            .bind_route(
                bind(17, 29, "local-desktop", Principal::Direct).with_peer(
                    RouteBindPeer::new()
                        .with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
                ),
            )
            .await
    }

    async fn answer(&mut self, route: RouteHandle, choice: &str) -> Frame {
        call(
            &mut self.daemon,
            route,
            "consent.answer",
            json!({"elicitationId":self.id, "choiceId":choice, "clientFeatures":["sandbox-escape-approval"]}),
        )
        .await
    }

    async fn requester_record(&mut self) -> Value {
        result(
            call(
                &mut self.daemon,
                self.aft,
                "consent.get",
                json!({"elicitation_id":self.id}),
            )
            .await,
        )
    }
}

async fn call(
    daemon: &mut ModuleHarness,
    route: RouteHandle,
    method: &str,
    params: Value,
) -> Frame {
    let body = serde_json::to_vec(&json!({"method":method, "params":params})).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        let corr = daemon.send_request(route, body).await;
        daemon.read_reply(route, corr).await
    })
    .await
    .expect("module reply")
}

fn result(frame: Frame) -> Value {
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(frame.header.ty, FrameType::Response, "{body}");
    body["result"].clone()
}

#[tokio::test]
async fn desktop_run_once_settles_after_confirmation() {
    let mut fixture = Fixture::start([OperatorAnswer::Confirmed]).await;
    let desktop = fixture.desktop().await;
    let reply = result(fixture.answer(desktop, "run_once").await);
    assert_eq!(reply["ok"], true);
    assert_eq!(reply["alreadyAnswered"], false);
    assert_eq!(reply["elicitation"]["answeredChoiceId"], "run_once");
    assert_eq!(fixture.daemon.confirm_requests().count(), 1);
    let record = fixture.requester_record().await;
    assert_eq!(record["state"], "answered");
    assert_eq!(record["answered_choice_id"], "run_once");

    let replay = result(fixture.answer(desktop, "run_once").await);
    assert_eq!(replay["alreadyAnswered"], true);
    fixture.daemon.shutdown().await;
    assert_eq!(fixture.daemon.confirm_requests().count(), 1);
}

#[tokio::test]
async fn refused_desktop_confirmation_does_not_grant_and_can_be_retried() {
    let mut answers: Vec<_> = [
        OperatorRefusal::Declined,
        OperatorRefusal::PresenceUnavailable,
        OperatorRefusal::SummaryInvalid,
        OperatorRefusal::NotPermitted,
    ]
    .map(|refusal| OperatorAnswer::Refused {
        refusal,
        reason: "scripted refusal".into(),
    })
    .into();
    answers.push(OperatorAnswer::Confirmed);
    let mut fixture = Fixture::start(answers).await;
    let desktop = fixture.desktop().await;
    for attempt in 1..=4 {
        let frame = fixture.answer(desktop, "run_once").await;
        assert_eq!(frame.header.ty, FrameType::Error);
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["code"], "elicitation_sandbox_escape_approval_required");
        assert_eq!(
            body["message"],
            "The computer's check didn't confirm; the command didn't run"
        );
        assert_eq!(fixture.daemon.confirm_requests().count(), attempt);
        let record = fixture.requester_record().await;
        assert_eq!(record["state"], "pending");
        assert!(record.get("answered_choice_id").is_none());
        let feed = result(
            call(
                &mut fixture.daemon,
                fixture.aft,
                "consent.answers",
                json!({"since":0}),
            )
            .await,
        );
        assert_eq!(feed["records"], json!([]));
    }
    assert_eq!(
        result(fixture.answer(desktop, "run_once").await)["ok"],
        true
    );
    assert_eq!(fixture.daemon.confirm_requests().count(), 5);
    fixture.daemon.shutdown().await;
}

#[tokio::test]
async fn desktop_confirmation_wire_has_fixed_summary_and_no_shortcut_fields() {
    let mut fixture = Fixture::start([OperatorAnswer::Confirmed]).await;
    let desktop = fixture.desktop().await;
    result(fixture.answer(desktop, "run_once").await);
    let (corr, _) = fixture.daemon.confirm_requests().next().unwrap();
    let confirm = fixture
        .daemon
        .observed_frames()
        .iter()
        .find(|frame| {
            frame.header.channel == 0
                && frame.header.ty == FrameType::Request
                && frame.header.corr == corr
        })
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&confirm.body).unwrap(),
        json!({
            "op": "operator.confirm",
            "summary": "Run the command shown in Alfonso once, outside the sandbox",
            "route_channel": 17,
            "route_epoch": 29
        })
    );
    fixture.daemon.shutdown().await;
}

#[tokio::test]
async fn production_phone_run_once_does_not_request_computer_confirmation() {
    let mut fixture = Fixture::start([]).await;
    let phone = fixture
        .daemon
        .bind_route(
            bind(
                19,
                31,
                "fed-phone:48ec112eb467c1045fbd00e05cc64f67",
                Principal::Reserved {
                    module_id: "callosum".into(),
                },
            )
            .with_peer(RouteBindPeer::new().with_peer_build(Some("production".into()))),
        )
        .await;
    let answer = result(fixture.answer(phone, "run_once").await);
    assert_eq!(answer["elicitation"]["answeredChoiceId"], "run_once");
    fixture.daemon.shutdown().await;
    assert_eq!(fixture.daemon.confirm_requests().count(), 0);
}

#[tokio::test]
async fn desktop_decline_does_not_request_computer_confirmation() {
    let mut fixture = Fixture::start([]).await;
    let desktop = fixture.desktop().await;
    let answer = result(fixture.answer(desktop, "decline").await);
    assert_eq!(answer["elicitation"]["answeredChoiceId"], "decline");
    fixture.daemon.shutdown().await;
    assert_eq!(fixture.daemon.confirm_requests().count(), 0);
}
