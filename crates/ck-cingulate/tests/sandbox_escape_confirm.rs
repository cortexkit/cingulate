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
    async fn start(
        answers: impl IntoIterator<Item = OperatorAnswer>,
        require_presence: bool,
    ) -> Self {
        let mut request = json!({"kind":"sandbox_escape", "sandbox_escape":{
            "call_key":"test-command", "command":"printf 'garden inventory'",
            "cwd":"/example", "shell":"/bin/sh", "escapes_level":"standard",
            "background":false, "reason":"Show the inventory", "expires_in_ms":600_000
        }});
        if require_presence {
            request["require_presence"] = json!(true);
        }
        Self::start_with_request(answers, request).await
    }

    async fn start_with_request(
        answers: impl IntoIterator<Item = OperatorAnswer>,
        request: Value,
    ) -> Self {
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
        let filed = result(call(&mut daemon, aft, "consent.request", request).await);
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

    async fn paired_app(&mut self) -> RouteHandle {
        self.daemon
            .bind_route(bind(
                21,
                33,
                "fed-app:fedca9876543210bfedca9876543210b",
                Principal::Reserved {
                    module_id: "callosum".into(),
                },
            ))
            .await
    }

    async fn production_phone(&mut self) -> RouteHandle {
        self.daemon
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
async fn desktop_approvals_prompt_once_only_when_the_card_requires_presence() {
    for choice in ["run_once", "always_programs"] {
        for require_presence in [false, true] {
            let mut request = always_request();
            if require_presence {
                request["require_presence"] = json!(true);
            }
            let mut fixture =
                Fixture::start_with_request([OperatorAnswer::Confirmed], request).await;
            let desktop = fixture.desktop().await;
            let params = if choice == "always_programs" {
                let mut params = always_answer_params(&fixture.id);
                params["includeWorktrees"] = json!(false);
                params
            } else {
                json!({"elicitationId":fixture.id, "choiceId":choice, "clientFeatures":["sandbox-escape-approval"]})
            };
            let reply = result(
                call(
                    &mut fixture.daemon,
                    desktop,
                    "consent.answer",
                    params.clone(),
                )
                .await,
            );
            assert_eq!(reply["ok"], true, "{reply}");
            assert_eq!(reply["alreadyAnswered"], false);
            assert_eq!(reply["elicitation"]["answeredChoiceId"], choice);
            assert_eq!(reply["elicitation"]["answeredSurface"], "operator_app");
            let expected_checks = usize::from(require_presence);
            assert_eq!(
                fixture.daemon.confirm_requests().count(),
                expected_checks,
                "{choice}, require_presence={require_presence}"
            );
            let record = fixture.requester_record().await;
            assert_eq!(record["state"], "answered");
            assert_eq!(record["answered_choice_id"], choice);
            assert_eq!(record["answered_surface"], "operator_app");
            assert_eq!(
                record.get("presence").and_then(Value::as_str),
                require_presence.then_some("verified")
            );

            let replay = result(call(&mut fixture.daemon, desktop, "consent.answer", params).await);
            assert_eq!(replay["alreadyAnswered"], true);
            fixture.daemon.shutdown().await;
            assert_eq!(fixture.daemon.confirm_requests().count(), expected_checks);
        }
    }
}

#[tokio::test]
async fn refused_desktop_confirmation_does_not_grant_and_can_be_retried() {
    let refused = |refusal, reason: &str| OperatorAnswer::Refused {
        refusal,
        reason: reason.into(),
    };
    let mut answers: Vec<_> = [
        OperatorRefusal::Declined,
        OperatorRefusal::PresenceUnavailable,
        OperatorRefusal::SummaryInvalid,
        OperatorRefusal::NotPermitted,
    ]
    .map(|refusal| refused(refusal, "scripted refusal"))
    .into();
    // The client gives each of these reasons its own error. None may count as
    // an approval or change the reply.
    answers.extend(
        [
            "timeout",
            "timed_out",
            "operator_prompt_setup_required",
            "module_limit",
            "queue_full",
            "provider_stuck",
            "app_only",
            "no_key",
            "not_connected",
            "withdrawn",
        ]
        .map(|reason| refused(OperatorRefusal::PresenceUnavailable, reason)),
    );
    let refusals = answers.len();
    answers.push(OperatorAnswer::Confirmed);
    let mut fixture = Fixture::start(answers, true).await;
    let desktop = fixture.desktop().await;
    for attempt in 1..=refusals {
        let frame = fixture.answer(desktop, "run_once").await;
        assert_eq!(frame.header.ty, FrameType::Error);
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["code"], "elicitation_sandbox_escape_approval_required");
        assert_eq!(
            body["message"],
            "The command didn't run. Verifying it's you didn't complete."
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
    assert_eq!(fixture.daemon.confirm_requests().count(), refusals + 1);
    fixture.daemon.shutdown().await;
}

#[tokio::test]
async fn desktop_confirmation_wire_has_fixed_summary_and_no_shortcut_fields() {
    let mut fixture = Fixture::start([OperatorAnswer::Confirmed], true).await;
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
    let mut fixture = Fixture::start([], false).await;
    let phone = fixture.production_phone().await;
    let answer = result(fixture.answer(phone, "run_once").await);
    assert_eq!(answer["elicitation"]["answeredChoiceId"], "run_once");
    fixture.daemon.shutdown().await;
    assert_eq!(fixture.daemon.confirm_requests().count(), 0);
}

#[tokio::test]
async fn desktop_decline_does_not_request_computer_confirmation() {
    for require_presence in [false, true] {
        let mut fixture = Fixture::start([], require_presence).await;
        let desktop = fixture.desktop().await;
        let answer = result(fixture.answer(desktop, "decline").await);
        assert_eq!(answer["elicitation"]["answeredChoiceId"], "decline");
        fixture.daemon.shutdown().await;
        assert_eq!(fixture.daemon.confirm_requests().count(), 0);
    }
}

fn assert_paired_app_prompt(daemon: &ModuleHarness, summary: &str, count: usize) {
    assert_eq!(daemon.confirm_requests().count(), count);
    let (corr, _) = daemon.confirm_requests().last().unwrap();
    let request = daemon
        .observed_frames()
        .iter()
        .find(|frame| {
            frame.header.channel == 0
                && frame.header.ty == FrameType::Request
                && frame.header.corr == corr
        })
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&request.body).unwrap(),
        json!({"op":"operator.confirm", "summary":summary, "route_channel":21, "route_epoch":33})
    );
}

#[tokio::test]
async fn paired_app_presence_requires_daemon_confirmation() {
    let mut request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
    ))
    .unwrap();
    request["require_presence"] = json!(true);
    let mut fixture = Fixture::start_with_request(
        [
            OperatorAnswer::Refused {
                refusal: OperatorRefusal::Declined,
                reason: "scripted decline".into(),
            },
            OperatorAnswer::Refused {
                refusal: OperatorRefusal::PresenceUnavailable,
                reason: "no_key".into(),
            },
            OperatorAnswer::Refused {
                refusal: OperatorRefusal::PresenceUnavailable,
                reason: "timeout".into(),
            },
            OperatorAnswer::Confirmed,
        ],
        request,
    )
    .await;
    let app = fixture.paired_app().await;
    for attempt in 1..=3 {
        let reply = result(call(
            &mut fixture.daemon,
            app,
            "consent.answer",
            json!({"elicitationId":fixture.id,"choiceId":"allow_once","userPresence":"verified"}),
        ).await);
        assert_eq!(reply["code"], "elicitation_presence_required");
        assert_eq!(reply["elicitation"]["state"], "pending");
        assert_paired_app_prompt(&fixture.daemon, "Allow app access", attempt);
        assert_eq!(fixture.requester_record().await["state"], "pending");
    }
    let approved = result(fixture.answer(app, "allow_once").await);
    assert_eq!(approved["ok"], true, "{approved}");
    assert_eq!(approved["elicitation"]["answeredChoiceId"], "allow_once");
    assert_eq!(approved["elicitation"]["presence"], "verified");
    assert_paired_app_prompt(&fixture.daemon, "Allow app access", 4);
    assert_eq!(fixture.requester_record().await["state"], "answered");
    fixture.daemon.shutdown().await;
}

#[tokio::test]
async fn paired_app_presence_is_verified_for_permission_cards() {
    let request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/tool-permission-v1/user-open-request.json"
    ))
    .unwrap();
    let mut params = request["params"].clone();
    params["require_presence"] = json!(true);
    let mut fixture = Fixture::start_with_request([OperatorAnswer::Confirmed], params).await;
    let app = fixture.paired_app().await;
    let approved = result(fixture.answer(app, "allow_once").await);
    assert_eq!(approved["ok"], true, "{approved}");
    assert_eq!(approved["elicitation"]["presence"], "verified");
    assert_paired_app_prompt(&fixture.daemon, "Approve the request shown in Alfonso", 1);
    fixture.daemon.shutdown().await;
}

/// The daemon opens no window for a summary with such a character, so the person
/// could never confirm a card that names somebody in Arabic.
#[tokio::test]
async fn the_daemon_never_gets_a_direction_mark_from_a_title() {
    let mut params: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
    ))
    .unwrap();
    params["title"] = json!("Emails to \u{61c}زوي");
    params["require_presence"] = json!(true);
    let mut fixture = Fixture::start_with_request([OperatorAnswer::Confirmed], params).await;
    let app = fixture.paired_app().await;
    let approved = result(fixture.answer(app, "allow_once").await);
    assert_eq!(approved["ok"], true, "{approved}");
    assert_eq!(approved["elicitation"]["title"], "Emails to \u{61c}زوي");
    assert_paired_app_prompt(&fixture.daemon, "Emails to  زوي", 1);
    fixture.daemon.shutdown().await;
}

#[tokio::test]
async fn paired_app_run_once_needs_the_check_exactly_when_the_card_asks_for_it() {
    let mut fixture = Fixture::start([], false).await;
    let app = fixture.paired_app().await;
    let approved = result(fixture.answer(app, "run_once").await);
    assert_eq!(approved["elicitation"]["answeredChoiceId"], "run_once");
    assert_eq!(approved["elicitation"].get("presence"), None);
    fixture.daemon.shutdown().await;
    assert_eq!(fixture.daemon.confirm_requests().count(), 0);

    let mut fixture = Fixture::start(
        [
            OperatorAnswer::Refused {
                refusal: OperatorRefusal::PresenceUnavailable,
                reason: "no_key".into(),
            },
            OperatorAnswer::Confirmed,
        ],
        true,
    )
    .await;
    let app = fixture.paired_app().await;
    let refused = result(fixture.answer(app, "run_once").await);
    assert_eq!(refused["code"], "elicitation_presence_required");
    assert_eq!(fixture.requester_record().await["state"], "pending");
    let summary = "Run the command shown in Alfonso once, outside the sandbox";
    assert_paired_app_prompt(&fixture.daemon, summary, 1);
    let approved = result(fixture.answer(app, "run_once").await);
    assert_eq!(approved["ok"], true, "{approved}");
    assert_eq!(approved["elicitation"]["answeredChoiceId"], "run_once");
    assert_paired_app_prompt(&fixture.daemon, summary, 2);
    assert_eq!(fixture.requester_record().await["state"], "answered");
    fixture.daemon.shutdown().await;
}

fn always_request() -> Value {
    json!({"kind":"sandbox_escape", "sandbox_escape":{
        "call_key":"always-test", "command":"printf 'garden inventory'",
        "cwd":"/example", "shell":"/bin/sh", "escapes_level":"standard",
        "background":false, "reason":"Show the inventory", "expires_in_ms":600_000,
        "always_programs":{"project_root":"/example", "programs":["/example/inventory"], "worktrees":["/example-spring"]}
    }})
}

fn always_answer_params(id: &str) -> Value {
    json!({
        "elicitationId":id, "choiceId":"always_programs",
        "clientFeatures":["sandbox-escape-approval", "sandbox-escape-always"]
    })
}

#[tokio::test]
async fn production_phone_always_programs_does_not_request_computer_confirmation() {
    for require_presence in [false, true] {
        let mut request = always_request();
        if require_presence {
            request["require_presence"] = json!(true);
        }
        let mut fixture = Fixture::start_with_request([], request).await;
        let phone = fixture.production_phone().await;
        let mut params = always_answer_params(&fixture.id);
        params["includeWorktrees"] = json!(false);
        if require_presence {
            params["userPresence"] = json!("verified");
        }
        let approved = result(call(&mut fixture.daemon, phone, "consent.answer", params).await);
        assert_eq!(
            approved["elicitation"]["answeredChoiceId"],
            "always_programs"
        );
        if require_presence {
            assert_eq!(approved["elicitation"]["presence"], "verified");
        }
        fixture.daemon.shutdown().await;
        assert_eq!(fixture.daemon.confirm_requests().count(), 0);
    }
}

#[tokio::test]
async fn always_programs_uses_the_run_once_confirmation_route_for_each_desktop() {
    for paired in [false, true] {
        let mut request = always_request();
        request["require_presence"] = json!(true);
        let mut fixture = Fixture::start_with_request(
            [
                OperatorAnswer::Refused {
                    refusal: OperatorRefusal::Declined,
                    reason: "scripted refusal".into(),
                },
                OperatorAnswer::Confirmed,
            ],
            request,
        )
        .await;
        let summary =
            "Always allow the programs shown in Alfonso for this project, outside the sandbox";
        let (route, channel, epoch) = if paired {
            (fixture.paired_app().await, 21, 33)
        } else {
            (fixture.desktop().await, 17, 29)
        };
        let mut params = always_answer_params(&fixture.id);
        let invalid = call(&mut fixture.daemon, route, "consent.answer", params.clone()).await;
        assert_eq!(invalid.header.ty, FrameType::Error);
        assert_eq!(
            serde_json::from_slice::<Value>(&invalid.body).unwrap()["code"],
            "elicitation_invalid_choice"
        );
        assert_eq!(fixture.daemon.confirm_requests().count(), 0);

        params["includeWorktrees"] = json!(true);
        let refused = call(&mut fixture.daemon, route, "consent.answer", params.clone()).await;
        if paired {
            assert_eq!(result(refused)["code"], "elicitation_presence_required");
        } else {
            assert_eq!(refused.header.ty, FrameType::Error);
            assert_eq!(
                serde_json::from_slice::<Value>(&refused.body).unwrap()["code"],
                "elicitation_sandbox_escape_approval_required"
            );
        }
        assert_eq!(fixture.daemon.confirm_requests().count(), 1);
        assert_eq!(fixture.requester_record().await["state"], "pending");

        let approved = result(call(&mut fixture.daemon, route, "consent.answer", params).await);
        assert_eq!(
            approved["elicitation"]["answeredChoiceId"],
            "always_programs"
        );
        assert_eq!(fixture.requester_record().await["include_worktrees"], true);
        assert_eq!(fixture.daemon.confirm_requests().count(), 2);
        for (corr, _) in fixture.daemon.confirm_requests() {
            let frame = fixture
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
                serde_json::from_slice::<Value>(&frame.body).unwrap(),
                json!({
                    "op":"operator.confirm", "route_channel":channel, "route_epoch":epoch,
                    "summary":summary
                })
            );
        }
        fixture.daemon.shutdown().await;
    }
}
