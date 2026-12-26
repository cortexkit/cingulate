use std::{collections::BTreeMap, fs, sync::Arc, time::Duration};

use ck_cingulate::{Handler, Options, MODULE_ID};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal},
    RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    scope::{ScopeAttributes, ScopeKind, ScopeStamp},
    BindIdentity, Frame, FrameType, Principal, RouteTarget,
};

use crate::support::{self, worker::principal, AlfResolver, TestClock};

pub const CORPUS: &str = "sandbox-escape-desktop-v1";
const NOW: i64 = 1_800_000_000_000;

fn bind(channel: u16, epoch: u32, harness: &str, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(channel, epoch),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new(harness, "sample-session"),
    )
    .with_principal(principal)
}

async fn call(
    daemon: &mut ModuleHarness,
    route: RouteHandle,
    method: &str,
    params: Value,
) -> (FrameType, Value) {
    let request = json!({"method":method, "params":params});
    let frame = tokio::time::timeout(Duration::from_secs(5), async {
        let corr = daemon
            .send_request(route, serde_json::to_vec(&request).unwrap())
            .await;
        daemon.read_reply(route, corr).await
    })
    .await
    .expect("module reply");
    let kind = match frame.header.ty {
        FrameType::Response => "response",
        FrameType::Error => "error",
        other => panic!("expected a unary reply, got {other:?}"),
    };
    let body = if frame.header.ty == FrameType::Error {
        crate::support::historical_refusal(body(&frame))
    } else {
        crate::support::historical_reply(body(&frame))
    };
    let mut sample = request;
    sample["reply"] = json!({"frame_type":kind, "body":body});
    (frame.header.ty, sample)
}

fn body(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}

fn scripted_refusal(refusal: OperatorRefusal) -> Option<OperatorAnswer> {
    Some(OperatorAnswer::Refused {
        refusal,
        reason: "sample refusal".into(),
    })
}

fn filing(call_key: &str) -> Value {
    json!({"kind":"sandbox_escape", "sandbox_escape":{
        "call_key":call_key, "command":"printf '%s\\n' 'Garden inventory'",
        "cwd":"/example/orchard", "shell":"/example/bin/sh", "escapes_level":"standard",
        "background":false, "reason":"Show the inventory report in the example folder.",
        "expires_in_ms":600_000
    }})
}

async fn cases() -> Value {
    let cases = [
        (
            "run-once-confirmed",
            "run_once",
            Some(OperatorAnswer::Confirmed),
            true,
        ),
        (
            "run-once-declined",
            "run_once",
            scripted_refusal(OperatorRefusal::Declined),
            true,
        ),
        (
            "run-once-presence-unavailable",
            "run_once",
            scripted_refusal(OperatorRefusal::PresenceUnavailable),
            true,
        ),
        ("decline", "decline", None, false),
        ("run-once-without-presence", "run_once", None, false),
        (
            "always-programs-confirmed",
            "always_programs",
            Some(OperatorAnswer::Confirmed),
            true,
        ),
        (
            "always-programs-without-presence",
            "always_programs",
            None,
            false,
        ),
    ];
    let scratch = tempfile::tempdir().unwrap();
    let handler = Handler::new(Options {
        number_floor: Some(std::sync::Arc::new(|| 0)),
        data_home: scratch.path().to_str().unwrap().into(),
        sweep_timer: false,
        clock: Arc::new(TestClock::new(NOW)),
        resolver: Arc::new(AlfResolver),
        ..Options::default()
    });
    let mut daemon =
        ModuleHarness::start(|_| handler, cases.iter().filter_map(|case| case.2.clone())).await;
    let aft = daemon
        .bind_route(
            bind(3, 5, "aft", principal("aft")).with_scope(
                ScopeStamp::new(principal("prefrontal"), "sample-head", 7, ScopeKind::Head)
                    .with_attributes(ScopeAttributes::new().with_agent_id(Some("agent-alf".into())))
                    .with_owner_authorized(true),
            ),
        )
        .await;
    let desktop = daemon
        .bind_route(bind(17, 29, "local-desktop", Principal::Direct).with_peer(
            RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
        ))
        .await;

    let mut recorded = BTreeMap::new();
    for (name, choice, scripted_answer, require_presence) in cases {
        recorded.insert(
            name,
            record_case(
                &mut daemon,
                aft,
                desktop,
                name,
                choice,
                scripted_answer,
                require_presence,
            )
            .await,
        );
    }
    daemon.shutdown().await;
    assert_eq!(daemon.confirm_requests().count(), 4);
    json!(recorded)
}

async fn record_case(
    daemon: &mut ModuleHarness,
    aft: RouteHandle,
    desktop: RouteHandle,
    name: &str,
    choice: &str,
    scripted_answer: Option<OperatorAnswer>,
    require_presence: bool,
) -> Value {
    let mut params = filing(name);
    if require_presence {
        params["require_presence"] = json!(true);
    }
    let always = choice == "always_programs";
    let features = if always {
        params["sandbox_escape"]["always_programs"] = json!({
            "project_root":"/example/orchard", "programs":["/example/orchard/bin/inventory"]
        });
        json!(["sandbox-escape-approval", "sandbox-escape-always"])
    } else {
        json!(["sandbox-escape-approval"])
    };
    let (kind, filed) = call(daemon, aft, "consent.request", params).await;
    assert_eq!(kind, FrameType::Response, "{filed}");
    let id = filed["reply"]["body"]["result"]["elicitation_id"]
        .as_str()
        .unwrap();
    let previous_confirms = daemon.confirm_requests().count();
    let (kind, answer) = call(
        daemon,
        desktop,
        "consent.answer",
        json!({"elicitationId":id, "choiceId":choice, "clientFeatures":features}),
    )
    .await;
    let (get_kind, requester_get) =
        call(daemon, aft, "consent.get", json!({"elicitation_id":id})).await;
    assert_eq!(get_kind, FrameType::Response, "{requester_get}");
    let answer_body = &answer["reply"]["body"];
    let record = &requester_get["reply"]["body"]["result"];
    let refused = matches!(scripted_answer, Some(OperatorAnswer::Refused { .. }));
    if refused {
        assert_eq!(kind, FrameType::Error, "{name}");
        assert_eq!(
            answer_body["code"],
            "elicitation_sandbox_escape_approval_required"
        );
        assert_eq!(record["state"], "pending");
        assert!(record.get("answered_choice_id").is_none());
    } else {
        assert_eq!(kind, FrameType::Response, "{name}");
        assert_eq!(
            answer_body["result"]["elicitation"]["answeredChoiceId"],
            choice
        );
        assert_eq!(record["state"], "answered");
        assert_eq!(record["answered_choice_id"], choice);
        assert_eq!(record["answered_surface"], "operator_app");
    }
    if require_presence && !refused {
        assert_eq!(record["presence"], "verified");
    } else {
        assert!(record.get("presence").is_none());
    }
    assert_eq!(
        daemon.confirm_requests().count() - previous_confirms,
        usize::from(scripted_answer.is_some()),
        "unexpected number of computer checks in {name}",
    );

    let mut sample = json!({"answer":answer, "requester_get":requester_get});
    if matches!(scripted_answer, Some(OperatorAnswer::Confirmed)) {
        let (corr, _) = daemon.confirm_requests().nth(previous_confirms).unwrap();
        let frame = daemon
            .observed_frames()
            .iter()
            .find(|frame| {
                frame.header.channel == 0
                    && frame.header.ty == FrameType::Request
                    && frame.header.corr == corr
            })
            .expect("observed operator.confirm request");
        let confirm = body(frame);
        assert_eq!(
            confirm["summary"],
            if always {
                "Always allow the programs shown in Alfonso for this project, outside the sandbox"
            } else {
                "Run the command shown in Alfonso once, outside the sandbox"
            }
        );
        sample["operator_confirm"] = confirm;
    }
    sample
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let mut cases = serde_json::to_vec_pretty(&cases().await).unwrap();
    cases.push(b'\n');
    let mut files = BTreeMap::from([
        (
            "README.md",
            fs::read(support::corpus(CORPUS).join("README.md")).unwrap(),
        ),
        ("cases.json", cases),
    ]);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
