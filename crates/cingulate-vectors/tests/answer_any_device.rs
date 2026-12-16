mod support;

use std::{collections::BTreeMap, fs, time::Duration};

use ck_cingulate::{Stamp, MODULE_ID};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer},
    HandlerOutcome, RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    scope::{
        FederatedAttributes, FederatedPeerClass, ParentState, ScopeAttributes, ScopeKind,
        ScopeStamp,
    },
    BindIdentity, FrameType, Principal, RouteTarget,
};

const CORPUS: &str = "answer-any-device-v1";
const DEVICE: &str = "11111111111111111111111111111111";
const STORE_INSTANCE: &str = "0123456789abcdef0123456789abcdef";

fn filer_stamp() -> Stamp {
    support::stamp("direct")
}

fn local_bind() -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(17, 1),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new("local-desktop", "sample-session"),
    )
    .with_principal(Principal::Direct)
    .with_peer(RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))))
}

fn paired_bind() -> RouteBindRequest {
    let callosum = support::worker::principal("callosum");
    let scope = ScopeStamp::new(callosum.clone(), "sample-pair", 1, ScopeKind::Federated)
        .with_attributes(
            ScopeAttributes::new().with_federated(Some(FederatedAttributes::new(
                FederatedPeerClass::App,
                DEVICE.into(),
                "sample-pair".into(),
                "Example device".into(),
            ))),
        )
        .with_parent_state(Some(ParentState::Linked));
    RouteBindRequest::new(
        RouteHandle::detached(19, 3),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new(format!("fed-app:{DEVICE}"), "sample-session"),
    )
    .with_principal(callosum)
    .with_scope(scope)
}

fn phone_bind() -> RouteBindRequest {
    let callosum = support::worker::principal("callosum");
    let scope = ScopeStamp::new(callosum.clone(), "sample-pair", 1, ScopeKind::Federated)
        .with_attributes(
            ScopeAttributes::new().with_federated(Some(FederatedAttributes::new(
                FederatedPeerClass::Phone,
                DEVICE.into(),
                "sample-pair".into(),
                "Example device".into(),
            ))),
        )
        .with_parent_state(Some(ParentState::Linked));
    RouteBindRequest::new(
        RouteHandle::detached(21, 3),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new(format!("fed-phone:{DEVICE}"), "sample-session"),
    )
    .with_principal(callosum)
    .with_scope(scope)
    .with_peer(RouteBindPeer::new().with_peer_build(Some("production".into())))
}

fn request_envelope(method: &str, params: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"method": method, "params": params})).unwrap()
}

async fn capture_daemon(
    files: &mut BTreeMap<String, Vec<u8>>,
    case: &str,
    step: &str,
    daemon: &mut ModuleHarness,
    route: RouteHandle,
    method: &str,
    params: Value,
) -> Value {
    let request = request_envelope(method, params);
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        let corr = daemon.send_request(route, request.clone()).await;
        daemon.read_reply(route, corr).await
    })
    .await
    .unwrap_or_else(|_| panic!("{case}/{step}: module did not reply"));
    assert_eq!(
        reply.header.ty,
        FrameType::Response,
        "{case}/{step}: {:?}",
        reply.body
    );
    files.insert(format!("{case}-{step}-request.json"), request);
    files.insert(format!("{case}-{step}-reply.json"), reply.body.to_vec());
    serde_json::from_slice::<Value>(&reply.body).unwrap()["result"].clone()
}

/// Record a requester op through the real handler: successes as `-reply.json`
/// response bytes, transport refusals as `-refusal.json` code/message pairs.
async fn capture_requester(
    files: &mut BTreeMap<String, Vec<u8>>,
    handler: &ck_cingulate::Handler,
    stamp: &Stamp,
    name: &str,
    method: &str,
    params: Value,
) -> Value {
    let request = request_envelope(method, params);
    files.insert(format!("{name}-request.json"), request.clone());
    match tokio::time::timeout(
        Duration::from_secs(5),
        handler.handle_stamped(stamp, &request),
    )
    .await
    .expect("answer-any-device vector op did not reply")
    {
        HandlerOutcome::Response(bytes) => {
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            files.insert(format!("{name}-reply.json"), bytes);
            value["result"].clone()
        }
        HandlerOutcome::Error { code, message } => {
            files.insert(
                format!("{name}-refusal.json"),
                serde_json::to_vec(&json!({"code": code, "message": message})).unwrap(),
            );
            Value::Null
        }
        other => panic!("{name}: unexpected outcome {other:?}"),
    }
}

fn ordinary_filing() -> Value {
    let mut params = support::app_body();
    params["require_presence"] = json!(true);
    assert_eq!(params["kind"], json!("consent"));
    assert!(params.get("at_console").is_none());
    params
}

fn pin_store(data_home: &str, case: &str) {
    let cingulate_store::StorageBackend::Sqlite { path } =
        cingulate_store::storage_descriptor(None, data_home).backend
    else {
        unreachable!("fallback storage is SQLite");
    };
    let updated = rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE cingulate_change_log SET instance=?1 WHERE singleton=1",
            [STORE_INSTANCE],
        )
        .unwrap();
    assert_eq!(updated, 1, "{case} pin failed");
}
async fn record_phone_case(files: &mut BTreeMap<String, Vec<u8>>) {
    let prefix = "phone";
    let params = ordinary_filing();
    let scratch = tempfile::tempdir().unwrap();
    let data_home = scratch.path().to_str().unwrap().to_owned();
    let handler = ck_cingulate::Handler::new(ck_cingulate::Options {
        data_home: data_home.clone(),
        sweep_timer: false,
        clock: std::sync::Arc::new(support::TestClock::new(support::NOW)),
        ..Default::default()
    });
    let mut daemon = ModuleHarness::start(|_| handler.clone(), [OperatorAnswer::Confirmed]).await;
    let phone_route = daemon.bind_route(phone_bind()).await;
    pin_store(&data_home, prefix);

    let filer = filer_stamp();
    let filed = capture_requester(
        files,
        &handler,
        &filer,
        &format!("{prefix}-filing"),
        "consent.request",
        params.clone(),
    )
    .await;
    let id = filed["elicitation_id"].as_str().unwrap().to_owned();
    assert_eq!(id, "el_1", "{prefix}");

    let card = capture_daemon(
        files,
        prefix,
        "get",
        &mut daemon,
        phone_route,
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await;
    assert_eq!(card["state"], "pending", "{prefix}");
    assert_eq!(card["requirePresence"], true, "{prefix}");
    assert!(card.get("atConsole").is_none(), "{prefix}");
    assert_eq!(card["scope"], params["scope"], "{prefix}");
    assert_eq!(card["target"], params["target"], "{prefix}");

    let approved = capture_daemon(
        files,
        prefix,
        "answer",
        &mut daemon,
        phone_route,
        "consent.answer",
        json!({"elicitationId": id, "choiceId": "allow_once", "userPresence": "verified"}),
    )
    .await;
    assert_eq!(approved["ok"], true, "{prefix}: {approved}");
    let settled = &approved["elicitation"];
    assert_eq!(settled["state"], "answered", "{prefix}");
    assert_eq!(settled["answeredChoiceId"], "allow_once", "{prefix}");
    assert_eq!(settled["presence"], "verified", "{prefix}");
    assert_eq!(settled["answeredDevice"], DEVICE, "{prefix}");
    assert!(
        daemon.confirm_requests().next().is_none(),
        "{prefix} phone must not prompt"
    );

    let after = capture_requester(
        files,
        &handler,
        &filer,
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_eq!(after["state"], "answered", "{prefix}");
    assert_eq!(after["answered_choice_id"], "allow_once", "{prefix}");
    daemon.shutdown().await;
}

async fn record_paired_case(files: &mut BTreeMap<String, Vec<u8>>) {
    let prefix = "paired";
    let params = ordinary_filing();
    let scratch = tempfile::tempdir().unwrap();
    let data_home = scratch.path().to_str().unwrap().to_owned();
    let handler = ck_cingulate::Handler::new(ck_cingulate::Options {
        data_home: data_home.clone(),
        sweep_timer: false,
        clock: std::sync::Arc::new(support::TestClock::new(support::NOW)),
        ..Default::default()
    });
    let mut daemon = ModuleHarness::start(|_| handler.clone(), [OperatorAnswer::Confirmed]).await;
    let paired_route = daemon.bind_route(paired_bind()).await;
    pin_store(&data_home, prefix);

    let filer = filer_stamp();
    let filed = capture_requester(
        files,
        &handler,
        &filer,
        &format!("{prefix}-filing"),
        "consent.request",
        params.clone(),
    )
    .await;
    let id = filed["elicitation_id"].as_str().unwrap().to_owned();
    assert_eq!(id, "el_1", "{prefix}");

    let card = capture_daemon(
        files,
        prefix,
        "get",
        &mut daemon,
        paired_route,
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await;
    assert_eq!(card["state"], "pending", "{prefix}");
    assert_eq!(card["requirePresence"], true, "{prefix}");
    assert!(card.get("atConsole").is_none(), "{prefix}");
    assert_eq!(card["scope"], params["scope"], "{prefix}");

    let approved = capture_daemon(
        files,
        prefix,
        "answer",
        &mut daemon,
        paired_route,
        "consent.answer",
        json!({"elicitationId": id, "choiceId": "allow_once"}),
    )
    .await;
    assert_eq!(approved["ok"], true, "{prefix}: {approved}");
    let settled = &approved["elicitation"];
    assert_eq!(settled["state"], "answered", "{prefix}");
    assert_eq!(settled["answeredChoiceId"], "allow_once", "{prefix}");
    assert_eq!(settled["presence"], "verified", "{prefix}");
    assert_eq!(settled["answeredDevice"], DEVICE, "{prefix}");

    let prompts: Vec<_> = daemon.confirm_requests().collect();
    assert_eq!(prompts.len(), 1, "{prefix}: paired answer prompts once");
    let expected =
        json!({"op":"operator.confirm","summary":card["title"],"route_channel":19,"route_epoch":3});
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
        expected,
        "{prefix}"
    );
    files.insert(
        format!("{prefix}-operator-confirm.json"),
        prompt_frame.body.to_vec(),
    );

    let after = capture_requester(
        files,
        &handler,
        &filer,
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_eq!(after["state"], "answered", "{prefix}");
    assert_eq!(after["answered_choice_id"], "allow_once", "{prefix}");
    daemon.shutdown().await;
}

async fn record_desktop_case(files: &mut BTreeMap<String, Vec<u8>>) {
    let prefix = "desktop";
    let params = ordinary_filing();
    let scratch = tempfile::tempdir().unwrap();
    let data_home = scratch.path().to_str().unwrap().to_owned();
    let handler = ck_cingulate::Handler::new(ck_cingulate::Options {
        data_home: data_home.clone(),
        sweep_timer: false,
        clock: std::sync::Arc::new(support::TestClock::new(support::NOW)),
        ..Default::default()
    });
    let mut daemon = ModuleHarness::start(|_| handler.clone(), [OperatorAnswer::Confirmed]).await;
    let desktop_route = daemon.bind_route(local_bind()).await;
    pin_store(&data_home, prefix);

    let filer = filer_stamp();
    let filed = capture_requester(
        files,
        &handler,
        &filer,
        &format!("{prefix}-filing"),
        "consent.request",
        params.clone(),
    )
    .await;
    let id = filed["elicitation_id"].as_str().unwrap().to_owned();
    assert_eq!(id, "el_1", "{prefix}");

    let card = capture_daemon(
        files,
        prefix,
        "get",
        &mut daemon,
        desktop_route,
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await;
    assert_eq!(card["state"], "pending", "{prefix}");
    assert_eq!(card["requirePresence"], true, "{prefix}");
    assert!(card.get("atConsole").is_none(), "{prefix}");
    assert_eq!(card["scope"], params["scope"], "{prefix}");

    let approved = capture_daemon(
        files,
        prefix,
        "answer",
        &mut daemon,
        desktop_route,
        "consent.answer",
        json!({"elicitationId": id, "choiceId": "allow_once"}),
    )
    .await;
    assert_eq!(approved["ok"], true, "{prefix}: {approved}");
    let settled = &approved["elicitation"];
    assert_eq!(settled["state"], "answered", "{prefix}");
    assert_eq!(settled["answeredChoiceId"], "allow_once", "{prefix}");
    assert_eq!(settled["presence"], "verified", "{prefix}");
    assert_eq!(settled["answeredSurface"], "operator_app", "{prefix}");
    assert!(settled.get("answeredDevice").is_none(), "{prefix}");

    let prompts: Vec<_> = daemon.confirm_requests().collect();
    assert_eq!(prompts.len(), 1, "{prefix}: desktop answer prompts once");
    let expected = json!({"op":"operator.confirm","summary":"Approve the request shown in Alfonso","route_channel":17,"route_epoch":1});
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
        expected,
        "{prefix}"
    );
    files.insert(
        format!("{prefix}-operator-confirm.json"),
        prompt_frame.body.to_vec(),
    );

    let after = capture_requester(
        files,
        &handler,
        &filer,
        &format!("{prefix}-requester-get"),
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    assert_eq!(after["state"], "answered", "{prefix}");
    assert_eq!(after["answered_choice_id"], "allow_once", "{prefix}");
    daemon.shutdown().await;
}

#[tokio::test]
async fn ordinary_cards_are_answerable_from_any_device() {
    let root = support::corpus(CORPUS);
    let mut files = BTreeMap::new();

    {
        let scratch = tempfile::tempdir().unwrap();
        let data_home = scratch.path().to_str().unwrap().to_owned();
        let handler = ck_cingulate::Handler::new(ck_cingulate::Options {
            data_home: data_home.clone(),
            sweep_timer: false,
            clock: std::sync::Arc::new(support::TestClock::new(support::NOW)),
            ..Default::default()
        });
        let mut daemon =
            ModuleHarness::start(|_| handler.clone(), [OperatorAnswer::Confirmed]).await;
        let mut params = ordinary_filing();
        params["at_console"] = json!("m1");
        capture_requester(
            &mut files,
            &handler,
            &filer_stamp(),
            "at-console-refused",
            "consent.request",
            params,
        )
        .await;
        daemon.shutdown().await;
        let refusal: Value =
            serde_json::from_slice(&files["at-console-refused-refusal.json"]).unwrap();
        assert_eq!(refusal["code"], "elicitation_invalid_request");
        assert_eq!(refusal["message"], "consent request fields are invalid");
    }

    record_phone_case(&mut files).await;
    record_paired_case(&mut files).await;
    record_desktop_case(&mut files).await;

    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    if std::env::var_os("CK_EMIT_ANSWER_ANY_DEVICE_VECTORS").is_some() {
        for (name, bytes) in &files {
            if name != "README.md" {
                fs::write(root.join(name), bytes).unwrap();
            }
        }
    }
    let mut actual: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    actual.sort_unstable();
    let mut expected: Vec<_> = files.keys().cloned().collect();
    expected.sort_unstable();
    assert!(actual.iter().eq(expected.iter()), "corpus file coverage");
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}
