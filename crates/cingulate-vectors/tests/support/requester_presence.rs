use std::{collections::BTreeMap, sync::Arc, time::Duration};

use ck_cingulate::{Handler, Options, MODULE_ID};
use serde_json::{json, Value};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer},
    RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, FrameType, Principal, RouteTarget,
};

use crate::support::{app_body, worker::principal, TestClock, NOW};

fn bind(channel: u16, harness: &str, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(channel, 1),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new(harness, "sample-session"),
    )
    .with_principal(principal)
}

async fn served(
    daemon: &mut ModuleHarness,
    route: RouteHandle,
    method: &str,
    params: Value,
) -> (Vec<u8>, Vec<u8>, Value) {
    let request = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        let corr = daemon.send_request(route, request.clone()).await;
        daemon.read_reply(route, corr).await
    })
    .await
    .expect("module reply");
    assert_eq!(
        reply.header.ty,
        FrameType::Response,
        "{method}: {:?}",
        reply.body
    );
    let body = reply.body.to_vec();
    let result = serde_json::from_slice::<Value>(&body).unwrap()["result"].clone();
    (request, body, result)
}

fn capture(
    files: &mut BTreeMap<String, Vec<u8>>,
    name: &str,
    (request, reply, _): (Vec<u8>, Vec<u8>, Value),
) {
    files.insert(
        format!("flow-install-presence-{name}-request.json"),
        request,
    );
    files.insert(format!("flow-install-presence-{name}-reply.json"), reply);
}

pub(super) async fn record(files: &mut BTreeMap<String, Vec<u8>>) {
    let scratch = tempfile::tempdir().unwrap();
    let handler = Handler::new(Options {
        number_floor: Some(std::sync::Arc::new(|| 0)),
        data_home: scratch.path().to_str().unwrap().into(),
        sweep_timer: false,
        clock: Arc::new(TestClock::new(NOW)),
        ..Options::default()
    });
    let mut daemon = ModuleHarness::start(|_| handler, [OperatorAnswer::Confirmed]).await;
    let basal = daemon
        .bind_route(bind(3, "basal", principal("basal")))
        .await;
    let desktop = daemon
        .bind_route(bind(17, "local-desktop", Principal::Direct).with_peer(
            RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
        ))
        .await;
    let phone = daemon
        .bind_route(
            bind(
                19,
                "fed-phone:0123456789abcdef0123456789abcdef",
                principal("callosum"),
            )
            .with_peer(RouteBindPeer::new().with_peer_build(Some("production".into()))),
        )
        .await;

    let mut filing = app_body();
    filing["kind"] = json!("flow_install");
    filing["title"] = json!("Install Morning Summary");
    filing["prompt"] = json!("Allow this scheduled summary flow?");
    filing["target"] = json!({"kind":"flow","label":"Morning Summary"});
    filing["scope"] = json!({"flow_id":"morning-summary"});
    filing["flow_install"] = json!({"flow":"morning-summary","version":1});
    filing["require_presence"] = json!(true);
    let filed = served(&mut daemon, basal, "consent.request", filing.clone()).await;
    let id = filed.2["elicitation_id"].clone();
    capture(files, "filing", filed);

    let approval = json!({"elicitationId":id,"choiceId":"allow_once"});
    let refused = served(&mut daemon, phone, "consent.answer", approval.clone()).await;
    assert_eq!(refused.2["code"], "elicitation_presence_required");
    assert_eq!(refused.2["elicitation"]["state"], "pending");
    assert!(refused.2["elicitation"].get("presence").is_none());
    assert_eq!(daemon.confirm_requests().count(), 0);
    capture(files, "phone-missing-mark", refused);

    let approved = served(&mut daemon, desktop, "consent.answer", approval).await;
    assert_eq!(approved.2["ok"], true);
    assert_eq!(approved.2["elicitation"]["presence"], "verified");
    assert_eq!(approved.2["elicitation"]["requirePresence"], true);
    capture(files, "desktop-approve", approved);
    let (corr, _) = daemon.confirm_requests().next().unwrap();
    let confirm = daemon
        .observed_frames()
        .iter()
        .find(|frame| {
            frame.header.channel == 0
                && frame.header.ty == FrameType::Request
                && frame.header.corr == corr
        })
        .unwrap();
    let prompt: Value = serde_json::from_slice(&confirm.body).unwrap();
    assert_eq!(
        prompt,
        json!({"op":"operator.confirm", "summary":"Approve the request shown in Alfonso", "route_channel":17, "route_epoch":1})
    );
    files.insert(
        "flow-install-presence-operator-confirm.json".into(),
        confirm.body.to_vec(),
    );

    let (_, _, second) = served(&mut daemon, basal, "consent.request", filing).await;
    let declined = served(
        &mut daemon,
        desktop,
        "consent.answer",
        json!({"elicitationId":second["elicitation_id"],"choiceId":"deny"}),
    )
    .await;
    assert_eq!(declined.2["ok"], true);
    assert_eq!(declined.2["elicitation"]["answeredChoiceId"], "deny");
    assert!(declined.2["elicitation"].get("presence").is_none());
    capture(files, "decline", declined);
    daemon.shutdown().await;
    assert_eq!(daemon.confirm_requests().count(), 1);
}
