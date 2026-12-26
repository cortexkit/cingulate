#![allow(dead_code)]

use std::collections::BTreeMap;

use ck_cingulate::{Stamp, MODULE_ID};
use serde_json::{json, Value};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    scope::{
        FederatedAttributes, FederatedPeerClass, ParentState, ScopeAttributes, ScopeKind,
        ScopeStamp,
    },
    BindIdentity, Principal, RouteTarget,
};

use crate::{config_plan, support, watch_pending};

pub const CORPUS: &str = "config-plan-v5";
pub const FROZEN: &[&str] = &[
    "local-desktop-hidden-filing-request.json",
    "local-desktop-hidden-filing-reply.json",
    "local-desktop-hidden-list-request.json",
    "local-desktop-hidden-list-reply.json",
    "local-desktop-hidden-get-request.json",
    "local-desktop-hidden-get-refusal.json",
    "local-desktop-hidden-answer-request.json",
    "local-desktop-hidden-answer-refusal.json",
];
pub const DEVICE: &str = "648aa5c579fb30f38af744d97d6ec840";
const PAIR: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0:1";
const NOW: i64 = 1_763_100_000_000;

pub fn desktop() -> Stamp {
    let principal = support::worker::principal("callosum");
    let scope = ScopeStamp::new(principal.clone(), PAIR, 1, ScopeKind::Federated)
        .with_attributes(
            ScopeAttributes::new().with_federated(Some(FederatedAttributes::new(
                FederatedPeerClass::App,
                DEVICE.into(),
                PAIR.into(),
                "Example Desktop".into(),
            ))),
        )
        .with_parent_state(Some(ParentState::Linked));
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(19, 3),
            RouteTarget::ManagementSurface {
                module_id: MODULE_ID.into(),
            },
            BindIdentity::new(format!("fed-app:{DEVICE}"), "sample-session"),
        )
        .with_principal(principal)
        .with_scope(scope),
    )
}

pub fn local_desktop() -> Stamp {
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(17, 1),
            RouteTarget::ManagementSurface {
                module_id: MODULE_ID.into(),
            },
            BindIdentity::new("local-desktop", "sample-session"),
        )
        .with_principal(Principal::Direct)
        .with_peer(
            RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
        ),
    )
}

async fn capture(
    files: &mut BTreeMap<String, Vec<u8>>,
    f: &support::Fixture,
    stamp: &Stamp,
    name: &str,
    method: &str,
    params: Value,
) -> Value {
    let request = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
    files.insert(format!("{name}-request.json"), request.clone());
    match f.handler.handle_stamped(stamp, &request).await {
        HandlerOutcome::Response(bytes) => {
            // Recorded before answer-uptime/v1: requester reads of answered
            // cards are compared without `answered_uptime_ms`.
            let bytes = support::historical_reply_bytes(bytes);
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            files.insert(format!("{name}-reply.json"), bytes);
            value["result"].clone()
        }
        // Keep only the code and message in these samples; the frame can also have a detail.
        HandlerOutcome::Error { code, message }
        | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
            let value = json!({"code":code,"message":message});
            files.insert(
                format!("{name}-refusal.json"),
                serde_json::to_vec(&value).unwrap(),
            );
            value
        }
        other => panic!("{name}: {other:?}"),
    }
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let input: Value =
        serde_json::from_str(include_str!("../fixtures/config-consent-v7.0/desktop.json")).unwrap();
    let mut files = BTreeMap::new();
    for case in ["desktop-p256", "desktop-rsa2048", "desktop-decline"] {
        let f = support::Fixture::open(None).await;
        f.pin_store_instance(watch_pending::INSTANCE);
        f.clock.set(NOW);
        let filing = capture(
            &mut files,
            &f,
            &config_plan::filer(),
            &format!("{case}-filing"),
            "consent.request",
            input["filing"].clone(),
        )
        .await;
        let id = filing["elicitation_id"].as_str().expect("filed id");
        assert_eq!(id, "el_1");
        let actor = desktop();
        let list = capture(
            &mut files,
            &f,
            &actor,
            &format!("{case}-list"),
            "consent.list_pending",
            json!({"clientFeatures":["config-plan"]}),
        )
        .await;
        let get = capture(
            &mut files,
            &f,
            &actor,
            &format!("{case}-get"),
            "consent.get",
            config_plan::get(id),
        )
        .await;
        assert_eq!(list["records"][0]["elicitationId"], id);
        assert_eq!(get["elicitationId"], id);
        let params = json!({"cursor":{"instance":watch_pending::INSTANCE,"version":0},"clientFeatures":["config-plan"]});
        files.insert(
            format!("{case}-watch-request.json"),
            watch_pending::request(params.clone()),
        );
        let mut watch = watch_pending::Watch::open(&f.handler, &actor, params);
        let item = watch.next().await;
        let parsed: Value = serde_json::from_slice(&item).unwrap();
        assert_eq!(parsed["card"]["elicitationId"], id);
        files.insert(format!("{case}-watch-item.json"), item);
        watch.unsubscribe();
        assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
        f.clock.set(NOW + 2000);
        let choice = if case == "desktop-decline" {
            "decline"
        } else {
            "approve"
        };
        let mut answer = config_plan::answer(id, choice);
        if choice == "approve" {
            answer["statement"] = input["statement"].clone();
            answer["signature_b64url"] = input[if case == "desktop-p256" {
                "p256"
            } else {
                "rsa2048"
            }]
            .clone();
        }
        let result = capture(
            &mut files,
            &f,
            &actor,
            &format!("{case}-answer"),
            "consent.answer",
            answer,
        )
        .await;
        assert_eq!(result["ok"], true);
        for method in ["get", "await"] {
            let mut params = json!({"elicitation_id":id});
            if method == "await" {
                params["timeout_ms"] = json!(0);
            }
            let record = capture(
                &mut files,
                &f,
                &config_plan::filer(),
                &format!("{case}-requester-{method}"),
                &format!("consent.{method}"),
                params,
            )
            .await;
            assert_eq!(record["answered_choice_id"], choice);
            assert_eq!(record["answered_device"], DEVICE);
            assert!(record.get("answered_surface").is_none());
            if choice == "approve" {
                assert_eq!(record["statement"], input["statement"]);
                assert_eq!(
                    record["signature_b64url"],
                    input[if case == "desktop-p256" {
                        "p256"
                    } else {
                        "rsa2048"
                    }]
                );
            }
        }
        if case == "desktop-p256" {
            let reopened = capture(
                &mut files,
                &f,
                &config_plan::filer(),
                "desktop-key-removed-report",
                "consent.report_unverified",
                json!({"elicitation_id":id,"answer_seq":1,"code":"key"}),
            )
            .await;
            assert_eq!(reopened["state"], "pending");
            let reopened = capture(
                &mut files,
                &f,
                &actor,
                "desktop-key-removed-get",
                "consent.get",
                config_plan::get(id),
            )
            .await;
            assert_eq!(reopened["unverified"]["code"], "key");
        }
    }
    files
}
