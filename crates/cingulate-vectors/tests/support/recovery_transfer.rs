use ck_cingulate::Stamp;
use serde_json::{json, Value};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};

use crate::{
    support::{vector, worker::principal, Fixture},
    watch_pending::INSTANCE,
};

pub const STATEMENTS: &str = "vault-recovery-transfer-statements-v1";
pub const PHONE: &str = "631968a1641a33ad3b7d67095a32da5e";
pub const OTHER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const FEATURE: &str = "vault-recovery-transfer";
pub const FEATURES: [&str; 2] = [FEATURE, "served-time"];
pub const NOW: i64 = 1_700_000_000_000;
pub const END: i64 = 1_700_003_600_000;

pub fn bind(harness: &str, principal: Principal, peer: RouteBindPeer) -> Stamp {
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new(harness, "unused-session"),
        )
        .with_principal(principal)
        .with_peer(peer),
    )
}

pub fn vault() -> Stamp {
    bind("vault", principal("claustrum"), RouteBindPeer::new())
}

pub fn paired(class: &str, device: &str, build: &str) -> Stamp {
    bind(
        &format!("fed-{class}:{device}"),
        principal("callosum"),
        RouteBindPeer::new().with_peer_build(Some(build.into())),
    )
}

pub fn local() -> Stamp {
    bind(
        "desktop",
        Principal::Direct,
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
    )
}

pub fn phone() -> Stamp {
    paired("phone", PHONE, "production")
}

pub async fn fixture() -> Fixture {
    let f = Fixture::open(None).await;
    f.clock.set(NOW);
    f.pin_store_instance(INSTANCE);
    f
}

pub fn filing(case: usize, devices: &[&str], local_desktop: bool) -> Value {
    let statements = vector(STATEMENTS, "statements.json");
    let statement = &statements["cases"][case];
    json!({"kind":"vault_recovery_transfer", "dedup_key":statement["facts"]["request_id"],
        "vault_recovery_transfer":{"statement_b64url":statement["statement_b64url"],"eligible_devices":devices,"local_desktop":local_desktop}})
}

pub fn answer(id: &str, choice: &str, features: &[&str]) -> Value {
    json!({"elicitationId":id,"choiceId":choice,"clientFeatures":features})
}

pub fn signed(id: &str, case: usize) -> Value {
    let originals = vector(STATEMENTS, "envelopes.json");
    let original = &originals["cases"][case];
    let mut params = answer(id, "allow", &FEATURES);
    params["envelope_b64url"] = original["envelope_b64url"].clone();
    params["signature_b64url"] = original["signature_b64url"].clone();
    params
}

pub async fn file(f: &Fixture, body: Value) -> String {
    f.ok(&vault(), "consent.request", body).await["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

pub fn get(id: &str, features: &[&str]) -> Value {
    json!({"elicitationId":id,"clientFeatures":features})
}

pub async fn raw(f: &Fixture, stamp: &Stamp, method: &str, params: Value) -> Value {
    serde_json::from_slice(&raw_bytes(f, stamp, method, params).await).unwrap()
}

pub async fn raw_bytes(f: &Fixture, stamp: &Stamp, method: &str, params: Value) -> Vec<u8> {
    let request = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
    match f.handler.handle_stamped(stamp, &request).await {
        HandlerOutcome::Response(bytes) => bytes,
        error => serde_json::to_vec(&error_wire(error)).unwrap(),
    }
}

pub fn error_wire(error: HandlerOutcome) -> Value {
    match error {
        HandlerOutcome::Error { code, message } => json!({"code":code,"message":message}),
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
        } => json!({"code":code,"message":message,"detail":detail}),
        other => panic!("expected a refusal, got {other:?}"),
    }
}
