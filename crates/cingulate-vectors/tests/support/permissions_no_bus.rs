//! Record removals when a complete daemon catalog proves that no message bus
//! is installed. Every request goes through the real Approvals handler.
#![allow(dead_code)]

use std::{collections::BTreeMap, fs, path::PathBuf, sync::Arc};

use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer},
    RouteBindRequest,
};
use subc_protocol::{Frame, FrameType};

use super::{
    deny_revoke::routes,
    served_permissions::{
        request_revoke, Answer, DurableFixture, Provider, RoutedPermissions, Runtime,
    },
};

pub const CORPUS: &str = "permissions-no-bus-v1";
pub const MODULE: &str = "plexus";
pub const ID: &str = "plxr_allow";
pub const DENY_ID: &str = "plxr_deny";
pub const MESSAGE: &str = "The rule is removed; work already handed off may finish.";
const DISPLAY_NAME: &str = "Service Connections";

pub fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS)
}

fn rule(id: &str, effect: Option<&str>) -> Value {
    let mut row = json!({"id":id,"agent_id":"agent-alf",
        "holder":{"kind":"agent","agent_id":"agent-alf","label":"Alf"},
        "module":MODULE,"subject_label":"Send email","scope":"target_rule",
        "scope_label":"Sending email to example.test","granted_at_ms":1_000_000});
    if let Some(effect) = effect {
        row["effect"] = json!(effect);
    }
    row
}

pub fn holder(ready: bool) -> Provider {
    let mut provider =
        Provider::new(MODULE, json!([rule(ID, None), rule(DENY_ID, Some("deny"))])).durable();
    provider.display_name = Some(DISPLAY_NAME.into());
    provider.ready = ready;
    provider
}

fn catalog_runtime(providers: Vec<Provider>, complete: Option<bool>) -> Runtime {
    let mut runtime = Runtime::new(providers);
    runtime.catalog_complete = complete;
    runtime
}

fn without_bus(holder: Provider) -> Runtime {
    catalog_runtime(vec![holder], Some(true))
}

pub fn single(id: &str) -> Value {
    json!({"module":MODULE,"id":id})
}

fn targets(scope: &str, id: &str) -> Value {
    json!({"scope":scope,"targets":[{"module":MODULE,"id":id}]})
}

fn route_sample(bind: &RouteBindRequest) -> Value {
    let stamp = Stamp::from_bind(bind);
    let mut route = json!({"principal":stamp.principal,"harness":stamp.harness,
        "operator_surface":stamp.operator_surface});
    if stamp.production_peer_build {
        route["production_peer_build"] = json!(true);
    }
    if let Some(app) = &stamp.operator_app {
        route["operator_app"] = json!(app);
    }
    route
}

fn body(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}

fn catalog_sample(runtime: &Runtime) -> Value {
    let mut catalog = json!({"modules":runtime.providers.iter().map(|provider| {
        json!({"module_id":provider.module,"ready":provider.ready})
    }).collect::<Vec<_>>()});
    if let Some(complete) = runtime.catalog_complete {
        catalog["catalog_complete"] = json!(complete);
    }
    catalog
}

/// Run one request on a fresh scratch store. The recorded operator fields are
/// null when Approvals must answer before asking for confirmation.
async fn record(runtime: Runtime, request: Value) -> Value {
    let catalog = catalog_sample(&runtime);
    let runtime = Arc::new(runtime);
    let fixture = DurableFixture::open(runtime.clone(), false).await;
    let [(_, bind), ..] = routes();
    let route = route_sample(&bind);
    let answer = OperatorAnswer::Confirmed;
    let mut daemon = ModuleHarness::start(
        |_| RoutedPermissions(fixture.handler.clone()),
        [answer.clone()],
    )
    .await;
    let handle = daemon.bind_route(bind).await;
    let reply = request_revoke(&mut daemon, handle, request.clone()).await;
    daemon.shutdown().await;
    let confirms: Vec<_> = daemon.confirm_requests().collect();
    assert!(confirms.len() <= 1, "at most one check per revoke");
    let confirm = confirms.first().map(|(corr, _)| {
        daemon
            .observed_frames()
            .iter()
            .find(|frame| {
                frame.header.channel == 0
                    && frame.header.ty == FrameType::Request
                    && frame.header.corr == *corr
            })
            .map(body)
            .expect("observed operator.confirm request")
    });
    let daemon_answer = confirm.as_ref().map(|_| json!({"result":"confirmed"}));
    let provider_calls: Vec<_> = runtime
        .calls
        .lock()
        .unwrap()
        .iter()
        .map(|(module, method, params)| json!({"module":module,"method":method,"params":params}))
        .collect();
    let published: Vec<_> = fixture
        .publisher
        .calls
        .lock()
        .unwrap()
        .iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .collect();
    let outbox_revokes: i64 = fixture
        .sql()
        .query_row("SELECT COUNT(*) FROM grant_revokes", [], |row| row.get(0))
        .unwrap();
    let mut case = json!({"catalog":catalog,"route":route,"request":request,
        "operator_confirm":confirm,"daemon_answer":daemon_answer,
        "provider_calls":provider_calls,"published":published,
        "outbox_revokes":outbox_revokes});
    match reply {
        Ok(reply) => case["reply"] = reply,
        Err(error) => case["error"] = error,
    }
    case
}

pub async fn cases() -> BTreeMap<String, Value> {
    // Every test of a program reads the same samples, so they are recorded once.
    static ONCE: tokio::sync::OnceCell<BTreeMap<String, Value>> =
        tokio::sync::OnceCell::const_new();
    ONCE.get_or_init(record_cases).await.clone()
}

async fn record_cases() -> BTreeMap<String, Value> {
    let mut cases = BTreeMap::new();
    for (name, request) in [
        ("not-ready-single", single(ID)),
        ("not-ready-targets", targets("this_computer", ID)),
    ] {
        cases.insert(
            name.into(),
            record(without_bus(holder(false)), request).await,
        );
    }
    for (name, request) in [
        ("ready-single", single(ID)),
        ("ready-targets", targets("this_computer", ID)),
    ] {
        cases.insert(
            name.into(),
            record(without_bus(holder(true)), request).await,
        );
    }
    for (name, request) in [
        ("lost-reply-single", single(ID)),
        ("lost-reply-targets", targets("this_computer", ID)),
    ] {
        let mut holder = holder(true);
        holder.revoke = Answer::Lost;
        cases.insert(name.into(), record(without_bus(holder), request).await);
    }
    for (name, request) in [
        ("save-unconfirmed-single", single(ID)),
        ("save-unconfirmed-targets", targets("this_computer", ID)),
    ] {
        let mut holder = holder(true);
        holder.revoke = Answer::Reply(json!({"outcome":"save_unconfirmed","message":MESSAGE}));
        cases.insert(name.into(), record(without_bus(holder), request).await);
    }
    let mut invalid = holder(true);
    invalid.revoke = Answer::Reply(json!({"outcome":"save_unconfirmed","message":"Two\nlines"}));
    cases.insert(
        "invalid-save-unconfirmed".into(),
        record(without_bus(invalid), single(ID)).await,
    );

    let mut fleet = holder(true);
    fleet.capabilities.push("grant-revoke-fleet/v1".into());
    cases.insert(
        "all-computers".into(),
        record(without_bus(fleet), targets("all_computers", ID)).await,
    );
    for (name, request) in [
        ("deny-single", single(DENY_ID)),
        ("deny-targets", targets("this_computer", DENY_ID)),
    ] {
        cases.insert(
            name.into(),
            record(without_bus(holder(true)), request).await,
        );
    }

    // Presence, not readiness, keeps the established durable path. The holder
    // is down too, so confusing the bus's readiness with absence turns pending
    // into an immediate module_unreachable.
    let mut bus = super::served_permissions::catalog_module("ckbus", None);
    bus.ready = false;
    cases.insert(
        "bus-listed-not-ready".into(),
        record(
            catalog_runtime(vec![holder(false), bus], Some(true)),
            single(ID),
        )
        .await,
    );

    cases.insert(
        "incomplete-single".into(),
        record(catalog_runtime(vec![holder(true)], Some(false)), single(ID)).await,
    );
    let ordinary = Provider::new("ordinary", json!([]));
    cases.insert(
        "incomplete-targets".into(),
        record(
            catalog_runtime(vec![holder(true), ordinary], Some(false)),
            json!({"scope":"this_computer","targets":[
                {"module":"ordinary","id":"ordinary-row"},
                {"module":MODULE,"id":ID}
            ]}),
        )
        .await,
    );
    let ordinary = Provider::new(MODULE, json!([rule(ID, None)]));
    cases.insert(
        "incomplete-non-durable".into(),
        record(catalog_runtime(vec![ordinary], Some(false)), single(ID)).await,
    );

    // An older daemon has no completeness marker. Its missing bus row keeps
    // the durable behavior rather than proving that the bus is absent.
    let mut older = holder(true);
    older.revoke = Answer::Lost;
    cases.insert(
        "complete-missing".into(),
        record(catalog_runtime(vec![older], None), single(ID)).await,
    );
    cases
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let sample = json!({"provider":{"module":MODULE,"display_name":DISPLAY_NAME,
        "rows":[rule(ID,None),rule(DENY_ID,Some("deny"))]},"cases":cases().await});
    let mut cases = serde_json::to_vec_pretty(&sample).unwrap();
    cases.push(b'\n');
    let mut files = BTreeMap::from([
        ("README.md", fs::read(corpus().join("README.md")).unwrap()),
        ("cases.json", cases),
    ]);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
