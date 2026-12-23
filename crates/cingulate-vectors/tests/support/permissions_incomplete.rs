#![allow(dead_code)]

use std::{collections::BTreeMap, fs, path::PathBuf, sync::Arc};

use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{test_support::OperatorAnswer, RouteBindRequest};

use super::{
    deny_revoke::{record_on, routes},
    served_permissions::{call, catalog_module, Answer, DurableFixture, Provider, Runtime, NOW_MS},
};

pub const CORPUS: &str = "permissions-incomplete-v1";
pub const MODULE: &str = "cerebellum";
pub const OTHER_MODULE: &str = "plexus";
pub const ROW_ID: &str = "cal-edit-events";
pub const DISPLAY_NAME: &str = "Browser and Computer Use";
pub const MESSAGE: &str = "The saved approvals couldn't be read, so no Fonso on this computer can change Calendar, Contacts or Reminders now. You can turn it on again for each.";
pub const INCOMPLETE_FEATURE: &str = "incomplete-permissions";
pub const LAST_READ_FEATURE: &str = "last-read-permissions";
const LIST: &str = "permissions.list_all";

pub fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS)
}

pub fn too_long_message() -> String {
    "a".repeat(201)
}

fn route_bind(name: &str) -> RouteBindRequest {
    routes()
        .into_iter()
        .find(|(route, _)| *route == name)
        .unwrap()
        .1
}

fn route_json(bind: &RouteBindRequest) -> Value {
    let stamp = Stamp::from_bind(bind);
    json!({"principal":stamp.principal,"harness":stamp.harness,
        "operator_surface":stamp.operator_surface,"operator_app":stamp.operator_app,
        "production_peer_build":stamp.production_peer_build})
}

fn cerebellum_row(id: &str, subject: &str, scope_label: &str) -> Value {
    json!({"id":id,"module":MODULE,"agent_id":"agent-alf",
        "holder":{"kind":"agent","agent_id":"agent-alf","label":"Alf"},
        "subject_label":subject,"scope":"app","scope_label":scope_label,
        "granted_at_ms":1_000_000})
}

fn partial_rows() -> Vec<Value> {
    vec![
        cerebellum_row(
            ROW_ID,
            "Edit events",
            "The calendar “A calendar” (An account)",
        ),
        cerebellum_row(
            "cal-edit-contacts",
            "Edit contacts",
            "The contacts “A contact group” (An account)",
        ),
    ]
}

fn all_rows() -> Vec<Value> {
    let mut rows = partial_rows();
    rows.push(cerebellum_row(
        "cal-edit-reminders",
        "Edit reminders",
        "The reminders list “A list” (An account)",
    ));
    rows
}

fn mail_row() -> Value {
    json!({"id":"mail-allow","module":OTHER_MODULE,"agent_id":"agent-alf",
        "holder":{"kind":"agent","agent_id":"agent-alf"},
        "subject_label":"Send email","scope":"target_rule",
        "scope_label":"Send email to mail.example.test","granted_at_ms":1_000_000})
}

fn list_runtime(ready: bool, rows: Vec<Value>, incomplete: Option<Value>) -> Arc<Runtime> {
    let grants = json!(rows);
    let mut cerebellum = Provider::new(MODULE, grants.clone()).durable();
    cerebellum.display_name = Some(DISPLAY_NAME.into());
    cerebellum.ready = ready;
    let mut reply = json!({"grants":grants});
    if let Some(flag) = incomplete {
        reply["incomplete"] = flag;
    }
    cerebellum.list = Answer::Reply(reply);

    let mut plexus = Provider::new(OTHER_MODULE, json!([mail_row()]));
    plexus.display_name = Some("Service Connections".into());

    let mut runtime = Runtime::new(vec![
        cerebellum,
        plexus,
        catalog_module("ckbus", Some("Message Bus")),
    ]);
    runtime.catalog_complete = Some(true);
    Arc::new(runtime)
}

async fn list_record(fixture: &DurableFixture, bind: &RouteBindRequest, params: Value) -> Value {
    let stamp = Stamp::from_bind(bind);
    let reply = call(&fixture.handler, &stamp, LIST, params.clone())
        .await
        .unwrap();
    json!({"route":route_json(bind),"method":LIST,"request":params,"reply":reply})
}

async fn live_list(bind: RouteBindRequest) -> Value {
    let fixture =
        DurableFixture::open(list_runtime(true, partial_rows(), Some(json!(true))), false).await;
    let with_feature = list_record(
        &fixture,
        &bind,
        json!({"clientFeatures":[INCOMPLETE_FEATURE]}),
    )
    .await;
    let without_feature = list_record(&fixture, &bind, json!({})).await;
    json!({
        "cerebellum_list_reply": {"grants":partial_rows(),"incomplete":true},
        "with_feature": with_feature,
        "without_feature": without_feature,
    })
}

async fn stopped_list(bind: RouteBindRequest) -> Value {
    let fixture =
        DurableFixture::open(list_runtime(true, partial_rows(), Some(json!(true))), false).await;
    let before_stop = list_record(
        &fixture,
        &bind,
        json!({"clientFeatures":[LAST_READ_FEATURE, INCOMPLETE_FEATURE]}),
    )
    .await;

    fixture.set_now(NOW_MS + 1_000);
    fixture
        .handler
        .set_permissions_runtime(list_runtime(false, partial_rows(), Some(json!(true))));
    let with_both = list_record(
        &fixture,
        &bind,
        json!({"clientFeatures":[LAST_READ_FEATURE, INCOMPLETE_FEATURE]}),
    )
    .await;
    let last_read_only = list_record(
        &fixture,
        &bind,
        json!({"clientFeatures":[LAST_READ_FEATURE]}),
    )
    .await;
    let without_features = list_record(&fixture, &bind, json!({})).await;
    json!({
        "cerebellum_last_successful_reply": {"grants":partial_rows(),"incomplete":true,"read_at_ms":NOW_MS},
        "before_stop": before_stop,
        "stopped_with_both_features": with_both,
        "stopped_with_last_read_only": last_read_only,
        "stopped_without_features": without_features,
    })
}

async fn recovered(bind: RouteBindRequest) -> Value {
    let fixture =
        DurableFixture::open(list_runtime(true, partial_rows(), Some(json!(true))), false).await;
    let incomplete_list = list_record(
        &fixture,
        &bind,
        json!({"clientFeatures":[INCOMPLETE_FEATURE]}),
    )
    .await;

    fixture.set_now(NOW_MS + 2_000);
    fixture
        .handler
        .set_permissions_runtime(list_runtime(true, all_rows(), None));
    let after_recovery = list_record(
        &fixture,
        &bind,
        json!({"clientFeatures":[INCOMPLETE_FEATURE]}),
    )
    .await;
    let after_recovery_without_feature = list_record(&fixture, &bind, json!({})).await;

    fixture.set_now(NOW_MS + 3_000);
    fixture
        .handler
        .set_permissions_runtime(list_runtime(false, all_rows(), None));
    let stopped_after_recovery = list_record(
        &fixture,
        &bind,
        json!({"clientFeatures":[LAST_READ_FEATURE, INCOMPLETE_FEATURE]}),
    )
    .await;

    json!({
        "incomplete_list": incomplete_list,
        "after_recovery": after_recovery,
        "after_recovery_without_feature": after_recovery_without_feature,
        "stopped_after_recovery": stopped_after_recovery,
    })
}

async fn since_version_upgrade(bind: RouteBindRequest) -> Value {
    let fixture =
        DurableFixture::open(list_runtime(true, partial_rows(), Some(json!(true))), false).await;
    let saved = list_record(&fixture, &bind, json!({})).await;
    let saved_version = saved["reply"]["version"].clone();
    let upgraded = list_record(
        &fixture,
        &bind,
        json!({"clientFeatures":[INCOMPLETE_FEATURE],"since_version":saved_version}),
    )
    .await;
    let new_version = upgraded["reply"]["version"].clone();
    let unchanged = list_record(
        &fixture,
        &bind,
        json!({"clientFeatures":[INCOMPLETE_FEATURE],"since_version":new_version}),
    )
    .await;
    json!({
        "saved_without_feature": saved,
        "upgrade_request": upgraded,
        "then_unchanged": unchanged,
    })
}

async fn revoke_case(bind: RouteBindRequest, params: Value, message: Value) -> Value {
    let mut cerebellum = Provider::new(MODULE, json!(all_rows()));
    cerebellum.display_name = Some(DISPLAY_NAME.into());
    cerebellum.revoke = Answer::Reply(json!({"outcome":"revoked","message":message}));
    let runtime = Arc::new(Runtime::new(vec![cerebellum]));
    let fixture = DurableFixture::open(runtime.clone(), false).await;
    let mut case = record_on(&fixture, &runtime, bind, params, OperatorAnswer::Confirmed).await;
    case["method"] = json!("permissions.revoke");
    case
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let phone = route_bind("phone");
    let desktop = route_bind("local-desktop");
    let single = json!({"module":MODULE,"id":ROW_ID});
    let scoped = json!({"targets":[{"module":MODULE,"id":ROW_ID}],"scope":"this_computer"});
    let too_long = too_long_message();

    let samples = [
        ("incomplete-phone.json", live_list(phone.clone()).await),
        (
            "incomplete-local-desktop.json",
            live_list(desktop.clone()).await,
        ),
        ("stopped-phone.json", stopped_list(phone.clone()).await),
        ("recovered.json", recovered(phone.clone()).await),
        (
            "since-version-upgrade.json",
            since_version_upgrade(phone.clone()).await,
        ),
        (
            "revoked-message.json",
            revoke_case(phone.clone(), single.clone(), json!(MESSAGE)).await,
        ),
        (
            "revoked-targets-message.json",
            revoke_case(desktop.clone(), scoped.clone(), json!(MESSAGE)).await,
        ),
        (
            "revoked-long-message.json",
            revoke_case(phone, single, json!(too_long.clone())).await,
        ),
        (
            "revoked-targets-long-message.json",
            revoke_case(desktop, scoped, json!(too_long)).await,
        ),
    ];

    let mut files = BTreeMap::from([("README.md", fs::read(corpus().join("README.md")).unwrap())]);
    for (name, mut sample) in samples {
        sample["tag"] = json!(CORPUS);
        let mut bytes = serde_json::to_vec_pretty(&sample).unwrap();
        bytes.push(b'\n');
        files.insert(name, bytes);
    }
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
