#![allow(dead_code)]

use std::{collections::BTreeMap, fs, path::PathBuf, sync::Arc};

use async_trait::async_trait;
use ck_cingulate::{PermissionsCallError, PermissionsCatalog, PermissionsRuntime, Stamp};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer},
    RouteBindRequest,
};
use subc_protocol::FrameType;

use super::{
    deny_revoke::routes,
    served_permissions::{
        self as permissions, DurableFixture, Provider, RoutedPermissions, Runtime, NOW_MS,
    },
};

pub const CORPUS: &str = "permissions-last-read-v1";
const MODULE: &str = "plexus";
const LIST: &str = "permissions.list_all";
const REVOKE: &str = "permissions.revoke";
const ALLOW: &str = "mail-allow";
const DENY: &str = "mail-deny";
const PENDING: &str = "mail-pending";
const SHARED: &str = "mail-shared";
const LOCAL: &str = "0000000000000000000000000000000a";
const PEER: &str = "0000000000000000000000000000000b";
const GRANT_ID: &str = "11111111111111111111111111111111";
const ROW_KEY: &str = "computer|connection:example|*";

pub fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS)
}

fn rows() -> Vec<Value> {
    let rule = |id, agent| {
        json!({"id":id,"agent_id":agent,"holder":{"kind":"agent","agent_id":agent},
        "module":MODULE,"subject_label":"Send email","scope":"target_rule",
        "scope_label":"Send email to mail.example.test","granted_at_ms":1_000_000})
    };
    let allow = rule(ALLOW, "agent-river");
    let mut deny = rule(DENY, "agent-dune");
    deny["effect"] = json!("deny");
    let pending = rule(PENDING, "agent-dune");
    let mut shared = rule(SHARED, "agent-river");
    shared["fleet"] = json!({"grant_id":GRANT_ID,"record_digest":"2".repeat(64),
        "row_key":ROW_KEY,"computers":[LOCAL,PEER]});
    vec![allow, deny, pending, shared]
}

struct LastReadRuntime(Runtime);

#[async_trait]
impl PermissionsRuntime for LastReadRuntime {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.0.catalog().await
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        match (module, method) {
            ("callosum", "callosum.computers_read") => Ok(json!({
                "self":{"machine_id":LOCAL,"fingerprint":LOCAL,"name":"Birch Desktop"},
                "computers":[{"machine_id":PEER,"fingerprint":PEER,"name":"Cedar Notebook"}]
            })),
            ("callosum", "callosum.fleet_record_status") => Ok(
                json!({"records":params["records"].as_array().unwrap().iter().map(|record| json!({
                "id":record["id"],"digest":record["digest"],"known":true,"targets":[
                    {"machine_id":LOCAL,"state":"applied","result_at_ms":NOW_MS - 1,"revision":1},
                    {"machine_id":PEER,"state":"queued"}
                ]
            })).collect::<Vec<_>>()}),
            ),
            _ => self.0.call(module, method, params).await,
        }
    }
}

fn runtime(ready: bool, durable: bool, rows: Vec<Value>) -> Arc<LastReadRuntime> {
    let mut provider = Provider::new(MODULE, json!(rows));
    if durable {
        provider = provider.durable();
        provider.capabilities.push("grant-revoke-fleet/v1".into());
    }
    provider.ready = ready;
    provider.display_name = Some("Service Connections".into());
    let mut runtime = Runtime::new(vec![provider, permissions::catalog_module("ckbus", None)]);
    runtime.catalog_complete = Some(true);
    Arc::new(LastReadRuntime(runtime))
}

fn list_params() -> Value {
    json!({"clientFeatures":["last-read-permissions"]})
}

fn single(id: &str) -> Value {
    json!({"module":MODULE,"id":id})
}

fn targets(scope: &str, target: Value) -> Value {
    json!({"scope":scope,"targets":[target]})
}

fn fleet_target(grant_id: &str) -> Value {
    json!({"module":MODULE,"id":SHARED,"grant_id":grant_id,"row_key":ROW_KEY})
}

async fn request(
    fixture: &DurableFixture,
    bind: RouteBindRequest,
    method: &str,
    params: Value,
    confirm: bool,
) -> Value {
    let stamp = Stamp::from_bind(&bind);
    let route = json!({"principal":stamp.principal,"harness":stamp.harness,
        "operator_surface":stamp.operator_surface,"operator_app":stamp.operator_app,
        "production_peer_build":stamp.production_peer_build});
    let mut daemon = ModuleHarness::start(
        |_| RoutedPermissions(fixture.handler.clone()),
        confirm.then_some(OperatorAnswer::Confirmed),
    )
    .await;
    let handle = daemon.bind_route(bind).await;
    let reply = if method == REVOKE {
        permissions::request_revoke(&mut daemon, handle, params.clone())
            .await
            .unwrap()
    } else {
        let body = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
        let corr = daemon.send_request(handle, body).await;
        let frame = daemon.read_reply(handle, corr).await;
        assert_eq!(frame.header.ty, FrameType::Response);
        serde_json::from_slice::<Value>(&frame.body).unwrap()["result"].clone()
    };
    daemon.shutdown().await;
    let confirms: Vec<_> = daemon
        .confirm_requests()
        .map(|(corr, _)| {
            let frame = daemon
                .observed_frames()
                .iter()
                .find(|frame| {
                    frame.header.channel == 0
                        && frame.header.ty == FrameType::Request
                        && frame.header.corr == corr
                })
                .unwrap();
            serde_json::from_slice::<Value>(&frame.body).unwrap()
        })
        .collect();
    assert_eq!(confirms.len(), usize::from(confirm), "{params}");
    json!({"route":route,"method":method,"request":params,"reply":reply,
        "operator_confirm":confirms.first(), "daemon_answer":confirm.then(|| json!({"result":"confirmed"}))})
}

fn published(fixture: &DurableFixture) -> Value {
    json!(*fixture.publisher.calls.lock().unwrap())
}

async fn stopped_list(
    bind: RouteBindRequest,
    rows: Vec<Value>,
    durable: bool,
    was_read: bool,
) -> Value {
    let fixture = DurableFixture::open_with_machine(
        runtime(was_read, durable, rows.clone()),
        false,
        Some(LOCAL),
    )
    .await;
    let read = if was_read {
        Some(request(&fixture, bind.clone(), LIST, json!({}), false).await)
    } else {
        None
    };
    fixture.set_now(NOW_MS + 1);
    fixture
        .handler
        .set_permissions_runtime(runtime(false, durable, rows.clone()));
    let pending = if durable && was_read && rows.iter().any(|row| row["id"] == PENDING) {
        Some(request(&fixture, bind.clone(), REVOKE, single(PENDING), true).await)
    } else {
        None
    };
    let stopped = request(&fixture, bind.clone(), LIST, list_params(), false).await;
    let without_feature = request(&fixture, bind.clone(), LIST, json!({}), false).await;
    let filtered = if pending.is_some() {
        let mut params = list_params();
        params["agent_id"] = json!("agent-river");
        Some(request(&fixture, bind, LIST, params, false).await)
    } else {
        None
    };
    json!({"provider_rows":rows,"read":read,"queued_before_list":pending,"stopped":stopped,
        "stopped_without_feature":without_feature,"stopped_filtered":filtered,"published":published(&fixture)})
}

async fn stopped_revoke(
    bind: RouteBindRequest,
    params: Value,
    confirm: bool,
    follow: bool,
) -> Value {
    let rows = rows();
    let fixture = DurableFixture::open(runtime(true, true, rows.clone()), false).await;
    let read = request(&fixture, bind.clone(), LIST, json!({}), false).await;
    fixture.set_now(NOW_MS + 1);
    fixture
        .handler
        .set_permissions_runtime(runtime(false, true, rows.clone()));
    let revoke = request(&fixture, bind.clone(), REVOKE, params, confirm).await;
    let mut sample =
        json!({"provider_rows":rows,"read":read,"revoke":revoke,"published":published(&fixture)});
    if follow {
        sample["while_pending"] = request(&fixture, bind.clone(), LIST, list_params(), false).await;
        fixture.set_now(NOW_MS + 2);
        let confirmation = json!({"revoke_id":sample["published"][0]["revoke_id"],"grant_id":ALLOW,
            "outcome":"revoked","applied_at_ms":NOW_MS + 2});
        fixture
            .handler
            .ingest_grant_revoke_confirmation(MODULE, &serde_json::to_vec(&confirmation).unwrap())
            .await
            .unwrap();
        sample["confirmation"] = confirmation;
        // The confirmation may arrive before the catalog/list route sees the
        // restart. Record the still-unreachable entry as well as a fresh read.
        sample["confirmed_before_read"] =
            request(&fixture, bind.clone(), LIST, list_params(), false).await;
        fixture.handler.set_permissions_runtime(runtime(
            true,
            true,
            rows.into_iter().filter(|row| row["id"] != ALLOW).collect(),
        ));
        sample["back_online"] = request(&fixture, bind, LIST, list_params(), false).await;
    }
    sample
}

async fn row_words(bind: RouteBindRequest) -> Value {
    let mut rows = json!({
        "orchard-tools":[{"id":"a","subject_label":"Orchard notes","scope_label":"Read the notes",
            "words":{"subject_label":"as_written","scope_label":{"code":"read_notes"}},"fleet":{"future_format":true}}],
        "meadow-tools":[{"id":"b","subject_label":"Meadow plan","scope_label":"Water the meadow",
            "words":{"subject_label":"as_written","scope_label":{"module":"meadow-tools","code":"water"}},"stopped_by":"not-listed"}],
        "grove-tools":[{"id":"c","subject_label":"Grove settings","scope_label":"Check the grove",
            "words":{"subject_label":"as_written","scope_label":{"code":"check_grove"}},"line":"A module's sentence",
            "future":{"words":"not a row member"}}],
    });
    for (_, module) in rows.as_object_mut().unwrap() {
        let row = module[0].as_object_mut().unwrap();
        row.insert("scope".into(), json!("tool"));
        row.insert(
            "holder".into(),
            json!({"kind":"agent","agent_id":"agent-cedar"}),
        );
        row.insert("granted_at_ms".into(), json!(1_767_000_000_000_i64));
    }
    let runtime = |live| {
        let mut providers: Vec<_> = rows
            .as_object()
            .unwrap()
            .iter()
            .map(|(module, grants)| {
                let mut provider = Provider::new(module, grants.clone()).durable();
                provider.ready = module != "grove-tools" || live;
                provider
            })
            .collect();
        providers.push(permissions::catalog_module("ckbus", None));
        let mut runtime = Runtime::new(providers);
        runtime.catalog_complete = Some(true);
        Arc::new(runtime)
    };
    let fixture = DurableFixture::open(runtime(true), false).await;
    let live = request(&fixture, bind.clone(), LIST, list_params(), false).await;
    fixture.handler.set_permissions_runtime(runtime(false));
    let stopped = request(&fixture, bind, LIST, list_params(), false).await;
    let find = |reply: &Value, id: &str| {
        reply["reply"]["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["module"] == id)
            .unwrap()
            .clone()
    };
    for (module, member, english_member, code) in [
        (
            "orchard-tools",
            "removal_note",
            "removal_note",
            "revoke_only_here",
        ),
        ("meadow-tools", "problem", "problem", "stopped_by_a_denial"),
    ] {
        let module = find(&live, module);
        let row = &module["grants"][0];
        let phrase = &row["words"][member];
        assert_eq!(phrase, &json!({"module":"cingulate","code":code}));
        let cortexkit_causes::Text::Phrase(typed) =
            cortexkit_causes::Text::from_json(phrase).unwrap()
        else {
            panic!("expected a phrase: {phrase}");
        };
        ck_cingulate::causes::list().allows_phrase(&typed).unwrap();
        let rendered = match phrase["code"].as_str().unwrap() {
            "revoke_only_here" => "This may also count on your other computers. This version of CortexKit can only revoke it on this computer.",
            "stopped_by_a_denial" => "Has no effect now: a \"Don't allow\" stops it.",
            other => panic!("unknown phrase {other}"),
        };
        let english = if member == "problem" {
            &row[english_member]["text"]
        } else {
            &row[english_member]
        };
        assert_eq!(english, rendered);
    }
    let grove = find(&live, "grove-tools");
    let stopped_grove = find(&stopped, "grove-tools");
    assert_eq!(grove["grants"][0]["words"], rows["grove-tools"][0]["words"]);
    assert!(grove["grants"][0].get("line").is_none());
    assert_eq!(stopped_grove["last_read"]["grants"], grove["grants"]);
    json!({"provider_rows":rows,"live":live,"one_stopped":stopped})
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let [(_, phone), _, (_, desktop), _] = routes();
    let mut samples = BTreeMap::new();
    samples.insert("row-words.json", row_words(phone.clone()).await);
    for (name, bind, rows, durable, was_read) in [
        ("stopped-phone.json", phone.clone(), rows(), true, true),
        (
            "stopped-local-desktop.json",
            desktop.clone(),
            rows(),
            true,
            true,
        ),
        ("empty.json", phone.clone(), vec![], true, true),
        ("never-read.json", phone.clone(), rows(), true, false),
        ("non-durable.json", phone.clone(), rows(), false, true),
    ] {
        samples.insert(name, stopped_list(bind, rows, durable, was_read).await);
    }
    for (name, bind, params, confirm, follow) in [
        (
            "revoke-allow-phone.json",
            phone.clone(),
            single(ALLOW),
            true,
            true,
        ),
        (
            "revoke-allow-local-desktop.json",
            desktop,
            single(ALLOW),
            true,
            false,
        ),
        (
            "revoke-allow-targets.json",
            phone.clone(),
            targets("this_computer", single(ALLOW)),
            true,
            false,
        ),
        ("revoke-deny.json", phone.clone(), single(DENY), true, false),
        (
            "revoke-shared-this-computer.json",
            phone.clone(),
            targets("this_computer", fleet_target(GRANT_ID)),
            true,
            false,
        ),
        (
            "revoke-shared-all-computers.json",
            phone.clone(),
            targets("all_computers", fleet_target(GRANT_ID)),
            true,
            false,
        ),
        (
            "revoke-shared-row-changed.json",
            phone.clone(),
            targets("this_computer", fleet_target(&"f".repeat(32))),
            false,
            false,
        ),
        (
            "revoke-unknown-single.json",
            phone.clone(),
            single("mail-unknown"),
            true,
            false,
        ),
        (
            "revoke-unknown-targets.json",
            phone,
            targets("this_computer", single("mail-unknown")),
            true,
            false,
        ),
    ] {
        samples.insert(name, stopped_revoke(bind, params, confirm, follow).await);
    }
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

pub(super) async fn assert_ready_but_unreadable_revoke_is_only_queued() {
    let rows = rows();
    let fixture = DurableFixture::open(runtime(true, true, rows.clone()), false).await;
    let [(_, phone), ..] = routes();
    request(&fixture, phone.clone(), LIST, json!({}), false).await;
    fixture.set_now(NOW_MS + 1);

    let mut unreadable = runtime(true, true, rows);
    Arc::get_mut(&mut unreadable).unwrap().0.providers[0].list = permissions::Answer::Lost;
    fixture.handler.set_permissions_runtime(unreadable.clone());
    let revoke = request(
        &fixture,
        phone,
        REVOKE,
        targets("this_computer", fleet_target(GRANT_ID)),
        true,
    )
    .await;
    assert_eq!(revoke["reply"]["results"][0]["outcome"], "pending");
    let calls = unreadable.0.calls.lock().unwrap();
    let methods: Vec<_> = calls.iter().map(|(_, method, _)| method.as_str()).collect();
    assert_eq!(
        methods,
        ["permissions.list", "permissions.list"],
        "do not send a direct revoke when only an old row was reviewed"
    );
    assert_eq!(fixture.publisher.calls.lock().unwrap().len(), 1);
    let db = fixture.sql();
    let requested_at = db.query_row(
        "SELECT requested_at_ms FROM grant_revokes WHERE module=?1 AND grant_id=?2 AND confirmed_at_ms IS NULL",
        (MODULE, SHARED), |row| row.get::<_, i64>(0),
    ).unwrap();
    assert_eq!(requested_at, NOW_MS + 1);
    let reviewed_grant = db
        .query_row(
            "SELECT grant_id FROM fleet_revoke_rows WHERE module=?1 AND row_id=?2 AND row_key=?3",
            (MODULE, SHARED, ROW_KEY),
            |row| row.get::<_, String>(0),
        )
        .unwrap();
    assert_eq!(reviewed_grant, GRANT_ID);
}
