#![allow(dead_code)]
//! Samples for `installed_module` holders on the Permissions page: a provider
//! list, the page as served, and the removal of each row, all captured from the
//! real Approvals handler against a fake daemon and a fake provider.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use ck_cingulate::{PermissionsCallError, PermissionsCatalog, PermissionsRuntime, Stamp};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer},
    RouteBindRequest, RouteHandle,
};
use subc_protocol::FrameType;

use super::{
    deny_revoke::routes,
    served_permissions::{self as permissions, DurableFixture, Provider, RoutedPermissions},
};

pub const CORPUS: &str = "permissions-installed-module-v1";
pub const MODULE: &str = "prefrontal";
pub const DISPLAY_NAME: &str = "Agent Coordination";
pub const ALLOW_ID: &str = "chat-key-guard-allow";
pub const DENY_ID: &str = "chat-key-guard-deny";
const AGENT: &str = "agent-alf";

pub fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS)
}

/// One allowing row (holder without `label`) and one `deny` row (holder with
/// `label`) for the installed module `key-guard`. Neither names an agent.
pub fn rows() -> Vec<Value> {
    vec![
        json!({
            "id": ALLOW_ID,
            "holder": {"kind": "installed_module", "module_id": "key-guard"},
            "module": MODULE,
            "subject_label": "Your chats",
            "scope": "chat_module",
            "scope_label": "Can change your messages and stop tool calls",
            "granted_at_ms": 1_000_000,
            "card_ref": "el_1"
        }),
        json!({
            "id": DENY_ID,
            "effect": "deny",
            "holder": {"kind": "installed_module", "module_id": "key-guard", "label": "Key Guard"},
            "module": MODULE,
            "subject_label": "Your chats",
            "scope": "chat_module",
            "scope_label": "Key Guard may not work in your chats",
            "granted_at_ms": 1_000_000,
            "card_ref": "el_2"
        }),
    ]
}

pub struct GuardRuntime {
    catalog: permissions::Runtime,
    rows: Mutex<Vec<Value>>,
    calls: Mutex<Vec<Value>>,
}

impl GuardRuntime {
    pub fn new(rows: Vec<Value>) -> Self {
        let mut provider = Provider::new(MODULE, json!(rows.clone()));
        provider.display_name = Some(DISPLAY_NAME.into());
        Self {
            catalog: permissions::Runtime::new(vec![provider]),
            rows: Mutex::new(rows),
            calls: Mutex::new(Vec::new()),
        }
    }

    pub fn recorded_calls(&self) -> Vec<Value> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl PermissionsRuntime for GuardRuntime {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.catalog.catalog().await
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        assert_eq!(module, MODULE);
        self.calls
            .lock()
            .unwrap()
            .push(json!({"module": module, "method": method, "params": params}));
        match method {
            "permissions.list" => {
                let mut rows = self.rows.lock().unwrap().clone();
                if let Some(agent_id) = params.get("agent_id") {
                    rows.retain(|row| row.get("agent_id") == Some(agent_id));
                }
                Ok(json!({"grants": rows}))
            }
            "permissions.revoke" => {
                let id = params["id"].as_str().expect("revoke id");
                let mut rows = self.rows.lock().unwrap();
                let before = rows.len();
                rows.retain(|row| row["id"] != id);
                if rows.len() < before {
                    Ok(json!({"outcome": "revoked"}))
                } else {
                    Ok(json!({"outcome": "not_found"}))
                }
            }
            other => panic!("unexpected provider method {other}"),
        }
    }
}

pub fn phone_route_bind() -> RouteBindRequest {
    routes()
        .into_iter()
        .find(|(name, _)| *name == "phone")
        .map(|(_, bind)| bind)
        .expect("phone route")
}

pub fn route_sample(bind: &RouteBindRequest) -> Value {
    let stamp = Stamp::from_bind(bind);
    json!({
        "principal": stamp.principal,
        "harness": stamp.harness,
        "operator_surface": stamp.operator_surface,
        "production_peer_build": stamp.production_peer_build
    })
}

pub async fn list_on_daemon(
    daemon: &mut ModuleHarness,
    handle: RouteHandle,
    params: Value,
) -> Value {
    let body =
        serde_json::to_vec(&json!({"method": "permissions.list_all", "params": params})).unwrap();
    let corr = daemon.send_request(handle, body).await;
    let reply = daemon.read_reply(handle, corr).await;
    assert_eq!(reply.header.ty, FrameType::Response, "{reply:?}");
    let envelope: Value = serde_json::from_slice(&reply.body).unwrap();
    envelope["result"].clone()
}

pub fn confirm_frame(daemon: &ModuleHarness) -> Value {
    let confirms: Vec<_> = daemon.confirm_requests().collect();
    assert_eq!(confirms.len(), 1, "one check per removal");
    let corr = confirms[0].0;
    let frame = daemon
        .observed_frames()
        .iter()
        .find(|frame| {
            frame.header.channel == 0
                && frame.header.ty == FrameType::Request
                && frame.header.corr == corr
        })
        .expect("observed operator.confirm request");
    serde_json::from_slice(&frame.body).unwrap()
}

async fn provider_list_samples() -> Value {
    let guard = GuardRuntime::new(rows());
    let mut calls = Vec::new();
    for params in [json!({}), json!({"agent_id": AGENT})] {
        let reply = guard
            .call(MODULE, "permissions.list", params.clone())
            .await
            .unwrap();
        calls.push(json!({"method": "permissions.list", "request": params, "reply": reply}));
    }
    assert_eq!(calls[0]["reply"]["grants"], json!(rows()));
    assert_eq!(calls[1]["reply"]["grants"], json!([]));
    json!({
        "tag": CORPUS,
        "provider": {"module": MODULE, "display_name": DISPLAY_NAME},
        "calls": calls
    })
}

async fn page_sample(request: Value) -> Value {
    let guard = Arc::new(GuardRuntime::new(rows()));
    let fixture = DurableFixture::open(guard.clone(), false).await;
    let mut daemon = ModuleHarness::start(
        |_| RoutedPermissions(fixture.handler.clone()),
        [OperatorAnswer::Confirmed],
    )
    .await;
    let bind = phone_route_bind();
    let handle = daemon.bind_route(bind.clone()).await;
    let reply = list_on_daemon(&mut daemon, handle, request.clone()).await;
    daemon.shutdown().await;
    assert!(daemon.confirm_requests().next().is_none());

    if request.get("agent_id").is_some() {
        assert_eq!(reply["modules"][0]["grants"], json!([]));
    } else {
        assert_eq!(reply["modules"][0]["grants"], json!(rows()));
    }
    let canonical = serde_jcs::to_vec(&reply["modules"]).unwrap();
    assert_eq!(reply["version"], format!("{:x}", Sha256::digest(canonical)));

    json!({
        "tag": CORPUS,
        "route": route_sample(&bind),
        "method": "permissions.list_all",
        "request": request,
        "reply": reply,
        "provider_calls": guard.recorded_calls()
    })
}

async fn revoke_sample(row_kind: &str, id: &str) -> Value {
    let guard = Arc::new(GuardRuntime::new(rows()));
    let fixture = DurableFixture::open(guard.clone(), false).await;
    let mut daemon = ModuleHarness::start(
        |_| RoutedPermissions(fixture.handler.clone()),
        [OperatorAnswer::Confirmed],
    )
    .await;
    let bind = phone_route_bind();
    let handle = daemon.bind_route(bind.clone()).await;

    let params = json!({"module": MODULE, "id": id});
    let reply = permissions::request_revoke(&mut daemon, handle, params.clone())
        .await
        .expect("revoke reply");

    let operator_confirm = confirm_frame(&daemon);
    assert_eq!(reply, json!({"outcome": "revoked"}));
    let expected_summary = if id == ALLOW_ID {
        assert_eq!(operator_confirm["operation"], "permissions.revoke");
        "Revoke this permission in Agent Coordination".to_owned()
    } else {
        assert_eq!(operator_confirm["operation"], "permissions.unblock");
        assert_eq!(
            operator_confirm["kind"], "operation",
            "device check, never a silent confirmation"
        );
        "Remove the \"Don't allow\" rule \"Key Guard may not work in your chats\" for Key Guard (key-guard) in Agent Coordination"
            .to_owned()
    };
    assert_eq!(operator_confirm["summary"], expected_summary);

    let list_after = list_on_daemon(&mut daemon, handle, json!({})).await;
    daemon.shutdown().await;

    let remaining: Vec<Value> = rows().into_iter().filter(|row| row["id"] != id).collect();
    assert_eq!(list_after["modules"][0]["grants"], json!(remaining));

    json!({
        "tag": CORPUS,
        "removes": row_kind,
        "route": route_sample(&bind),
        "method": "permissions.revoke",
        "request": params,
        "operator_confirm": operator_confirm,
        "daemon_answer": {"result": "confirmed"},
        "provider_calls": guard.recorded_calls(),
        "reply": reply,
        "list_after": list_after
    })
}

/// Complete corpus map, including `README.md` and `SHA256SUMS`.
pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut samples = BTreeMap::new();
    samples.insert(
        "provider-list.json".to_owned(),
        provider_list_samples().await,
    );
    samples.insert("list-all.json".to_owned(), page_sample(json!({})).await);
    samples.insert(
        "list-all-agent-filtered.json".to_owned(),
        page_sample(json!({"agent_id": AGENT})).await,
    );
    samples.insert(
        "revoke-allow.json".to_owned(),
        revoke_sample("allow", ALLOW_ID).await,
    );
    samples.insert(
        "revoke-deny.json".to_owned(),
        revoke_sample("deny", DENY_ID).await,
    );

    let mut files = BTreeMap::from([(
        "README.md".to_owned(),
        fs::read(corpus().join("README.md")).unwrap(),
    )]);
    for (name, sample) in samples {
        let mut bytes = serde_json::to_vec_pretty(&sample).unwrap();
        bytes.push(b'\n');
        files.insert(name, bytes);
    }
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".to_owned(), sums.into_bytes());
    files
}

pub fn assert_corpus_coverage(root: &Path, files: &BTreeMap<String, Vec<u8>>) {
    let actual: BTreeSet<_> = fs::read_dir(root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        actual,
        files.keys().cloned().collect::<BTreeSet<_>>(),
        "corpus file coverage"
    );
}

pub async fn write_or_check(check: bool) -> usize {
    let root = corpus();
    if !check {
        fs::create_dir_all(&root).unwrap();
    }
    let files = generate().await;
    if check {
        assert_corpus_coverage(&root, &files);
    }
    for (name, bytes) in &files {
        let path = root.join(name);
        if check {
            assert_eq!(
                fs::read(&path).unwrap(),
                *bytes,
                "{} differs",
                path.display()
            );
        } else if name != "README.md" && fs::read(&path).ok().as_deref() != Some(bytes.as_slice()) {
            fs::write(&path, bytes).unwrap();
        }
    }
    files.len()
}
