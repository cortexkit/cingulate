#![allow(dead_code)]

use async_trait::async_trait;
use ck_cingulate::{
    Clock, GrantRevokePublisher, Handler, ModuleRefusal, Options, PermissionsCallError,
    PermissionsCatalog, PermissionsRuntime, Stamp,
};
use cortexkit_causes::Causes;
use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer},
    BindDecision, HandlerOutcome, ModuleHandler, RequestCtx, RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    manifest::{Concurrency, ManagementOperation, ManagementOperationKind, ProviderRole},
    BindIdentity, FrameType, ModuleHelloAckBody, Principal, RouteTarget,
};

#[derive(Clone)]
pub enum Answer {
    Reply(Value),
    Refused(&'static str),
    /// A refusal with the module's own reasons.
    Because(&'static str, Value),
    Lost,
    Hang,
}

#[derive(Clone)]
pub struct Provider {
    pub module: String,
    pub display_name: Option<String>,
    pub capabilities: Vec<String>,
    pub ready: bool,
    pub supports_list: bool,
    pub list: Answer,
    pub revoke: Answer,
}
impl Provider {
    pub fn new(module: &str, grants: Value) -> Self {
        Self {
            module: module.into(),
            display_name: None,
            capabilities: vec!["permissions/v1".into()],
            ready: true,
            supports_list: true,
            list: Answer::Reply(json!({"grants":grants})),
            revoke: Answer::Reply(json!({"outcome":"revoked"})),
        }
    }
    pub fn durable(mut self) -> Self {
        self.capabilities.push("grant-revoke/v1".into());
        self
    }
    fn catalog_entry(&self) -> Value {
        let mut operations = vec![ManagementOperation {
            name: "permissions.revoke".into(),
            kind: ManagementOperationKind::Mutate,
            description: None,
        }];
        if self.supports_list {
            operations.push(ManagementOperation {
                name: "permissions.list".into(),
                kind: ManagementOperationKind::Query,
                description: None,
            });
        }
        let role = ProviderRole::ManagementSurface {
            operations,
            config_schema: json!({}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        };
        let mut entry = json!({"module_id":self.module,"ready":self.ready,"roles":[role],"control_ops":[],
            "capabilities":{"provides":self.capabilities,"requires":[],"must_never_reach":[]}});
        if let Some(name) = &self.display_name {
            entry["display_name"] = json!(name);
        }
        entry
    }
}

pub fn catalog_module(module: &str, display_name: Option<&str>) -> Provider {
    let mut entry = Provider::new(module, json!([]));
    entry.capabilities.clear();
    entry.display_name = display_name.map(str::to_owned);
    entry
}

pub fn holder_row(id: &str, holder: Value) -> Value {
    json!({"id":id,"holder":holder,"module":"claustrum",
        "subject_label":"Search API","scope":"api_key",
        "scope_label":"the search API key","granted_at_ms":1000000})
}

pub fn project_grant() -> Value {
    let root = "/Users/example/Work/app";
    json!({
        "id": "grt_10",
        "holder": {"kind": "project", "project_root": root, "label": "Example App"},
        "module": "aft", "subject_label": root,
        "scope": "programs", "scope_label": "Always allow git and cargo for this project.",
        "source": "person", "granted_at_ms": 1_000_000, "card_ref": "el_9"
    })
}

pub struct Runtime {
    pub providers: Vec<Provider>,
    pub catalog_available: bool,
    pub catalog_complete: Option<bool>,
    pub calls: Mutex<Vec<(String, String, Value)>>,
}
impl Runtime {
    pub fn new(providers: Vec<Provider>) -> Self {
        Self {
            providers,
            catalog_available: true,
            catalog_complete: None,
            calls: Mutex::new(vec![]),
        }
    }
}
#[async_trait]
impl PermissionsRuntime for Runtime {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        if !self.catalog_available {
            return Err("catalog lost".into());
        }
        let list = serde_json::from_value(json!({"generation":1,"modules":self.providers.iter().map(Provider::catalog_entry).collect::<Vec<_>>()})).unwrap();
        Ok(PermissionsCatalog {
            list,
            complete: self.catalog_complete,
        })
    }
    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        // Approvals asks for a device's name beside the removal, whenever it gets
        // to it, so that call is no part of what is recorded.
        if method == "callosum.device_names" {
            return Err(PermissionsCallError::Refused("unknown_method".into()));
        }
        self.calls
            .lock()
            .unwrap()
            .push((module.into(), method.into(), params.clone()));
        let provider = self.providers.iter().find(|p| p.module == module).unwrap();
        let answer = match method {
            "permissions.list" => &provider.list,
            "permissions.revoke" => &provider.revoke,
            _ => panic!("unexpected method {method}"),
        };
        match answer {
            Answer::Reply(value) => {
                let mut value = value.clone();
                if method == "permissions.list" {
                    if let Some(agent) = params.get("agent_id") {
                        if let Some(grants) = value["grants"].as_array_mut() {
                            grants.retain(|row| row.get("agent_id") == Some(agent));
                        }
                    }
                }
                Ok(value)
            }
            Answer::Refused(code) => Err(PermissionsCallError::Refused((*code).into())),
            Answer::Because(code, causes) => Err(PermissionsCallError::Refused(ModuleRefusal {
                code: (*code).into(),
                causes: Causes::from_detail(&json!({"causes":causes})),
            })),
            Answer::Lost => Err(PermissionsCallError::Unreachable),
            Answer::Hang => std::future::pending().await,
        }
    }
}

pub fn row(module: &str, id: &str, agent: &str) -> Value {
    let (subject, scope, label) = if module == "cerebellum" {
        ("TextEdit", "app", "the app TextEdit")
    } else {
        (
            "Hire helpers",
            "agent_hires",
            "hire helpers without asking again",
        )
    };
    json!({"id":id,"agent_id":agent,"holder":{"kind":"agent","agent_id":agent},
        "module":module,"subject_label":subject,"scope":scope,
        "scope_label":label,"granted_at_ms":1000000})
}
pub fn phone() -> Stamp {
    bound("callosum", "fed-phone:device")
}
pub fn bound(principal: &str, harness: &str) -> Stamp {
    Stamp::from_bind(&bind(
        Principal::Reserved {
            module_id: principal.into(),
        },
        harness,
    ))
}
pub fn bind(principal: Principal, harness: &str) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(7, 11),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new(harness, "surface"),
    )
    .with_principal(principal)
}
pub fn phone_bind() -> RouteBindRequest {
    bind(
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        "fed-phone:device",
    )
}
pub fn handler(runtime: Arc<Runtime>) -> Handler {
    let handler = Handler::new(Options {
        number_floor: Some(std::sync::Arc::new(|| 0)),
        sweep_timer: false,
        ..Default::default()
    });
    handler.set_permissions_runtime(runtime);
    handler
}
pub async fn call(
    handler: &Handler,
    stamp: &Stamp,
    method: &str,
    params: Value,
) -> Result<Value, Value> {
    let body = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
    match handler.handle_stamped(stamp, &body).await {
        HandlerOutcome::Response(bytes) => {
            Ok(serde_json::from_slice::<Value>(&bytes).unwrap()["result"].clone())
        }
        // Keep only the code and message in these samples; the frame can also have a detail.
        HandlerOutcome::Error { code, message }
        | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
            Err(json!({"code":code,"message":message}))
        }
        other => panic!("unexpected outcome {other:?}"),
    }
}

// Test fixtures manage their own stores; the stand-in's HELLO must not reopen them.
pub struct RoutedPermissions(pub Handler);

#[async_trait]
impl ModuleHandler for RoutedPermissions {
    async fn on_bind(&self, req: &RouteBindRequest) -> BindDecision {
        self.0.on_bind(req).await
    }

    async fn handle(&self, ctx: RequestCtx, body: Vec<u8>) -> HandlerOutcome {
        self.0.handle(ctx, body).await
    }

    async fn on_route_gone(&self, route: &RouteHandle) {
        self.0.on_route_gone(route).await;
    }
}

pub async fn request_revoke(
    daemon: &mut ModuleHarness,
    route: RouteHandle,
    params: Value,
) -> Result<Value, Value> {
    let body = serde_json::to_vec(&json!({"method":"permissions.revoke","params":params})).unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(300), async {
        let corr = daemon.send_request(route, body).await;
        daemon.read_reply(route, corr).await
    })
    .await
    .expect("permissions.revoke reply");
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    match reply.header.ty {
        FrameType::Response => Ok(body["result"].clone()),
        // Keep only the code and message in these samples; the frame can also have a detail.
        FrameType::Error => Err(json!({"code":body["code"], "message":body["message"]})),
        other => panic!("unexpected permissions reply: {other:?}"),
    }
}

pub async fn routed_revoke(
    handler: &Handler,
    bind: RouteBindRequest,
    params: Value,
    answer: Option<OperatorAnswer>,
) -> Result<Value, Value> {
    let expected_confirms = usize::from(answer.is_some());
    let mut daemon = ModuleHarness::start(|_| RoutedPermissions(handler.clone()), answer).await;
    let route = daemon.bind_route(bind).await;
    let result = request_revoke(&mut daemon, route, params).await;
    daemon.shutdown().await;
    assert_eq!(daemon.confirm_requests().count(), expected_confirms);
    result
}

pub async fn confirmed_phone_revoke(handler: &Handler, params: Value) -> Result<Value, Value> {
    routed_revoke(
        handler,
        phone_bind(),
        params,
        Some(OperatorAnswer::Confirmed),
    )
    .await
}

pub const NOW_MS: i64 = 1060000;

struct FixtureClock(AtomicI64);

#[async_trait]
impl Clock for FixtureClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
    async fn sleep_until(&self, _: i64) {
        panic!("the permissions fixture does not start the sweep timer");
    }
}

#[derive(Default)]
pub struct Publisher {
    pub fail: bool,
    pub calls: Mutex<Vec<cingulate_store::GrantRevoke>>,
}

#[async_trait]
impl GrantRevokePublisher for Publisher {
    async fn publish(&self, event: &cingulate_store::GrantRevoke) -> Result<(), String> {
        self.calls.lock().unwrap().push(event.clone());
        if self.fail {
            Err("fake publish failure".into())
        } else {
            Ok(())
        }
    }
}

pub struct DurableFixture {
    pub handler: Handler,
    pub publisher: Arc<Publisher>,
    clock: Arc<FixtureClock>,
    path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl DurableFixture {
    pub async fn open(runtime: Arc<dyn PermissionsRuntime>, fail: bool) -> Self {
        Self::open_with_machine(runtime, fail, None).await
    }

    pub async fn open_with_machine(
        runtime: Arc<dyn PermissionsRuntime>,
        fail: bool,
        machine: Option<&str>,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_home = dir.path().to_str().unwrap();
        let descriptor = cingulate_store::storage_descriptor(None, data_home);
        let cingulate_store::StorageBackend::Sqlite { path } = &descriptor.backend else {
            panic!("expected a scratch SQLite store");
        };
        let clock = Arc::new(FixtureClock(AtomicI64::new(NOW_MS)));
        let revoke_suffixes = Mutex::new(ChaCha20Rng::seed_from_u64(0));
        let handler = Handler::new(Options {
            number_floor: Some(std::sync::Arc::new(|| 0)),
            data_home: data_home.into(),
            clock: clock.clone(),
            revoke_id_source: Some(Arc::new(move || {
                Ok(revoke_suffixes.lock().unwrap().next_u64())
            })),
            sweep_timer: false,
            ..Options::default()
        });
        handler
            .hello_ack(&ModuleHelloAckBody {
                negotiated_ver: 1,
                subc_ops: vec![],
                subc_capabilities: vec![],
                storage: Some(serde_json::to_value(&descriptor).unwrap()),
                machine_id: machine.map(str::to_owned),
                resume_token: None,
            })
            .await;
        handler.set_permissions_runtime(runtime);
        let publisher = Arc::new(Publisher {
            fail,
            ..Default::default()
        });
        handler.set_grant_revoke_publisher(publisher.clone());
        Self {
            handler,
            publisher,
            clock,
            path: path.into(),
            _dir: dir,
        }
    }

    pub fn set_now(&self, now: i64) {
        self.clock.0.store(now, Ordering::Relaxed);
    }

    pub fn sql(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(&self.path).unwrap()
    }
}

pub fn root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/permissions-v1")
}

async fn capture(
    cases: &mut Vec<(&'static str, Value)>,
    name: &'static str,
    runtime: Runtime,
    stamp: Stamp,
    method: &str,
    params: Value,
) {
    let handler = handler(Arc::new(runtime));
    capture_handler(cases, name, &handler, stamp, method, params).await;
}

async fn capture_handler(
    cases: &mut Vec<(&'static str, Value)>,
    name: &'static str,
    handler: &Handler,
    stamp: Stamp,
    method: &str,
    params: Value,
) {
    let reply = call(handler, &stamp, method, params.clone()).await;
    record_case(cases, name, stamp, method, params, reply);
}

async fn capture_phone_revoke(
    cases: &mut Vec<(&'static str, Value)>,
    name: &'static str,
    handler: &Handler,
    params: Value,
    answer: OperatorAnswer,
) {
    let bind = phone_bind();
    let stamp = Stamp::from_bind(&bind);
    let reply = routed_revoke(handler, bind, params.clone(), Some(answer)).await;
    record_case(cases, name, stamp, "permissions.revoke", params, reply);
}

fn record_case(
    cases: &mut Vec<(&'static str, Value)>,
    name: &'static str,
    stamp: Stamp,
    method: &str,
    params: Value,
    reply: Result<Value, Value>,
) {
    let mut case = json!({"tag":"permissions-v1","method":method,"now_ms":NOW_MS,"request":params,
        "route":{"principal":stamp.principal,"operator_surface":stamp.operator_surface,"sim_surface":stamp.sim_surface}});
    match reply {
        Ok(reply) => case["reply"] = reply,
        Err(error) => case["error"] = error,
    }
    cases.push((name, case));
}

pub async fn served_cases() -> Vec<(&'static str, Value)> {
    let providers = || {
        vec![
            Provider::new("z-hiring", json!([row("z-hiring", "hire-1", "agent-alf")])),
            Provider::new(
                "cerebellum",
                json!([row("cerebellum", "computer-1", "agent-alf")]),
            ),
        ]
    };
    let mut cases = Vec::new();
    capture(
        &mut cases,
        "served-list-all-project-holder",
        Runtime::new(vec![Provider::new("aft", json!([project_grant()]))]),
        phone(),
        "permissions.list_all",
        json!({}),
    )
    .await;
    let federated = federated_rows(false);
    capture(
        &mut cases,
        "federated-holders-named",
        Runtime::new(vec![Provider::new("plexus", federated_rows(true))]),
        phone(),
        "permissions.list_all",
        json!({}),
    )
    .await;
    for (name, params) in [
        ("federated-holders", json!({})),
        (
            "federated-holders-agent-filtered",
            json!({"agent_id":"Sage"}),
        ),
    ] {
        capture(
            &mut cases,
            name,
            Runtime::new(vec![Provider::new("plexus", federated.clone())]),
            phone(),
            "permissions.list_all",
            params,
        )
        .await;
    }
    let mut unavailable = Provider::new("plexus", federated.clone());
    unavailable.list = Answer::Refused("federated_liveness_unavailable");
    capture(
        &mut cases,
        "federated-provider-liveness-unavailable",
        Runtime::new(vec![unavailable]),
        phone(),
        "permissions.list_all",
        json!({}),
    )
    .await;
    capture_phone_revoke(
        &mut cases,
        "federated-revoke",
        &handler(Arc::new(Runtime::new(vec![Provider::new(
            "plexus", federated,
        )]))),
        json!({"module":"plexus","id":"invented-federated-exact-agent"}),
        OperatorAnswer::Confirmed,
    )
    .await;
    capture(
        &mut cases,
        "list-all-holder-labels",
        Runtime::new(vec![
            Provider::new(
                "claustrum",
                json!([
                    holder_row(
                        "module-named",
                        json!({"kind":"module","module_id":"indexer"})
                    ),
                    holder_row(
                        "enrolled",
                        json!({"kind":"enrolled","name":"kitchen-tablet","label":"Kitchen tablet"})
                    ),
                    holder_row(
                        "module-unnamed",
                        json!({"kind":"module","module_id":"unnamed"})
                    ),
                ]),
            ),
            catalog_module("indexer", Some("Web Indexer")),
            catalog_module("unnamed", None),
        ]),
        phone(),
        "permissions.list_all",
        json!({}),
    )
    .await;
    capture(
        &mut cases,
        "served-list-two-providers",
        Runtime::new(providers()),
        phone(),
        "permissions.list_all",
        json!({}),
    )
    .await;
    let mut timeout = providers();
    timeout[0].list = Answer::Hang;
    capture(
        &mut cases,
        "served-list-timeout",
        Runtime::new(timeout),
        phone(),
        "permissions.list_all",
        json!({}),
    )
    .await;
    let mut not_ready = providers();
    not_ready[0].ready = false;
    capture(
        &mut cases,
        "served-list-not-ready",
        Runtime::new(not_ready),
        phone(),
        "permissions.list_all",
        json!({}),
    )
    .await;
    capture(
        &mut cases,
        "served-list-sim",
        Runtime::new(providers()),
        bound("callosum", "fed-sim:device"),
        "permissions.list_all",
        json!({}),
    )
    .await;
    capture(
        &mut cases,
        "served-revoke-sim-refused",
        Runtime::new(providers()),
        bound("callosum", "fed-sim:device"),
        "permissions.revoke",
        json!({"module":"z-hiring","id":"hire-1"}),
    )
    .await;
    for (name, method, params) in [
        (
            "served-list-catalog-unavailable",
            "permissions.list_all",
            json!({}),
        ),
        (
            "served-revoke-catalog-unavailable",
            "permissions.revoke",
            json!({"module":"z-hiring","id":"hire-1"}),
        ),
    ] {
        let mut runtime = Runtime::new(providers());
        runtime.catalog_available = false;
        capture(&mut cases, name, runtime, phone(), method, params).await;
    }
    let mut refused = providers();
    refused[0].revoke = Answer::Refused("grant_locked");
    capture_phone_revoke(
        &mut cases,
        "served-revoke-provider-refused",
        &handler(Arc::new(Runtime::new(refused))),
        json!({"module":"z-hiring","id":"hire-1"}),
        OperatorAnswer::Confirmed,
    )
    .await;
    let mut lost = providers();
    lost[0].revoke = Answer::Lost;
    capture_phone_revoke(
        &mut cases,
        "served-revoke-reply-lost",
        &handler(Arc::new(Runtime::new(lost))),
        json!({"module":"z-hiring","id":"hire-1"}),
        OperatorAnswer::Confirmed,
    )
    .await;
    capture_phone_revoke(
        &mut cases,
        "served-revoke-routed",
        &handler(Arc::new(Runtime::new(providers()))),
        json!({"module":"z-hiring","id":"hire-1"}),
        OperatorAnswer::Confirmed,
    )
    .await;
    capture_phone_revoke(
        &mut cases,
        "served-revoke-confirmation-declined",
        &handler(Arc::new(Runtime::new(providers()))),
        json!({"module":"z-hiring","id":"hire-1"}),
        OperatorAnswer::Refused {
            refusal: subc_client_rs::test_support::OperatorRefusal::Declined,
            reason: "operator declined".into(),
        },
    )
    .await;
    let mut provider = Provider::new(
        "cerebellum",
        json!([row("cerebellum", "computer-1", "agent-alf")]),
    )
    .durable();
    provider.revoke = Answer::Lost;
    provider.ready = false;
    let runtime = Arc::new(Runtime::new(vec![provider.clone()]));
    let fixture = DurableFixture::open(runtime, false).await;
    capture_phone_revoke(
        &mut cases,
        "served-revoke-pending",
        &fixture.handler,
        json!({"module":"cerebellum","id":"computer-1"}),
        OperatorAnswer::Confirmed,
    )
    .await;
    provider.ready = true;
    fixture
        .handler
        .set_permissions_runtime(Arc::new(Runtime::new(vec![provider])));
    capture_handler(
        &mut cases,
        "served-list-all-revoke-pending",
        &fixture.handler,
        phone(),
        "permissions.list_all",
        json!({}),
    )
    .await;
    cases
}

pub fn federated_rows(named: bool) -> Value {
    use ck_cingulate::federated::holder_label;
    use subc_protocol::scope::{FederatedAttributes, FederatedPeerClass, RemoteClaim};
    let cases = [
        (
            "exact-agent",
            "exact_claim",
            Some(RemoteClaim::agent("Sage")),
        ),
        (
            "exact-worker",
            "exact_claim",
            Some(RemoteClaim::worker(
                "invented-owner",
                "b".repeat(64),
                Some("Sage".into()),
            )),
        ),
        (
            "exact-worker-unattributed",
            "exact_claim",
            Some(RemoteClaim::worker("invented-owner", "d".repeat(64), None)),
        ),
        (
            "exact-flow",
            "exact_claim",
            Some(RemoteClaim::flow(
                "Morning-digest",
                3,
                "install-invented",
                "c".repeat(64),
            )),
        ),
        ("claimless", "claimless", None),
        ("all", "all_claims", None),
    ];
    json!(cases
        .into_iter()
        .map(|(id, selector, claim)| {
            let claim = claim.map(|claim| match claim {
                RemoteClaim::Agent { .. }
                | RemoteClaim::Worker {
                    on_behalf_of: Some(_),
                    ..
                } if named => claim.with_agent_name("Remote Sage"),
                RemoteClaim::Flow { .. } if named => claim.with_flow_name("Daily digest"),
                _ => claim,
            });
            let facts = FederatedAttributes::new(
                FederatedPeerClass::Computer,
                "a".repeat(32),
                "pairing-invented-1".into(),
                "Juniper".into(),
            )
            .with_remote_claim(claim.clone());
            let mut holder = json!({"kind":"federated","peer_fingerprint":facts.peer_fingerprint,
            "pairing_id":facts.pairing_id,"peer_class":"computer","selector":selector,
            "label":holder_label(&facts, selector).unwrap()});
            if let Some(claim) = claim {
                holder["claim"] = json!(claim);
            }
            json!({"id":format!("invented-federated-{id}"),"holder":holder,"module":"plexus",
            "subject_label":"Mail","scope":"mail_read","scope_label":"read your mail",
            "granted_at_ms":1000000,"card_ref":"el_1"})
        })
        .collect::<Vec<_>>())
}

pub async fn served_files() -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for (name, case) in served_cases().await {
        let canonical = serde_json::to_vec(&case).unwrap();
        use sha2::{Digest, Sha256};
        files.insert(
            format!("{name}.sha256"),
            format!("{:x}", Sha256::digest(&canonical)).into_bytes(),
        );
        files.insert(format!("{name}.jcs"), canonical);
        files.insert(
            format!("{name}.json"),
            (serde_json::to_string_pretty(&case).unwrap() + "\n").into_bytes(),
        );
    }
    files
}
