use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use cingulate_store::{ConsentStore, Isolation, StorageBackend, StorageDescriptor, RETENTION_MS};
use ck_cingulate::WatchSink;
use ck_cingulate::{AwaitHook, Clock, Handler, Options, ResolvedAgent, Resolver, Stamp};
use rusqlite::{types::Value as SqlValue, Connection};
use serde_json::{json, Value};
use subc_client_rs::{
    config::{ConfigError, ConfigStatus, ConfigView, Layer},
    HandlerOutcome, ModuleHandler, RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    manifest::{Concurrency, ManagementOperationKind, ProviderRole},
    session::HealthStatus,
    BindIdentity, ModuleHelloAckBody, Principal, RouteTarget,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio::sync::watch;

#[path = "module/app_features.rs"]
mod app_features;
#[path = "module/callosum_consent.rs"]
mod callosum_consent;
#[path = "module/card_check.rs"]
mod card_check;
#[path = "module/card_size.rs"]
mod card_size;
#[path = "module/card_target.rs"]
mod card_target;
#[path = "module/federated.rs"]
mod federated;
#[path = "module/filed_words.rs"]
mod filed_words;
#[path = "module/flow_install_grants.rs"]
mod flow_install_grants;
#[path = "module/history.rs"]
mod history;
#[path = "module/history_removals.rs"]
mod history_removals;
#[path = "module/option_grants.rs"]
mod option_grants;
#[path = "module/pending_visibility.rs"]
mod pending_visibility;
#[path = "module/person_stopped.rs"]
mod person_stopped;
#[path = "module/prefrontal_consent.rs"]
mod prefrontal_consent;
#[path = "module/served_time.rs"]
mod served_time;
#[path = "module/service_previews.rs"]
mod service_previews;
#[path = "module/sign_in.rs"]
mod sign_in;
#[path = "module/transient_preview.rs"]
mod transient_preview;

#[test]
fn hello_manifest_declares_registration_channel() {
    let manifest = serde_json::to_value(ck_cingulate::manifest()).unwrap();
    assert_eq!(manifest["registration_channel"], json!(true));
}

#[test]
fn hello_manifest_declares_exactly_the_management_operations_for_paired_clients() {
    let manifest = ck_cingulate::manifest();
    assert_eq!(manifest.module_name.as_deref(), Some("Cingulate"));
    assert_eq!(manifest.display_name.as_deref(), Some("Approvals"));
    assert_eq!(manifest.icon.as_deref(), Some("shield-check"));
    assert_eq!(manifest.hosts_third_party_code, Some(false));

    let wire = serde_json::to_value(&manifest).unwrap();
    assert_eq!(wire["icon"], json!("shield-check"));
    assert_eq!(wire["hosts_third_party_code"], json!(false));
    let declarations = &wire["provider_declarations"];
    assert_eq!(
        declarations,
        &json!({
            "callosum": {
                "version": 1,
                "phone_operations": [
                    {"surface": "management", "name": "consent.answer", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "consent.get", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "consent.preview_open", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "consent.picked_grants", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "consent.list_pending", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "consent.watch_pending", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "consent.history", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "consent.history_delete", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "permissions.list_all", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "permissions.revoke", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "permissions.went_back_seen", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "permissions.prepare", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "fleet.setting_publish", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "fleet.record_publish", "audience": ["phone", "app"]},
                    {"surface": "management", "name": "presence.report", "audience": ["phone"]}
                ]
            }
        })
    );

    for operation in declarations["callosum"]["phone_operations"]
        .as_array()
        .unwrap()
    {
        let name = operation["name"].as_str().unwrap();
        // The page that shows what a paired device may do needs words for both lines.
        assert!(
            manifest.provides.iter().any(|role| matches!(
                role,
                ProviderRole::ManagementSurface { operations, .. }
                    if operations.iter().any(|served| served.name == name && served.description.is_some())
            )),
            "declared paired-client operation {name} has no described management operation"
        );
        assert!(
            manifest.operation_titles.contains_key(name),
            "declared paired-client operation {name} has no title"
        );
    }
    // Permission reports have titles but are only for modules, not paired clients.
    assert_eq!(
        manifest.operation_titles.len(),
        declarations["callosum"]["phone_operations"]
            .as_array()
            .unwrap()
            .len()
            + 2
    );
}

struct TestClock {
    time: watch::Sender<i64>,
    sleeps: watch::Sender<Vec<i64>>,
}
impl TestClock {
    fn new() -> Self {
        Self {
            time: watch::channel(1_000).0,
            sleeps: watch::channel(vec![]).0,
        }
    }
    fn set(&self, ms: i64) {
        self.time.send_replace(ms);
    }
    async fn sleeping_at(&self, target: i64) {
        let mut receiver = self.sleeps.subscribe();
        bounded(async {
            loop {
                if receiver.borrow_and_update().contains(&target) {
                    break;
                }
                receiver.changed().await.unwrap();
            }
        })
        .await;
    }
}
#[async_trait]
impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        *self.time.borrow()
    }
    async fn sleep_until(&self, ms: i64) {
        let mut receiver = self.time.subscribe();
        self.sleeps.send_modify(|sleeps| sleeps.push(ms));
        loop {
            if *receiver.borrow_and_update() >= ms {
                return;
            }
            receiver.changed().await.unwrap();
        }
    }
}

#[derive(Default)]
struct TestResolver {
    reply: Mutex<Option<Result<Option<ResolvedAgent>, String>>>,
}
#[async_trait]
impl Resolver for TestResolver {
    async fn resolve(&self, _: &str) -> Result<Option<ResolvedAgent>, String> {
        self.reply.lock().unwrap().clone().unwrap_or(Ok(None))
    }
}

enum HookAction {
    Answer,
    Expire,
    Projection {
        refresh: Option<Value>,
        expected: i64,
    },
}
struct Hook {
    clock: Arc<TestClock>,
    action: Mutex<Option<HookAction>>,
    registered: watch::Sender<usize>,
}
#[async_trait]
impl AwaitHook for Hook {
    async fn after_register(&self, handler: &Handler, id: &str) {
        self.registered.send_modify(|n| *n += 1);
        let action = self.action.lock().unwrap().take();
        match action {
            Some(HookAction::Answer) => {
                let answer = ok(
                    handler,
                    &operator(),
                    "consent.answer",
                    json!({"elicitationId":id,"choiceId":"allow_once"}),
                )
                .await;
                assert_eq!(answer["ok"], true);
            }
            Some(HookAction::Expire) => {
                let record = ok(
                    handler,
                    &operator(),
                    "consent.get",
                    json!({"elicitationId":id}),
                )
                .await;
                self.clock.set(record["expiresAtMs"].as_i64().unwrap());
            }
            Some(HookAction::Projection { refresh, expected }) => {
                if let Some(refresh) = refresh {
                    assert_eq!(
                        ok(handler, &direct(), "consent.request", refresh).await["elicitation_id"],
                        id
                    );
                }
                let record = ok(
                    handler,
                    &operator(),
                    "consent.get",
                    json!({"elicitationId":id}),
                )
                .await;
                assert_eq!(record["blockUntilMs"], expected);
                let record = ok(
                    handler,
                    &direct(),
                    "consent.get",
                    json!({"elicitation_id":id}),
                )
                .await;
                assert_eq!(record["block_until_ms"], expected);
                self.clock.set(expected);
            }
            None => {}
        }
    }
}

struct Fixture {
    _dir: TempDir,
    descriptor: StorageDescriptor,
    clock: Arc<TestClock>,
    path: String,
    resolver: Arc<TestResolver>,
    hook: Arc<Hook>,
    handler: Handler,
}
impl Fixture {
    fn unopened() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cards.sqlite").to_str().unwrap().to_owned();
        let descriptor = StorageDescriptor {
            module_id: "cingulate".into(),
            storage_namespace: "main".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite { path: path.clone() },
        };
        let clock = Arc::new(TestClock::new());
        let resolver = Arc::new(TestResolver::default());
        let hook = Arc::new(Hook {
            clock: clock.clone(),
            action: Mutex::new(None),
            registered: watch::channel(0).0,
        });
        let handler = Self::build(&clock, &resolver, &hook, dir.path().to_str().unwrap());
        Self {
            _dir: dir,
            descriptor,
            clock,
            path,
            resolver,
            hook,
            handler,
        }
    }
    fn build(
        clock: &Arc<TestClock>,
        resolver: &Arc<TestResolver>,
        hook: &Arc<Hook>,
        data_home: &str,
    ) -> Handler {
        Handler::new(Options {
            number_floor: Some(Arc::new(|| 0)),
            clock: clock.clone(),
            resolver: resolver.clone(),
            await_hook: Some(hook.clone()),
            sweep_timer: false,
            data_home: data_home.into(),
            ..Options::default()
        })
    }
    /// Let the module try the `n`th time again to open its store, and wait until
    /// it has either opened or waits for the next try.
    async fn next_open_try(&self, n: usize) {
        let mut sleeps = self.clock.sleeps.subscribe();
        let until = *bounded(sleeps.wait_for(|all| all.len() == n))
            .await
            .unwrap()
            .last()
            .unwrap();
        self.clock.set(until);
        bounded(async {
            while self.clock.sleeps.borrow().len() == n
                && self.handler.health_report().status != HealthStatus::Ok
            {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }
    async fn open(machine: Option<&str>) -> Self {
        let fixture = Self::unopened();
        fixture.handler.hello_ack(&fixture.ack(machine)).await;
        assert_eq!(fixture.handler.health_report().status, HealthStatus::Ok);
        fixture
    }
    fn ack(&self, machine: Option<&str>) -> ModuleHelloAckBody {
        ModuleHelloAckBody {
            negotiated_ver: 1,
            subc_ops: vec![],
            subc_capabilities: vec![],
            storage: Some(serde_json::to_value(&self.descriptor).unwrap()),
            machine_id: machine.map(str::to_owned),
            resume_token: None,
        }
    }
    async fn reopen(&mut self, machine: Option<&str>) {
        let replacement = Self::build(
            &self.clock,
            &self.resolver,
            &self.hook,
            self._dir.path().to_str().unwrap(),
        );
        drop(std::mem::replace(&mut self.handler, replacement));
        // A card filed without a session scope queues a person notice, and the
        // old handler spawned a task to deliver it. That task holds a handler
        // clone, and so the store lease, until it runs. A stopped process ends
        // such tasks with it; here, let it finish on this single-threaded
        // runtime before the new handler opens the store.
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        self.handler.hello_ack(&self.ack(machine)).await;
        assert_eq!(self.handler.health_report().status, HealthStatus::Ok);
    }
    fn db(&self) -> Connection {
        Connection::open(&self.path).unwrap()
    }
    fn notice_keys(&self) -> Vec<(String, String, i64)> {
        self.db()
            .prepare("SELECT elicitation_id,purpose,round FROM access_notices ORDER BY rowid")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }
    fn notice_purposes(&self, id: &str) -> Vec<String> {
        self.notice_keys()
            .into_iter()
            .filter_map(|(card, purpose, _)| (card == id).then_some(purpose))
            .collect()
    }
    fn rows(&self) -> Value {
        let db = self.db();
        let tables: Vec<Value> = ["elicitation_records", "elicitation_answers"]
            .into_iter()
            .map(|table| {
                let mut stmt = db
                    .prepare(&format!("SELECT * FROM {table} ORDER BY elicitation_id"))
                    .unwrap();
                let columns = stmt.column_count();
                let rows: Vec<Value> = stmt
                    .query_map([], |row| {
                        Ok(Value::Array(
                            (0..columns)
                                .map(|i| match row.get::<_, SqlValue>(i).unwrap() {
                                    SqlValue::Null => Value::Null,
                                    SqlValue::Integer(v) => json!(v),
                                    SqlValue::Real(v) => json!(v),
                                    SqlValue::Text(v) => json!(v),
                                    SqlValue::Blob(v) => json!(v),
                                })
                                .collect(),
                        ))
                    })
                    .unwrap()
                    .map(Result::unwrap)
                    .collect();
                json!(rows)
            })
            .collect();
        json!(tables)
    }
    fn counts(&self) -> (i64, i64) {
        let db = self.db();
        (
            db.query_row("SELECT count(*) FROM elicitation_records", [], |r| r.get(0))
                .unwrap(),
            db.query_row("SELECT count(*) FROM elicitation_answers", [], |r| r.get(0))
                .unwrap(),
        )
    }
    async fn unchanged_error(
        &self,
        stamp: &Stamp,
        method: &str,
        params: Value,
        code: &str,
    ) -> String {
        let before = self.rows();
        let notices = self.notice_keys();
        let message = error(&self.handler, stamp, method, params, code).await;
        assert_eq!(
            self.rows(),
            before,
            "refusal must not change either table: {method}"
        );
        assert_eq!(
            self.notice_keys(),
            notices,
            "refusal must not notify: {method}"
        );
        message
    }
    async fn request(&self, stamp: &Stamp, body: Value) -> String {
        ok(&self.handler, stamp, "consent.request", body).await["elicitation_id"]
            .as_str()
            .unwrap()
            .into()
    }
    async fn get(&self, id: &str) -> Value {
        ok(
            &self.handler,
            &direct(),
            "consent.get",
            json!({"elicitation_id":id}),
        )
        .await
    }
    async fn answer(&self, id: &str, choice: &str) -> Value {
        ok(
            &self.handler,
            &operator(),
            "consent.answer",
            json!({"elicitationId":id,"choiceId":choice}),
        )
        .await
    }
}

fn stamp(label: &str) -> Stamp {
    Stamp {
        principal: Some(label.into()),
        bind_session: "session".into(),
        ..Stamp::default()
    }
}
fn direct() -> Stamp {
    stamp("direct")
}
fn operator() -> Stamp {
    Stamp {
        operator_surface: true,
        ..stamp("reserved:callosum")
    }
}
fn bound_surface(principal: Principal, harness: &str) -> Stamp {
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new(harness, "desktop-session"),
        )
        .with_principal(principal),
    )
}
struct OperatorWatch(mpsc::UnboundedSender<Value>);
#[async_trait]
impl WatchSink for OperatorWatch {
    async fn emit(&self, item: Vec<u8>) -> Result<(), String> {
        self.0
            .send(serde_json::from_slice(&item).unwrap())
            .map_err(|error| error.to_string())
    }
    async fn ended(&self) {
        std::future::pending::<()>().await;
    }
}
async fn next_operator_item(items: &mut mpsc::UnboundedReceiver<Value>) -> Value {
    tokio::time::timeout(Duration::from_secs(5), items.recv())
        .await
        .expect("operator watch item deadline")
        .expect("operator watch remains open")
}
fn carrier() -> Stamp {
    Stamp {
        carried_agent_id: "agent-alf".into(),
        ..stamp("reserved:plexus")
    }
}
fn body() -> Value {
    serde_json::from_str(include_str!(
        "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
    ))
    .unwrap()
}
fn kind_body(kind: &str) -> Value {
    let mut body = body();
    body["kind"] = json!(kind);
    if kind != "consent" {
        body[kind] = json!({"opaque":true});
        body["options"] = json!([{"id":"allow_once","label":"yes","effect":if kind == "flow_decision" { "choose" } else { "grant" }},{"id":"deny","label":"no","effect":"decline"}]);
        body["default"] = json!("deny");
    }
    body
}
async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(1), future)
        .await
        .expect("in-process op exceeded 1 s")
}

#[test]
fn stamped_handler_future_has_small_inline_state() {
    let fixture = Fixture::unopened();
    let stamp = Stamp::default();
    let request = br#"{"method":"health.check"}"#;
    let future = fixture.handler.handle_stamped(&stamp, request);
    let bytes = std::mem::size_of_val(&future);
    // Callers embed this future in timeouts and other async state machines.
    assert!(bytes <= 1024, "stamped handler future is {bytes} bytes");
}

async fn outcome(handler: &Handler, stamp: &Stamp, method: &str, params: Value) -> HandlerOutcome {
    bounded(handler.handle_stamped(
        stamp,
        &serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
    ))
    .await
}
async fn ok(handler: &Handler, stamp: &Stamp, method: &str, params: Value) -> Value {
    match outcome(handler, stamp, method, params).await {
        HandlerOutcome::Response(bytes) => {
            let envelope: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(envelope.as_object().unwrap().len(), 1);
            envelope.get("result").expect("wrapped result").clone()
        }
        other => panic!("{method}: {other:?}"),
    }
}
async fn error(
    handler: &Handler,
    stamp: &Stamp,
    method: &str,
    params: Value,
    code: &str,
) -> String {
    match outcome(handler, stamp, method, params).await {
        HandlerOutcome::Error {
            code: actual,
            message,
        }
        | HandlerOutcome::ErrorWithDetail {
            code: actual,
            message,
            ..
        } => {
            assert_eq!(actual, code, "{method}: {message}");
            message
        }
        other => panic!("{method}: expected {code}, got {other:?}"),
    }
}

#[tokio::test]
async fn manifest_envelope_health_and_unknown_ops() {
    let manifest = ck_cingulate::manifest();
    assert_eq!(manifest.module_id, "cingulate");
    let capabilities = manifest.capabilities.unwrap();
    assert_eq!(
        capabilities.provides,
        [
            "presence/v1",
            "doctor/v1",
            "operator-app/v1",
            "peer-build/v1",
            "bind-no-project/v1",
            "accepting-drain/v1",
            "consent/v1",
            "agent-run-scopes/v1",
            "consent-card-text/v1",
            "card-words/v1",
            "folder-choice/v1",
            "consent-card-explanations/v1",
            "consent-option-group/v1",
            "consent-single-use/v1",
            "consent-card-picks/v1",
            "card-pick-layers/v1",
            "card-presence/v1",
            "card-no-answer/v1",
            "card-applies-to/v1",
            "consent-sign-in/v1",
            "consent-sign-in/v2",
            "consent-sign-in-asked-by/v1",
            "answer-uptime/v1",
            "card-requester-colliculus/v1",
            "card-requester-astrocyte/v1",
            "card-requester-engram/v1",
            "card-requester-callosum/v1",
            "card-requester-prefrontal/v1",
            "consent-outcomes-late/v1",
            "consent-no-expiry/v1",
            "secret-use-approval/v1",
            "secret-use-envelope/v1",
            "secret-use-statement-fleet/v1",
            "vault-access-approval/v1",
            "vault-recovery-passkey/v1",
            "grant-card/v1",
            "grant-card-alternatives/v1",
            "grant-card-batch/v1",
            "grant-card-batch-64/v1",
            "signature-list/v1",
            "grant-payload-v2/v1",
            "grant-secrets/v1",
            "secret-rule-port/v1",
            "secret-hour/v1",
            "secret-program-input/v1",
            "grant-hour/v1",
            "secret-sign-in/v1",
            "grant-places/v1",
            "grant-subject-names/v1",
            "fleet-setting-publish/v1",
            "fleet-setting-list/v1",
            "config-plan-local/v1",
            "config-plan-files/v1",
            "config-plan-no-expiry/v1",
            "config-plan-texts/v1",
            "config-plan-authors/v1",
            "config-plan-decline-does/v1",
            "consent-get-by-key/v1",
            "withdraw-person-stopped/v1",
            "consent-own-cards/v1",
            "consent-take-over/v1",
            "sandbox-escape-approval/v1",
            "sandbox-escape-always/v1",
            "sandbox-escape-card-presence/v1",
            "sandbox-escape-partly-read/v1",
            "sandbox-escape-command-note/v1",
            "consent-config-plan/v1",
            "flow-install-secrets/v1",
            "flow-install-entry-statements/v1",
            "flow-install-fleet-statements/v1",
            "flow-install-grants/v1",
            "transient-preview/v1",
            "transient-preview-once/v1",
            "option-presence/v1",
            "option-grant/v1",
            "fleet-guard-tap/v1",
            "own-app-keys/v1",
            "scope-workdir/v1",
            "scope-federated/v1",
            "deny-revoke-check/v1",
            "grant-revoke-without-bus/v1",
            "permissions-last-read/v1",
            "permissions-incomplete/v1",
            "permissions-revoke-all/v1",
            "permissions-linked-rows/v1",
            "permissions-went-back/v1",
            "served-time/v1",
            "consent-detach-vault/v1",
            "consent-detach-secret-use/v1",
            "card-check-setting/v1",
            "answer-history/v1",
            "history-removals/v1",
            "history-given/v1",
            "fleet-record-publish-names/v1",
            "consent-app-features/v1",
            "vault-recovery-transfer/v1",
            "consent-open-cards/v1",
            "card-target-id/v1",
            "permissions-sign/v1",
            "permissions-sign-line/v1"
        ]
    );
    assert!(capabilities.requires.is_empty() && capabilities.must_never_reach.is_empty());
    let ProviderRole::ManagementSurface {
        operations,
        concurrency,
        ..
    } = &manifest.provides[0]
    else {
        panic!("management surface")
    };
    assert_eq!(*concurrency, Concurrency::ModuleManaged);
    let expected = [
        ("presence.report", true),
        ("presence.get", false),
        ("presence.watch", false),
        ("consent.request", true),
        ("consent.get", false),
        ("consent.preview_open", false),
        ("consent.picked_grants", false),
        ("consent.await", false),
        ("consent.answers", false),
        ("consent.ack", true),
        ("consent.report_execution", true),
        ("consent.report_unverified", true),
        ("consent.withdraw", true),
        ("consent.detach", true),
        ("consent.release_inputs", true),
        ("consent.answer", true),
        ("consent.list_pending", false),
        ("consent.watch_pending", false),
        ("consent.history", false),
        ("consent.history_delete", true),
        ("consent.outcomes", false),
        ("consent.card_check", false),
        ("consent.app_features", false),
        ("consent.open_cards", false),
        ("restore.here", false),
        ("permissions.list_all", false),
        ("permissions.revoke", true),
        ("permissions.report_removed", true),
        ("permissions.report_given", true),
        ("permissions.went_back_seen", true),
        ("permissions.prepare", false),
        ("fleet.setting_publish", true),
        ("fleet.record_publish", true),
    ];
    assert_eq!(operations.len(), expected.len());
    for (operation, (name, mutate)) in operations.iter().zip(expected) {
        assert_eq!(operation.name, name);
        assert_eq!(
            operation.kind,
            if mutate {
                ManagementOperationKind::Mutate
            } else {
                ManagementOperationKind::Query
            }
        );
    }
    let f = Fixture::unopened();
    assert_eq!(f.handler.health_report().status, HealthStatus::Failing);
    for (method, _) in expected {
        error(
            &f.handler,
            &Stamp::default(),
            method,
            Value::Null,
            if method == "presence.report" {
                "presence_device_not_allowed"
            } else if method.starts_with("presence.") {
                "presence_read_not_allowed"
            } else if matches!(
                method,
                "permissions.report_removed" | "permissions.report_given"
            ) {
                "elicitation_requester_refused"
            } else if method.starts_with("permissions.") {
                "permissions_operator_required"
            } else if method.starts_with("fleet.") {
                "elicitation_operator_required"
            } else if matches!(
                method,
                "consent.card_check"
                    | "consent.app_features"
                    | "consent.open_cards"
                    | "restore.here"
            ) {
                "elicitation_requester_refused"
            } else {
                "consent_unavailable"
            },
        )
        .await;
    }
    let mut bad = f.ack(None);
    bad.storage = Some(json!({"invalid":"descriptor"}));
    f.handler.hello_ack(&bad).await;
    assert_eq!(f.handler.health_report().status, HealthStatus::Failing);
    let bad_path = f._dir.path().join("is-directory");
    std::fs::create_dir(&bad_path).unwrap();
    bad.storage = Some(
        json!({"module_id":"cingulate","storage_namespace":"main","isolation":"module","backend":{"kind":"sqlite","path":bad_path}}),
    );
    // Use the real descriptor serializer so this error reaches store open.
    let mut descriptor = f.descriptor.clone();
    descriptor.backend = StorageBackend::Sqlite {
        path: bad_path.to_str().unwrap().into(),
    };
    bad.storage = Some(serde_json::to_value(descriptor).unwrap());
    f.handler.hello_ack(&bad).await;
    assert_eq!(f.handler.health_report().status, HealthStatus::Failing);
    error(
        &f.handler,
        &direct(),
        "consent.request",
        body(),
        "consent_unavailable",
    )
    .await;
    f.handler.hello_ack(&f.ack(None)).await;
    assert_eq!(f.handler.health_report().status, HealthStatus::Ok);
    let mode: String = f
        .db()
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    for body in [b"not-json".as_slice(), br#"{}"#, br#"{"method":42}"#] {
        assert!(
            matches!(f.handler.handle_stamped(&direct(), body).await, HandlerOutcome::Error { code, .. } if code == "invalid_request")
        );
    }
    let HandlerOutcome::Response(bytes) = f
        .handler
        .handle_stamped(&operator(), br#"{"method":"consent.list_pending"}"#)
        .await
    else {
        panic!("list without params must respond")
    };
    let envelope: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(envelope.as_object().unwrap().len(), 1);
    assert_empty_pending(&envelope["result"]);
    for method in [
        "flow.revoke",
        "flow.install_status",
        "elicitation.request",
        "consent.unknown",
    ] {
        f.unchanged_error(&direct(), method, body(), "unknown_method")
            .await;
    }
}

#[test]
fn route_bind_decodes_flow_attribute_without_declaring_flow_capability() {
    // The SDK decodes this control shape before dispatching a bind. Recognizing
    // the daemon's wire vocabulary does not opt this module into flow behavior.
    let wire = json!({
        "op": "route.bind",
        "route_channel": 1,
        "epoch": 1,
        "target": {"kind": "management_surface", "module_id": "cingulate"},
        "identity": {"project_root": "/", "harness": "test", "session": "session"},
        "principal": {"kind": "unverified"},
        "scope": {
            "owner": {"kind": "reserved", "module_id": "prefrontal"},
            "ref": "flow-session",
            "scope_epoch": 1,
            "kind": "worker",
            "attributes": {"flow_id": "flow:7"},
            "owner_authorized": true
        }
    });
    let request: subc_protocol::session::ModuleControlRequest =
        serde_json::from_slice(&serde_json::to_vec(&wire).unwrap())
            .expect("current daemon flow attribute must decode");
    let subc_protocol::session::ModuleControlRequest::RouteBind {
        scope, principal, ..
    } = request
    else {
        panic!("route bind expected");
    };
    assert_eq!(
        serde_json::to_value(scope.unwrap()).unwrap()["attributes"]["flow_id"],
        "flow:7"
    );
    let stamp = Stamp::from_principal(principal.as_ref());
    assert_eq!(stamp.principal.as_deref(), Some("unverified"));
    assert!(!stamp.operator_surface);
    assert!(stamp.carried_agent_id.is_empty());
    assert_eq!(
        ck_cingulate::manifest().capabilities.unwrap().provides,
        [
            "presence/v1",
            "doctor/v1",
            "operator-app/v1",
            "peer-build/v1",
            "bind-no-project/v1",
            "accepting-drain/v1",
            "consent/v1",
            "agent-run-scopes/v1",
            "consent-card-text/v1",
            "card-words/v1",
            "folder-choice/v1",
            "consent-card-explanations/v1",
            "consent-option-group/v1",
            "consent-single-use/v1",
            "consent-card-picks/v1",
            "card-pick-layers/v1",
            "card-presence/v1",
            "card-no-answer/v1",
            "card-applies-to/v1",
            "consent-sign-in/v1",
            "consent-sign-in/v2",
            "consent-sign-in-asked-by/v1",
            "answer-uptime/v1",
            "card-requester-colliculus/v1",
            "card-requester-astrocyte/v1",
            "card-requester-engram/v1",
            "card-requester-callosum/v1",
            "card-requester-prefrontal/v1",
            "consent-outcomes-late/v1",
            "consent-no-expiry/v1",
            "secret-use-approval/v1",
            "secret-use-envelope/v1",
            "secret-use-statement-fleet/v1",
            "vault-access-approval/v1",
            "vault-recovery-passkey/v1",
            "grant-card/v1",
            "grant-card-alternatives/v1",
            "grant-card-batch/v1",
            "grant-card-batch-64/v1",
            "signature-list/v1",
            "grant-payload-v2/v1",
            "grant-secrets/v1",
            "secret-rule-port/v1",
            "secret-hour/v1",
            "secret-program-input/v1",
            "grant-hour/v1",
            "secret-sign-in/v1",
            "grant-places/v1",
            "grant-subject-names/v1",
            "fleet-setting-publish/v1",
            "fleet-setting-list/v1",
            "config-plan-local/v1",
            "config-plan-files/v1",
            "config-plan-no-expiry/v1",
            "config-plan-texts/v1",
            "config-plan-authors/v1",
            "config-plan-decline-does/v1",
            "consent-get-by-key/v1",
            "withdraw-person-stopped/v1",
            "consent-own-cards/v1",
            "consent-take-over/v1",
            "sandbox-escape-approval/v1",
            "sandbox-escape-always/v1",
            "sandbox-escape-card-presence/v1",
            "sandbox-escape-partly-read/v1",
            "sandbox-escape-command-note/v1",
            "consent-config-plan/v1",
            "flow-install-secrets/v1",
            "flow-install-entry-statements/v1",
            "flow-install-fleet-statements/v1",
            "flow-install-grants/v1",
            "transient-preview/v1",
            "transient-preview-once/v1",
            "option-presence/v1",
            "option-grant/v1",
            "fleet-guard-tap/v1",
            "own-app-keys/v1",
            "scope-workdir/v1",
            "scope-federated/v1",
            "deny-revoke-check/v1",
            "grant-revoke-without-bus/v1",
            "permissions-last-read/v1",
            "permissions-incomplete/v1",
            "permissions-revoke-all/v1",
            "permissions-linked-rows/v1",
            "permissions-went-back/v1",
            "served-time/v1",
            "consent-detach-vault/v1",
            "consent-detach-secret-use/v1",
            "card-check-setting/v1",
            "answer-history/v1",
            "history-removals/v1",
            "history-given/v1",
            "fleet-record-publish-names/v1",
            "consent-app-features/v1",
            "vault-recovery-transfer/v1",
            "consent-open-cards/v1",
            "card-target-id/v1",
            "permissions-sign/v1",
            "permissions-sign-line/v1"
        ]
    );
}

#[tokio::test]
async fn lease_retry_recovers_promptly_and_exhaustion_fails_closed() {
    let f = Fixture::unopened();
    let (holder, _) = ConsentStore::open(&f.descriptor, f.clock.now_ms()).unwrap();
    f.handler.hello_ack(&f.ack(None)).await;
    assert_eq!(f.handler.health_report().status, HealthStatus::Degraded);
    error(
        &f.handler,
        &direct(),
        "consent.request",
        body(),
        "consent_unavailable",
    )
    .await;
    f.clock.sleeping_at(1050).await;
    drop(holder);
    f.clock.set(1050);
    bounded(async {
        while f.handler.health_report().status != HealthStatus::Ok {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert_eq!(f.clock.now_ms(), 1050);
    f.request(&direct(), body()).await;

    // A process that keeps the store longer than one that is being replaced
    // counts as a failure, but the store still opens once it is free.
    let g = Fixture::unopened();
    let (holder, _) = ConsentStore::open(&g.descriptor, g.clock.now_ms()).unwrap();
    g.handler.hello_ack(&g.ack(None)).await;
    let mut tries = 1;
    while g.handler.health_report().status == HealthStatus::Degraded {
        g.next_open_try(tries).await;
        tries += 1;
    }
    let report = g.handler.health_report();
    assert_eq!(report.status, HealthStatus::Failing);
    assert!((11_000..13_000).contains(&g.clock.now_ms()));
    assert_eq!(
        report.detail.unwrap(),
        "consent store is not open: in_use; Approvals tries again by itself"
    );
    for _ in 0..20 {
        g.next_open_try(tries).await;
        tries += 1;
    }
    let before = g.clock.now_ms();
    drop(holder);
    g.next_open_try(tries).await;
    assert_eq!(g.clock.now_ms() - before, 30_000);
    assert_eq!(g.handler.health_report().status, HealthStatus::Ok);
    g.request(&direct(), body()).await;
}

#[tokio::test]
async fn a_store_that_could_not_be_opened_opens_when_the_cause_is_gone() {
    let f = Fixture::unopened();
    std::fs::create_dir(&f.path).unwrap();
    f.handler.hello_ack(&f.ack(None)).await;
    let report = f.handler.health_report();
    assert_eq!(report.status, HealthStatus::Failing);
    assert!(report.summary.unwrap().contains("tries again by itself"));
    f.next_open_try(1).await;
    assert_eq!(f.handler.health_report().status, HealthStatus::Failing);
    std::fs::remove_dir(&f.path).unwrap();
    f.next_open_try(2).await;
    let report = f.handler.health_report();
    assert_eq!(report.status, HealthStatus::Ok);
    assert_eq!((report.detail, report.summary), (None, None));
    f.request(&direct(), body()).await;
}

/// The codes that the service gets beside the report.
async fn health_codes(handler: &Handler) -> Vec<String> {
    let answer = serde_json::to_value(handler.health_answer().await).unwrap();
    let causes = answer["causes"].as_array().into_iter().flatten();
    causes
        .map(|cause| cause["code"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn a_newer_or_damaged_store_says_what_the_person_has_to_do() {
    let newer = Fixture::unopened();
    drop(ConsentStore::open(&newer.descriptor, 1000).unwrap());
    newer
        .db()
        .execute_batch(
            "UPDATE cortexkit_schema_version SET version=version+1 \
             WHERE version=(SELECT max(version) FROM cortexkit_schema_version); \
             UPDATE store_floor SET step=(SELECT max(version) FROM cortexkit_schema_version);",
        )
        .unwrap();
    let damaged = Fixture::unopened();
    std::fs::write(&damaged.path, "not a database\n".repeat(1000)).unwrap();
    for (f, code, cause, help) in [
        (
            newer,
            "newer_than_program",
            "database_newer",
            "`ck upgrade`",
        ),
        (
            damaged,
            "damaged",
            "database_damaged",
            "start with a new one",
        ),
    ] {
        f.handler.hello_ack(&f.ack(None)).await;
        let report = f.handler.health_report();
        assert_eq!(report.status, HealthStatus::Failing);
        assert_eq!(
            report.detail.unwrap(),
            format!("consent store is not open: {code}; a person has to repair this")
        );
        assert!(report.summary.unwrap().contains(help));
        assert_eq!(
            health_codes(&f.handler).await,
            ["approvals_unavailable", cause]
        );
        tokio::task::yield_now().await;
        assert!(f.clock.sleeps.borrow().is_empty(), "not tried again");
    }
}

#[tokio::test]
async fn a_store_that_stops_working_shows_in_the_health_report_until_it_works_again() {
    let f = Fixture::open(None).await;
    // Nothing is due, so a tick alone would write nothing and notice nothing.
    f.db()
        .execute_batch(
            "CREATE TRIGGER refuse BEFORE UPDATE ON cingulate_id_seq \
             BEGIN SELECT RAISE(ABORT, 'refused'); END",
        )
        .unwrap();
    f.handler.timer_tick().await.unwrap();
    let filing = || async {
        error(
            &f.handler,
            &direct(),
            "consent.request",
            body(),
            "elicitation_store_error",
        )
        .await
    };
    filing().await;
    for _ in 0..2 {
        assert!(f.handler.timer_tick().await.is_err());
        assert_eq!(f.handler.health_report().status, HealthStatus::Ok);
        assert!(health_codes(&f.handler).await.is_empty());
    }
    assert!(f.handler.timer_tick().await.is_err());
    let codes = health_codes(&f.handler).await;
    assert_eq!(codes, ["approvals_unavailable", "database_unavailable"]);
    f.handler.on_config_error(ConfigError::Timeout).await;
    let codes = health_codes(&f.handler).await;
    assert_eq!(codes.last().unwrap(), "settings_unreadable");
    assert_eq!(codes.len(), 3);
    card_check::set(&f.handler, "tap").await;
    let report = f.handler.health_report();
    assert_eq!(report.status, HealthStatus::Degraded);
    assert_eq!(
        report.detail.unwrap(),
        "consent store fails: unavailable; Approvals tries again by itself"
    );
    // The store is still open, so requests still reach it.
    filing().await;
    f.db().execute_batch("DROP TRIGGER refuse").unwrap();
    f.handler.timer_tick().await.unwrap();
    assert_eq!(f.handler.health_report().status, HealthStatus::Ok);
    f.request(&direct(), body()).await;
}

#[tokio::test]
async fn a_sweep_that_keeps_failing_shows_in_the_health_report() {
    let f = Fixture::open(None).await;
    f.request(&direct(), body()).await;
    f.db()
        .execute_batch(
            "CREATE TRIGGER refuse BEFORE INSERT ON elicitation_answers \
             BEGIN SELECT RAISE(ABORT, 'refused'); END",
        )
        .unwrap();
    f.clock.set(10_000_000);
    for _ in 0..3 {
        assert!(f.handler.timer_tick().await.is_err());
    }
    assert_eq!(f.handler.health_report().status, HealthStatus::Degraded);
    f.db().execute_batch("DROP TRIGGER refuse").unwrap();
    f.handler.timer_tick().await.unwrap();
    assert_eq!(f.handler.health_report().status, HealthStatus::Ok);
}

#[tokio::test]
async fn request_settle_ack_and_withdraw_wire_contract() {
    let f = Fixture::open(None).await;
    let mut request = body();
    request["binding"] = json!({"k":1});
    let id = f.request(&direct(), request).await;
    assert!(id.starts_with("el_"));
    assert_eq!(f.notice_purposes(&id), ["escalated"]);
    let phone = ok(
        &f.handler,
        &operator(),
        "consent.get",
        json!({"elicitationId":id}),
    )
    .await;
    assert_eq!(phone["requesterLabel"], "direct");
    assert!(phone.get("requesterName").is_none());
    assert!(phone.get("binding").is_none() && phone.get("elicitation_id").is_none());
    assert_eq!(phone["elicitationId"], id);
    let owned = f.get(&id).await;
    assert!(owned.get("elicitationId").is_none());
    assert_eq!(owned["binding"], json!({"k":1}));
    f.unchanged_error(
        &operator(),
        "consent.get",
        json!({"elicitationId":"unknown"}),
        "elicitation_not_found",
    )
    .await;
    assert_eq!(f.answer(&id, "allow_once").await["alreadyAnswered"], false);
    let record = ok(
        &f.handler,
        &direct(),
        "consent.await",
        json!({"elicitation_id":id,"timeout_ms":120000}),
    )
    .await;
    assert_eq!(record["state"], "answered");
    assert_eq!(record["answered_choice_id"], "allow_once");
    assert_eq!(record["binding"], json!({"k":1}));
    assert_eq!(record["requester_label"], "direct");
    let feed = ok(&f.handler, &direct(), "consent.answers", json!({"since":0})).await;
    assert_eq!(feed["records"], json!([record]));
    assert_eq!(
        ok(
            &f.handler,
            &direct(),
            "consent.ack",
            json!({"cursor":feed["cursor"]})
        )
        .await,
        json!({"ok":true})
    );
    assert!(
        ok(&f.handler, &direct(), "consent.answers", json!({"since":0})).await["records"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    f.unchanged_error(
        &direct(),
        "consent.get",
        json!({"elicitation_id":id}),
        "elicitation_not_found",
    )
    .await;
    assert_eq!(f.counts(), (1, 1));
    let id = f.request(&direct(), body()).await;
    let withdrawn = ok(
        &f.handler,
        &direct(),
        "consent.withdraw",
        json!({"elicitation_id":id}),
    )
    .await;
    assert_eq!(withdrawn["state"], "withdrawn");
    assert!(withdrawn.get("answered_choice_id").is_none());
    let rows = f.rows();
    let notices = f.notice_keys();
    assert_eq!(
        ok(
            &f.handler,
            &direct(),
            "consent.withdraw",
            json!({"elicitation_id":id})
        )
        .await,
        withdrawn
    );
    assert_eq!(f.rows(), rows);
    assert_eq!(f.notice_keys(), notices);
}

#[tokio::test]
async fn owner_principal_and_operator_refusals_write_nothing() {
    let f = Fixture::open(None).await;
    let mut request = body();
    request["expires_in_ms"] = json!(1);
    let due = f.request(&direct(), request).await;
    f.clock.set(1001);
    for method in [
        "consent.get",
        "consent.await",
        "consent.withdraw",
        "consent.report_execution",
    ] {
        f.unchanged_error(
            &direct(),
            method,
            json!({"elicitation_id":"unknown","timeout_ms":0,"execution":"executed"}),
            "elicitation_not_owner",
        )
        .await;
    }
    for principal in [stamp("unverified"), Stamp::default()] {
        for method in [
            "consent.request",
            "consent.get",
            "consent.await",
            "consent.answers",
            "consent.ack",
            "consent.report_execution",
            "consent.withdraw",
        ] {
            let message = f
                .unchanged_error(
                    &principal,
                    method,
                    Value::Null,
                    "elicitation_requester_refused",
                )
                .await;
            assert!(message.contains(principal.principal.as_deref().unwrap_or("absent")));
        }
    }
    for params in [
        json!({"elicitationId":due,"choiceId":"allow_once"}),
        json!({"elicitationId":due}),
        Value::Null,
    ] {
        f.unchanged_error(
            &direct(),
            "consent.answer",
            params,
            "elicitation_operator_required",
        )
        .await;
    }
    f.unchanged_error(
        &direct(),
        "consent.list_pending",
        Value::Null,
        "elicitation_operator_required",
    )
    .await;
    let mut malformed = body();
    malformed["unknown"] = json!(true);
    for principal in [stamp("unverified"), Stamp::default()] {
        let message = f
            .unchanged_error(
                &principal,
                "consent.request",
                malformed.clone(),
                "elicitation_requester_refused",
            )
            .await;
        assert!(message.contains(principal.principal.as_deref().unwrap_or("absent")));
    }
    assert!(f
        .unchanged_error(
            &direct(),
            "consent.request",
            malformed,
            "elicitation_invalid_request"
        )
        .await
        .contains("consent request fields are invalid"));
    assert_eq!(f.get(&due).await["state"], "expired");
    assert_eq!(f.counts(), (1, 1));
}

#[tokio::test]
async fn retired_rich_ui_approval_is_refused_like_any_unknown_kind_without_writes() {
    let f = Fixture::open(None).await;
    for (requester, code, message) in [
        (
            direct(),
            "elicitation_unknown_kind",
            "only consent is supported",
        ),
        (
            stamp("reserved:occipital"),
            "elicitation_requester_refused",
            "requester reserved:occipital is refused",
        ),
    ] {
        for kind in ["unknown_kind", "rich_ui_approval"] {
            let mut request = body();
            request["kind"] = json!(kind);
            assert_eq!(
                f.unchanged_error(&requester, "consent.request", request, code)
                    .await,
                message
            );
        }
    }
}

#[tokio::test]
async fn plexus_cannot_file_a_manifest_binding_or_store_anything() {
    let f = Fixture::open(None).await;
    let mut request = body();
    request["kind"] = json!("manifest_binding");
    assert_eq!(
        f.unchanged_error(
            &stamp("reserved:plexus"),
            "consent.request",
            request,
            "elicitation_unknown_kind",
        )
        .await,
        "only consent is supported"
    );
}

fn flow_card_requester(module: &str, scoped: bool) -> Stamp {
    let mut bind = RouteBindRequest::new(
        RouteHandle::detached(1, 1),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new("local", "untrusted-session"),
    )
    .with_principal(Principal::Reserved {
        module_id: module.into(),
    });
    if scoped {
        bind = bind.with_scope(
            serde_json::from_value(json!({
                "owner":{"kind":"reserved","module_id":module},
                "ref":"head:alf", "scope_epoch":7, "kind":"head",
                "attributes":{"agent_id":"agent-alf"}, "owner_authorized":true
            }))
            .unwrap(),
        );
    }
    Stamp::from_bind(&bind)
}

async fn requester_card(f: &Fixture, requester: &Stamp, id: &str) -> Value {
    ok(
        &f.handler,
        requester,
        "consent.get",
        json!({"elicitation_id":id}),
    )
    .await
}

#[tokio::test]
async fn flow_card_admission_basal_install_uses_scope_agent() {
    let f = Fixture::open(None).await;
    let basal = flow_card_requester("basal", true);
    let id = f.request(&basal, kind_body("flow_install")).await;
    let card = requester_card(&f, &basal, &id).await;
    assert_eq!(card["subject"]["agent_id"], "agent-alf");
    assert_eq!(card["subject"]["head_agent_id"], "agent-alf");
    assert_eq!(card["subject"]["label"], "agent-alf");
}

#[tokio::test]
async fn flow_card_admission_basal_install_without_scope_is_its_own() {
    let mut f = Fixture::open(None).await;
    let basal = flow_card_requester("basal", false);
    let id = f.request(&basal, kind_body("flow_install")).await;
    let card = requester_card(&f, &basal, &id).await;
    assert!(card["subject"].get("agent_id").is_none());
    assert!(card["subject"].get("head_agent_id").is_none());
    assert_eq!(card["subject"]["label"], "reserved:basal");
    let phone = ok(
        &f.handler,
        &operator(),
        "consent.get",
        json!({"elicitationId":id}),
    )
    .await;
    assert_eq!(phone["requesterName"], "Automations");
    assert_eq!(phone["requesterLabel"], "reserved:basal");

    assert_eq!(f.answer(&id, "allow_once").await["ok"], true);
    f.reopen(None).await;
    let basal = flow_card_requester("basal", false);
    let feed = ok(&f.handler, &basal, "consent.answers", json!({"since":0})).await;
    let records = feed["records"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["elicitation_id"], id);
    assert_eq!(records[0]["answered_choice_id"], "allow_once");
}

#[tokio::test]
async fn flow_card_admission_basal_package_uses_scope_agent() {
    let f = Fixture::open(None).await;
    let basal = flow_card_requester("basal", true);
    let body = package_body();
    let id = f.request(&basal, body.clone()).await;
    let card = requester_card(&f, &basal, &id).await;
    assert_eq!(card["package"], body["package"]);
    assert_eq!(card["subject"]["agent_id"], "agent-alf");
}

#[tokio::test]
async fn flow_card_admission_basal_install_preserves_author_text_at_byte_limit() {
    let f = Fixture::open(None).await;
    let basal = flow_card_requester("basal", false);
    let explanation = "é".repeat(4_096);
    let changes = "界".repeat(400);
    assert_eq!(explanation.len(), 8_192);
    assert_eq!(changes.len(), 1_200);
    let mut request = kind_body("flow_install");
    request["explanation"] = json!({"label":"Why","text":explanation});
    request["changes"] = json!({"label":"Changes","text":changes});
    let id = f.request(&basal, request.clone()).await;
    let stored: String = f
        .db()
        .query_row(
            "SELECT record_json FROM elicitation_records WHERE elicitation_id=?1",
            [&id],
            |row| row.get(0),
        )
        .unwrap();
    let stored: Value = serde_json::from_str(&stored).unwrap();
    let requester = requester_card(&f, &basal, &id).await;
    let phone = ok(
        &f.handler,
        &operator(),
        "consent.get",
        json!({"elicitationId":id}),
    )
    .await;
    for card in [&stored["request"], &requester, &phone] {
        assert_eq!(
            card["explanation"]["text"].as_str().unwrap().as_bytes(),
            explanation.as_bytes()
        );
        assert_eq!(
            card["changes"]["text"].as_str().unwrap().as_bytes(),
            changes.as_bytes()
        );
    }

    request["explanation"]["text"] = json!(explanation + "!");
    assert!(f
        .unchanged_error(
            &basal,
            "consent.request",
            request,
            "elicitation_invalid_request",
        )
        .await
        .contains("explanation.text"));
}

#[tokio::test]
async fn flow_card_admission_basal_decision_ignores_scope_agent() {
    let f = Fixture::open(None).await;
    let basal = flow_card_requester("basal", true);
    let id = f.request(&basal, kind_body("flow_decision")).await;
    let card = requester_card(&f, &basal, &id).await;
    assert!(card["subject"].get("agent_id").is_none());
    assert!(card["subject"].get("head_agent_id").is_none());
    assert_eq!(card["subject"]["label"], "operator decision");
}

#[tokio::test]
async fn flow_card_admission_prefrontal_install_still_uses_scope_agent() {
    let f = Fixture::open(None).await;
    let prefrontal = flow_card_requester("prefrontal", true);
    let id = f.request(&prefrontal, kind_body("flow_install")).await;
    let card = requester_card(&f, &prefrontal, &id).await;
    assert_eq!(card["subject"]["agent_id"], "agent-alf");
}

#[tokio::test]
async fn flow_card_admission_plexus_install_still_refused() {
    let f = Fixture::open(None).await;
    let plexus = flow_card_requester("plexus", true);
    f.unchanged_error(
        &plexus,
        "consent.request",
        kind_body("flow_install"),
        "elicitation_requester_refused",
    )
    .await;
}

#[tokio::test]
async fn allowlist_table_identity_and_order() {
    let f = Fixture::open(None).await;
    for (label, allowed, carried, expected_label) in [
        (
            "direct",
            &["consent"][..],
            "",
            "an unverified local process",
        ),
        (
            "reserved:cerebellum",
            &["consent"],
            "agent-alf",
            "agent-alf",
        ),
        ("reserved:plexus", &["consent"], "agent-alf", "agent-alf"),
        (
            "reserved:entorhinal",
            &["consent"],
            "agent-alf",
            "agent-alf",
        ),
        (
            "reserved:prefrontal",
            &["flow_install", "consent"],
            "",
            "reserved:prefrontal",
        ),
        // Core files an agent's flow install on that agent's scope: the card is
        // the agent's, not Prefrontal's.
        (
            "reserved:prefrontal",
            &["flow_install"],
            "agent-alf",
            "agent-alf",
        ),
        (
            "reserved:basal",
            &["flow_decision", "flow_install"],
            "",
            "reserved:basal",
        ),
        ("unverified", &[], "", ""),
        ("reserved:other", &[], "", ""),
        ("reserved:occipital", &[], "", ""),
    ] {
        let stamp = Stamp {
            carried_agent_id: carried.into(),
            ..stamp(label)
        };
        for kind in ["consent", "flow_install", "flow_decision"] {
            if !allowed.contains(&kind) {
                assert!(f
                    .unchanged_error(
                        &stamp,
                        "consent.request",
                        kind_body(kind),
                        "elicitation_requester_refused"
                    )
                    .await
                    .contains(label));
            } else {
                let mut filing = kind_body(kind);
                if label.starts_with("reserved:prefrontal") && kind == "consent" {
                    filing["require_presence"] = json!(true);
                }
                let id = f.request(&stamp, filing).await;
                let owner = ok(
                    &f.handler,
                    &stamp,
                    "consent.get",
                    json!({"elicitation_id":id}),
                )
                .await;
                assert!(owner.get("requesterName").is_none());
                assert_eq!(
                    owner["subject"]["label"],
                    if kind == "flow_decision" {
                        "operator decision"
                    } else if label.starts_with("reserved:prefrontal") && kind == "consent" {
                        "Agent Coordination"
                    } else {
                        expected_label
                    }
                );
                if carried.is_empty() {
                    assert!(owner["subject"].get("agent_id").is_none());
                    assert!(owner["subject"].get("head_agent_id").is_none());
                } else {
                    assert_eq!(owner["subject"]["agent_id"], carried);
                    assert_eq!(owner["subject"]["head_agent_id"], carried);
                }
                let stored: String = f
                    .db()
                    .query_row(
                        "SELECT record_json FROM elicitation_records WHERE elicitation_id=?1",
                        [&id],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(
                    serde_json::from_str::<Value>(&stored).unwrap()["requester"],
                    label
                );
                let phone = ok(
                    &f.handler,
                    &operator(),
                    "consent.get",
                    json!({"elicitationId":id}),
                )
                .await;
                assert_eq!(phone["requesterLabel"], label);
                let expected_requester_name = match label {
                    "reserved:cerebellum" => Some("Browser and Computer Use"),
                    "reserved:plexus" => Some("Service Connections"),
                    "reserved:entorhinal" => Some("Fonsos and Projects"),
                    "reserved:prefrontal" => Some("Agent Coordination"),
                    "reserved:basal" => Some("Automations"),
                    _ => None,
                };
                assert_eq!(
                    phone.get("requesterName").and_then(Value::as_str),
                    expected_requester_name
                );
            }
        }
    }
    assert!(f
        .unchanged_error(
            &stamp("reserved:plexus"),
            "consent.request",
            body(),
            "elicitation_requester_refused"
        )
        .await
        .contains("reserved:plexus"));
    let mut request = body();
    request["kind"] = json!("unknown-kind");
    f.unchanged_error(
        &direct(),
        "consent.request",
        request,
        "elicitation_unknown_kind",
    )
    .await;
    let mut request = body();
    request["expires_in_ms"] = json!(0);
    f.unchanged_error(
        &stamp("reserved:plexus"),
        "consent.request",
        request,
        "elicitation_invalid_request",
    )
    .await;
    for key in ["agent_id", "subject", "requester"] {
        let mut request = body();
        request[key] = json!("spoofed");
        f.unchanged_error(
            &direct(),
            "consent.request",
            request,
            "elicitation_invalid_request",
        )
        .await;
    }
    *f.resolver.reply.lock().unwrap() = Some(Ok(Some(ResolvedAgent {
        name: Some("ALF".into()),
        retired: true,
    })));
    f.unchanged_error(&carrier(), "consent.request", body(), "consent_retired")
        .await;
    *f.resolver.reply.lock().unwrap() = Some(Err("offline".into()));
    let id = f.request(&carrier(), body()).await;
    assert_eq!(
        ok(
            &f.handler,
            &carrier(),
            "consent.get",
            json!({"elicitation_id":id})
        )
        .await["subject"]["label"],
        "agent-alf"
    );
    let production = Stamp::from_principal(Some(&Principal::Reserved {
        module_id: "plexus".into(),
    }));
    assert!(production.bind_session.is_empty() && production.carried_agent_id.is_empty());
    assert!(!production.operator_surface);
    assert!(
        !Stamp::from_principal(Some(&Principal::Reserved {
            module_id: "callosum".into()
        }))
        .operator_surface
    );
}

// The tagged `consent-records-v1` console vectors (`phone-pending-at-console.json`
// and `answer-not-at-console.json`) pin the removed `at_console` behavior and are
// intentionally left untouched. A filing that still carries the field is refused
// as an unknown member, exactly like any other unknown key.
#[tokio::test]
async fn at_console_filing_is_refused_as_an_unknown_member() {
    let f = Fixture::open(Some("m1")).await;
    let mut request = body();
    request["at_console"] = json!("m1");
    assert_eq!(
        f.unchanged_error(
            &direct(),
            "consent.request",
            request,
            "elicitation_invalid_request",
        )
        .await,
        "consent request fields are invalid"
    );
}

fn paired_phone() -> Stamp {
    bound_surface(
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        "fed-phone:0123456789abcdef0123456789abcdef",
    )
}

fn paired_desktop() -> Stamp {
    bound_surface(
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        "fed-app:abcdef0123456789abcdef0123456789",
    )
}

fn local_desktop() -> Stamp {
    Stamp {
        operator_surface: true,
        operator_app: Some("alfonso-desktop".into()),
        ..stamp("direct")
    }
}

#[tokio::test]
async fn ordinary_card_is_answerable_from_every_paired_surface() {
    let f = Fixture::open(Some("m1")).await;
    for answerer in [paired_phone(), paired_desktop(), local_desktop()] {
        assert!(answerer.operator_surface);
        let id = f.request(&direct(), body()).await;
        let card = ok(
            &f.handler,
            &answerer,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once"}),
        )
        .await;
        assert_eq!(card["ok"], true);
        assert_eq!(card["elicitation"]["state"], "answered");
        assert!(card["elicitation"].get("atConsole").is_none());
    }
}

#[tokio::test]
async fn answer_order_repeats_conflicts_and_expiry() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&direct(), body()).await;
    f.unchanged_error(
        &operator(),
        "consent.answer",
        json!({"elicitationId":id}),
        "elicitation_invalid_request",
    )
    .await;
    f.unchanged_error(
        &operator(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"not-an-option"}),
        "elicitation_invalid_choice",
    )
    .await;
    assert_eq!(f.get(&id).await["state"], "pending");
    assert_eq!(f.answer(&id, "allow_once").await["alreadyAnswered"], false);
    let rows = f.rows();
    let notices = f.notice_keys();
    assert_eq!(f.answer(&id, "allow_once").await["alreadyAnswered"], true);
    assert_eq!(f.answer(&id, "deny").await["code"], "conflict");
    assert_eq!(f.get(&id).await["answered_choice_id"], "allow_once");
    assert_eq!(
        f.answer("missing", "allow_once").await,
        json!({"ok":false,"code":"not_found"})
    );
    assert_eq!(f.rows(), rows);
    assert_eq!(f.notice_keys(), notices);

    for case in ["flow_decision", "non-option"] {
        let mut request = if case == "flow_decision" {
            kind_body(case)
        } else {
            body()
        };
        request["expires_in_ms"] = json!(10);
        let owner = if case == "flow_decision" {
            stamp("reserved:basal")
        } else {
            direct()
        };
        let id = f.request(&owner, request).await;
        f.clock.set(f.clock.now_ms() + 10);
        let answer = f
            .answer(
                &id,
                if case == "flow_decision" {
                    "deny"
                } else {
                    "bogus"
                },
            )
            .await;
        assert_eq!(answer["code"], "conflict");
        assert!(answer.get("alreadyAnswered").is_none());
        assert_eq!(answer["elicitation"]["state"], "expired");
        assert_eq!(answer["elicitation"]["answeredAtMs"], f.clock.now_ms());
        assert!(answer["elicitation"].get("answeredChoiceId").is_none());
        assert_eq!(f.notice_purposes(&id), ["escalated", "settled"]);
    }
    assert_eq!(f.counts(), (3, 3));
    f.clock.set(1000 + RETENTION_MS + 1);
    ok(&f.handler, &direct(), "consent.answers", json!({"since":0})).await;
    let rows = f.rows();
    let notices = f.notice_keys();
    assert_eq!(
        f.answer(&id, "allow_once").await,
        json!({"ok":false,"code":"not_found"})
    );
    assert_eq!(f.rows(), rows);
    assert_eq!(f.notice_keys(), notices);
}

#[tokio::test]
async fn expiry_reads_restart_and_persistent_ids() {
    let mut f = Fixture::open(None).await;
    let mut request = body();
    request["expires_in_ms"] = json!(10);
    let id = f.request(&direct(), request).await;
    f.clock.set(1010);
    f.reopen(None).await;
    assert_eq!(f.counts(), (1, 1));
    assert_eq!(f.notice_purposes(&id), ["escalated", "settled"]);
    let record = f.get(&id).await;
    assert_eq!(record["state"], "expired");
    assert_eq!(record["answered_at_ms"], 1010);
    assert!(record.get("answered_choice_id").is_none());
    assert_empty_pending(&ok(&f.handler, &operator(), "consent.list_pending", Value::Null).await);
    let rows = f.rows();
    let notices = f.notice_keys();
    f.reopen(None).await;
    assert_eq!(f.rows(), rows);
    assert_eq!(f.notice_keys(), notices);
    let next = f.request(&direct(), body()).await;
    assert_ne!(id, next);
    assert!(next.starts_with("el_"));
    assert_eq!(f.answer(&id, "allow_once").await["code"], "conflict");
    assert_eq!(f.get(&next).await["state"], "pending");
}

#[tokio::test]
async fn await_wakes_on_answer_without_blocking_other_requests() {
    let f = Fixture::open(None).await;
    let mut request = body();
    request["expires_in_ms"] = json!(240000);
    let id = f.request(&direct(), request).await;
    let handler = f.handler.clone();
    let awaited_id = id.clone();
    let task = tokio::spawn(async move {
        ok(
            &handler,
            &direct(),
            "consent.await",
            json!({"elicitation_id":awaited_id,"timeout_ms":120000}),
        )
        .await
    });
    f.clock.sleeping_at(121000).await;
    assert!(!task.is_finished());
    let other = Stamp {
        bind_session: "other".into(),
        ..direct()
    };
    f.request(&other, body()).await;
    let phone = ok(
        &f.handler,
        &operator(),
        "consent.get",
        json!({"elicitationId":id}),
    )
    .await;
    assert_eq!(phone["blockUntilMs"], 121000);
    f.answer(&id, "allow_once").await;
    let record = bounded(task).await.unwrap();
    assert_eq!(record["state"], "answered");
    assert!(record.get("block_until_ms").is_none());
    assert_eq!(f.clock.now_ms(), 1000);
}

#[tokio::test]
async fn await_hook_answer_expiry_projection_and_timeout() {
    for (expiry, expected) in [(60000, 61000), (240000, 121000)] {
        let f = Fixture::open(None).await;
        let mut request = body();
        request["expires_in_ms"] = json!(expiry);
        let id = f.request(&direct(), request).await;
        *f.hook.action.lock().unwrap() = Some(HookAction::Projection {
            refresh: None,
            expected,
        });
        let record = ok(
            &f.handler,
            &direct(),
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":120000}),
        )
        .await;
        assert!(record.get("block_until_ms").is_none());
        assert_eq!(
            record["state"],
            if expiry == 60000 {
                "expired"
            } else {
                "pending"
            }
        );
        assert!(ok(
            &f.handler,
            &operator(),
            "consent.get",
            json!({"elicitationId":id})
        )
        .await
        .get("blockUntilMs")
        .is_none());
    }
    for action in [HookAction::Answer, HookAction::Expire] {
        let f = Fixture::open(None).await;
        let mut request = body();
        request["expires_in_ms"] = json!(60000);
        let id = f.request(&direct(), request).await;
        let expires = matches!(action, HookAction::Expire);
        *f.hook.action.lock().unwrap() = Some(action);
        let record = ok(
            &f.handler,
            &direct(),
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":120000}),
        )
        .await;
        assert_eq!(
            record["state"],
            if expires { "expired" } else { "answered" }
        );
        assert_eq!(record["answered_at_ms"], if expires { 61000 } else { 1000 });
        assert_eq!(f.counts(), (1, 1));
        assert_eq!(f.notice_purposes(&id), ["escalated", "settled"]);
    }
    let f = Fixture::open(None).await;
    let mut request = body();
    request["dedup_key"] = json!("key");
    request["expires_in_ms"] = json!(60000);
    let id = f.request(&direct(), request.clone()).await;
    request["expires_in_ms"] = json!(1500);
    *f.hook.action.lock().unwrap() = Some(HookAction::Projection {
        refresh: Some(request),
        expected: 2500,
    });
    assert_eq!(
        ok(
            &f.handler,
            &direct(),
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":120000})
        )
        .await["state"],
        "expired"
    );
}

#[tokio::test]
async fn await_refresh_recalculates_injected_sleep_and_cancellation_unregisters() {
    let f = Fixture::open(None).await;
    let mut request = body();
    request["dedup_key"] = json!("key");
    request["expires_in_ms"] = json!(60000);
    let id = f.request(&direct(), request.clone()).await;
    let handler = f.handler.clone();
    let awaited = id.clone();
    let task = tokio::spawn(async move {
        ok(
            &handler,
            &direct(),
            "consent.await",
            json!({"elicitation_id":awaited,"timeout_ms":120000}),
        )
        .await
    });
    f.clock.sleeping_at(61000).await;
    request["expires_in_ms"] = json!(1500);
    assert_eq!(f.request(&direct(), request).await, id);
    f.clock.sleeping_at(2500).await;
    assert_eq!(
        ok(
            &f.handler,
            &operator(),
            "consent.get",
            json!({"elicitationId":id})
        )
        .await["blockUntilMs"],
        2500
    );
    f.clock.set(2500);
    assert_eq!(bounded(task).await.unwrap()["state"], "expired");
    let id = f.request(&direct(), body()).await;
    let handler = f.handler.clone();
    let awaited = id.clone();
    let task = tokio::spawn(async move {
        ok(
            &handler,
            &direct(),
            "consent.await",
            json!({"elicitation_id":awaited,"timeout_ms":100000}),
        )
        .await
    });
    f.clock.sleeping_at(62500).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(ok(
        &f.handler,
        &operator(),
        "consent.get",
        json!({"elicitationId":id})
    )
    .await
    .get("blockUntilMs")
    .is_none());
}

#[tokio::test]
async fn await_uses_greatest_live_deadline_caps_timeout_and_returns_pending() {
    let f = Fixture::open(None).await;
    let mut request = body();
    request["expires_in_ms"] = json!(300000);
    let id = f.request(&direct(), request).await;
    let handler = f.handler.clone();
    let awaited = id.clone();
    let short = tokio::spawn(async move {
        ok(
            &handler,
            &direct(),
            "consent.await",
            json!({"elicitation_id":awaited,"timeout_ms":10000}),
        )
        .await
    });
    f.clock.sleeping_at(11000).await;
    let handler = f.handler.clone();
    let awaited = id.clone();
    let long = tokio::spawn(async move {
        ok(
            &handler,
            &direct(),
            "consent.await",
            json!({"elicitation_id":awaited,"timeout_ms":200000}),
        )
        .await
    });
    f.clock.sleeping_at(121000).await;
    assert_eq!(
        ok(
            &f.handler,
            &operator(),
            "consent.get",
            json!({"elicitationId":id})
        )
        .await["blockUntilMs"],
        121000
    );
    f.clock.set(11000);
    let record = bounded(short).await.unwrap();
    assert_eq!(record["state"], "pending");
    assert_eq!(record["block_until_ms"], 121000);
    assert!(!long.is_finished());
    f.clock.set(121000);
    let record = bounded(long).await.unwrap();
    assert_eq!(record["state"], "pending");
    assert!(record.get("block_until_ms").is_none());
    assert_eq!(f.counts(), (1, 0));
    assert_eq!(f.notice_purposes(&id), ["escalated"]);
}

#[tokio::test]
async fn invalid_params_do_not_sweep_and_extra_nonrequest_keys_are_accepted() {
    let f = Fixture::open(None).await;
    let mut request = body();
    request["expires_in_ms"] = json!(1);
    let id = f.request(&direct(), request).await;
    f.clock.set(1001);
    for (method, params) in [
        ("consent.get", json!({"elicitation_id":42})),
        (
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":-1}),
        ),
        (
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":1.5}),
        ),
        ("consent.answers", json!({"since":-1})),
        ("consent.answers", json!({"since":"0"})),
        ("consent.ack", json!({"cursor":null})),
        (
            "consent.report_execution",
            json!({"elicitation_id":id,"execution":42}),
        ),
        ("consent.withdraw", json!({})),
    ] {
        f.unchanged_error(&direct(), method, params, "elicitation_invalid_request")
            .await;
    }
    f.unchanged_error(
        &operator(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":false}),
        "elicitation_invalid_request",
    )
    .await;
    f.unchanged_error(
        &stamp("reserved:prefrontal"),
        "consent.outcomes",
        json!({"since":-1}),
        "elicitation_invalid_request",
    )
    .await;
    assert_eq!(
        ok(
            &f.handler,
            &direct(),
            "consent.get",
            json!({"elicitation_id":id,"ignored":true})
        )
        .await["state"],
        "expired"
    );
    assert_empty_pending(
        &ok(
            &f.handler,
            &operator(),
            "consent.list_pending",
            json!({"ignored":true}),
        )
        .await,
    );
    assert_eq!(f.counts(), (1, 1));
}

#[test]
fn dedup_refresh_restart_expiry_and_resolver_labels() {
    // The single future for this stateful scenario exceeds the Windows test
    // harness's default stack. Keep the scenario intact and give it more room.
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(dedup_refresh_restart_expiry_and_resolver_labels_body());
        })
        .unwrap()
        .join()
        .unwrap();
}

async fn dedup_refresh_restart_expiry_and_resolver_labels_body() {
    let mut f = Fixture::open(None).await;
    let mut request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/elicitation-request-v1/valid/app-grant-always.json"
    ))
    .unwrap();
    request["dedup_key"] = json!("key");
    request["expires_in_ms"] = json!(60000);
    let id = f.request(&direct(), request.clone()).await;
    let created = f.get(&id).await["created_at_ms"].clone();
    assert_eq!(f.request(&direct(), request.clone()).await, id);
    f.reopen(None).await;
    assert_eq!(f.request(&direct(), request.clone()).await, id);
    let ids: Vec<Value> = request["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["id"].clone())
        .collect();
    request["requestedSchema"] =
        json!({"properties":{"decision":{"enum":ids}},"uncompared":"schema"});
    assert_eq!(f.request(&direct(), request.clone()).await, id);
    request["expires_in_ms"] = json!(120000);
    f.clock.set(2000);
    assert_eq!(f.request(&direct(), request.clone()).await, id);
    let record = f.get(&id).await;
    assert_eq!(record["created_at_ms"], created);
    assert_eq!(record["expires_in_ms"], 120000);
    assert_eq!(record["expires_at_ms"], 122000);
    assert_eq!(
        ok(
            &f.handler,
            &operator(),
            "consent.get",
            json!({"elicitationId":id})
        )
        .await["expiresInMs"],
        120000
    );
    assert_eq!(f.notice_purposes(&id), ["escalated"]);
    f.clock.set(122000);
    let next = f.request(&direct(), request).await;
    assert_ne!(next, id);
    assert_eq!(f.get(&id).await["state"], "expired");
    assert_eq!(f.notice_purposes(&id), ["escalated", "settled"]);
    assert_eq!(f.notice_purposes(&next), ["escalated"]);
    assert_eq!(f.counts(), (2, 1));
    assert_ne!(
        f.request(&direct(), body()).await,
        f.request(&direct(), body()).await
    );

    let mut request = body();
    request["dedup_key"] = json!("carrier");
    *f.resolver.reply.lock().unwrap() = Some(Err("offline".into()));
    let id = f.request(&carrier(), request.clone()).await;
    *f.resolver.reply.lock().unwrap() = Some(Ok(Some(ResolvedAgent {
        name: Some("ALF".into()),
        retired: false,
    })));
    assert_eq!(f.request(&carrier(), request.clone()).await, id);
    assert_eq!(
        ok(
            &f.handler,
            &carrier(),
            "consent.get",
            json!({"elicitation_id":id})
        )
        .await["subject"]["label"],
        "ALF"
    );
    *f.resolver.reply.lock().unwrap() = Some(Err("offline".into()));
    assert_eq!(f.request(&carrier(), request.clone()).await, id);
    assert_eq!(
        ok(
            &f.handler,
            &carrier(),
            "consent.get",
            json!({"elicitation_id":id})
        )
        .await["subject"]["label"],
        "ALF"
    );
    assert_eq!(f.notice_purposes(&id), ["escalated"]);
    f.answer(&id, "allow_once").await;
    let previous = ok(
        &f.handler,
        &carrier(),
        "consent.get",
        json!({"elicitation_id":id}),
    )
    .await;
    assert_ne!(f.request(&carrier(), request).await, id);
    assert_eq!(
        ok(
            &f.handler,
            &carrier(),
            "consent.get",
            json!({"elicitation_id":id})
        )
        .await,
        previous
    );
}

#[tokio::test]
async fn dedup_content_replacements_retract_before_delivery() {
    for key in [
        "scope",
        "args_digest",
        "flow_install",
        "source",
        "dry_run_text",
        "binding",
    ] {
        let f = Fixture::open(Some("m1")).await;
        let install = matches!(key, "flow_install" | "source" | "dry_run_text");
        let owner = if install {
            stamp("reserved:prefrontal")
        } else {
            direct()
        };
        let mut request = kind_body(if install { "flow_install" } else { "consent" });
        request["dedup_key"] = json!("key");
        if key == "source" {
            request["source"] = json!({"language":"Cedar","text":"first source"});
        } else if key == "dry_run_text" {
            request["dry_run_text"] = json!({"summary":"First summary","would":[],"problems":[]});
        }
        let id = f.request(&owner, request.clone()).await;
        request[key] = match key {
            "args_digest" => json!("changed-digest"),
            "source" => json!({"language":"Cedar","text":"changed source"}),
            "dry_run_text" => json!({"summary":"Changed summary","would":[],"problems":[]}),
            _ => json!({"changed":true}),
        };
        let next = f.request(&owner, request).await;
        assert_ne!(id, next);
        assert_eq!(
            f.notice_keys(),
            [
                (id.clone(), "escalated".to_owned(), 0),
                (id.clone(), "withdrawn".to_owned(), 0),
                (next, "escalated".to_owned(), 0)
            ]
        );
        assert_eq!(f.answer(&id, "allow_once").await["code"], "conflict");
        assert_eq!(f.counts(), (2, 1));
    }
}

#[tokio::test]
async fn consent_card_text_is_stored_and_returned_verbatim_to_requesters() {
    for kind in ["flow_install", "package"] {
        let f = Fixture::open(None).await;
        let owner = stamp("reserved:prefrontal");
        let mut request = if kind == "flow_install" {
            kind_body(kind)
        } else {
            serde_json::from_str::<Value>(include_str!(
                "../../../test-vectors/consent-package-card-v1/request.json"
            ))
            .unwrap()["params"]
                .clone()
        };
        let source = json!({"language":"Cedar","text":"Runs every morning."});
        let dry_run_text = json!({
            "summary":"Schedule one run",
            "would":["Create a daily schedule"],
            "problems":[]
        });
        request["source"] = source.clone();
        request["dry_run_text"] = dry_run_text.clone();
        let id = f.request(&owner, request).await;

        let stored: String = f
            .db()
            .query_row(
                "SELECT record_json FROM elicitation_records WHERE elicitation_id=?1",
                [&id],
                |row| row.get(0),
            )
            .unwrap();
        let stored: Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(stored["request"]["source"], source);
        assert_eq!(stored["request"]["dry_run_text"], dry_run_text);

        let requester = ok(
            &f.handler,
            &owner,
            "consent.get",
            json!({"elicitation_id":id}),
        )
        .await;
        assert_eq!(requester["source"], source);
        assert_eq!(requester["dry_run_text"], dry_run_text);
        assert!(requester.get("dryRunText").is_none());
    }
}

#[tokio::test]
async fn execution_reports_and_outcomes_survive_ack_and_restart() {
    let mut f = Fixture::open(None).await;
    let mut request = body();
    request["binding"] = json!({"private":true});
    let answered = f.request(&direct(), request).await;
    f.unchanged_error(
        &direct(),
        "consent.report_execution",
        json!({"elicitation_id":answered,"execution":"executed"}),
        "elicitation_store_error",
    )
    .await;
    f.unchanged_error(
        &direct(),
        "consent.report_execution",
        json!({"elicitation_id":answered,"execution":"not_run"}),
        "elicitation_invalid_execution",
    )
    .await;
    f.answer(&answered, "allow_once").await;
    let counts = f.counts();
    let notices = f.notice_keys();
    assert_eq!(
        ok(
            &f.handler,
            &direct(),
            "consent.report_execution",
            json!({"elicitation_id":answered,"execution":"executed"})
        )
        .await["execution"],
        "executed"
    );
    assert_eq!(f.counts(), counts);
    assert_eq!(f.notice_keys(), notices);
    let mut request = kind_body("flow_decision");
    request["expires_in_ms"] = json!(10);
    let expired = f.request(&stamp("reserved:basal"), request).await;
    f.unchanged_error(
        &stamp("reserved:basal"),
        "consent.report_execution",
        json!({"elicitation_id":expired,"execution":"executed"}),
        "elicitation_invalid_execution",
    )
    .await;
    let withdrawn = f.request(&carrier(), body()).await;
    ok(
        &f.handler,
        &carrier(),
        "consent.withdraw",
        json!({"elicitation_id":withdrawn}),
    )
    .await;
    f.clock.set(1010);
    let reader = stamp("reserved:prefrontal");
    let feed = ok(&f.handler, &reader, "consent.outcomes", json!({"since":0})).await;
    assert_eq!(feed["records"].as_array().unwrap().len(), 3);
    for record in feed["records"].as_array().unwrap() {
        assert!(record.get("binding").is_none());
        assert!(record.get("requester_label").is_some());
    }
    let cursor = feed["cursor"].clone();
    assert_eq!(
        ok(
            &f.handler,
            &reader,
            "consent.outcomes",
            json!({"since":cursor})
        )
        .await["records"],
        json!([])
    );
    for owner in [direct(), carrier(), stamp("reserved:basal")] {
        let page = ok(&f.handler, &owner, "consent.answers", json!({"since":0})).await;
        ok(
            &f.handler,
            &owner,
            "consent.ack",
            json!({"cursor":page["cursor"]}),
        )
        .await;
    }
    f.reopen(None).await;
    assert_eq!(
        ok(&f.handler, &reader, "consent.outcomes", json!({"since":0})).await,
        feed
    );
    for principal in [
        direct(),
        carrier(),
        stamp("reserved:basal"),
        stamp("reserved:callosum"),
        Stamp::default(),
    ] {
        f.unchanged_error(
            &principal,
            "consent.outcomes",
            Value::Null,
            "elicitation_requester_refused",
        )
        .await;
    }
    f.clock.set(1010 + RETENTION_MS + 1);
    ok(&f.handler, &direct(), "consent.answers", json!({"since":0})).await;
    f.reopen(None).await;
    let empty = ok(
        &f.handler,
        &reader,
        "consent.outcomes",
        json!({"since":cursor}),
    )
    .await;
    assert_eq!(empty["records"], json!([]));
    assert!(empty["cursor"].as_i64().unwrap() >= cursor.as_i64().unwrap());
    let next = f.request(&direct(), body()).await;
    f.answer(&next, "allow_once").await;
    let feed = ok(
        &f.handler,
        &reader,
        "consent.outcomes",
        json!({"since":cursor}),
    )
    .await;
    assert_eq!(feed["records"].as_array().unwrap().len(), 1);
    assert_eq!(feed["records"][0]["elicitation_id"], next);
    assert_eq!(
        ok(
            &f.handler,
            &reader,
            "consent.outcomes",
            json!({"since":feed["cursor"]})
        )
        .await["records"],
        json!([])
    );
}

#[tokio::test]
async fn retention_sweep_ops_and_timer_tick_preserve_tombstones() {
    for timer in [false, true] {
        let f = Fixture::open(None).await;
        let answered = f.request(&direct(), body()).await;
        f.answer(&answered, "allow_once").await;
        let withdrawn = f.request(&direct(), body()).await;
        ok(
            &f.handler,
            &direct(),
            "consent.withdraw",
            json!({"elicitation_id":withdrawn}),
        )
        .await;
        let acknowledged = f.request(&carrier(), body()).await;
        f.answer(&acknowledged, "allow_once").await;
        let cursor = ok(
            &f.handler,
            &carrier(),
            "consent.answers",
            json!({"since":0}),
        )
        .await["cursor"]
            .clone();
        ok(
            &f.handler,
            &carrier(),
            "consent.ack",
            json!({"cursor":cursor}),
        )
        .await;
        let log_before = f.rows()[1]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row[1] != acknowledged)
            .cloned()
            .collect::<Vec<_>>();
        f.clock.set(1000 + RETENTION_MS + 1);
        if timer {
            f.handler.timer_tick().await.unwrap();
        } else {
            ok(&f.handler, &direct(), "consent.answers", json!({"since":0})).await;
        }
        assert_eq!(f.counts(), (2, 2));
        assert_eq!(f.rows()[1], json!(log_before));
        let full: i64 = f
            .db()
            .query_row(
                "SELECT count(*) FROM elicitation_records WHERE record_json IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(full, 0);
        let feed = ok(&f.handler, &direct(), "consent.answers", json!({"since":0})).await;
        assert_eq!(
            feed["records"],
            json!([{"elicitation_id":answered,"state":"expired","settled_at":1000}])
        );
        let feed = ok(
            &f.handler,
            &stamp("reserved:prefrontal"),
            "consent.outcomes",
            json!({"since":0}),
        )
        .await;
        assert_eq!(
            feed["records"],
            json!([{"elicitation_id":answered,"state":"expired","settled_at":1000},{"elicitation_id":withdrawn,"state":"expired","settled_at":1000}])
        );
        f.unchanged_error(
            &direct(),
            "consent.get",
            json!({"elicitation_id":answered}),
            "elicitation_not_found",
        )
        .await;
    }
}

fn package_body() -> Value {
    serde_json::from_str::<Value>(include_str!(
        "../../../test-vectors/consent-package-card-v1/request.json"
    ))
    .unwrap()["params"]
        .clone()
}

#[tokio::test]
async fn package_request_is_restricted_to_basal_and_prefrontal() {
    let f = Fixture::open(None).await;
    for label in [
        "direct",
        "reserved:plexus",
        "reserved:cerebellum",
        "reserved:entorhinal",
        "reserved:callosum",
        "reserved:unknown",
    ] {
        let mut requester = stamp(label);
        requester.carried_agent_id = "agent-alf".into();
        f.unchanged_error(
            &requester,
            "consent.request",
            package_body(),
            "elicitation_requester_refused",
        )
        .await;
    }
    f.request(&stamp("reserved:prefrontal"), package_body())
        .await;
    f.request(&stamp("reserved:basal"), package_body()).await;
    assert_eq!(f.counts(), (2, 0));
    // Since 0.77.0 prefrontal also files `consent` from its own route, but every
    // allowing option must ask for "Verify it's you": bare `body()` lacks it.
    f.unchanged_error(
        &stamp("reserved:prefrontal"),
        "consent.request",
        body(),
        "elicitation_invalid_request",
    )
    .await;
    let mut checked_consent = body();
    checked_consent["require_presence"] = json!(true);
    f.request(&stamp("reserved:prefrontal"), checked_consent)
        .await;
    assert_eq!(f.counts(), (3, 0));
}

#[tokio::test]
async fn request_accepts_exact_size_cap_and_refuses_one_byte_over_without_writes() {
    let f = Fixture::open(None).await;
    let requester = stamp("reserved:prefrontal");
    let mut request = package_body();
    request["package"]["script"] = json!("");
    let framing = serde_json::to_vec(&json!({"method":"consent.request","params":request.clone()}))
        .unwrap()
        .len();
    let script = "s".repeat(1_310_720 - framing);
    request["package"]["script"] = json!(script);
    let mut bytes =
        serde_json::to_vec(&json!({"method":"consent.request","params":request})).unwrap();
    assert_eq!(bytes.len(), 1_310_720);
    let HandlerOutcome::Response(reply) = f.handler.handle_stamped(&requester, &bytes).await else {
        panic!("exact size cap refused")
    };
    let reply: Value = serde_json::from_slice(&reply).unwrap();
    let record = ok(
        &f.handler,
        &requester,
        "consent.get",
        json!({"elicitation_id":reply["result"]["elicitation_id"]}),
    )
    .await;
    assert_eq!(record["package"]["script"], script);
    assert_eq!(f.counts(), (1, 0));
    let rows = f.rows();
    let notices = f.notice_keys();
    bytes.push(b' ');
    assert!(
        matches!(f.handler.handle_stamped(&requester, &bytes).await, HandlerOutcome::Error { code, .. } if code == "elicitation_request_too_large")
    );
    assert_eq!(f.rows(), rows);
    assert_eq!(f.notice_keys(), notices);
}

#[tokio::test]
async fn package_lists_page_below_three_mib_and_requester_feeds_keep_bodies() {
    let f = Fixture::open(None).await;
    let requester = stamp("reserved:prefrontal");
    let mut ids = Vec::new();
    // Large display text survives projection, so omitting source alone is not a page limit.
    for i in 0..10 {
        let mut request = package_body();
        request["dedup_key"] = json!(format!("package-{i}"));
        request["prompt"] = json!("p".repeat(700_000));
        request["package"]["script"] = json!("s".repeat(300_000));
        request["package"]["manifest_json"] = json!(format!("\"{}\"", "m".repeat(290_000)));
        let encoded =
            serde_json::to_vec(&json!({"method":"consent.request","params":request.clone()}))
                .unwrap();
        assert!((1_280_000..=1_310_720).contains(&encoded.len()));
        ids.push(f.request(&requester, request).await);
    }
    let full = ok(
        &f.handler,
        &requester,
        "consent.get",
        json!({"elicitation_id":ids[0]}),
    )
    .await;
    assert_eq!(full["package"]["script"].as_str().unwrap().len(), 300_000);
    assert_eq!(
        full["package"]["manifest_json"].as_str().unwrap().len(),
        290_002
    );
    let phone = ok(
        &f.handler,
        &operator(),
        "consent.get",
        json!({"elicitationId":ids[0]}),
    )
    .await;
    assert_eq!(phone["package"], full["package"]);
    let mut params = json!({});
    let mut seen = std::collections::BTreeSet::new();
    let mut pages = 0;
    loop {
        let reply = ok(&f.handler, &operator(), "consent.list_pending", params).await;
        assert!(
            serde_json::to_vec(&json!({"result":reply.clone()}))
                .unwrap()
                .len()
                <= 3 * 1024 * 1024
        );
        for record in reply["records"].as_array().unwrap() {
            assert!(record["package"].get("script").is_none());
            assert!(record["package"].get("manifest_json").is_none());
            assert_eq!(record["package"]["version"], 4);
            assert!(seen.insert(record["elicitationId"].as_str().unwrap().to_owned()));
        }
        pages += 1;
        if let Some(next) = reply.get("continuation") {
            params = json!({"continuation":next});
        } else {
            break;
        }
        assert!(pages <= 10);
    }
    assert!(pages >= 3);
    assert_eq!(seen, ids.iter().cloned().collect());
    for id in &ids {
        f.answer(id, "allow").await;
    }
    for method in ["consent.answers", "consent.outcomes"] {
        let mut since = 0;
        let mut seen = std::collections::BTreeSet::new();
        let mut pages = 0;
        loop {
            let reply = ok(&f.handler, &requester, method, json!({"since":since})).await;
            assert!(
                serde_json::to_vec(&json!({"result":reply.clone()}))
                    .unwrap()
                    .len()
                    <= 3 * 1024 * 1024
            );
            for record in reply["records"].as_array().unwrap() {
                // The requester's own feeds carry the full package, so the requester can
                // check the answered card against the one it sent.
                assert_eq!(record["package"]["script"].as_str().unwrap().len(), 300_000);
                assert_eq!(
                    record["package"]["manifest_json"].as_str().unwrap().len(),
                    290_002
                );
                assert!(seen.insert(record["elicitation_id"].as_str().unwrap().to_owned()));
            }
            pages += 1;
            if let Some(next) = reply.get("continuation") {
                since = next.as_i64().unwrap();
                assert_eq!(reply["cursor"], since);
                if method == "consent.answers" {
                    ok(
                        &f.handler,
                        &requester,
                        "consent.ack",
                        json!({"cursor":since}),
                    )
                    .await;
                }
            } else {
                break;
            }
            assert!(pages <= 10);
        }
        assert!(pages >= 3);
        assert_eq!(seen, ids.iter().cloned().collect());
    }
}

#[tokio::test]
async fn aft_consent_requires_scope_and_attributes_stamped_agents() {
    let f = Fixture::open(None).await;
    f.unchanged_error(
        &stamp("reserved:aft"),
        "consent.request",
        body(),
        "elicitation_requester_refused",
    )
    .await;
    for kind in ["head", "worker"] {
        let scope = serde_json::from_value(json!({
            "owner":{"kind":"reserved","module_id":"prefrontal"},
            "ref":format!("{kind}:alf"), "scope_epoch":7,
            "kind":kind, "attributes":{"agent_id":"agent-alf"}, "owner_authorized":true
        }))
        .unwrap();
        let req = RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("aft", "ignored"),
        )
        .with_principal(Principal::Reserved {
            module_id: "aft".into(),
        })
        .with_scope(scope);
        let requester = Stamp::from_bind(&req);
        let id = f.request(&requester, body()).await;
        let record = ok(
            &f.handler,
            &requester,
            "consent.get",
            json!({"elicitation_id":id}),
        )
        .await;
        assert_eq!(record["subject"]["agent_id"], "agent-alf");
        *f.resolver.reply.lock().unwrap() = Some(Ok(Some(ResolvedAgent {
            name: None,
            retired: true,
        })));
        f.unchanged_error(&requester, "consent.request", body(), "consent_retired")
            .await;
        *f.resolver.reply.lock().unwrap() = None;
    }
}

#[tokio::test]
async fn attested_carrier_routes_store_subject_and_isolate_scope_epochs() {
    use subc_client_rs::{RouteBindRequest, RouteHandle};
    use subc_protocol::{BindIdentity, RouteTarget};
    let f = Fixture::open(None).await;
    for principal in ["cerebellum", "plexus", "entorhinal"] {
        let scope = serde_json::from_value(json!({
            "owner":{"kind":"reserved","module_id":"prefrontal"}, "ref":"head:alf", "scope_epoch":7,
            "kind":"head", "attributes":{"agent_id":"agent-alf"}, "owner_authorized":true
        }))
        .unwrap();
        let req = RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("ignored", "forged-session"),
        )
        .with_principal(Principal::Reserved {
            module_id: principal.into(),
        })
        .with_scope(scope);
        let requester = Stamp::from_bind(&req);
        let id = f.request(&requester, body()).await;
        let record = ok(
            &f.handler,
            &requester,
            "consent.get",
            json!({"elicitation_id":id}),
        )
        .await;
        assert_eq!(record["subject"]["agent_id"], "agent-alf");
        let mut changed = req.clone();
        changed.scope.as_mut().unwrap().scope_epoch += 1;
        f.unchanged_error(
            &Stamp::from_bind(&changed),
            "consent.get",
            json!({"elicitation_id":id}),
            "elicitation_not_owner",
        )
        .await;
        changed.scope = None;
        f.unchanged_error(
            &Stamp::from_bind(&changed),
            "consent.request",
            body(),
            "elicitation_requester_refused",
        )
        .await;
    }
}

async fn pending_list(fixture: &Fixture, params: Value) -> Value {
    ok(
        &fixture.handler,
        &operator(),
        "consent.list_pending",
        params,
    )
    .await
}

fn assert_empty_pending(reply: &Value) {
    assert_eq!(reply.as_object().unwrap().len(), 2);
    assert_eq!(reply["records"], json!([]));
    assert!(reply["revision"]
        .as_str()
        .is_some_and(|value| !value.is_empty()));
}

#[tokio::test]
async fn pending_revision_unchanged_missing_unknown_and_nonstring_conditions() {
    let fixture = Fixture::open(None).await;
    fixture.request(&direct(), body()).await;
    let full = pending_list(&fixture, json!({})).await;
    assert_eq!(full["records"].as_array().unwrap().len(), 1);
    assert!(full["revision"].is_string());
    let unchanged = pending_list(&fixture, json!({"if_revision":full["revision"]})).await;
    assert_eq!(
        unchanged,
        json!({"unchanged":true,"revision":full["revision"]})
    );
    for condition in [json!("unknown"), json!(null), json!(42), json!({})] {
        assert_eq!(
            pending_list(&fixture, json!({"if_revision":condition})).await,
            full
        );
    }
}

async fn revision_event(event: &str) {
    let fixture = Fixture::open(None).await;
    let mut request = body();
    request["dedup_key"] = json!("phone-poll");
    let id = fixture.request(&direct(), request.clone()).await;
    let before = pending_list(&fixture, json!({})).await;
    match event {
        "created" => {
            fixture.request(&direct(), body()).await;
        }
        "answered" => {
            fixture.answer(&id, "allow_once").await;
        }
        "expired" => {
            fixture.clock.set(61_000);
            fixture.handler.timer_tick().await.unwrap();
        }
        "withdrawn" => {
            ok(
                &fixture.handler,
                &direct(),
                "consent.withdraw",
                json!({"elicitation_id":id}),
            )
            .await;
        }
        "replaced" => {
            request["title"] = json!("Changed title");
            assert_ne!(fixture.request(&direct(), request).await, id);
            assert_eq!(fixture.get(&id).await["state"], "withdrawn");
        }
        "refreshed" => {
            fixture.clock.set(2_000);
            assert_eq!(fixture.request(&direct(), request).await, id);
        }
        _ => panic!("unknown event"),
    }
    let after = pending_list(&fixture, json!({"if_revision":before["revision"]})).await;
    assert!(after.get("unchanged").is_none(), "{event}");
    assert_ne!(after["revision"], before["revision"], "{event}");
    assert_ne!(after["records"], before["records"], "{event}");
    assert_eq!(
        pending_list(&fixture, json!({"if_revision":after["revision"]})).await,
        json!({"unchanged":true,"revision":after["revision"]})
    );
}

macro_rules! revision_event_test {
    ($name:ident, $event:literal) => {
        #[tokio::test]
        async fn $name() {
            revision_event($event).await;
        }
    };
}
revision_event_test!(pending_revision_changes_after_creation, "created");
revision_event_test!(pending_revision_changes_after_answer, "answered");
revision_event_test!(pending_revision_changes_after_expiry, "expired");
revision_event_test!(pending_revision_changes_after_withdrawal, "withdrawn");
revision_event_test!(pending_revision_changes_after_dedup_replacement, "replaced");
revision_event_test!(pending_revision_changes_after_dedup_refresh, "refreshed");

#[tokio::test]
async fn pending_revision_survives_reopen_and_downtime_expiry() {
    let mut fixture = Fixture::open(None).await;
    fixture.request(&direct(), body()).await;
    let before = pending_list(&fixture, json!({})).await;
    fixture.reopen(None).await;
    assert_eq!(
        pending_list(&fixture, json!({"if_revision":before["revision"]})).await,
        json!({"unchanged":true,"revision":before["revision"]})
    );
    fixture.clock.set(61_000);
    fixture.reopen(None).await;
    let after = pending_list(&fixture, json!({"if_revision":before["revision"]})).await;
    assert_ne!(after["revision"], before["revision"]);
    assert_eq!(after["records"], json!([]));
    fixture.reopen(None).await;
    assert_eq!(
        pending_list(&fixture, json!({"if_revision":after["revision"]})).await,
        json!({"unchanged":true,"revision":after["revision"]})
    );
}

#[tokio::test]
async fn pending_revision_expiry_swept_on_conditional_read_cannot_be_unchanged() {
    let fixture = Fixture::open(None).await;
    let id = fixture.request(&direct(), body()).await;
    let before = pending_list(&fixture, json!({})).await;
    fixture.clock.set(61_000);
    let after = pending_list(&fixture, json!({"if_revision":before["revision"]})).await;
    assert_ne!(after["revision"], before["revision"]);
    assert_eq!(after["records"], json!([]));
    assert_eq!(fixture.get(&id).await["state"], "expired");
}

#[tokio::test]
async fn pending_revision_continuation_ignores_condition_and_accepts_legacy_expiry_cursor() {
    let fixture = Fixture::open(None).await;
    let mut request = body();
    request["expires_in_ms"] = json!(120_000);
    let late = fixture.request(&direct(), request).await;
    let first = fixture.request(&direct(), body()).await;
    let second = fixture.request(&direct(), body()).await;
    let full = pending_list(&fixture, json!({})).await;
    let ids: Vec<_> = full["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["elicitationId"].clone())
        .collect();
    assert_eq!(ids, vec![json!(late), json!(first), json!(second)]);
    let continued = pending_list(
        &fixture,
        json!({
            "continuation":{"expires_at_ms":61_000,"elicitation_id":first},
            "if_revision":full["revision"]
        }),
    )
    .await;
    assert_eq!(continued["records"], json!([full["records"][2]]));
    assert_eq!(continued["revision"], full["revision"]);
    assert!(continued.get("unchanged").is_none());
}

#[tokio::test]
async fn pending_revision_waiter_registration_and_drop_change_rendered_deadline() {
    let fixture = Fixture::open(None).await;
    let id = fixture.request(&direct(), body()).await;
    let before = pending_list(&fixture, json!({})).await;
    assert!(before["records"][0].get("blockUntilMs").is_none());
    let handler = fixture.handler.clone();
    let await_id = id.clone();
    let task = tokio::spawn(async move {
        ok(
            &handler,
            &direct(),
            "consent.await",
            json!({"elicitation_id":await_id,"timeout_ms":120_000}),
        )
        .await
    });
    fixture.clock.sleeping_at(61_000).await;
    let registered = pending_list(&fixture, json!({"if_revision":before["revision"]})).await;
    assert_ne!(registered["revision"], before["revision"]);
    assert_eq!(registered["records"][0]["blockUntilMs"], 61_000);
    assert_eq!(
        pending_list(&fixture, json!({"if_revision":registered["revision"]})).await,
        json!({"unchanged":true,"revision":registered["revision"]})
    );
    task.abort();
    assert!(bounded(task).await.unwrap_err().is_cancelled());
    let dropped = pending_list(&fixture, json!({"if_revision":registered["revision"]})).await;
    assert_ne!(dropped["revision"], registered["revision"]);
    assert_eq!(dropped, before);
}

#[tokio::test]
async fn pending_revision_failed_settlement_rolls_back_counter_and_records() {
    let fixture = Fixture::open(None).await;
    let id = fixture.request(&direct(), body()).await;
    let before = pending_list(&fixture, json!({})).await;
    fixture
        .db()
        .execute_batch(
            "CREATE TRIGGER reject_answer BEFORE INSERT ON elicitation_answers
        BEGIN SELECT RAISE(ABORT, 'injected settlement failure'); END;",
        )
        .unwrap();
    error(
        &fixture.handler,
        &operator(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"allow_once"}),
        "elicitation_store_error",
    )
    .await;
    assert_eq!(fixture.get(&id).await["state"], "pending");
    assert_eq!(
        pending_list(&fixture, json!({"if_revision":before["revision"]})).await,
        json!({"unchanged":true,"revision":before["revision"]})
    );
}

fn cerebellum() -> Stamp {
    Stamp {
        carried_agent_id: "agent-browser".into(),
        ..stamp("reserved:cerebellum")
    }
}

fn plexus() -> Stamp {
    Stamp {
        carried_agent_id: "agent-plexus".into(),
        ..stamp("reserved:plexus")
    }
}

fn broca() -> Stamp {
    Stamp {
        carried_agent_id: "agent-broca".into(),
        ..stamp("reserved:broca")
    }
}

fn colliculus() -> Stamp {
    Stamp {
        carried_agent_id: "agent-voice".into(),
        ..stamp("reserved:colliculus")
    }
}

fn astrocyte() -> Stamp {
    stamp("reserved:astrocyte")
}

#[tokio::test]
async fn plexus_requester_lifecycle_and_stamped_identity() {
    let f = Fixture::open(None).await;
    let requester = plexus();
    let mut request = body();
    request["requester_ref"] = json!("plexus-call-1");
    let id = f.request(&requester, request).await;
    let card = ok(
        &f.handler,
        &requester,
        "consent.get",
        json!({"elicitation_id":id}),
    )
    .await;
    assert_eq!(card["requester_label"], "reserved:plexus");
    assert_eq!(card["subject"]["agent_id"], "agent-plexus");
    assert_eq!(card["requester_ref"], "plexus-call-1");
    assert_eq!(card["state"], "pending");
    error(
        &f.handler,
        &requester,
        "consent.outcomes",
        json!({"since":0}),
        "elicitation_requester_refused",
    )
    .await;
}

#[tokio::test]
async fn plexus_only_generic_consent() {
    let f = Fixture::open(None).await;
    for kind in [
        "flow_install",
        "flow_decision",
        "package",
        "tool_permission",
        "macos_permission",
    ] {
        let request = if kind == "package" {
            serde_json::from_str::<Value>(include_str!(
                "../../../test-vectors/consent-package-card-v1/request.json"
            ))
            .unwrap()["params"]
                .clone()
        } else {
            kind_body(kind)
        };
        assert!(f
            .unchanged_error(
                &plexus(),
                "consent.request",
                request,
                "elicitation_requester_refused"
            )
            .await
            .contains("reserved:plexus"));
    }
}

#[tokio::test]
async fn plexus_cannot_read_or_answer_another_requesters_card() {
    let f = Fixture::open(None).await;
    let id = f.request(&cerebellum(), body()).await;
    for method in [
        "consent.get",
        "consent.await",
        "consent.withdraw",
        "consent.detach",
        "consent.report_execution",
    ] {
        f.unchanged_error(
            &plexus(),
            method,
            json!({"elicitation_id":id,"timeout_ms":0,"execution":"executed"}),
            "elicitation_not_owner",
        )
        .await;
    }
    assert!(
        ok(&f.handler, &plexus(), "consent.answers", json!({"since":0})).await["records"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    error(
        &f.handler,
        &plexus(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"allow_once"}),
        "elicitation_operator_required",
    )
    .await;
    assert_eq!(
        ok(
            &f.handler,
            &cerebellum(),
            "consent.get",
            json!({"elicitation_id":id}),
        )
        .await["state"],
        "pending"
    );
}

#[tokio::test]
async fn broca_requester_lifecycle_and_stamped_identity() {
    let f = Fixture::open(None).await;
    let requester = broca();
    let mut request = body();
    request["requester_ref"] = json!("broca-call-1");
    let id = f.request(&requester, request).await;
    for method in ["consent.get", "consent.await"] {
        let card = ok(
            &f.handler,
            &requester,
            method,
            json!({"elicitation_id":id,"timeout_ms":0}),
        )
        .await;
        assert_eq!(card["requester_label"], "reserved:broca");
        assert_eq!(card["subject"]["agent_id"], "agent-broca");
        assert_eq!(card["requester_ref"], "broca-call-1");
        assert_eq!(card["state"], "pending");
    }
    assert_eq!(f.answer(&id, "allow_once").await["ok"], true);
    let feed = ok(
        &f.handler,
        &requester,
        "consent.answers",
        json!({"since":0}),
    )
    .await;
    assert_eq!(feed["records"].as_array().unwrap().len(), 1);
    assert_eq!(feed["records"][0]["elicitation_id"], id);
    assert_eq!(
        ok(
            &f.handler,
            &requester,
            "consent.report_execution",
            json!({"elicitation_id":id,"execution":"executed"})
        )
        .await["execution"],
        "executed"
    );
    assert_eq!(
        ok(
            &f.handler,
            &requester,
            "consent.ack",
            json!({"cursor":feed["cursor"]})
        )
        .await,
        json!({"ok":true})
    );
    assert!(ok(
        &f.handler,
        &requester,
        "consent.answers",
        json!({"since":0})
    )
    .await["records"]
        .as_array()
        .unwrap()
        .is_empty());
    let pending = f.request(&requester, body()).await;
    assert_eq!(
        ok(
            &f.handler,
            &requester,
            "consent.withdraw",
            json!({"elicitation_id":pending})
        )
        .await["state"],
        "withdrawn"
    );
}

#[tokio::test]
async fn broca_only_generic_consent() {
    let f = Fixture::open(None).await;
    for kind in [
        "flow_install",
        "flow_decision",
        "package",
        "tool_permission",
        "macos_permission",
    ] {
        let request = if kind == "package" {
            serde_json::from_str::<Value>(include_str!(
                "../../../test-vectors/consent-package-card-v1/request.json"
            ))
            .unwrap()["params"]
                .clone()
        } else {
            kind_body(kind)
        };
        assert!(f
            .unchanged_error(
                &broca(),
                "consent.request",
                request,
                "elicitation_requester_refused"
            )
            .await
            .contains("reserved:broca"));
    }
}

#[tokio::test]
async fn broca_cannot_read_or_act_on_another_requesters_card() {
    let f = Fixture::open(None).await;
    let id = f.request(&cerebellum(), body()).await;
    for method in [
        "consent.get",
        "consent.await",
        "consent.withdraw",
        "consent.detach",
        "consent.report_execution",
    ] {
        f.unchanged_error(
            &broca(),
            method,
            json!({"elicitation_id":id,"timeout_ms":0,"execution":"executed"}),
            "elicitation_not_owner",
        )
        .await;
    }
    assert!(
        ok(&f.handler, &broca(), "consent.answers", json!({"since":0})).await["records"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    error(
        &f.handler,
        &broca(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"allow_once"}),
        "elicitation_operator_required",
    )
    .await;
    f.answer(&id, "allow_once").await;
    let owner_feed = ok(
        &f.handler,
        &cerebellum(),
        "consent.answers",
        json!({"since":0}),
    )
    .await;
    assert_eq!(owner_feed["records"].as_array().unwrap().len(), 1);
    assert_eq!(
        ok(
            &f.handler,
            &broca(),
            "consent.ack",
            json!({"cursor":owner_feed["cursor"]})
        )
        .await,
        json!({"ok":true})
    );
    assert_eq!(
        ok(
            &f.handler,
            &cerebellum(),
            "consent.answers",
            json!({"since":0})
        )
        .await["records"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "Broca's acknowledgment cannot consume another requester's answer"
    );
    assert_eq!(
        ok(
            &f.handler,
            &cerebellum(),
            "consent.get",
            json!({"elicitation_id":id}),
        )
        .await["state"],
        "answered"
    );
}

#[tokio::test]
async fn colliculus_requester_lifecycle_and_stamped_identity() {
    let f = Fixture::open(None).await;
    let requester = colliculus();
    let mut request = body();
    request["requester_ref"] = json!("voice-call-1");
    let id = f.request(&requester, request).await;
    for method in ["consent.get", "consent.await"] {
        let card = ok(
            &f.handler,
            &requester,
            method,
            json!({"elicitation_id":id,"timeout_ms":0}),
        )
        .await;
        assert_eq!(card["requester_label"], "reserved:colliculus");
        assert_eq!(card["subject"]["agent_id"], "agent-voice");
        assert_eq!(card["requester_ref"], "voice-call-1");
        assert_eq!(card["state"], "pending");
    }
    let phone = ok(
        &f.handler,
        &operator(),
        "consent.get",
        json!({"elicitationId":id}),
    )
    .await;
    assert_eq!(phone["requesterName"], "Voice and Media");
    assert_eq!(f.answer(&id, "allow_once").await["ok"], true);
    let feed = ok(
        &f.handler,
        &requester,
        "consent.answers",
        json!({"since":0}),
    )
    .await;
    assert_eq!(feed["records"].as_array().unwrap().len(), 1);
    assert_eq!(feed["records"][0]["elicitation_id"], id);
    assert_eq!(
        ok(
            &f.handler,
            &requester,
            "consent.report_execution",
            json!({"elicitation_id":id,"execution":"executed"})
        )
        .await["execution"],
        "executed"
    );
    assert_eq!(
        ok(
            &f.handler,
            &requester,
            "consent.ack",
            json!({"cursor":feed["cursor"]})
        )
        .await,
        json!({"ok":true})
    );
    assert!(ok(
        &f.handler,
        &requester,
        "consent.answers",
        json!({"since":0})
    )
    .await["records"]
        .as_array()
        .unwrap()
        .is_empty());
    let pending = f.request(&requester, body()).await;
    assert_eq!(
        ok(
            &f.handler,
            &requester,
            "consent.withdraw",
            json!({"elicitation_id":pending})
        )
        .await["state"],
        "withdrawn"
    );
}

#[tokio::test]
async fn colliculus_only_generic_consent() {
    let f = Fixture::open(None).await;
    for kind in [
        "flow_install",
        "flow_decision",
        "package",
        "tool_permission",
        "macos_permission",
    ] {
        let request = if kind == "package" {
            serde_json::from_str::<Value>(include_str!(
                "../../../test-vectors/consent-package-card-v1/request.json"
            ))
            .unwrap()["params"]
                .clone()
        } else {
            kind_body(kind)
        };
        assert!(f
            .unchanged_error(
                &colliculus(),
                "consent.request",
                request,
                "elicitation_requester_refused"
            )
            .await
            .contains("reserved:colliculus"));
    }
}

#[tokio::test]
async fn colliculus_requires_a_carried_agent_id() {
    let f = Fixture::open(None).await;
    assert!(f
        .unchanged_error(
            &stamp("reserved:colliculus"),
            "consent.request",
            body(),
            "elicitation_requester_refused"
        )
        .await
        .contains("reserved:colliculus"));
}

#[tokio::test]
async fn colliculus_cannot_read_or_act_on_another_requesters_card() {
    let f = Fixture::open(None).await;
    let id = f.request(&cerebellum(), body()).await;
    for method in [
        "consent.get",
        "consent.await",
        "consent.withdraw",
        "consent.detach",
        "consent.report_execution",
    ] {
        f.unchanged_error(
            &colliculus(),
            method,
            json!({"elicitation_id":id,"timeout_ms":0,"execution":"executed"}),
            "elicitation_not_owner",
        )
        .await;
    }
    assert!(ok(
        &f.handler,
        &colliculus(),
        "consent.answers",
        json!({"since":0})
    )
    .await["records"]
        .as_array()
        .unwrap()
        .is_empty());
    error(
        &f.handler,
        &colliculus(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"allow_once"}),
        "elicitation_operator_required",
    )
    .await;
}

#[tokio::test]
async fn astrocyte_requester_lifecycle_without_subject_agent() {
    let f = Fixture::open(None).await;
    let requester = astrocyte();
    let mut request = body();
    request["requester_ref"] = json!("spend-call-1");
    let id = f.request(&requester, request).await;
    for method in ["consent.get", "consent.await"] {
        let card = ok(
            &f.handler,
            &requester,
            method,
            json!({"elicitation_id":id,"timeout_ms":0}),
        )
        .await;
        assert_eq!(card["requester_label"], "reserved:astrocyte");
        assert!(card["subject"].get("agent_id").is_none());
        assert_eq!(card["subject"]["label"], "reserved:astrocyte");
        assert_eq!(card["requester_ref"], "spend-call-1");
        assert_eq!(card["state"], "pending");
    }
    let phone = ok(
        &f.handler,
        &operator(),
        "consent.get",
        json!({"elicitationId":id}),
    )
    .await;
    assert_eq!(phone["requesterName"], "Spending Tracker");
    assert_eq!(f.answer(&id, "allow_once").await["ok"], true);
    let feed = ok(
        &f.handler,
        &requester,
        "consent.answers",
        json!({"since":0}),
    )
    .await;
    assert_eq!(feed["records"].as_array().unwrap().len(), 1);
    assert_eq!(feed["records"][0]["elicitation_id"], id);
    assert_eq!(
        ok(
            &f.handler,
            &requester,
            "consent.ack",
            json!({"cursor":feed["cursor"]})
        )
        .await,
        json!({"ok":true})
    );
    assert!(ok(
        &f.handler,
        &requester,
        "consent.answers",
        json!({"since":0})
    )
    .await["records"]
        .as_array()
        .unwrap()
        .is_empty());
    let pending = f.request(&requester, body()).await;
    assert_eq!(
        ok(
            &f.handler,
            &requester,
            "consent.withdraw",
            json!({"elicitation_id":pending})
        )
        .await["state"],
        "withdrawn"
    );
}

#[tokio::test]
async fn astrocyte_only_generic_consent() {
    let f = Fixture::open(None).await;
    for kind in [
        "flow_install",
        "flow_decision",
        "package",
        "tool_permission",
        "macos_permission",
    ] {
        let request = if kind == "package" {
            serde_json::from_str::<Value>(include_str!(
                "../../../test-vectors/consent-package-card-v1/request.json"
            ))
            .unwrap()["params"]
                .clone()
        } else {
            kind_body(kind)
        };
        assert!(f
            .unchanged_error(
                &astrocyte(),
                "consent.request",
                request,
                "elicitation_requester_refused"
            )
            .await
            .contains("reserved:astrocyte"));
    }
}

#[tokio::test]
async fn astrocyte_cannot_read_or_act_on_another_requesters_card() {
    let f = Fixture::open(None).await;
    let id = f.request(&cerebellum(), body()).await;
    for method in [
        "consent.get",
        "consent.await",
        "consent.withdraw",
        "consent.detach",
        "consent.report_execution",
    ] {
        f.unchanged_error(
            &astrocyte(),
            method,
            json!({"elicitation_id":id,"timeout_ms":0,"execution":"executed"}),
            "elicitation_not_owner",
        )
        .await;
    }
    assert!(ok(
        &f.handler,
        &astrocyte(),
        "consent.answers",
        json!({"since":0})
    )
    .await["records"]
        .as_array()
        .unwrap()
        .is_empty());
    error(
        &f.handler,
        &astrocyte(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"allow_once"}),
        "elicitation_operator_required",
    )
    .await;
}

#[tokio::test]
async fn cerebellum_requester_lifecycle_and_stamped_identity() {
    let f = Fixture::open(None).await;
    let requester = cerebellum();
    let id = f.request(&requester, body()).await;
    for method in ["consent.get", "consent.await"] {
        let card = ok(
            &f.handler,
            &requester,
            method,
            json!({"elicitation_id":id,"timeout_ms":0}),
        )
        .await;
        assert_eq!(card["requester_label"], "reserved:cerebellum");
        assert_eq!(card["subject"]["agent_id"], "agent-browser");
        assert_eq!(card["state"], "pending");
        assert!(card.get("requester_ref").is_none());
    }
    assert_eq!(f.answer(&id, "allow_once").await["ok"], true);
    let feed = ok(
        &f.handler,
        &requester,
        "consent.answers",
        json!({"since":0}),
    )
    .await;
    assert_eq!(feed["records"].as_array().unwrap().len(), 1);
    assert_eq!(feed["records"][0]["elicitation_id"], id);
    assert_eq!(
        ok(
            &f.handler,
            &requester,
            "consent.report_execution",
            json!({"elicitation_id":id,"execution":"executed"})
        )
        .await["execution"],
        "executed"
    );
    assert_eq!(
        ok(
            &f.handler,
            &requester,
            "consent.ack",
            json!({"cursor":feed["cursor"]})
        )
        .await,
        json!({"ok":true})
    );
    assert!(ok(
        &f.handler,
        &requester,
        "consent.answers",
        json!({"since":0})
    )
    .await["records"]
        .as_array()
        .unwrap()
        .is_empty());
    let pending = f.request(&requester, body()).await;
    assert_eq!(
        ok(
            &f.handler,
            &requester,
            "consent.withdraw",
            json!({"elicitation_id":pending})
        )
        .await["state"],
        "withdrawn"
    );
}

#[tokio::test]
async fn cerebellum_only_generic_consent() {
    let f = Fixture::open(None).await;
    for kind in [
        "flow_install",
        "flow_decision",
        "package",
        "tool_permission",
        "macos_permission",
    ] {
        let request = if kind == "package" {
            serde_json::from_str::<Value>(include_str!(
                "../../../test-vectors/consent-package-card-v1/request.json"
            ))
            .unwrap()["params"]
                .clone()
        } else {
            kind_body(kind)
        };
        assert!(f
            .unchanged_error(
                &cerebellum(),
                "consent.request",
                request,
                "elicitation_requester_refused"
            )
            .await
            .contains("reserved:cerebellum"));
    }
}

#[tokio::test]
async fn cerebellum_card_owner_isolation() {
    let f = Fixture::open(None).await;
    let id = f.request(&cerebellum(), body()).await;
    for other in [direct(), carrier(), stamp("reserved:prefrontal")] {
        for method in [
            "consent.get",
            "consent.await",
            "consent.withdraw",
            "consent.report_execution",
        ] {
            f.unchanged_error(
                &other,
                method,
                json!({"elicitation_id":id,"timeout_ms":0,"execution":"executed"}),
                "elicitation_not_owner",
            )
            .await;
        }
        assert!(
            ok(&f.handler, &other, "consent.answers", json!({"since":0})).await["records"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        ok(
            &f.handler,
            &other,
            "consent.ack",
            json!({"cursor":i64::MAX}),
        )
        .await;
    }
    f.answer(&id, "allow_once").await;
    for other in [direct(), carrier()] {
        assert!(
            ok(&f.handler, &other, "consent.answers", json!({"since":0})).await["records"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }
    assert_eq!(
        ok(
            &f.handler,
            &cerebellum(),
            "consent.answers",
            json!({"since":0})
        )
        .await["records"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn cerebellum_rejects_body_identity() {
    let f = Fixture::open(None).await;
    for key in [
        "requester",
        "principal",
        "subject",
        "agent_id",
        "carried_agent_id",
    ] {
        let mut request = body();
        request[key] = json!("forged");
        f.unchanged_error(
            &cerebellum(),
            "consent.request",
            request,
            "elicitation_invalid_request",
        )
        .await;
    }
    f.unchanged_error(
        &stamp("reserved:cerebellum"),
        "consent.request",
        body(),
        "elicitation_requester_refused",
    )
    .await;
    let mut request = body();
    request["session_ref"] = json!("forged-agent");
    let id = f.request(&cerebellum(), request).await;
    let card = ok(
        &f.handler,
        &cerebellum(),
        "consent.get",
        json!({"elicitation_id":id}),
    )
    .await;
    assert_eq!(card["subject"]["agent_id"], "agent-browser");
}

#[tokio::test]
async fn cerebellum_fail_closed() {
    let f = Fixture::open(None).await;
    for (key, value) in [("default", "allow_once"), ("on_expiry", "allow")] {
        let mut request = body();
        request[key] = json!(value);
        f.unchanged_error(
            &cerebellum(),
            "consent.request",
            request,
            "elicitation_fail_closed_required",
        )
        .await;
    }
    let id = f.request(&cerebellum(), body()).await;
    f.clock.set(86_401_000);
    let card = ok(
        &f.handler,
        &cerebellum(),
        "consent.await",
        json!({"elicitation_id":id,"timeout_ms":0}),
    )
    .await;
    assert_eq!(card["state"], "expired");
    assert_ne!(card["answered_choice_id"], "allow_once");
}

#[tokio::test]
async fn cerebellum_requester_ref_validation() {
    let f = Fixture::open(None).await;
    for reference in [
        json!(""),
        json!("x".repeat(129)),
        json!("line\nbreak"),
        json!("\t"),
        json!("\0"),
        json!("\u{7f}"),
        json!("é"),
        json!(null),
        json!(7),
        json!({}),
        json!([]),
    ] {
        let mut request = body();
        request["requester_ref"] = reference;
        assert!(f
            .unchanged_error(
                &cerebellum(),
                "consent.request",
                request,
                "elicitation_invalid_request"
            )
            .await
            .contains("requester_ref"));
    }
    for reference in [" ".to_owned(), "~".repeat(128)] {
        let mut request = body();
        request["requester_ref"] = json!(reference);
        let id = f.request(&cerebellum(), request).await;
        assert_eq!(
            ok(
                &f.handler,
                &cerebellum(),
                "consent.get",
                json!({"elicitation_id":id})
            )
            .await["requester_ref"],
            reference
        );
    }
    let mut request = kind_body("flow_decision");
    request["requester_ref"] = json!("call-1");
    assert!(f
        .unchanged_error(
            &stamp("reserved:basal"),
            "consent.request",
            request,
            "elicitation_invalid_request"
        )
        .await
        .contains("requester_ref"));
}

#[tokio::test]
async fn cerebellum_requester_ref_roundtrips_store_and_feeds() {
    let mut f = Fixture::open(None).await;
    let mut request = body();
    request["requester_ref"] = json!("call-42: ~opaque~");
    let id = f.request(&cerebellum(), request).await;
    f.reopen(None).await;
    let stored: String = f
        .db()
        .query_row(
            "SELECT record_json FROM elicitation_records WHERE elicitation_id=?1",
            [&id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&stored).unwrap()["request"]["requester_ref"],
        "call-42: ~opaque~"
    );
    for method in ["consent.get", "consent.await"] {
        assert_eq!(
            ok(
                &f.handler,
                &cerebellum(),
                method,
                json!({"elicitation_id":id,"timeout_ms":0})
            )
            .await["requester_ref"],
            "call-42: ~opaque~"
        );
    }
    f.answer(&id, "allow_once").await;
    f.reopen(None).await;
    for method in ["consent.get", "consent.await", "consent.report_execution"] {
        assert_eq!(
            ok(
                &f.handler,
                &cerebellum(),
                method,
                json!({"elicitation_id":id,"timeout_ms":0,"execution":"executed"})
            )
            .await["requester_ref"],
            "call-42: ~opaque~"
        );
    }
    for (requester, method) in [
        (cerebellum(), "consent.answers"),
        (stamp("reserved:prefrontal"), "consent.outcomes"),
    ] {
        assert_eq!(
            ok(&f.handler, &requester, method, json!({"since":0})).await["records"][0]
                ["requester_ref"],
            "call-42: ~opaque~"
        );
    }
}

#[tokio::test]
async fn cerebellum_requester_ref_never_reaches_phone() {
    let f = Fixture::open(None).await;
    let mut request = body();
    request["requester_ref"] = json!("private-call-key");
    let id = f.request(&cerebellum(), request).await;
    let card = ok(
        &f.handler,
        &operator(),
        "consent.get",
        json!({"elicitationId":id}),
    )
    .await;
    let list = ok(&f.handler, &operator(), "consent.list_pending", json!({})).await;
    let answer = f.answer(&id, "allow_once").await;
    for value in [card, list, answer] {
        let bytes = serde_json::to_string(&value).unwrap();
        assert!(!bytes.contains("private-call-key"));
        assert!(!bytes.contains("requester_ref"));
        assert!(!bytes.contains("requesterRef"));
    }
}

#[tokio::test]
async fn cerebellum_requester_ref_is_not_a_dedup_key() {
    let mut f = Fixture::open(None).await;
    let mut request = body();
    request["requester_ref"] = json!("same-call");
    let first = f.request(&cerebellum(), request.clone()).await;
    let second = f.request(&cerebellum(), request.clone()).await;
    assert_ne!(first, second);
    request["dedup_key"] = json!("card-key");
    let keyed = f.request(&cerebellum(), request.clone()).await;
    f.reopen(None).await;
    request["requester_ref"] = json!("new-call");
    assert_eq!(f.request(&cerebellum(), request.clone()).await, keyed);
    assert_eq!(
        ok(
            &f.handler,
            &cerebellum(),
            "consent.get",
            json!({"elicitation_id":keyed})
        )
        .await["requester_ref"],
        "new-call"
    );
    request.as_object_mut().unwrap().remove("requester_ref");
    assert_eq!(f.request(&cerebellum(), request.clone()).await, keyed);
    assert!(ok(
        &f.handler,
        &cerebellum(),
        "consent.get",
        json!({"elicitation_id":keyed})
    )
    .await
    .get("requester_ref")
    .is_none());
    request["dedup_key"] = json!("different-card-key");
    request["requester_ref"] = json!("same-call");
    assert_ne!(f.request(&cerebellum(), request).await, keyed);
}

/// The store stays locked while a page is built, so a page reads no card behind
/// the first that no longer fits. The last card here can't be decoded, so a page
/// that read it would fail.
#[tokio::test]
async fn a_list_page_reads_only_the_cards_it_shows() {
    let f = Fixture::open(Some("m1")).await;
    let mut ids = Vec::new();
    for _ in 0..4 {
        let mut filing = body();
        filing["prompt"] = json!("x".repeat(1_100_000));
        ids.push(f.request(&direct(), filing).await);
    }
    f.db()
        .execute(
            "UPDATE elicitation_records \
             SET record_json=json_object('createdAtMs',json_extract(record_json,'$.createdAtMs')) \
             WHERE elicitation_id=?1",
            [&ids[3]],
        )
        .unwrap();
    let phone = paired_phone();
    let page = ok(&f.handler, &phone, "consent.list_pending", json!({})).await;
    let shown: Vec<_> = page["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|card| card["elicitationId"].as_str().unwrap())
        .collect();
    assert_eq!(shown, ids[..2]);
    assert_eq!(page["continuation"]["elicitation_id"], ids[1]);
}

#[tokio::test]
async fn the_pending_page_budget_includes_a_long_revision_and_continuation() {
    let f = Fixture::open(None).await;
    let mut phone = paired_phone();
    phone.production_peer_build = true;
    let mut params = json!({"clientFeatures":[
        "option-group", "option-grant", "option-presence", "secret-use-approval",
        "secret-use-envelope", "flow-install-entry-statements", "flow-install-grants",
        "flow-install-fleet-statements", "grant-card", "grant-card-groups", "grant-card-secrets",
        "grant-card-alternatives", "grant-card-batch", "sandbox-escape-approval",
        "sandbox-escape-always", "vault-access-approval", "vault-recovery-passkey",
        "config-plan", "config-plan-files", "transient-preview", "transient-preview-once"
    ]});
    let filing = |size| {
        let mut card = body();
        card["prompt"] = json!("p".repeat(size));
        card
    };
    let first = f.request(&direct(), filing(1_100_000)).await;
    let sample = ok(&f.handler, &phone, "consent.list_pending", params.clone()).await;
    assert!(sample["revision"].as_str().unwrap().len() > 512);
    // All four ids have the same length. Make the first three records and
    // their separators fill the page except for the 512 bytes reserved for
    // the reply frame and continuation. The revision needs its own space.
    let size = serde_json::to_vec(&sample["records"][0]).unwrap().len() + 1;
    let overhead = size - 1_100_000;
    let second = f.request(&direct(), filing(1_100_000)).await;
    let third = f
        .request(
            &direct(),
            filing(3 * 1024 * 1024 - 512 - 2 * size - overhead),
        )
        .await;
    let fourth = f.request(&direct(), filing(1)).await;
    let mut seen = Vec::new();
    for more in [true, false] {
        let page = ok(&f.handler, &phone, "consent.list_pending", params.clone()).await;
        assert!(serde_json::to_vec(&json!({"result":page})).unwrap().len() < 3 * 1024 * 1024);
        assert_eq!(page.get("continuation").is_some(), more);
        for card in page["records"].as_array().unwrap() {
            seen.push(card["elicitationId"].as_str().unwrap().to_owned());
        }
        params["continuation"] = page["continuation"].clone();
    }
    assert_eq!(seen, [first, second, third, fourth]);
}

#[tokio::test]
async fn mixed_deadline_paging_walk_returns_every_card_once_in_creation_order() {
    let f = Fixture::open(None).await;
    let mut expected = Vec::new();
    for n in 0..7 {
        f.clock.set(1000 + n);
        let mut request = body();
        request["prompt"] = json!("p".repeat(1_050_000));
        if n % 2 == 0 {
            request.as_object_mut().unwrap().remove("expires_in_ms");
        } else {
            request["expires_in_ms"] = json!(60_000 - n * 1000);
        }
        expected.push(f.request(&direct(), request).await);
    }
    let mut params = json!({});
    let mut seen = Vec::new();
    let mut pages = 0;
    loop {
        let page = pending_list(&f, params).await;
        pages += 1;
        for record in page["records"].as_array().unwrap() {
            seen.push(record["elicitationId"].as_str().unwrap().to_owned());
        }
        if let Some(next) = page.get("continuation") {
            assert!(next.is_object(), "shipped phones require an object cursor");
            let last = page["records"].as_array().unwrap().last().unwrap();
            assert_eq!(next["created_at_ms"], last["createdAtMs"]);
            assert_eq!(next["elicitation_id"], last["elicitationId"]);
            assert!(next.get("expires_at_ms").is_none());
            params = json!({"continuation":next});
        } else {
            break;
        }
        assert!(pages < 8, "paging did not advance");
    }
    assert!(pages > 1);
    assert_eq!(seen, expected);
}

#[tokio::test]
async fn no_deadline_await_uses_only_the_callers_wait_bound() {
    let f = Fixture::open(None).await;
    let mut request = body();
    request.as_object_mut().unwrap().remove("expires_in_ms");
    let id = f.request(&direct(), request).await;
    let handler = f.handler.clone();
    let await_id = id.clone();
    let task = tokio::spawn(async move {
        ok(
            &handler,
            &direct(),
            "consent.await",
            json!({"elicitation_id":await_id,"timeout_ms":120_000}),
        )
        .await
    });
    f.clock.sleeping_at(121_000).await;
    let phone = ok(
        &f.handler,
        &operator(),
        "consent.get",
        json!({"elicitationId":id}),
    )
    .await;
    assert_eq!(phone["blockUntilMs"], 121_000);
    assert!(phone.get("expiresAtMs").is_none());
    f.clock.set(121_000);
    let pending = bounded(task).await.unwrap();
    assert_eq!(pending["state"], "pending");
    assert!(pending.get("expires_at_ms").is_none());
    assert!(pending.get("block_until_ms").is_none());
    f.clock.set(10_000_000_000);
    assert_eq!(f.get(&id).await["state"], "pending");
    f.answer(&id, "deny").await;
    assert_eq!(f.get(&id).await["state"], "answered");
}

#[tokio::test]
async fn execution_reason_requires_approved_not_executed_and_a_well_formed_code() {
    let mut f = Fixture::open(None).await;
    let id = f.request(&direct(), body()).await;
    f.answer(&id, "allow_once").await;
    for execution in [
        json!("executed"),
        json!("outcome_unknown"),
        json!("unknown"),
        Value::Null,
        json!(false),
        json!(123),
    ] {
        let refusal = f
            .unchanged_error(
                &direct(),
                "consent.report_execution",
                json!({"elicitation_id":id,"execution":execution,"reason":"session_ended"}),
                "elicitation_invalid_execution",
            )
            .await;
        assert!(refusal.contains("reason"));
    }
    for reason in [
        json!(null),
        json!(42),
        json!(false),
        json!([]),
        json!({}),
        json!(""),
        json!("Session_ended"),
        json!("session-ended"),
        json!("1session"),
        json!("session ended"),
        json!("é"),
        json!("a".repeat(65)),
    ] {
        let refusal = f
            .unchanged_error(
                &direct(),
                "consent.report_execution",
                json!({"elicitation_id":id,"execution":"approved_not_executed","reason":reason}),
                "elicitation_invalid_execution",
            )
            .await;
        assert!(refusal.contains("reason"));
    }
    for reason in [
        "session_ended",
        "target_gone",
        "grant_store_unavailable",
        "refused_at_dispatch",
        "future_provider_code_42",
        "a",
        &"a".repeat(64),
    ] {
        let record = ok(
            &f.handler,
            &direct(),
            "consent.report_execution",
            json!({"elicitation_id":id,"execution":"approved_not_executed","reason":reason}),
        )
        .await;
        assert_eq!(record["execution_reason"], reason);
        assert!(record.get("executionReason").is_none());
        assert_eq!(
            ok(
                &f.handler,
                &operator(),
                "consent.get",
                json!({"elicitationId":id})
            )
            .await["executionReason"],
            reason
        );
    }
    f.reopen(None).await;
    assert_eq!(
        ok(
            &f.handler,
            &operator(),
            "consent.get",
            json!({"elicitationId":id})
        )
        .await["executionReason"],
        "a".repeat(64)
    );
    let updated = ok(
        &f.handler,
        &direct(),
        "consent.report_execution",
        json!({"elicitation_id":id,"execution":"executed"}),
    )
    .await;
    assert!(updated.get("execution_reason").is_none());
    assert!(ok(
        &f.handler,
        &operator(),
        "consent.get",
        json!({"elicitationId":id})
    )
    .await
    .get("executionReason")
    .is_none());
}
