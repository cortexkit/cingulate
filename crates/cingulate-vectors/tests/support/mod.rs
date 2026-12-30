#![allow(dead_code)]

pub mod answer_routes;
pub mod worker;

use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicI64, AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use async_trait::async_trait;
use cingulate_store::{Isolation, StorageBackend, StorageDescriptor};
use ck_cingulate::{Clock, Handler, Options, ResolvedAgent, Resolver, Stamp};
use rusqlite::{types::Value as SqlValue, Connection};
use serde_json::{json, Value};
use subc_client_rs::{
    config::{ConfigStatus, ConfigView, Layer},
    HandlerOutcome, ModuleHandler,
};
use subc_protocol::{session::HealthStatus, ModuleHelloAckBody};
use tempfile::TempDir;

pub const NOW: i64 = 10_000;
pub const ANSWERED: i64 = 11_000;
pub const REQUESTER_ORDER: [&str; 17] = [
    "request.json",
    "get.json",
    "await.json",
    "elicitation_requester_refused.json",
    "elicitation_invalid_request.json",
    "elicitation_unknown_kind.json",
    "elicitation_fail_closed_required.json",
    "elicitation_unavailable.json",
    "elicitation_not_owner.json",
    "elicitation_invalid_execution.json",
    "elicitation_store_error.json",
    "elicitation_operator_required.json",
    "report_execution.json",
    "answers.json",
    "ack.json",
    "elicitation_not_found.json",
    "withdraw.json",
];

/// Deliver Approvals' setting for everyday approvals the way the CortexKit service
/// does: `tap` or `tap_and_check`. Before that, every everyday card needs the check.
pub async fn set_card_check(handler: &Handler, value: &str) -> Value {
    let effective = json!({"card_check": value});
    let sources = [("/card_check".to_owned(), Layer::User)].into();
    let view = ConfigView::new(
        1,
        effective.clone(),
        sources,
        vec![],
        ConfigStatus::Unstamped,
    );
    handler.config_apply(view).await.unwrap();
    effective
}

pub fn corpus(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(name)
}

/// A sample file of a set whose files don't name it.
pub fn sample(name: &str, file: &str) -> Value {
    serde_json::from_slice(&fs::read(corpus(name).join(file)).unwrap()).unwrap()
}

pub fn vector(name: &str, file: &str) -> Value {
    let value = sample(name, file);
    assert_eq!(value["tag"], name, "{file}");
    value
}

pub fn request_body() -> Value {
    vector("elicitation-requester-v1", "request.json")["request"].clone()
}

pub fn app_body() -> Value {
    serde_json::from_slice(
        &fs::read(corpus("elicitation-request-v1").join("valid/app-grant-once.json")).unwrap(),
    )
    .unwrap()
}

pub fn stamp(principal: &str) -> Stamp {
    Stamp {
        principal: Some(principal.into()),
        bind_session: "provider-session".into(),
        ..Stamp::default()
    }
}

pub fn owner() -> Stamp {
    Stamp {
        carried_agent_id: "agent-alf".into(),
        ..stamp("reserved:plexus")
    }
}

pub fn operator() -> Stamp {
    Stamp {
        operator_surface: true,
        ..stamp("reserved:callosum")
    }
}

pub fn route_stamp(request: &Value) -> Stamp {
    match request.get("route") {
        None => owner(),
        Some(Value::Null) => Stamp::default(),
        Some(route) => {
            let principal = route["principal"].as_str().map(str::to_owned);
            Stamp {
                carried_agent_id: if principal.as_deref() == Some("reserved:plexus") {
                    "agent-alf".into()
                } else {
                    String::new()
                },
                principal,
                bind_session: route["session"].as_str().unwrap_or_default().into(),
                operator_surface: route["operator"].as_bool().unwrap_or(false),
                ..Default::default()
            }
        }
    }
}

pub fn adapted_method(method: &str) -> String {
    if method == "elicitation.list_pending_for_user" {
        "consent.list_pending".into()
    } else {
        format!(
            "consent.{}",
            method.strip_prefix("elicitation.").expect("elicitation op")
        )
    }
}

pub struct Substitution<'a> {
    pub id: &'a str,
    pub now: i64,
    pub expires: i64,
    pub answered: i64,
}

impl Substitution<'_> {
    pub fn apply(&self, value: &Value) -> Value {
        match value {
            Value::String(text) => match text.as_str() {
                "@ELICITATION_ID@" => json!(self.id),
                "@HEAD_AGENT_ID@" => json!("agent-alf"),
                "@NOW_MS@" => json!(self.now),
                "@EXPIRES_AT_MS@" => json!(self.expires),
                "@ANSWERED_AT_MS@" => json!(self.answered),
                _ => {
                    assert!(!text.starts_with('@'), "unknown placeholder {text}");
                    value.clone()
                }
            },
            Value::Array(values) => Value::Array(values.iter().map(|v| self.apply(v)).collect()),
            Value::Object(object) => Value::Object(
                object
                    .iter()
                    .map(|(k, v)| (k.clone(), self.apply(v)))
                    .collect(),
            ),
            _ => value.clone(),
        }
    }
}

pub fn without_requester_label(mut value: Value) -> Value {
    if let Some(records) = value.get_mut("records") {
        for record in records.as_array_mut().unwrap() {
            record.as_object_mut().unwrap().remove("requester_label");
        }
    } else {
        value.as_object_mut().unwrap().remove("requester_label");
    }
    value
}

// These tagged samples predate answer-uptime/v1 and the `signatureList` member of
// cards with several signed permissions. Compare their original projection
// without changing the pinned bytes or the current wire.
pub fn historical_reply(mut value: Value) -> Value {
    fn remove_newer(value: &mut Value) {
        if let Some(fields) = value.as_object_mut() {
            fields.remove("answered_uptime_ms");
            fields.remove("signatureList");
            for key in ["result", "elicitation", "card"] {
                if let Some(nested) = fields.get_mut(key) {
                    remove_newer(nested);
                }
            }
            if let Some(records) = fields.get_mut("records").and_then(Value::as_array_mut) {
                for record in records {
                    remove_newer(record);
                }
            }
        }
    }
    remove_newer(&mut value);
    value
}

pub fn historical_reply_bytes(bytes: Vec<u8>) -> Vec<u8> {
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    let historical = historical_reply(value.clone());
    if historical == value {
        bytes
    } else {
        serde_json::to_vec(&historical).unwrap()
    }
}

/// Older refusal samples record only the code and message. The error frame can also have a detail.
pub fn historical_refusal(body: Value) -> Value {
    json!({"code":body["code"], "message":body["message"]})
}

pub struct TestClock(AtomicI64);
impl TestClock {
    pub fn new(ms: i64) -> Self {
        Self(AtomicI64::new(ms))
    }

    pub fn set(&self, ms: i64) {
        self.0.store(ms, Ordering::SeqCst);
    }
}
#[async_trait]
impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
    async fn sleep_until(&self, _: i64) {
        panic!("vector scenarios only use zero-timeout awaits and a stopped sweep timer");
    }
}

pub(super) struct AlfResolver;
#[async_trait]
impl Resolver for AlfResolver {
    async fn resolve(&self, agent: &str) -> Result<Option<ResolvedAgent>, String> {
        // Permission cards look up every Fonso they name; the others show their id.
        Ok((agent == "agent-alf").then(|| ResolvedAgent {
            name: Some("ALF".into()),
            retired: false,
        }))
    }
}

/// The store empties a notice as soon as it is finished. Samples and tests that
/// look at a notice's exact text read this copy, made when it is queued.
pub fn keep_notice_texts(path: &std::path::Path) {
    Connection::open(path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE IF NOT EXISTS queued_notices(elicitation_id TEXT, purpose TEXT, body_json TEXT);
             CREATE TRIGGER IF NOT EXISTS keep_queued_notices AFTER INSERT ON access_notices BEGIN
                 INSERT INTO queued_notices VALUES (NEW.elicitation_id, NEW.purpose, NEW.body_json);
             END;",
        )
        .unwrap();
}

pub struct Fixture {
    pub handler: Handler,
    pub clock: Arc<TestClock>,
    pub uptime_ms: Arc<AtomicU64>,
    resolver: Arc<dyn Resolver>,
    change_log_rows: i64,
    home: Option<String>,
    path: PathBuf,
    _dir: TempDir,
}

pub fn descriptor(path: &std::path::Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "cingulate".into(),
        storage_namespace: "main".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    }
}

impl Fixture {
    pub async fn open(machine: Option<&str>) -> Self {
        Self::open_with_change_log(machine, cingulate_store::CHANGE_LOG_ROWS).await
    }

    pub async fn open_with_home(home: &str) -> Self {
        Self::open_configured(
            None,
            cingulate_store::CHANGE_LOG_ROWS,
            Arc::new(AlfResolver),
            Some(home.into()),
            |_| {},
        )
        .await
    }

    /// Open with a chosen change-log retention, so a test can compact the log
    /// past a watch cursor without writing thousands of changes.
    pub async fn open_with_change_log(machine: Option<&str>, change_log_rows: i64) -> Self {
        Self::open_with_resolver(machine, change_log_rows, Arc::new(AlfResolver)).await
    }

    pub async fn open_with_resolver(
        machine: Option<&str>,
        change_log_rows: i64,
        resolver: Arc<dyn Resolver>,
    ) -> Self {
        Self::open_seeded(machine, change_log_rows, resolver, |_| {}).await
    }

    pub async fn open_seeded(
        machine: Option<&str>,
        change_log_rows: i64,
        resolver: Arc<dyn Resolver>,
        seed: impl FnOnce(&std::path::Path),
    ) -> Self {
        Self::open_configured(machine, change_log_rows, resolver, None, seed).await
    }

    async fn open_configured(
        machine: Option<&str>,
        change_log_rows: i64,
        resolver: Arc<dyn Resolver>,
        home: Option<String>,
        seed: impl FnOnce(&std::path::Path),
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cards.sqlite");
        seed(&path);
        let clock = Arc::new(TestClock::new(NOW));
        let uptime_ms = Arc::new(AtomicU64::new(0));
        let handler = Self::handler(
            &clock,
            &uptime_ms,
            resolver.clone(),
            dir.path(),
            change_log_rows,
            home.clone(),
        );
        Self::hello(&handler, &path, machine).await;
        Self {
            handler,
            clock,
            uptime_ms,
            resolver,
            change_log_rows,
            home,
            path,
            _dir: dir,
        }
    }

    fn handler(
        clock: &Arc<TestClock>,
        uptime_ms: &Arc<AtomicU64>,
        resolver: Arc<dyn Resolver>,
        dir: &std::path::Path,
        change_log_rows: i64,
        home: Option<String>,
    ) -> Handler {
        Handler::new(Options {
            clock: clock.clone(),
            revoke_id_source: None,
            number_floor: Some(Arc::new(|| 0)),
            uptime_clock: Some(Arc::new({
                let uptime_ms = uptime_ms.clone();
                move || Duration::from_millis(uptime_ms.load(Ordering::SeqCst))
            })),
            resolver,
            await_hook: None,
            sweep_timer: false,
            data_home: dir.to_str().unwrap().into(),
            home,
            went_back_dir: None,
            change_log_rows,
        })
    }

    async fn hello(handler: &Handler, path: &std::path::Path, machine: Option<&str>) {
        handler
            .hello_ack(&ModuleHelloAckBody {
                negotiated_ver: 1,
                subc_ops: vec![],
                subc_capabilities: vec![],
                storage: Some(serde_json::to_value(descriptor(path)).unwrap()),
                machine_id: machine.map(str::to_owned),
                resume_token: None,
            })
            .await;
        assert_eq!(handler.health_report().status, HealthStatus::Ok);
        keep_notice_texts(path);
    }

    /// Replace the handler with a new one over the same store, as a process
    /// restart does: nothing the old handler held only in memory survives.
    /// Run on a single-threaded runtime, so yielding lets the old handler's
    /// notice task finish and release the store before the new one opens it.
    pub async fn restart(&mut self, machine: Option<&str>) {
        let handler = Self::handler(
            &self.clock,
            &self.uptime_ms,
            self.resolver.clone(),
            self._dir.path(),
            self.change_log_rows,
            self.home.clone(),
        );
        drop(std::mem::replace(&mut self.handler, handler));
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        Self::hello(&self.handler, &self.path, machine).await;
    }

    pub fn queued_notices(&self) -> Vec<Value> {
        self.sql()
            .prepare("SELECT body_json FROM queued_notices ORDER BY rowid")
            .unwrap()
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|body| serde_json::from_str(&body.unwrap()).unwrap())
            .collect()
    }

    pub fn rows(&self) -> Vec<Vec<Vec<SqlValue>>> {
        let db = Connection::open(&self.path).unwrap();
        ["elicitation_records", "elicitation_answers"]
            .into_iter()
            .map(|table| {
                let mut query = db
                    .prepare(&format!("SELECT * FROM {table} ORDER BY elicitation_id"))
                    .unwrap();
                let columns = query.column_count();
                query
                    .query_map([], |row| {
                        (0..columns)
                            .map(|i| row.get(i))
                            .collect::<Result<Vec<SqlValue>, _>>()
                    })
                    .unwrap()
                    .map(Result::unwrap)
                    .collect()
            })
            .collect()
    }

    /// A separate connection to the scratch store, for tests that corrupt it
    /// on purpose.
    pub fn sql(&self) -> Connection {
        Connection::open(&self.path).unwrap()
    }

    /// Replace the store's random change-log instance name with a fixed one,
    /// so watch cursors in vectors are reproducible. The handler reads the
    /// name from the store on every change-log read.
    pub fn pin_store_instance(&self, instance: &str) {
        Connection::open(&self.path)
            .unwrap()
            .execute(
                "UPDATE cingulate_change_log SET instance=?1 WHERE singleton=1",
                [instance],
            )
            .unwrap();
    }

    /// What the history of answers keeps about this card or request.
    pub fn history_entry(&self, id: &str) -> Value {
        let entry: String = Connection::open(&self.path)
            .unwrap()
            .query_row(
                "SELECT entry_json FROM answer_history WHERE elicitation_id=?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        serde_json::from_str(&entry).unwrap()
    }

    /// Wait until the features that an app named are kept, which happens after its reply.
    pub async fn app_is_known(&self) {
        for _ in 0..500 {
            let known = "SELECT EXISTS(SELECT 1 FROM app_features)";
            if self.sql().query_row(known, [], |row| row.get(0)).unwrap() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("the app's features weren't kept");
    }

    pub fn stored_record(&self, id: &str) -> cingulate_store::ElicitationRecord {
        let record: String = Connection::open(&self.path)
            .unwrap()
            .query_row(
                "SELECT record_json FROM elicitation_records WHERE elicitation_id=?1",
                [id],
                |row| row.get(0),
            )
            .unwrap();
        serde_json::from_str(&record).unwrap()
    }

    pub async fn call(&self, stamp: &Stamp, method: &str, params: Value) -> Result<Value, Value> {
        let bytes = serde_json::to_vec(&json!({"method":method, "params":params})).unwrap();
        match tokio::time::timeout(
            Duration::from_secs(1),
            self.handler.handle_stamped(stamp, &bytes),
        )
        .await
        .expect("op exceeded 1 s")
        {
            HandlerOutcome::Response(bytes) => {
                let envelope: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(envelope.as_object().unwrap().len(), 1);
                Ok(envelope.get("result").expect("wrapped result").clone())
            }
            // Keep only the code and message in these samples; the frame can also have a detail.
            HandlerOutcome::Error { code, message }
            | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
                Err(json!({"code":code,"message":message}))
            }
            other => panic!("{method}: {other:?}"),
        }
    }

    pub async fn ok(&self, stamp: &Stamp, method: &str, params: Value) -> Value {
        self.call(stamp, method, params)
            .await
            .unwrap_or_else(|error| panic!("{method}: {error}"))
    }

    pub async fn request(&self, stamp: &Stamp, body: Value) -> String {
        let reply = self.ok(stamp, "consent.request", body).await;
        let id = reply["elicitation_id"].as_str().unwrap();
        assert!(id.starts_with("el_"));
        id.into()
    }
}
