use super::*;
use std::{io::Write, sync::atomic::AtomicUsize};
use subc_protocol::{
    manifest::{Concurrency, ManagementOperation, ManagementOperationKind},
    ErrorBody,
};
use tokio::time::{advance, Instant};

const MODULE: &str = "permission-store";

struct TestClock(Instant);

#[async_trait]
impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        self.0.elapsed().as_millis() as i64
    }

    async fn sleep_until(&self, ms: i64) {
        tokio::time::sleep_until(self.0 + Duration::from_millis(ms as u64)).await;
    }
}

#[derive(Clone)]
enum Answer {
    Reply(Value),
    Refusal(ErrorBody),
    Unreachable,
    Hang,
    Delayed(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>, Value),
}

#[derive(Default)]
struct CatalogShape {
    complete: Option<bool>,
    omit_holder: bool,
    bus_listed: bool,
}

struct Runtime {
    provider: StdMutex<Provider>,
    state: StdMutex<Option<&'static str>>,
    answer: StdMutex<Answer>,
    list_calls: AtomicUsize,
    catalog_shape: StdMutex<CatalogShape>,
    revoke_outcome: StdMutex<Option<&'static str>>,
}

#[async_trait]
impl PermissionsRuntime for Runtime {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        let provider = *self.provider.lock().unwrap();
        let operations = provider.supports_list.then(|| ManagementOperation {
            name: "permissions.list".into(),
            kind: ManagementOperationKind::Query,
            description: None,
        });
        let role = ProviderRole::ManagementSurface {
            operations: operations.into_iter().collect(),
            config_schema: json!({}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        };
        let mut capabilities = vec!["permissions/v1"];
        if provider.durable {
            capabilities.push(grant_revoke::CAPABILITY);
        }
        let mut modules = vec![
            json!({"module_id":"indexer","ready":true,"roles":[],"control_ops":[],"display_name":"Indexer"}),
        ];
        let shape = self.catalog_shape.lock().unwrap();
        if !shape.omit_holder {
            modules.push(json!({
            "module_id":MODULE,"ready":provider.ready,"state":*self.state.lock().unwrap(),"roles":[role],"control_ops":[],
            "display_name":"private provider label",
            "capabilities":{"provides":capabilities,"requires":[],"must_never_reach":[]}
            }));
        }
        if shape.bus_listed {
            modules.push(json!({"module_id":"ckbus","ready":false,"roles":[],"control_ops":[]}));
        }
        let list = serde_json::from_value(json!({"generation":1,"modules":modules})).unwrap();
        Ok(PermissionsCatalog {
            list,
            complete: shape.complete,
        })
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        if (module, method) == (MODULE, REVOKE) {
            return Ok(
                json!({"outcome":self.revoke_outcome.lock().unwrap().expect("scripted revoke")}),
            );
        }
        assert_eq!((module, method), (MODULE, "permissions.list"));
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        let answer = self.answer.lock().unwrap().clone();
        match answer {
            Answer::Reply(mut value) => {
                if let Some(agent_id) = params.get("agent_id") {
                    if let Some(rows) = value["grants"].as_array_mut() {
                        rows.retain(|row| row.get("agent_id") == Some(agent_id));
                    }
                }
                Ok(value)
            }
            Answer::Refusal(body) => Err(request_error(CallError::Module(body))),
            Answer::Unreachable => Err(PermissionsCallError::Unreachable),
            Answer::Hang => std::future::pending().await,
            Answer::Delayed(started, resume, value) => {
                started.notify_one();
                resume.notified().await;
                Ok(value)
            }
        }
    }
}

#[derive(Clone, Default)]
struct Log(Arc<StdMutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
        let log = Self::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        (log, tracing::subscriber::set_default(subscriber))
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

struct Fixture {
    handler: Handler,
    runtime: Arc<Runtime>,
    stamp: Stamp,
}

impl Fixture {
    fn new() -> Self {
        let handler = Handler::new(Options {
            clock: Arc::new(TestClock(Instant::now())),
            sweep_timer: false,
            ..Options::default()
        });
        let runtime = Arc::new(Runtime {
            provider: StdMutex::new(Provider {
                ready: true,
                supports_list: true,
                durable: false,
                fleet: false,
            }),
            state: StdMutex::new(None),
            answer: StdMutex::new(Answer::Reply(json!({"grants":[]}))),
            list_calls: AtomicUsize::new(0),
            catalog_shape: StdMutex::new(CatalogShape::default()),
            revoke_outcome: StdMutex::new(None),
        });
        handler.set_permissions_runtime(runtime.clone());
        Self {
            handler,
            runtime,
            stamp: Stamp::from_principal(Some(&Principal::Direct)),
        }
    }

    fn answer(&self, answer: Answer) {
        *self.runtime.answer.lock().unwrap() = answer;
    }

    async fn durable() -> (tempfile::TempDir, Self) {
        let dir = tempfile::tempdir().unwrap();
        let fixture = Self::new();
        fixture.runtime.provider.lock().unwrap().durable = true;
        fixture
            .handler
            .try_open(&storage_descriptor(None, dir.path().to_str().unwrap()))
            .await
            .unwrap();
        (dir, fixture)
    }

    async fn list(&self, params: Value) -> Value {
        self.handler
            .permissions(&self.stamp, "permissions.list_all", &params, None)
            .await
            .unwrap()
    }

    fn ready(&self, ready: bool) {
        self.runtime.provider.lock().unwrap().ready = ready;
    }

    fn rows(&self, rows: Value) {
        self.answer(Answer::Reply(json!({"grants":rows})));
    }

    async fn confirmation(&self, id: &str, outcome: &str, applied_at_ms: i64) {
        let event = self
            .handler
            .with_store(|store| store.grant_revokes_due(i64::MAX))
            .await
            .unwrap()
            .into_iter()
            .find(|row| row.event.grant_id == id)
            .unwrap()
            .event;
        self.handler.ingest_grant_revoke_confirmation(MODULE, &serde_json::to_vec(&json!({
            "revoke_id":event.revoke_id,"grant_id":id,"outcome":outcome,"applied_at_ms":applied_at_ms,
        })).unwrap()).await.unwrap();
    }

    async fn assert_status(&self, status: &str) {
        let reply = self
            .handler
            .permissions(
                &self.stamp,
                "permissions.list_all",
                &json!({"agent_id":"private agent"}),
                None,
            )
            .await
            .unwrap();
        let mut module = json!({"module": MODULE, "status":status});
        if status == "ok" {
            module["grants"] = json!([]);
        }
        assert_eq!(reply["modules"], json!([module]));
    }
}

fn last_read_params() -> Value {
    json!({"clientFeatures":[LAST_READ_FEATURE]})
}

fn remembered(reply: &Value) -> &Value {
    &reply["modules"][0]["last_read"]
}

#[tokio::test(start_paused = true)]
async fn last_read_requires_a_current_durable_path_and_a_successful_full_read() {
    let (_dir, fixture) = Fixture::durable().await;
    fixture.ready(false);
    assert!(remembered(&fixture.list(last_read_params()).await).is_null());
    fixture.ready(true);
    fixture.list(json!({})).await;
    fixture.ready(false);
    let stopped = fixture.list(last_read_params()).await;
    assert_eq!(stopped["modules"][0]["status"], "unreachable");
    assert!(stopped["modules"][0].get("grants").is_none());
    assert_eq!(remembered(&stopped), &json!({"read_at_ms":0,"grants":[]}));

    for complete in [Some(true), Some(false)] {
        fixture.runtime.catalog_shape.lock().unwrap().complete = complete;
        assert!(remembered(&fixture.list(last_read_params()).await).is_null());
    }
    fixture.runtime.catalog_shape.lock().unwrap().bus_listed = true;
    assert_eq!(
        remembered(&fixture.list(last_read_params()).await)["grants"],
        json!([])
    );
    fixture.runtime.provider.lock().unwrap().durable = false;
    assert!(remembered(&fixture.list(last_read_params()).await).is_null());
    fixture.runtime.provider.lock().unwrap().durable = true;
    fixture.ready(true);
    fixture.answer(Answer::Unreachable);
    assert_eq!(
        remembered(&fixture.list(last_read_params()).await)["grants"],
        json!([])
    );
    fixture.runtime.provider.lock().unwrap().supports_list = false;
    let unsupported = fixture.list(last_read_params()).await;
    assert_eq!(unsupported["modules"][0]["status"], "unsupported");
    assert!(remembered(&unsupported).is_null());
}

#[tokio::test(start_paused = true)]
async fn last_read_projects_each_clients_rows_and_preserves_old_versions() {
    let (_dir, fixture) = Fixture::durable().await;
    fixture.ready(false);
    let old_bytes = serde_json::to_vec(&fixture.list(json!({})).await).unwrap();
    fixture.ready(true);
    fixture.rows(json!([{"id":"filtered-only","agent_id":"river"}]));
    fixture.list(json!({"agent_id":"river"})).await;
    fixture.ready(false);
    assert!(remembered(&fixture.list(last_read_params()).await).is_null());
    fixture.ready(true);
    let email = json!({"method":"apple_mail","computer":"1".repeat(32),
        "account":{"address":"invented@example.test","mail_account_id":"test-mail"},
        "from":["invented@example.test"],"recipients":{"kind":"anyone"}});
    fixture.rows(json!([
        {"id":"a","agent_id":"river","scope":"email_send","email_scope":email,
         "holder":{"kind":"module","module_id":"indexer"}},
        {"id":"b","agent_id":"dune","holder":{"kind":"agent","agent_id":"river"}},
    ]));
    let live = fixture.list(json!({})).await;
    assert!(live["modules"][0]["grants"][0].get("email_scope").is_none());
    fixture
        .handler
        .queue_grant_revoke(MODULE, "a", None, false)
        .await
        .unwrap();
    fixture.rows(json!([{"id":"not-the-full-read","agent_id":"river"}]));
    advance(Duration::from_millis(1)).await;
    fixture.list(json!({"agent_id":"river"})).await;
    fixture.ready(false);

    let without_email = fixture.list(last_read_params()).await;
    let with_email = fixture
        .list(json!({"clientFeatures":[LAST_READ_FEATURE,email_scope::FEATURE]}))
        .await;
    let read = remembered(&with_email);
    assert_eq!(read["read_at_ms"], 0);
    assert_eq!(read["grants"][0]["id"], "a");
    assert_eq!(read["grants"][0]["holder"]["label"], "Indexer");
    assert_eq!(
        read["grants"][0]["revoke_pending"],
        json!({"requested_at_ms":0})
    );
    assert_eq!(read["grants"][0]["email_scope"], email);
    assert!(remembered(&without_email)["grants"][0]
        .get("email_scope")
        .is_none());
    assert_ne!(without_email["version"], with_email["version"]);
    assert_eq!(
        serde_json::to_vec(&fixture.list(json!({})).await).unwrap(),
        old_bytes
    );

    let filtered = fixture
        .list(json!({"agent_id":"river","clientFeatures":[LAST_READ_FEATURE]}))
        .await;
    let grants = remembered(&filtered)["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0]["id"], "a");
}

#[tokio::test(start_paused = true)]
async fn last_read_drops_expired_and_successfully_removed_rows() {
    let (_dir, fixture) = Fixture::durable().await;
    fixture.rows(json!([
        {"id":"expired","expires_at_ms":5}, {"id":"direct"}, {"id":"gone"},
        {"id":"durable"}, {"id":"kept"}, {"id":"unknown"}
    ]));
    fixture.list(json!({})).await;
    fixture.ready(false);
    assert_eq!(
        remembered(&fixture.list(last_read_params()).await)["grants"]
            .as_array()
            .unwrap()
            .len(),
        6
    );
    advance(Duration::from_millis(5)).await;

    for (id, reply) in [("direct", "revoked"), ("gone", "not_found")] {
        *fixture.runtime.revoke_outcome.lock().unwrap() = Some(reply);
        let provider = Provider {
            ready: true,
            ..*fixture.runtime.provider.lock().unwrap()
        };
        revoke_here(
            fixture.runtime.as_ref(),
            &fixture.handler.inner,
            provider,
            MODULE,
            id,
            false,
            false,
        )
        .await;
    }
    for id in ["durable", "kept", "unknown"] {
        fixture
            .handler
            .queue_grant_revoke(MODULE, id, None, false)
            .await
            .unwrap();
    }
    fixture.confirmation("durable", "revoked", 5).await;
    fixture.confirmation("kept", "kept_regranted", 5).await;
    let removed = fixture.list(last_read_params()).await;
    let ids: Vec<_> = remembered(&removed)["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        ["kept", "unknown"],
        "a confirmed removal must not remain in last_read"
    );

    // A delayed confirmation for a removal applied before the newer successful
    // read must not hide a row that was granted again.
    fixture.ready(true);
    advance(Duration::from_millis(5)).await;
    fixture.rows(json!([{"id":"direct","granted_at_ms":9},{"id":"unknown","granted_at_ms":9}]));
    fixture.list(json!({})).await;
    fixture.confirmation("unknown", "not_found", 5).await;
    fixture.ready(false);
    let fresh = fixture.list(last_read_params()).await;
    let ids: Vec<_> = remembered(&fresh)["grants"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["direct", "unknown"]);
}

#[tokio::test(start_paused = true)]
async fn last_read_is_in_memory_only_and_a_complete_catalog_can_forget_it() {
    let (log, _guard) = Log::capture();
    let (dir, fixture) = Fixture::durable().await;
    fixture.rows(json!([{"id":"private@example.test","scope_label":"Private sentence"}]));
    fixture.list(last_read_params()).await;
    fixture.ready(false);
    {
        let mut shape = fixture.runtime.catalog_shape.lock().unwrap();
        shape.omit_holder = true;
        shape.complete = Some(false);
        shape.bus_listed = true;
    }
    assert_eq!(fixture.list(last_read_params()).await["modules"], json!([]));
    fixture.runtime.catalog_shape.lock().unwrap().omit_holder = false;
    assert_eq!(
        remembered(&fixture.list(last_read_params()).await)["grants"][0]["id"],
        "private@example.test"
    );
    {
        let mut shape = fixture.runtime.catalog_shape.lock().unwrap();
        shape.omit_holder = true;
        shape.complete = Some(true);
    }
    assert_eq!(fixture.list(last_read_params()).await["modules"], json!([]));
    fixture.runtime.catalog_shape.lock().unwrap().omit_holder = false;
    assert!(remembered(&fixture.list(last_read_params()).await).is_null());

    fixture.ready(true);
    fixture.list(last_read_params()).await;
    fixture.ready(false);
    advance(Duration::from_secs(60)).await;
    assert_eq!(
        remembered(&fixture.list(last_read_params()).await)["grants"][0]["id"],
        "private@example.test"
    );
    let text = log.text();
    assert!(!text.contains("private@example.test"));
    assert!(!text.contains("Private sentence"));

    let runtime = fixture.runtime.clone();
    drop(fixture);
    tokio::task::yield_now().await;
    let mut restarted = Fixture::new();
    restarted.runtime = runtime.clone();
    restarted.handler.set_permissions_runtime(runtime);
    restarted
        .handler
        .try_open(&storage_descriptor(None, dir.path().to_str().unwrap()))
        .await
        .unwrap();
    assert!(remembered(&restarted.list(last_read_params()).await).is_null());
}

#[tokio::test(start_paused = true)]
async fn last_read_version_changes_for_rows_but_not_for_read_time() {
    let (_dir, fixture) = Fixture::durable().await;
    let rows = json!([{"id":"same"}]);
    fixture.rows(rows.clone());
    fixture.list(json!({})).await;
    fixture.ready(false);
    let old = fixture.list(last_read_params()).await;
    advance(Duration::from_millis(100)).await;
    assert_eq!(fixture.list(last_read_params()).await, old);
    fixture.ready(true);
    fixture.list(json!({})).await;
    fixture.ready(false);
    let fresh = fixture.list(last_read_params()).await;
    assert_eq!(remembered(&fresh)["read_at_ms"], 100);
    assert_eq!(fresh["version"], old["version"]);
    let mut conditional = last_read_params();
    conditional["since_version"] = old["version"].clone();
    assert_eq!(
        fixture.list(conditional).await,
        json!({"version":old["version"],"unchanged":true})
    );
    fixture.ready(true);
    fixture.rows(json!([{"id":"different"}]));
    fixture.list(json!({})).await;
    fixture.ready(false);
    assert_ne!(
        fixture.list(last_read_params()).await["version"],
        old["version"]
    );
}

#[tokio::test(start_paused = true)]
async fn slow_old_provider_reply_cannot_replace_the_newer_successful_read() {
    let (_dir, fixture) = Fixture::durable().await;
    let started = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    fixture.answer(Answer::Delayed(
        started.clone(),
        resume.clone(),
        json!({"grants":[{"id":"old"}]}),
    ));
    let handler = fixture.handler.clone();
    let old = tokio::spawn(async move {
        handler
            .permissions(
                &Stamp::from_principal(Some(&Principal::Direct)),
                "permissions.list_all",
                &json!({}),
                None,
            )
            .await
            .unwrap()
    });
    started.notified().await;
    advance(Duration::from_millis(1)).await;
    fixture.rows(json!([{"id":"new"}]));
    fixture.list(json!({})).await;
    advance(Duration::from_millis(1)).await;
    resume.notify_one();
    assert_eq!(old.await.unwrap()["modules"][0]["grants"][0]["id"], "old");
    fixture.ready(false);
    let reply = fixture.list(last_read_params()).await;
    assert_eq!(remembered(&reply)["grants"][0]["id"], "new");
    assert_eq!(remembered(&reply)["read_at_ms"], 1);
}

#[tokio::test(start_paused = true)]
async fn scoped_recheck_can_use_its_own_first_read_when_the_holder_stops() {
    let (_dir, fixture) = Fixture::durable().await;
    let grant_id = "1".repeat(32);
    let row_key = "computer|connection:example|*";
    fixture.rows(
        json!([{"id":"shared","fleet":{"grant_id":grant_id,"row_key":row_key,
        "record_digest":"2".repeat(64),"computers":["3".repeat(32)]}}]),
    );
    let params = json!({"scope":"all_computers","targets":[
        {"module":MODULE,"id":"shared","grant_id":grant_id,"row_key":row_key}
    ]});
    let scoped = ScopedRevoke::parse(&params).unwrap();
    let provider = Provider {
        fleet: true,
        ..*fixture.runtime.provider.lock().unwrap()
    };
    let providers = BTreeMap::from([(MODULE.into(), provider)]);
    let names = BTreeMap::new();
    let order = fixture.handler.inner.grant_revokes.inventory_order();
    let check = |before| {
        preflight(
            fixture.runtime.as_ref(),
            &fixture.handler.inner,
            &providers,
            &names,
            &scoped,
            &[],
            before,
            false,
            order,
        )
    };
    let first = check(true).await.unwrap();
    assert!(!first[0].remembered);
    assert!(first[0].check.is_none());
    fixture.answer(Answer::Unreachable);
    let second = check(false).await.unwrap();
    assert!(second[0].remembered);
    assert_eq!(second[0].snapshot.as_ref().unwrap().grant_id, grant_id);
}

#[tokio::test(start_paused = true)]
async fn repeated_provider_list_failures_warn_once() {
    let fixture = Fixture::new();
    let (log, _guard) = Log::capture();
    fixture.answer(Answer::Unreachable);
    for _ in 0..10 {
        fixture.assert_status("unreachable").await;
    }
    let text = log.text();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains("cause=\"no_route_or_connection\""), "{text}");

    let revoke = fixture
        .handler
        .permissions(
            &fixture.stamp,
            REVOKE,
            &json!({"module": MODULE, "id":"private row"}),
            None,
        )
        .await
        .unwrap();
    assert_eq!(revoke["code"], "operator_confirmation_declined");
    assert_eq!(fixture.runtime.list_calls.load(Ordering::SeqCst), 11);
    assert_eq!(
        log.text(),
        text,
        "a removal's read shares the same warning state"
    );

    fixture.answer(Answer::Reply(json!({"grants":"private reply body"})));
    fixture.assert_status("unreachable").await;
    let text = log.text();
    assert_eq!(text.lines().count(), 2, "{text}");
    assert!(text.contains("cause=\"missing_grants_array\""), "{text}");
    assert!(!text.contains("private"), "{text}");

    fixture.answer(Answer::Reply(json!({"grants":[]})));
    fixture.assert_status("ok").await;
    fixture.assert_status("ok").await;
    let text = log.text();
    assert_eq!(text.lines().count(), 3, "{text}");
    let recovery = text.lines().last().unwrap();
    assert!(
        recovery.contains("INFO") && recovery.contains("provider permissions.list recovered"),
        "{recovery}"
    );

    fixture.answer(Answer::Reply(json!({})));
    fixture.assert_status("unreachable").await;
    let text = log.text();
    assert_eq!(text.lines().count(), 4, "{text}");
    assert_eq!(
        text.matches("cause=\"missing_grants_array\"").count(),
        2,
        "{text}"
    );
}

#[tokio::test(start_paused = true)]
async fn provider_list_diagnostics_report_cause_and_only_bounded_refusal_codes() {
    let fixture = Fixture::new();
    let (log, _guard) = Log::capture();
    fixture.runtime.provider.lock().unwrap().supports_list = false;
    fixture.assert_status("unsupported").await;
    assert_eq!(fixture.runtime.list_calls.load(Ordering::SeqCst), 0);
    fixture.runtime.provider.lock().unwrap().supports_list = true;

    let refusal = |code: &str| {
        Answer::Refusal(
            ErrorBody::new(code, "private refusal message")
                .with_detail(json!({"private detail": 1})),
        )
    };
    fixture.answer(refusal("unknown_method"));
    fixture.assert_status("unsupported").await;
    fixture.answer(refusal("denied.v1-a"));
    fixture.assert_status("unreachable").await;
    fixture.answer(refusal("private!code\n"));
    fixture.assert_status("unreachable").await;
    fixture.answer(refusal(&"a".repeat(65)));
    fixture.assert_status("unreachable").await;

    fixture.answer(Answer::Hang);
    fixture.assert_status("unreachable").await;
    let text = log.text();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 5, "{text}");
    for (line, fields) in lines.iter().zip([
        "cause=\"missing_operation\" elapsed_ms=0",
        "cause=\"refused\" refusal_code=\"unknown_method\" elapsed_ms=0",
        "cause=\"refused\" refusal_code=\"denied.v1-a\" elapsed_ms=0",
        "cause=\"refused\" refusal_code=\"unprintable\" elapsed_ms=0",
        "cause=\"timeout\" elapsed_ms=5000",
    ]) {
        assert!(
            line.contains("WARN") && line.contains("provider permissions.list failed"),
            "{line}"
        );
        assert!(
            line.contains("module=\"permission-store\"") && line.contains(fields),
            "{line}"
        );
    }
    assert!(!text.contains("private"), "{text}");
    assert!(!text.contains(&"a".repeat(65)), "{text}");
}

#[tokio::test(start_paused = true)]
async fn provider_list_waits_for_a_full_minute_of_not_ready() {
    let fixture = Fixture::new();
    let (log, _guard) = Log::capture();
    fixture.runtime.provider.lock().unwrap().ready = false;
    fixture.assert_status("unreachable").await;
    advance(Duration::from_secs(30)).await;
    fixture.runtime.provider.lock().unwrap().ready = true;
    fixture.assert_status("ok").await;
    assert!(log.text().is_empty(), "{}", log.text());

    fixture.runtime.provider.lock().unwrap().ready = false;
    fixture.assert_status("unreachable").await;
    advance(Duration::from_millis(59_999)).await;
    fixture.assert_status("unreachable").await;
    assert!(log.text().is_empty(), "{}", log.text());
    advance(Duration::from_millis(1)).await;
    fixture.assert_status("unreachable").await;
    fixture.assert_status("unreachable").await;
    let text = log.text();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(
        text.contains("WARN") && text.contains("cause=\"not_ready\" elapsed_ms=0"),
        "{text}"
    );
    assert_eq!(fixture.runtime.list_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_provider_that_is_not_running_stays_listed_as_unreachable() {
    let fixture = Fixture::new();
    fixture.runtime.provider.lock().unwrap().ready = false;
    for state in ["stopped", "disabled", "starting", "restarting"] {
        *fixture.runtime.state.lock().unwrap() = Some(state);
        fixture.assert_status("unreachable").await;
    }
    assert_eq!(fixture.runtime.list_calls.load(Ordering::SeqCst), 0);
}
