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
    /// From this many reads on, the list has the holder and is complete.
    complete_from_read: Option<usize>,
    omit_holder: bool,
    bus_listed: bool,
}

struct Runtime {
    provider: StdMutex<Provider>,
    state: StdMutex<Option<&'static str>>,
    answer: StdMutex<Answer>,
    list_calls: AtomicUsize,
    catalog_reads: AtomicUsize,
    catalog_shape: StdMutex<CatalogShape>,
    revoke_outcome: StdMutex<Option<&'static str>>,
    revoke_reply: StdMutex<Option<Value>>,
    revoke_refusal: StdMutex<Option<&'static str>>,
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
        let mut shape = self.catalog_shape.lock().unwrap();
        let read = self.catalog_reads.fetch_add(1, Ordering::SeqCst) + 1;
        if shape.complete_from_read.is_some_and(|from| read >= from) {
            shape.complete = Some(true);
            shape.omit_holder = false;
        }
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
            if let Some(code) = *self.revoke_refusal.lock().unwrap() {
                return Err(PermissionsCallError::Refused(code.into()));
            }
            if let Some(reply) = self.revoke_reply.lock().unwrap().clone() {
                return Ok(reply);
            }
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
            catalog_reads: AtomicUsize::new(0),
            catalog_shape: StdMutex::new(CatalogShape::default()),
            revoke_outcome: StdMutex::new(None),
            revoke_reply: StdMutex::new(None),
            revoke_refusal: StdMutex::new(None),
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

fn incomplete_params() -> Value {
    json!({"clientFeatures":[INCOMPLETE_FEATURE]})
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
            &PreparedRevoke::default(),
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

#[tokio::test]
async fn list_size_omits_only_row_words_before_versioning() {
    let (_dir, fixture) = Fixture::durable().await;
    let mut rows = json!([
        {"id":"a","scope_label":"Read notes","words":{"scope_label":{"code":"read_notes"}},"future":{"words":"keep"},"padding":""},
        {"id":"b","subject_label":"Notes","words":{"subject_label":"as_written"}},
    ]);
    fixture.rows(rows.clone());
    let small = fixture.list(json!({})).await;
    let padding = 3 * 1024 * 1024 - serde_json::to_vec(&small).unwrap().len();
    rows[0]["padding"] = json!("x".repeat(padding));
    fixture.rows(rows.clone());
    let at_limit = fixture.list(json!({})).await;
    assert_eq!(
        serde_json::to_vec(&at_limit).unwrap().len(),
        3 * 1024 * 1024
    );
    assert_eq!(
        at_limit["modules"][0]["grants"][0]["words"],
        rows[0]["words"]
    );
    rows[0]["padding"] = json!("x".repeat(padding + 1));
    fixture.rows(rows);
    let above = fixture.list(json!({})).await;
    let expected_hash = |reply: &Value| {
        let mut modules = reply["modules"].clone();
        if let Some(last) = modules[0]
            .get_mut("last_read")
            .and_then(Value::as_object_mut)
        {
            last.remove("read_at_ms");
        }
        format!("{:x}", Sha256::digest(serde_jcs::to_vec(&modules).unwrap()))
    };
    let expect_no_words = |rows: &Value| {
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["future"]["words"], "keep");
        assert!(rows.iter().all(|row| row.get("words").is_none()));
    };
    expect_no_words(&above["modules"][0]["grants"]);
    assert_eq!(above["version"], expected_hash(&above));
    let unchanged = fixture
        .list(json!({"since_version":above["version"]}))
        .await;
    assert_eq!(
        unchanged,
        json!({"version":above["version"],"unchanged":true})
    );
    fixture.ready(false);
    let stopped = fixture.list(last_read_params()).await;
    expect_no_words(&remembered(&stopped)["grants"]);
    assert_eq!(stopped["version"], expected_hash(&stopped));
}

#[tokio::test(start_paused = true)]
async fn a_list_already_in_flight_cannot_bring_back_a_removed_permission() {
    let (_dir, fixture) = Fixture::durable().await;
    fixture.rows(json!([{"id":"removed"}, {"id":"kept"}]));
    fixture.list(json!({})).await;
    let started = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    fixture.answer(Answer::Delayed(
        started.clone(),
        resume.clone(),
        json!({"grants":[{"id":"removed"},{"id":"kept"}]}),
    ));
    tokio::join!(fixture.list(json!({})), async {
        started.notified().await;
        fixture
            .handler
            .inner
            .grant_revokes
            .forget_removed_row(MODULE, "removed", None, None);
        resume.notify_one();
    });
    fixture.ready(false);
    let stale = fixture.list(last_read_params()).await;
    assert_eq!(remembered(&stale)["grants"].as_array().unwrap().len(), 1);
    assert_eq!(remembered(&stale)["grants"][0]["id"], "kept");
    fixture.ready(true);
    fixture.rows(json!([{"id":"removed","granted_at_ms":12}]));
    fixture.list(json!({})).await;
    fixture.ready(false);
    let fresh = fixture.list(last_read_params()).await;
    assert_eq!(remembered(&fresh)["grants"][0]["granted_at_ms"], 12);
}

#[tokio::test(start_paused = true)]
async fn a_late_confirmation_checks_when_the_list_started_and_when_the_grant_was_given() {
    // The confirmations come after the list, or while it's still on its way.
    for during in [false, true] {
        let (_dir, fixture) = Fixture::durable().await;
        for id in ["removed", "given-again", "back-by-then"] {
            fixture
                .handler
                .queue_grant_revoke(MODULE, id, None, false)
                .await
                .unwrap();
        }
        let confirm = || async {
            for id in ["removed", "given-again"] {
                fixture.confirmation(id, "revoked", 20).await;
            }
            // Removed before the list was asked for, so the list knows better.
            fixture.confirmation("back-by-then", "revoked", 5).await;
        };
        let started = Arc::new(tokio::sync::Notify::new());
        let resume = Arc::new(tokio::sync::Notify::new());
        fixture.answer(Answer::Delayed(
            started.clone(),
            resume.clone(),
            json!({"grants":[{"id":"removed","granted_at_ms":0},
                             {"id":"given-again","granted_at_ms":25},
                             {"id":"new","granted_at_ms":5},
                             {"id":"back-by-then","granted_at_ms":0}]}),
        ));
        // Both removals took effect at 20, during the read from 10 to 30.
        advance(Duration::from_millis(10)).await;
        tokio::join!(fixture.list(json!({})), async {
            started.notified().await;
            advance(Duration::from_millis(20)).await;
            if during {
                confirm().await;
            }
            resume.notify_one();
        });
        advance(Duration::from_millis(10)).await;
        if !during {
            confirm().await;
        }
        fixture.ready(false);
        let reply = fixture.list(last_read_params()).await;
        let read = remembered(&reply);
        assert_eq!(read["read_at_ms"], 30);
        let rows = read["grants"].as_array().unwrap();
        let ids: Vec<_> = rows.iter().map(|row| row["id"].clone()).collect();
        assert_eq!(
            ids,
            ["given-again", "new", "back-by-then"],
            "during={during}"
        );
    }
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
async fn both_removal_checks_read_each_service_once_and_four_at_a_time() {
    #[derive(Default)]
    struct Slow {
        active: AtomicUsize,
        peak: AtomicUsize,
        calls: AtomicUsize,
    }
    #[async_trait]
    impl PermissionsRuntime for Slow {
        async fn catalog(&self) -> Result<PermissionsCatalog, String> {
            unreachable!()
        }
        async fn call(
            &self,
            module: &str,
            method: &str,
            _: Value,
        ) -> Result<Value, PermissionsCallError> {
            assert_eq!(method, "permissions.list");
            self.calls.fetch_add(1, Ordering::SeqCst);
            let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(active, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_secs(1)).await;
            self.active.fetch_sub(1, Ordering::SeqCst);
            Ok(
                json!({"grants":[{"id":"one","scope_label":module},{"id":"two","scope_label":module}]}),
            )
        }
    }
    let fixture = Fixture::new();
    let slow = Arc::new(Slow::default());
    let runtime: Arc<dyn PermissionsRuntime> = slow.clone();
    let provider = *fixture.runtime.provider.lock().unwrap();
    let modules = ["e", "d", "c", "b", "a", "e"];
    let providers = modules
        .into_iter()
        .map(|id| (id.to_owned(), provider))
        .collect();
    let targets: Vec<_> = modules
        .iter()
        .enumerate()
        .map(|(i, module)| json!({"module": module,"id": if i == 5 { "two" } else { "one" }}))
        .collect();
    let params = json!({"scope":"this_computer","targets":targets});
    let scoped = ScopedRevoke::parse(&params).unwrap();
    for before in [true, false] {
        let prepared = preflight(
            &runtime,
            &fixture.handler.inner,
            &providers,
            &BTreeMap::new(),
            &scoped,
            &[],
            before,
            false,
            0,
        )
        .await
        .unwrap();
        assert_eq!(slow.peak.swap(0, Ordering::SeqCst), 4);
        assert_eq!(slow.calls.swap(0, Ordering::SeqCst), 5);
        assert_eq!(prepared.len(), modules.len());
        for (row, module) in prepared.iter().zip(modules) {
            assert_eq!(row.row.as_ref().unwrap()["scope_label"], module);
        }
    }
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
    let runtime: Arc<dyn PermissionsRuntime> = fixture.runtime.clone();
    let check = |before| {
        preflight(
            &runtime,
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

#[tokio::test(start_paused = true)]
async fn incomplete_is_served_only_with_its_feature_and_covered_by_version() {
    let fixture = Fixture::new();
    let rows = json!([{"id":"kept","agent_id":"river","module":MODULE}]);
    fixture.rows(rows.clone());
    let baseline = fixture.list(json!({})).await;
    assert_eq!(baseline["modules"][0]["grants"], rows);
    assert!(baseline["modules"][0].get("incomplete").is_none());
    assert_eq!(fixture.list(incomplete_params()).await, baseline);

    fixture.answer(Answer::Reply(json!({"grants":rows,"incomplete":true})));
    let without = fixture.list(json!({})).await;
    assert_eq!(
        serde_json::to_vec(&without).unwrap(),
        serde_json::to_vec(&baseline).unwrap(),
        "an undeclared reader gets every byte and version unchanged"
    );
    assert_eq!(fixture.list(last_read_params()).await, baseline);

    let projected = fixture.list(incomplete_params()).await;
    assert_eq!(projected["modules"][0]["status"], "ok");
    assert_eq!(projected["modules"][0]["grants"], rows);
    assert_eq!(projected["modules"][0]["incomplete"], true);
    assert_ne!(projected["version"], baseline["version"]);

    let mut conditional = incomplete_params();
    conditional["since_version"] = baseline["version"].clone();
    assert_eq!(fixture.list(conditional).await, projected);
    let mut conditional_current = incomplete_params();
    conditional_current["since_version"] = projected["version"].clone();
    assert_eq!(
        fixture.list(conditional_current).await,
        json!({"version":projected["version"],"unchanged":true})
    );

    fixture.answer(Answer::Reply(json!({"grants":rows,"incomplete":false})));
    assert_eq!(fixture.list(incomplete_params()).await, baseline);
}

#[tokio::test(start_paused = true)]
async fn non_boolean_incomplete_counts_as_true_and_warns_once_until_valid() {
    let fixture = Fixture::new();
    let (log, _guard) = Log::capture();
    for value in [
        json!("private-flag-value"),
        json!(null),
        json!(1),
        json!([]),
        json!({}),
    ] {
        fixture.answer(Answer::Reply(
            json!({"grants":[{"id":"partial"}],"incomplete":value}),
        ));
        let projected = fixture.list(incomplete_params()).await;
        assert_eq!(projected["modules"][0]["status"], "ok");
        assert_eq!(projected["modules"][0]["incomplete"], true);
        assert!(fixture.list(json!({})).await["modules"][0]
            .get("incomplete")
            .is_none());
    }
    let text = log.text();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains("WARN"), "{text}");
    assert!(text.contains("module=\"permission-store\""), "{text}");
    assert!(text.contains("cause=\"incomplete_not_bool\""), "{text}");
    assert!(!text.contains("private-flag-value"), "{text}");

    fixture.answer(Answer::Reply(json!({"grants":[],"incomplete":true})));
    assert_eq!(
        fixture.list(incomplete_params()).await["modules"][0]["incomplete"],
        true
    );
    assert_eq!(log.text().lines().count(), 1, "boolean true is valid");

    fixture.answer(Answer::Reply(
        json!({"grants":[],"incomplete":"private-second"}),
    ));
    fixture.list(incomplete_params()).await;
    assert_eq!(log.text().lines().count(), 2, "warns again after recovery");
    assert!(!log.text().contains("private-second"));

    fixture.answer(Answer::Reply(json!({"grants":[],"incomplete":false})));
    assert!(fixture.list(incomplete_params()).await["modules"][0]
        .get("incomplete")
        .is_none());
    assert_eq!(log.text().lines().count(), 2);
}

#[tokio::test(start_paused = true)]
async fn last_read_marks_an_incomplete_read_only_for_both_features() {
    let (_dir, fixture) = Fixture::durable().await;
    let rows = json!([{"id":"a","agent_id":"river","module":MODULE}]);
    fixture.answer(Answer::Reply(json!({"grants":rows,"incomplete":true})));
    fixture.list(incomplete_params()).await;
    fixture.ready(false);

    let mut both = incomplete_params();
    both["clientFeatures"] = json!([LAST_READ_FEATURE, INCOMPLETE_FEATURE]);
    let with_both = fixture.list(both.clone()).await;
    let entry = &with_both["modules"][0];
    assert_eq!(entry["status"], "unreachable");
    assert!(entry.get("grants").is_none());
    assert!(entry.get("incomplete").is_none());
    assert_eq!(
        entry["last_read"],
        json!({"read_at_ms":0,"grants":rows,"incomplete":true})
    );

    let last_only = fixture.list(last_read_params()).await;
    assert_eq!(
        remembered(&last_only),
        &json!({"read_at_ms":0,"grants":rows})
    );
    assert_ne!(
        with_both["version"], last_only["version"],
        "version covers last_read.incomplete"
    );

    let incomplete_only = fixture.list(incomplete_params()).await;
    assert_eq!(
        incomplete_only["modules"][0],
        json!({"module":MODULE,"status":"unreachable"})
    );

    // A newer complete read replaces both the rows and the incomplete mark.
    fixture.ready(true);
    fixture.rows(json!([{"id":"b","agent_id":"river","module":MODULE}]));
    fixture.list(json!({})).await;
    fixture.ready(false);
    let complete_read = fixture.list(both).await;
    assert_eq!(
        remembered(&complete_read),
        &json!({"read_at_ms":0,"grants":[{"id":"b","agent_id":"river","module":MODULE}]})
    );
}

#[tokio::test(start_paused = true)]
async fn incomplete_live_rows_keep_removal_and_device_check_rules() {
    let fixture = Fixture::new();
    fixture.answer(Answer::Reply(json!({
        "grants":[{"id":"allow-1"},{"id":"deny-1","effect":"deny"}],
        "incomplete":true
    })));
    let params = json!({"scope":"this_computer","targets":[
        {"module":MODULE,"id":"allow-1"},
        {"module":MODULE,"id":"deny-1"}
    ]});
    let scoped = ScopedRevoke::parse(&params).unwrap();
    let providers = BTreeMap::from([(MODULE.into(), *fixture.runtime.provider.lock().unwrap())]);
    let order = fixture.handler.inner.grant_revokes.inventory_order();
    let runtime: Arc<dyn PermissionsRuntime> = fixture.runtime.clone();
    let prepared = preflight(
        &runtime,
        &fixture.handler.inner,
        &providers,
        &BTreeMap::new(),
        &scoped,
        &[],
        true,
        false,
        order,
    )
    .await
    .unwrap();
    assert!(!prepared[0].remembered);
    assert!(
        prepared[0].check.is_none(),
        "allow keeps silent confirmation"
    );
    assert!(!prepared[1].remembered);
    assert!(
        prepared[1].check.is_some(),
        "denial still needs device check"
    );
}

#[tokio::test(start_paused = true)]
async fn revoked_and_stopping_pass_only_valid_messages_and_ignore_not_found() {
    let fixture = Fixture::new();
    let provider = *fixture.runtime.provider.lock().unwrap();
    let (log, _guard) = Log::capture();
    let call_revoke = |reply: Value| {
        *fixture.runtime.revoke_reply.lock().unwrap() = Some(reply);
        let fixture_inner = fixture.handler.inner.clone();
        let runtime = fixture.runtime.clone();
        async move {
            revoke_here(
                runtime.as_ref(),
                &fixture_inner,
                provider,
                MODULE,
                "row-1",
                false,
                &PreparedRevoke::default(),
            )
            .await
            .0
        }
    };

    for (reply, expected) in [
        (json!({"outcome":"revoked"}), json!({"outcome":"revoked"})),
        (
            json!({"outcome":"revoked","message":"Turned off Calendar too."}),
            json!({"outcome":"revoked","message":"Turned off Calendar too."}),
        ),
        (
            json!({"outcome":"revoked","stopping":true}),
            json!({"outcome":"stopping"}),
        ),
        (
            json!({"outcome":"revoked","stopping":true,"message":"Stopping timers too."}),
            json!({"outcome":"stopping","message":"Stopping timers too."}),
        ),
        (
            json!({"outcome":"revoked","message":"é".repeat(200)}),
            json!({"outcome":"revoked","message":"é".repeat(200)}),
        ),
        (
            json!({"outcome":"not_found","message":"Turned off Calendar too."}),
            json!({"outcome":"already_gone"}),
        ),
        (
            json!({"outcome":"not_found","message":"private\nignored"}),
            json!({"outcome":"already_gone"}),
        ),
    ] {
        assert_eq!(call_revoke(reply).await, expected);
    }
    assert!(log.text().is_empty(), "{}", log.text());

    for (reply, cause, expected) in [
        (
            json!({"outcome":"revoked","message":""}),
            "message_length",
            json!({"outcome":"revoked"}),
        ),
        (
            json!({"outcome":"revoked","message":"private-secret".repeat(20)}),
            "message_length",
            json!({"outcome":"revoked"}),
        ),
        (
            json!({"outcome":"revoked","message":" leading"}),
            "message_outer_whitespace",
            json!({"outcome":"revoked"}),
        ),
        (
            json!({"outcome":"revoked","message":"trailing "}),
            "message_outer_whitespace",
            json!({"outcome":"revoked"}),
        ),
        (
            json!({"outcome":"revoked","message":"private\nline"}),
            "message_forbidden_character",
            json!({"outcome":"revoked"}),
        ),
        (
            json!({"outcome":"revoked","message":"sep\u{2028}arator"}),
            "message_forbidden_character",
            json!({"outcome":"revoked"}),
        ),
        (
            json!({"outcome":"revoked","message":"bidi\u{202e}x"}),
            "message_forbidden_character",
            json!({"outcome":"revoked"}),
        ),
        (
            json!({"outcome":"revoked","message":42}),
            "message_not_string",
            json!({"outcome":"revoked"}),
        ),
        (
            json!({"outcome":"revoked","stopping":true,"message":"bad\nline"}),
            "message_forbidden_character",
            json!({"outcome":"stopping"}),
        ),
    ] {
        assert_eq!(call_revoke(reply).await, expected, "{cause}");
    }
    let text = log.text();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 9, "{text}");
    assert!(lines
        .iter()
        .all(|line| line.contains("WARN")
            && line.contains("ignored invalid permissions revoke message")));
    assert_eq!(text.matches("message_length").count(), 2, "{text}");
    assert_eq!(
        text.matches("message_outer_whitespace").count(),
        2,
        "{text}"
    );
    assert_eq!(
        text.matches("message_forbidden_character").count(),
        4,
        "{text}"
    );
    assert_eq!(text.matches("message_not_string").count(), 1, "{text}");
    assert!(!text.contains("private"), "{text}");
}

#[tokio::test(start_paused = true)]
async fn a_refused_direct_removal_is_pending_only_when_it_is_also_stored() {
    let fixture = Fixture::new();
    *fixture.runtime.revoke_refusal.lock().unwrap() = Some("grant_locked");
    let (log, _guard) = Log::capture();
    for (durable, no_bus, expected) in [
        (true, false, json!({"outcome":"pending"})),
        (true, true, refused("grant_locked")),
        (false, false, refused("grant_locked")),
    ] {
        let provider = Provider {
            durable,
            ..*fixture.runtime.provider.lock().unwrap()
        };
        let inner = &fixture.handler.inner;
        let runtime = fixture.runtime.as_ref();
        let (reply, _) = revoke_here(
            runtime,
            inner,
            provider,
            MODULE,
            "row-1",
            no_bus,
            &PreparedRevoke::default(),
        )
        .await;
        assert_eq!(reply, expected, "durable {durable}, no bus {no_bus}");
    }
    let text = log.text();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains("grant_locked"), "{text}");
}

#[tokio::test(start_paused = true)]
async fn a_page_waits_a_moment_for_modules_missing_from_the_list() {
    let fixture = Fixture::new();
    fixture.rows(json!([{"id":"one"}]));
    let missing = |complete_from_read| {
        fixture.runtime.catalog_reads.store(0, Ordering::SeqCst);
        *fixture.runtime.catalog_shape.lock().unwrap() = CatalogShape {
            complete: Some(false),
            complete_from_read,
            omit_holder: true,
            bus_listed: true,
        };
    };
    let params = || json!({"clientFeatures":[CATALOG_STATE_FEATURE]});

    missing(Some(3));
    let started = Instant::now();
    let reply = fixture.list(params()).await;
    assert_eq!(reply["modules"][0]["grants"][0]["id"], "one");
    assert!(reply.get("catalog_incomplete").is_none(), "{reply}");
    assert!(started.elapsed() < Duration::from_secs(1));

    missing(None);
    let started = Instant::now();
    let reply = fixture.list(params()).await;
    assert_eq!(reply["modules"], json!([]));
    assert_eq!(reply["catalog_incomplete"], true);
    let took = started.elapsed();
    assert!(took >= Duration::from_secs(3) && took < Duration::from_secs(4));

    let mut unchanged = params();
    unchanged["since_version"] = reply["version"].clone();
    let unchanged = fixture.list(unchanged).await;
    assert_eq!(
        unchanged,
        json!({"version":reply["version"],"unchanged":true,"catalog_incomplete":true})
    );
    // Any other reader gets the reply that it has always got.
    assert_eq!(
        fixture.list(json!({})).await,
        json!({"version":reply["version"],"modules":[]})
    );
}

#[tokio::test(start_paused = true)]
async fn a_module_missing_from_an_incomplete_list_keeps_its_last_read() {
    let (_dir, fixture) = Fixture::durable().await;
    fixture.rows(json!([{"id":"one"}]));
    fixture.list(json!({})).await;
    let set = |complete, omit_holder| {
        *fixture.runtime.catalog_shape.lock().unwrap() = CatalogShape {
            complete: Some(complete),
            omit_holder,
            bus_listed: true,
            ..Default::default()
        };
    };
    set(false, true);
    assert_eq!(fixture.list(last_read_params()).await["modules"], json!([]));
    set(true, false);
    fixture.ready(false);
    let listed = fixture.list(last_read_params()).await;
    assert_eq!(remembered(&listed)["grants"][0]["id"], "one");
}

#[tokio::test(start_paused = true)]
async fn installed_module_rows_keep_their_own_label_and_stay_unfiltered_and_in_last_read() {
    let (_dir, fixture) = Fixture::durable().await;
    let bare = json!({"id":"chat-allow","holder":{"kind":"installed_module","module_id":"indexer"},
        "module":MODULE,"subject_label":"Your chats","scope":"chat_module",
        "scope_label":"Can change your messages and stop tool calls","granted_at_ms":1,
        "problem":{"reason":"answer_unusable","text":"The module runs, but it isn't in your chats."}});
    let mut named = bare.clone();
    named.as_object_mut().unwrap().remove("problem");
    named["id"] = json!("chat-deny");
    named["effect"] = json!("deny");
    named["holder"] = json!({"kind":"installed_module","module_id":"indexer","label":"Key Guard"});
    named["scope_label"] = json!("indexer may not work in your chats");
    let mut cortex_module = bare.clone();
    cortex_module["id"] = json!("cortexkit");
    cortex_module["holder"] = json!({"kind":"module","module_id":"indexer"});
    let rows = json!([bare.clone(), named.clone(), cortex_module]);

    fixture.rows(rows);
    let live = fixture.list(json!({})).await;
    let grants = live["modules"][0]["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 3);
    // `indexer` has a catalog display_name, which fills only a `module` holder's
    // label; `installed_module` labels stay absent or exactly as claimed.
    assert_eq!(grants[0]["holder"], bare["holder"]);
    assert!(grants[0]["holder"].get("label").is_none());
    // The module's own warning about the permission reaches the app as it is.
    assert_eq!(grants[0]["problem"], bare["problem"]);
    assert_eq!(grants[1]["holder"], named["holder"]);
    assert_eq!(grants[2]["holder"]["label"], "Indexer");
    assert!(grants.iter().all(|row| row.get("agent_id").is_none()));

    // Agent-filtered reads never list rows that name no agent.
    let filtered = fixture
        .list(json!({"agent_id":"river","clientFeatures":[LAST_READ_FEATURE]}))
        .await;
    assert_eq!(filtered["modules"][0]["grants"], json!([]));

    // A later unfiltered read remembers the rows for a stopped module; last_read
    // serves them untouched and leaves them out of an agent-filtered read.
    fixture.list(json!({})).await;
    fixture.ready(false);
    let stopped = fixture.list(last_read_params()).await;
    assert_eq!(stopped["modules"][0]["status"], "unreachable");
    let remembered_rows = remembered(&stopped)["grants"].as_array().unwrap();
    assert_eq!(remembered_rows.len(), 3);
    assert_eq!(remembered_rows[0]["holder"], bare["holder"]);
    assert_eq!(remembered_rows[1]["holder"], named["holder"]);

    let mut filtered_stopped_params = last_read_params();
    filtered_stopped_params["agent_id"] = json!("river");
    let filtered_stopped = fixture.list(filtered_stopped_params).await;
    assert_eq!(remembered(&filtered_stopped)["grants"], json!([]));
}

#[test]
fn a_modules_refusal_keeps_its_reasons() {
    let refusal = |detail: Value| {
        let body = json!({"code":"store_error","message":"no","detail":detail});
        let error = request_error(CallError::Module(serde_json::from_value(body).unwrap()));
        let PermissionsCallError::Refused(refusal) = error else {
            panic!("a refusal stays one")
        };
        assert_eq!(refusal.code, "store_error");
        with_causes(
            json!({"outcome":"refused"}),
            "example-module",
            refusal.causes,
        )
    };
    assert_eq!(
        refusal(json!({"other":1,"causes":[
            {"code":"disk_full","group":"disk","module":"cortexkit-store"},
            {"code":"own_reason","group":"wait"},
            {"code":"Not a code","group":"wait"},
            {"code":"bad_value","group":"wait","values":{"name":"two\nlines"}},
        ]})),
        json!({"outcome":"refused","causes":[
            {"code":"disk_full","group":"disk","module":"cortexkit-store"},
            {"code":"own_reason","group":"wait","module":"example-module"},
        ]})
    );
    for without in [
        json!(null),
        json!({"causes":[]}),
        json!({"causes":"disk_full"}),
    ] {
        assert_eq!(refusal(without), json!({"outcome":"refused"}));
    }
}

#[test]
fn a_refusal_in_an_ordinary_reply_is_one_too() {
    let refused = |reply: Value| match module_answer(reply) {
        Err(PermissionsCallError::Refused(refusal)) => with_causes(
            json!({"code":refusal.code}),
            "example-module",
            refusal.causes,
        ),
        other => panic!("expected a refusal, got {other:?}"),
    };
    assert_eq!(
        refused(json!({"error":{"code":"not_found","message":"no such row"}})),
        json!({"code":"not_found"})
    );
    assert_eq!(
        refused(json!({"error":{"code":"store_error","message":"no",
            "detail":{"causes":[{"code":"own_reason","group":"wait"}]}}})),
        json!({"code":"store_error","causes":[
            {"code":"own_reason","group":"wait","module":"example-module"},
        ]})
    );
    for (reply, answer) in [
        (json!({"result":{"grants":[]}}), json!({"grants":[]})),
        // Without the envelope, and one that has a result beside an error.
        (json!({"outcome":"revoked"}), json!({"outcome":"revoked"})),
        (
            json!({"result":{"outcome":"revoked"},"error":{"code":"x"}}),
            json!({"outcome":"revoked"}),
        ),
        (json!([1]), json!([1])),
    ] {
        assert_eq!(module_answer(reply).unwrap(), answer);
    }
}
