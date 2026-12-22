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
}

struct Runtime {
    provider: StdMutex<Provider>,
    state: StdMutex<Option<&'static str>>,
    answer: StdMutex<Answer>,
    list_calls: AtomicUsize,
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
        let list = serde_json::from_value(json!({"generation":1,"modules":[{
            "module_id":MODULE,"ready":provider.ready,"state":*self.state.lock().unwrap(),"roles":[role],"control_ops":[],
            "display_name":"private provider label",
            "capabilities":{"provides":["permissions/v1"],"requires":[],"must_never_reach":[]}
        }]}))
        .unwrap();
        Ok(PermissionsCatalog {
            list,
            complete: None,
        })
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        _: Value,
    ) -> Result<Value, PermissionsCallError> {
        assert_eq!((module, method), (MODULE, "permissions.list"));
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        let answer = self.answer.lock().unwrap().clone();
        match answer {
            Answer::Reply(value) => Ok(value),
            Answer::Refusal(body) => Err(request_error(CallError::Module(body))),
            Answer::Unreachable => Err(PermissionsCallError::Unreachable),
            Answer::Hang => std::future::pending().await,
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
