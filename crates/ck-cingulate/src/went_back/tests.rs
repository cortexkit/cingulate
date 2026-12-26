use super::*;
use crate::{
    Clock, HandlerOutcome, Options, PermissionsCallError, PermissionsCatalog, PermissionsRuntime,
};
use async_trait::async_trait;
use cingulate_store::StorageDescriptor;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicI64, Ordering};
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_protocol::{
    manifest::{Concurrency, ManagementOperation, ManagementOperationKind, ProviderRole},
    peer::{OperatorApp, RouteBindPeer},
    scope::{ParentState, ScopeAttributes, ScopeKind, ScopeParent, ScopeStamp},
    session::HealthStatus,
    BindIdentity, ModuleHelloAckBody, Principal, RouteTarget,
};

const T0: i64 = 1_797_796_800_000;

struct TestClock(AtomicI64);

#[async_trait]
impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }

    async fn sleep_until(&self, _: i64) {
        std::future::pending().await
    }
}

struct ProviderRuntime;

#[async_trait]
impl PermissionsRuntime for ProviderRuntime {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        let role = ProviderRole::ManagementSurface {
            operations: vec![ManagementOperation {
                name: "permissions.list".into(),
                kind: ManagementOperationKind::Query,
                description: None,
            }],
            config_schema: json!({}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        };
        let module = json!({
            "module_id": "cerebellum",
            "ready": true,
            "roles": [role],
            "control_ops": [],
            "display_name": "Browser and Computer Use",
            "capabilities": {
                "provides": ["permissions/v1"],
                "requires": [],
                "must_never_reach": []
            }
        });
        let list = serde_json::from_value(json!({"generation": 1, "modules": [module]})).unwrap();
        Ok(PermissionsCatalog {
            list,
            complete: Some(true),
        })
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        _: Value,
    ) -> Result<Value, PermissionsCallError> {
        assert_eq!((module, method), ("cerebellum", "permissions.list"));
        Ok(json!({"grants": [{
            "id": "allow-one",
            "module": "cerebellum",
            "agent_id": "agent-alf",
            "holder": {"kind": "agent", "agent_id": "agent-alf"},
            "subject_label": "TextEdit",
            "scope": "app",
            "scope_label": "the app TextEdit",
            "granted_at_ms": 1_000_000
        }]}))
    }
}

fn descriptor(path: &Path) -> StorageDescriptor {
    StorageDescriptor {
        module_id: "cingulate".into(),
        storage_namespace: "main".into(),
        isolation: cingulate_store::Isolation::Module,
        backend: cingulate_store::StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    data_dir: PathBuf,
    state_dir: PathBuf,
    db_path: PathBuf,
    clock: Arc<TestClock>,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let state_dir = dir.path().join("state").join("cortexkit").join("cingulate");
        std::fs::create_dir_all(&data_dir).unwrap();
        let db_path = data_dir.join("store.db");
        Self {
            _dir: dir,
            data_dir,
            state_dir,
            db_path,
            clock: Arc::new(TestClock(AtomicI64::new(T0))),
        }
    }

    fn make_handler(&self) -> Handler {
        self.make_handler_in(self.state_dir.clone())
    }

    fn make_handler_in(&self, mark_dir: PathBuf) -> Handler {
        let handler = Handler::new(Options {
            clock: self.clock.clone(),
            number_floor: Some(Arc::new(|| 0)),
            sweep_timer: false,
            data_home: self.data_dir.to_str().unwrap().into(),
            went_back_dir: Some(mark_dir),
            ..Options::default()
        });
        handler.set_permissions_runtime(Arc::new(ProviderRuntime));
        handler
    }

    async fn open(&self, handler: &Handler) {
        handler
            .hello_ack(&ModuleHelloAckBody {
                negotiated_ver: 1,
                subc_ops: vec![],
                subc_capabilities: vec![],
                storage: Some(serde_json::to_value(descriptor(&self.db_path)).unwrap()),
                machine_id: None,
                resume_token: None,
            })
            .await;
        assert_eq!(handler.health_report().status, HealthStatus::Ok);
    }

    async fn start(&self) -> Handler {
        let handler = self.make_handler();
        self.open(&handler).await;
        handler
    }

    /// Replace this handler with a freshly started one on the same files.
    async fn restart(&self, old: Handler) -> Handler {
        drop(old);
        self.start().await
    }

    async fn set_db_mark(
        &self,
        handler: &Handler,
        mark: WentBackMark,
        notice: Option<WentBackNotice>,
    ) {
        let guard = handler.inner.store.lock().await;
        let store = guard.as_ref().unwrap();
        let file_written = store.went_back_state().unwrap().file_written;
        store.write_went_back(mark, notice, file_written).unwrap();
    }

    async fn set_db_mark_with_flag(
        &self,
        handler: &Handler,
        mark: WentBackMark,
        notice: Option<WentBackNotice>,
        file_written: bool,
    ) {
        let guard = handler.inner.store.lock().await;
        guard
            .as_ref()
            .unwrap()
            .write_went_back(mark, notice, file_written)
            .unwrap();
    }

    async fn db_state(&self, handler: &Handler) -> cingulate_store::WentBackState {
        let guard = handler.inner.store.lock().await;
        guard.as_ref().unwrap().went_back_state().unwrap()
    }

    fn file_mark(&self) -> Option<WentBackMark> {
        match read_mark_file(&self.state_dir) {
            FileMarkRead::Readable(mark) => Some(mark),
            FileMarkRead::Missing | FileMarkRead::Unreadable => None,
        }
    }

    fn file_path(&self) -> PathBuf {
        self.state_dir.join(MARK_FILE_NAME)
    }
}

fn callosum() -> Principal {
    Principal::Reserved {
        module_id: "callosum".into(),
    }
}

fn bind(principal: Principal, harness: &str) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(7, 11),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new(harness, "surface"),
    )
    .with_principal(principal)
}

fn phone() -> Stamp {
    Stamp::from_bind(&bind(
        callosum(),
        "fed-phone:0123456789abcdef0123456789abcdef",
    ))
}

fn local_desktop() -> Stamp {
    Stamp::from_bind(&bind(Principal::Direct, "local-desktop").with_peer(
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
    ))
}

fn paired_desktop() -> Stamp {
    Stamp::from_bind(&bind(
        callosum(),
        "fed-app:fedcba9876543210fedcba9876543210",
    ))
}

fn simulator() -> Stamp {
    Stamp::from_bind(&bind(
        callosum(),
        "fed-sim:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ))
}

fn plain_process() -> Stamp {
    Stamp::from_bind(&bind(Principal::Direct, "ck"))
}

fn worker(principal: Principal) -> Stamp {
    let scope = ScopeStamp::new(
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        "worker-session",
        3,
        ScopeKind::Worker,
    )
    .with_parent(Some(ScopeParent::new(
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        "head-session",
        2,
    )))
    .with_attributes(ScopeAttributes::new())
    .with_owner_authorized(true);
    let mut scope = scope;
    scope.parent_state = Some(ParentState::Linked);
    Stamp::from_bind(&bind(principal, "worker").with_scope(scope))
}

async fn call(
    handler: &Handler,
    stamp: &Stamp,
    method: &str,
    params: Value,
) -> Result<Value, Value> {
    let body = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
    match handler.handle_stamped(stamp, &body).await {
        HandlerOutcome::Response(bytes) => {
            Ok(serde_json::from_slice::<Value>(&bytes).unwrap()["result"].clone())
        }
        // Keep only the code and message here; the frame can also have a detail.
        HandlerOutcome::Error { code, message }
        | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
            Err(json!({"code": code, "message": message}))
        }
        other => panic!("unexpected outcome {other:?}"),
    }
}

async fn list_all(handler: &Handler, stamp: &Stamp, params: Value) -> Value {
    call(handler, stamp, "permissions.list_all", params)
        .await
        .unwrap()
}

async fn seen(handler: &Handler, stamp: &Stamp, noticed_at_ms: i64) -> Result<Value, Value> {
    call(
        handler,
        stamp,
        SEEN,
        json!({"noticed_at_ms": noticed_at_ms}),
    )
    .await
}

fn feature_list() -> Value {
    json!({"clientFeatures": ["permissions-went-back"]})
}

fn write_file_mark(dir: &Path, number: i64, at_ms: i64) {
    write_mark_file(
        dir,
        WentBackMark {
            number,
            marked_at_ms: at_ms,
        },
    )
    .unwrap();
}

#[tokio::test]
async fn distance_of_two_is_quiet_and_three_is_noticed() {
    let fx = Fixture::new();
    let h1 = fx.start().await;
    assert_eq!(fx.db_state(&h1).await.mark.unwrap().number, 1);

    // Distance two (file two marks ahead): not noticed. File's clock is set
    // far ahead too: clocks are never compared.
    fx.set_db_mark(
        &h1,
        WentBackMark {
            number: 10,
            marked_at_ms: T0,
        },
        None,
    )
    .await;
    write_file_mark(&fx.state_dir, 12, T0 + 100_000_000);
    fx.clock.0.store(T0 + 5_000, Ordering::Relaxed);
    let h2 = fx.restart(h1).await;
    assert_eq!(fx.db_state(&h2).await.notice, None);
    assert!(list_all(&h2, &phone(), feature_list())
        .await
        .get("went_back")
        .is_none());

    // Distance three: noticed, with `to_ms` from the database mark.
    fx.set_db_mark(
        &h2,
        WentBackMark {
            number: 10,
            marked_at_ms: T0,
        },
        None,
    )
    .await;
    write_file_mark(&fx.state_dir, 13, T0 - 50_000);
    let notice_time = T0 + 10_000;
    fx.clock.0.store(notice_time, Ordering::Relaxed);
    let h3 = fx.restart(h2).await;
    assert_eq!(
        fx.db_state(&h3).await.notice,
        Some(WentBackNotice {
            to_ms: T0,
            noticed_at_ms: notice_time,
        })
    );
    // The next mark counts above both S and F: max(10, 13) + 1.
    assert_eq!(fx.db_state(&h3).await.mark.unwrap().number, 14);
    assert_eq!(fx.file_mark().unwrap().number, 14);
    let listed = list_all(&h3, &phone(), feature_list()).await;
    assert_eq!(
        listed["went_back"],
        json!({"to_ms": T0, "noticed_at_ms": notice_time})
    );
}

#[tokio::test]
async fn a_database_mark_ahead_of_the_file_is_never_noticed() {
    // A crash between the database commit and the file write leaves the
    // database ahead; that is ordinary, not a restore.
    let fx = Fixture::new();
    let mut current = fx.start().await;
    for (s, f) in [(10, 9), (10, 5), (10, 10)] {
        fx.set_db_mark(
            &current,
            WentBackMark {
                number: s,
                marked_at_ms: T0,
            },
            None,
        )
        .await;
        write_file_mark(&fx.state_dir, f, T0);
        current = fx.restart(current).await;
        assert_eq!(fx.db_state(&current).await.notice, None, "S={s}, F={f}");
    }
}

#[tokio::test]
async fn a_missing_file_after_a_file_once_existed_is_noticed() {
    let fx = Fixture::new();
    let h1 = fx.start().await;
    assert!(
        fx.db_state(&h1).await.file_written,
        "first file write succeeded"
    );
    let old_time = T0 - 50_000_000;
    fx.set_db_mark(
        &h1,
        WentBackMark {
            number: 5,
            marked_at_ms: old_time,
        },
        None,
    )
    .await;
    std::fs::remove_file(fx.file_path()).unwrap();
    fx.clock.0.store(T0, Ordering::Relaxed);
    let h2 = fx.restart(h1).await;
    assert_eq!(
        fx.db_state(&h2).await.notice,
        Some(WentBackNotice {
            to_ms: old_time,
            noticed_at_ms: T0,
        })
    );
    assert_eq!(
        list_all(&h2, &phone(), feature_list()).await["went_back"],
        json!({"to_ms": old_time, "noticed_at_ms": T0})
    );
}

#[tokio::test]
async fn an_unreadable_file_counts_as_current_logs_once_and_is_written_anew() {
    let (log, _guard) = capture_log();
    let fx = Fixture::new();
    let mut current = fx.start().await;
    let old_time = T0 - 50_000_000;

    // Even with the file-written flag set, an unparseable file counts as
    // current: nothing is noticed, one line is logged, and the mark writes
    // a fresh file right away.
    let bad_files: [&[u8]; 5] = [
        b"this is not json",
        b"{\"number\":\"5\",\"marked_at_ms\":1}",
        b"{\"number\":-2,\"marked_at_ms\":1}",
        b"{\"number\":5}",
        b"{\"number\":5,\"marked_at_ms\":1,\"extra\":true}",
    ];
    for (index, bytes) in bad_files.into_iter().enumerate() {
        fx.set_db_mark_with_flag(
            &current,
            WentBackMark {
                number: 5,
                marked_at_ms: old_time,
            },
            None,
            true,
        )
        .await;
        std::fs::write(fx.file_path(), bytes).unwrap();
        let at = T0 + (index as i64 + 1) * 1_000;
        fx.clock.0.store(at, Ordering::Relaxed);
        current = fx.restart(current).await;
        assert_eq!(fx.db_state(&current).await.notice, None, "case {index}");
        assert!(list_all(&current, &phone(), feature_list())
            .await
            .get("went_back")
            .is_none());
        assert_eq!(
            fx.file_mark(),
            Some(WentBackMark {
                number: 6,
                marked_at_ms: at,
            }),
            "file rewritten anew in case {index}"
        );
        assert_eq!(
            log.text_count("went-back mark file could not be read"),
            index + 1,
            "one log line for unreadable file in case {index}"
        );
    }

    // A path that exists but can't be read (a directory at the file name)
    // also counts as current and logs once.
    fx.set_db_mark_with_flag(
        &current,
        WentBackMark {
            number: 5,
            marked_at_ms: old_time,
        },
        None,
        true,
    )
    .await;
    std::fs::remove_file(fx.file_path()).unwrap();
    std::fs::create_dir(fx.file_path()).unwrap();
    let before_reads = log.text_count("went-back mark file could not be read");
    fx.clock.0.store(T0 + 10_000, Ordering::Relaxed);
    let next = fx.restart(current).await;
    assert_eq!(fx.db_state(&next).await.notice, None);
    assert_eq!(
        log.text_count("went-back mark file could not be read"),
        before_reads + 1
    );
    assert_eq!(next.health_report().status, HealthStatus::Ok);
}

#[tokio::test]
async fn first_start_stopped_between_the_two_writes_is_not_noticed() {
    let fx = Fixture::new();
    // First start commits the database mark and stops before the file write.
    let h1 = fx.make_handler();
    h1.inner
        .went_back
        .stop_before_file_write
        .store(true, Ordering::Relaxed);
    fx.open(&h1).await;
    assert_eq!(
        fx.db_state(&h1).await.mark,
        Some(WentBackMark {
            number: 1,
            marked_at_ms: T0,
        })
    );
    assert!(!fx.db_state(&h1).await.file_written);
    assert!(!fx.file_path().exists(), "file was never written");
    drop(h1);

    // Second start has a database mark, no file, and the flag unset: quiet.
    fx.clock.0.store(T0 + 60_000, Ordering::Relaxed);
    let h2 = fx.start().await;
    assert_eq!(fx.db_state(&h2).await.notice, None);
    assert!(list_all(&h2, &phone(), feature_list())
        .await
        .get("went_back")
        .is_none());
    // Its own file write succeeded, so the flag is now persisted.
    assert!(fx.db_state(&h2).await.file_written);
    assert!(fx.file_mark().is_some());

    // Now that a file existed once, losing it IS noticed on the next start.
    std::fs::remove_file(fx.file_path()).unwrap();
    fx.clock.0.store(T0 + 120_000, Ordering::Relaxed);
    let h3 = fx.restart(h2).await;
    assert!(fx.db_state(&h3).await.notice.is_some());
}

#[tokio::test]
async fn a_folder_that_cannot_be_written_is_not_noticed_over_several_starts() {
    let fx = Fixture::new();
    let broken = fx._dir.path().join("cannot-write");
    // Keep the file genuinely absent (NotFound) while file writes keep failing.
    for round in 1..=4 {
        let handler = fx.make_handler_in(broken.clone());
        handler
            .inner
            .went_back
            .fail_file_writes
            .store(true, Ordering::Relaxed);
        fx.clock
            .0
            .store(T0 + (round as i64) * MARK_INTERVAL_MS, Ordering::Relaxed);
        fx.open(&handler).await;
        assert_eq!(fx.db_state(&handler).await.notice, None, "start {round}");
        assert!(!fx.db_state(&handler).await.file_written);
        assert!(list_all(&handler, &phone(), feature_list())
            .await
            .get("went_back")
            .is_none());
        // A sweep between starts doesn't notice either and module is healthy.
        handler.timer_tick().await.unwrap();
        assert_eq!(handler.health_report().status, HealthStatus::Ok);
        assert_eq!(fx.db_state(&handler).await.notice, None);
        assert_eq!(
            fx.db_state(&handler).await.mark.unwrap().number,
            round as i64
        );
        assert!(!broken.join(MARK_FILE_NAME).exists());
    }

    // Once a file write succeeds, the flag is set and a later missing file counts.
    fx.clock
        .0
        .store(T0 + 5 * MARK_INTERVAL_MS, Ordering::Relaxed);
    let working = fx.start().await;
    assert_eq!(fx.db_state(&working).await.notice, None);
    assert!(fx.db_state(&working).await.file_written);
    assert!(fx.file_path().exists());
    std::fs::remove_file(fx.file_path()).unwrap();
    let after_loss = fx.restart(working).await;
    assert!(fx.db_state(&after_loss).await.notice.is_some());
}

#[cfg(unix)]
#[tokio::test]
async fn a_real_unwritable_state_path_is_quiet_over_several_starts() {
    // A dangling symlink as the state folder: reading the mark file reports
    // NotFound, and creating temp files inside it fails at the OS level.
    let fx = Fixture::new();
    let target = fx._dir.path().join("nonexistent-target");
    let link = fx._dir.path().join("dangling-state");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(!link.join(MARK_FILE_NAME).exists());

    for round in 1..=3 {
        let handler = fx.make_handler_in(link.clone());
        fx.clock
            .0
            .store(T0 + (round as i64) * 1_000, Ordering::Relaxed);
        fx.open(&handler).await;
        assert_eq!(fx.db_state(&handler).await.notice, None, "start {round}");
        assert!(!fx.db_state(&handler).await.file_written);
        assert!(list_all(&handler, &phone(), feature_list())
            .await
            .get("went_back")
            .is_none());
        assert_eq!(handler.health_report().status, HealthStatus::Ok);
    }
}

#[tokio::test]
async fn a_stop_right_after_the_notice_leaves_old_state_or_both() {
    let fx = Fixture::new();
    let h1 = fx.start().await;
    let old_time = T0 - 10_000_000;
    fx.set_db_mark_with_flag(
        &h1,
        WentBackMark {
            number: 10,
            marked_at_ms: old_time,
        },
        None,
        true,
    )
    .await;
    write_file_mark(&fx.state_dir, 20, T0);
    drop(h1);

    let read_row = || {
        let conn = rusqlite::Connection::open(&fx.db_path).unwrap();
        conn.query_row(
            "SELECT number, marked_at_ms, to_ms, noticed_at_ms FROM went_back WHERE singleton=1",
            [],
            |row| {
                Ok((
                    row.get::<_, Option<i64>>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ))
            },
        )
        .unwrap()
    };

    // Simulate a stop in the middle of storing notice + mark: if notice went
    // into its own transaction first it would stay committed here.
    let external = rusqlite::Connection::open(&fx.db_path).unwrap();
    external
        .execute_batch(
            "CREATE TRIGGER stop_after_notice BEFORE UPDATE ON went_back \
             WHEN NEW.number IS NOT OLD.number \
             BEGIN SELECT RAISE(FAIL, 'simulated stop between notice and mark'); END",
        )
        .unwrap();

    let interrupted = fx.make_handler();
    fx.clock.0.store(T0 + 500, Ordering::Relaxed);
    fx.open(&interrupted).await;
    assert_eq!(
        read_row(),
        (Some(10), Some(old_time), None, None),
        "a failed atomic write leaves the exact old state committed"
    );
    assert_eq!(
        fx.file_mark().unwrap().number,
        20,
        "file not written on db failure"
    );
    assert_eq!(interrupted.health_report().status, HealthStatus::Ok);
    drop(interrupted);

    // Without the injected stop, one commit stores both the notice and the mark.
    external
        .execute_batch("DROP TRIGGER stop_after_notice")
        .unwrap();
    fx.clock.0.store(T0 + 1_000, Ordering::Relaxed);
    let clean = fx.start().await;
    assert_eq!(
        read_row(),
        (Some(21), Some(T0 + 1_000), Some(old_time), Some(T0 + 1_000)),
        "notice and new mark are committed together"
    );
    assert_eq!(fx.file_mark().unwrap().number, 21);
    drop(clean);
}

#[tokio::test]
async fn a_database_without_a_mark_is_never_noticed_and_counts_above_a_leftover_file() {
    // Brand-new database, no file at all: nothing noticed, first mark is 1.
    let fx = Fixture::new();
    let h = fx.start().await;
    assert_eq!(
        fx.db_state(&h).await,
        cingulate_store::WentBackState {
            mark: Some(WentBackMark {
                number: 1,
                marked_at_ms: T0,
            }),
            notice: None,
            file_written: true,
        }
    );
    assert_eq!(fx.file_mark().unwrap().number, 1);
    drop(h);

    // Brand-new database beside a leftover file from an uninstalled copy:
    // nothing noticed, and counting continues above the file's number.
    let fx2 = Fixture::new();
    write_file_mark(&fx2.state_dir, 50, T0 - 999_000);
    let h2 = fx2.start().await;
    assert_eq!(fx2.db_state(&h2).await.notice, None);
    assert_eq!(
        fx2.db_state(&h2).await.mark,
        Some(WentBackMark {
            number: 51,
            marked_at_ms: T0,
        })
    );
    assert_eq!(fx2.file_mark().unwrap().number, 51);
}

#[tokio::test]
async fn the_start_after_noticing_is_quiet() {
    let fx = Fixture::new();
    let h1 = fx.start().await;
    fx.set_db_mark(
        &h1,
        WentBackMark {
            number: 10,
            marked_at_ms: T0,
        },
        None,
    )
    .await;
    write_file_mark(&fx.state_dir, 20, T0);
    let noticed_at = T0 + 1_000;
    fx.clock.0.store(noticed_at, Ordering::Relaxed);
    let h2 = fx.restart(h1).await;
    let first = fx.db_state(&h2).await.notice.unwrap();

    // Next start does not notice again: the open notice keeps its
    // `noticed_at_ms` rather than getting a fresh one.
    fx.clock.0.store(noticed_at + 3_600_000, Ordering::Relaxed);
    let h3 = fx.restart(h2).await;
    assert_eq!(fx.db_state(&h3).await.notice, Some(first));

    // Once seen, a later start still has no notice.
    assert_eq!(seen(&h3, &phone(), noticed_at).await, Ok(json!({})));
    assert_eq!(fx.db_state(&h3).await.notice, None);
    fx.clock.0.store(noticed_at + 7_200_000, Ordering::Relaxed);
    let h4 = fx.restart(h3).await;
    assert_eq!(fx.db_state(&h4).await.notice, None);
    assert!(list_all(&h4, &phone(), feature_list())
        .await
        .get("went_back")
        .is_none());
}

#[tokio::test]
async fn an_unseen_earlier_notice_keeps_its_day_and_takes_the_new_noticed_time() {
    let fx = Fixture::new();
    let h1 = fx.start().await;
    let sunday = T0 - 4 * 86_400_000;
    let monday = sunday + 86_400_000;
    fx.set_db_mark(
        &h1,
        WentBackMark {
            number: 50,
            marked_at_ms: monday,
        },
        Some(WentBackNotice {
            to_ms: sunday,
            noticed_at_ms: T0,
        }),
    )
    .await;
    write_file_mark(&fx.state_dir, 60, monday);
    let second_noticed_at = monday + 3_600_000;
    fx.clock.0.store(second_noticed_at, Ordering::Relaxed);
    let h2 = fx.restart(h1).await;
    assert_eq!(
        fx.db_state(&h2).await.notice,
        Some(WentBackNotice {
            to_ms: sunday,
            noticed_at_ms: second_noticed_at,
        })
    );
}

#[tokio::test]
async fn the_database_mark_is_committed_before_the_file_is_written() {
    let fx = Fixture::new();
    let h1 = fx.start().await;
    assert_eq!(fx.file_mark().unwrap().number, 1);

    // From a separate connection at the instant file writing starts, the
    // database must already show the new number while the file still holds
    // the old one. Swapping the two writes turns this test red.
    let observed = Arc::new(StdMutex::new(Vec::<(i64, i64)>::new()));
    let install_hook = |handler: &Handler| {
        let obs = observed.clone();
        let db_path = fx.db_path.clone();
        let file_path = fx.file_path();
        *handler.inner.went_back.before_file_write.lock().unwrap() = Some(Arc::new(move || {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            let db_number: i64 = conn
                .query_row(
                    "SELECT number FROM went_back WHERE singleton=1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            let bytes = std::fs::read(&file_path).unwrap();
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            let file_number = value["number"].as_i64().unwrap();
            obs.lock().unwrap().push((db_number, file_number));
        }));
    };

    install_hook(&h1);
    fx.clock.0.store(T0 + MARK_INTERVAL_MS, Ordering::Relaxed);
    h1.timer_tick().await.unwrap();
    assert_eq!(fx.file_mark().unwrap().number, 2);

    drop(h1);
    let h2 = fx.make_handler();
    install_hook(&h2);
    fx.clock
        .0
        .store(T0 + MARK_INTERVAL_MS + 50_000, Ordering::Relaxed);
    fx.open(&h2).await;
    assert_eq!(fx.file_mark().unwrap().number, 3);
    assert_eq!(*observed.lock().unwrap(), vec![(2, 1), (3, 2)]);
    drop(h2);
}

#[derive(Clone, Default)]
struct Log(Arc<StdMutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_log() -> (Log, tracing::subscriber::DefaultGuard) {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (log, tracing::subscriber::set_default(subscriber))
}

#[tokio::test]
async fn a_failing_file_write_stops_neither_sweep_nor_module() {
    let (log, _guard) = capture_log();
    let fx = Fixture::new();
    let h = fx.start().await;
    assert_eq!(fx.db_state(&h).await.mark.unwrap().number, 1);

    // A directory at the mark file's path makes every atomic replace fail on
    // every platform, even when the test runs as root.
    std::fs::remove_file(fx.file_path()).unwrap();
    std::fs::create_dir(fx.file_path()).unwrap();

    // Not yet ten minutes: no mark write.
    fx.clock
        .0
        .store(T0 + MARK_INTERVAL_MS - 1, Ordering::Relaxed);
    h.timer_tick().await.unwrap();
    assert_eq!(fx.db_state(&h).await.mark.unwrap().number, 1);

    // Ten minutes: database advances, file write fails, sweep and module
    // carry on, and the failure is logged once.
    fx.clock.0.store(T0 + MARK_INTERVAL_MS, Ordering::Relaxed);
    h.timer_tick().await.unwrap();
    assert_eq!(fx.db_state(&h).await.mark.unwrap().number, 2);
    assert_eq!(h.health_report().status, HealthStatus::Ok);
    assert_eq!(log.text_count("went-back mark not written"), 1);

    let listed = list_all(&h, &phone(), json!({})).await;
    assert_eq!(listed["modules"][0]["status"], json!("ok"));

    // Later failed attempts in the same outage add no lines and don't stop
    // later sweeps or card-facing operations.
    fx.clock
        .0
        .store(T0 + 2 * MARK_INTERVAL_MS, Ordering::Relaxed);
    h.timer_tick().await.unwrap();
    assert_eq!(fx.db_state(&h).await.mark.unwrap().number, 3);
    assert_eq!(h.health_report().status, HealthStatus::Ok);
    assert_eq!(log.text_count("went-back mark not written"), 1);

    // When the folder works again, the file catches up and recovery logs.
    std::fs::remove_dir(fx.file_path()).unwrap();
    fx.clock
        .0
        .store(T0 + 3 * MARK_INTERVAL_MS, Ordering::Relaxed);
    h.timer_tick().await.unwrap();
    assert_eq!(fx.file_mark().unwrap().number, 4);
    assert_eq!(log.text_count("went-back mark writes work again"), 1);
}

impl Log {
    fn text_count(&self, needle: &str) -> usize {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .matches(needle)
            .count()
    }
}

#[tokio::test]
async fn marks_go_on_after_the_clock_was_set_back() {
    let fx = Fixture::new();
    let h = fx.start().await;
    fx.clock.0.store(T0 - 86_400_000, Ordering::Relaxed);
    h.timer_tick().await.unwrap();
    assert_eq!(fx.file_mark().unwrap().number, 2);
    h.timer_tick().await.unwrap();
    assert_eq!(fx.file_mark().unwrap().number, 2);
}

#[tokio::test]
async fn a_failing_database_write_leaves_the_file_alone_and_module_serving() {
    let (log, _guard) = capture_log();
    let fx = Fixture::new();
    let h = fx.start().await;
    let file_before = std::fs::read(fx.file_path()).unwrap();

    let external = rusqlite::Connection::open(&fx.db_path).unwrap();
    external
        .execute_batch(
            "CREATE TRIGGER fail_went_back BEFORE UPDATE ON went_back \
             BEGIN SELECT RAISE(FAIL, 'injected mark failure'); END",
        )
        .unwrap();

    for step in 1..=2 {
        fx.clock
            .0
            .store(T0 + step * MARK_INTERVAL_MS, Ordering::Relaxed);
        h.timer_tick().await.unwrap();
        assert_eq!(fx.db_state(&h).await.mark.unwrap().number, 1);
        assert_eq!(std::fs::read(fx.file_path()).unwrap(), file_before);
        assert_eq!(h.health_report().status, HealthStatus::Ok);
        assert_eq!(log.text_count("went-back mark not written"), 1);
    }

    external
        .execute_batch("DROP TRIGGER fail_went_back")
        .unwrap();
    fx.clock
        .0
        .store(T0 + 3 * MARK_INTERVAL_MS, Ordering::Relaxed);
    h.timer_tick().await.unwrap();
    assert_eq!(fx.db_state(&h).await.mark.unwrap().number, 2);
    assert_eq!(fx.file_mark().unwrap().number, 2);
    assert_eq!(log.text_count("went-back mark writes work again"), 1);
}

#[tokio::test]
async fn seen_with_an_older_or_unknown_number_keeps_the_notice() {
    let fx = Fixture::new();
    let h = fx.start().await;
    let noticed_at = T0 + 1_000;
    fx.set_db_mark(
        &h,
        WentBackMark {
            number: 2,
            marked_at_ms: T0,
        },
        Some(WentBackNotice {
            to_ms: T0 - 86_400_000,
            noticed_at_ms: noticed_at,
        }),
    )
    .await;

    assert_eq!(
        seen(&h, &local_desktop(), noticed_at - 1).await,
        Ok(json!({}))
    );
    assert!(list_all(&h, &phone(), feature_list()).await["went_back"].is_object());

    assert_eq!(seen(&h, &phone(), noticed_at + 500).await, Ok(json!({})));
    assert_eq!(
        list_all(&h, &phone(), feature_list()).await["went_back"]["noticed_at_ms"],
        json!(noticed_at)
    );

    assert_eq!(seen(&h, &phone(), noticed_at).await, Ok(json!({})));
    assert!(list_all(&h, &phone(), feature_list())
        .await
        .get("went_back")
        .is_none());

    // Repeating it on an already-closed notice also answers `{}` and does nothing.
    assert_eq!(seen(&h, &local_desktop(), noticed_at).await, Ok(json!({})));
    assert_eq!(
        list_all(&h, &phone(), feature_list()).await,
        list_all(&h, &local_desktop(), feature_list()).await
    );
}

#[tokio::test]
async fn modules_workers_simulators_and_plain_processes_cannot_call_seen() {
    use subc_protocol::scope::{FederatedAttributes, FederatedPeerClass, ScopeAttributes as Attrs};

    fn federated_peer(class: FederatedPeerClass, fp: &str) -> Stamp {
        let attrs = FederatedAttributes::new(
            class,
            fp.to_owned(),
            "pairing-invented-1".into(),
            "Invented peer".into(),
        );
        let scope = ScopeStamp::new(callosum(), "fed-session", 1, ScopeKind::Federated)
            .with_attributes(Attrs::new().with_federated(Some(attrs)))
            .with_owner_authorized(true);
        Stamp::from_bind(&bind(callosum(), "fed").with_scope(scope))
    }

    fn head_scope_direct() -> Stamp {
        let scope = ScopeStamp::new(Principal::Direct, "head-session", 1, ScopeKind::Head)
            .with_attributes(ScopeAttributes::new().with_agent_id(Some("agent-alf".into())));
        Stamp::from_bind(&bind(Principal::Direct, "agent").with_scope(scope))
    }

    fn module() -> Stamp {
        Stamp::from_bind(&bind(
            Principal::Reserved {
                module_id: "cerebellum".into(),
            },
            "module",
        ))
    }

    let fx = Fixture::new();
    let h = fx.start().await;
    let noticed_at = T0 + 7_000;

    let refused: Vec<(&str, Stamp)> = vec![
        ("module", module()),
        (
            "worker",
            worker(Principal::Reserved {
                module_id: "aft".into(),
            }),
        ),
        ("direct-worker", worker(Principal::Direct)),
        ("head-scope-direct", head_scope_direct()),
        ("plain-process", plain_process()),
        ("simulator", simulator()),
        (
            "callosum-non-operator",
            Stamp::from_bind(&bind(callosum(), "plain-callosum")),
        ),
        (
            "federated-computer",
            federated_peer(FederatedPeerClass::Computer, &"c".repeat(32)),
        ),
        (
            "unverified",
            Stamp::from_principal(Some(&Principal::Unverified)),
        ),
        ("absent", Stamp::default()),
    ];

    for (name, stamp) in &refused {
        // Plain processes and simulators can read `list_all`, but not call seen.
        if matches!(name, &"plain-process" | &"simulator") {
            assert!(list_all(&h, stamp, json!({})).await["modules"].is_array());
        }
        let notice = Some(WentBackNotice {
            to_ms: T0 - 10_000,
            noticed_at_ms: noticed_at,
        });
        fx.set_db_mark(
            &h,
            WentBackMark {
                number: 3,
                marked_at_ms: T0,
            },
            notice,
        )
        .await;
        let err = seen(&h, stamp, noticed_at).await.unwrap_err();
        assert_eq!(
            err["code"],
            json!("permissions_operator_required"),
            "{name}"
        );
        assert_eq!(
            fx.db_state(&h).await.notice,
            notice,
            "{name} must not close it"
        );
    }

    let apps = vec![
        local_desktop(),
        phone(),
        paired_desktop(),
        federated_peer(FederatedPeerClass::Phone, &"d".repeat(32)),
        federated_peer(FederatedPeerClass::App, &"e".repeat(32)),
    ];
    for stamp in apps {
        let notice = Some(WentBackNotice {
            to_ms: T0 - 10_000,
            noticed_at_ms: noticed_at,
        });
        fx.set_db_mark(
            &h,
            WentBackMark {
                number: 3,
                marked_at_ms: T0,
            },
            notice,
        )
        .await;
        // `handle_stamped` has no confirmation route: succeeding proves no
        // "Verify it's you" prompt is asked.
        assert_eq!(seen(&h, &stamp, noticed_at).await, Ok(json!({})));
        assert_eq!(fx.db_state(&h).await.notice, None);
    }
}

#[tokio::test]
async fn a_reader_without_the_feature_gets_the_old_bytes() {
    let fx = Fixture::new();
    let h = fx.start().await;
    let baseline = list_all(&h, &phone(), json!({})).await;
    assert!(baseline.get("went_back").is_none());
    assert_eq!(
        baseline["version"],
        json!(format!(
            "{:x}",
            Sha256::digest(serde_jcs::to_vec(&baseline["modules"]).unwrap())
        ))
    );

    // An open notice changes neither the reply nor the version of a reader
    // without `permissions-went-back`.
    let mark = fx.db_state(&h).await.mark.unwrap();
    fx.set_db_mark(
        &h,
        mark,
        Some(WentBackNotice {
            to_ms: T0 - 86_400_000,
            noticed_at_ms: T0 + 1_000,
        }),
    )
    .await;
    let plain = list_all(&h, &phone(), json!({})).await;
    assert_eq!(
        serde_json::to_vec(&plain).unwrap(),
        serde_json::to_vec(&baseline).unwrap()
    );
    let other_features = list_all(
        &h,
        &phone(),
        json!({"clientFeatures": ["last-read-permissions"]}),
    )
    .await;
    assert!(other_features.get("went_back").is_none());
    assert_eq!(other_features["version"], baseline["version"]);

    // With the feature the member is present and covered by `version`.
    let featured = list_all(&h, &phone(), feature_list()).await;
    assert_eq!(
        featured["went_back"],
        json!({"to_ms": T0 - 86_400_000, "noticed_at_ms": T0 + 1_000})
    );
    assert_ne!(featured["version"], baseline["version"]);

    assert_eq!(
        list_all(&h, &phone(), json!({"since_version": baseline["version"]}),).await,
        json!({"version": baseline["version"], "unchanged": true})
    );
    assert_eq!(
        list_all(
            &h,
            &phone(),
            json!({"clientFeatures": ["permissions-went-back"], "since_version": featured["version"]}),
        )
        .await,
        json!({"version": featured["version"], "unchanged": true})
    );

    // After another app ends it, a polling reader with `since_version` gets
    // the full reply without `went_back`.
    assert_eq!(seen(&h, &phone(), T0 + 1_000).await, Ok(json!({})));
    let after = list_all(
        &h,
        &local_desktop(),
        json!({"clientFeatures": ["permissions-went-back"], "since_version": featured["version"]}),
    )
    .await;
    assert!(after.get("went_back").is_none());
    assert!(after["modules"].is_array());
    assert_eq!(after["version"], baseline["version"]);
}

#[tokio::test]
async fn seen_refuses_bodies_that_are_not_exactly_noticed_at_ms() {
    let fx = Fixture::new();
    let h = fx.start().await;
    let noticed_at = T0 + 123;
    fx.set_db_mark(
        &h,
        WentBackMark {
            number: 2,
            marked_at_ms: T0,
        },
        Some(WentBackNotice {
            to_ms: T0,
            noticed_at_ms: noticed_at,
        }),
    )
    .await;

    let bad_bodies = [
        Value::Null,
        json!([]),
        json!("permissions.went_back_seen"),
        json!(42),
        json!({}),
        json!({"noticed_at_ms": noticed_at, "extra": 1}),
        json!({"noticed_at_ms": noticed_at, "operator_surface": true}),
        json!({"noticed_at_ms": noticed_at.to_string()}),
        json!({"noticed_at_ms": -1}),
        json!({"noticed_at_ms": 1.5}),
        json!({"noticed_at_ms": Value::Null}),
        json!({"noticed_at_ms": true}),
        json!({"noticed_at_ms": 9_223_372_036_854_775_808u64}),
    ];
    for body in bad_bodies {
        let error = h.dispatch(&phone(), SEEN, body.clone()).await.unwrap_err();
        assert_eq!(error.code, "elicitation_invalid_request", "{body}");
        assert_eq!(error.reason, Some("param_type"), "{body}");
        assert_eq!(
            fx.db_state(&h).await.notice.unwrap().noticed_at_ms,
            noticed_at
        );
    }

    let wire_err = call(&h, &local_desktop(), SEEN, json!({"noticed_at_ms": "123"}))
        .await
        .unwrap_err();
    assert_eq!(wire_err["code"], json!("elicitation_invalid_request"));
}

#[test]
fn folder_resolution_follows_state_folder_rules() {
    let base = std::env::temp_dir().join("ck-went-back-path-test");
    let xdg = base.join("xdg");
    let home = base.join("home");
    let local_app_data = base.join("local-app-data");
    let user_profile = base.join("profile");
    let opt = |p: &Path| Some(p.as_os_str().to_os_string());

    assert_eq!(
        resolve_state_dir(
            false,
            opt(&xdg),
            opt(&home),
            opt(&local_app_data),
            opt(&user_profile)
        ),
        Some(xdg.join("cortexkit").join("cingulate"))
    );
    assert_eq!(
        resolve_state_dir(
            false,
            Some(OsString::from("relative-state")),
            opt(&home),
            None,
            None
        ),
        Some(
            home.join(".local")
                .join("state")
                .join("cortexkit")
                .join("cingulate")
        )
    );
    assert_eq!(
        resolve_state_dir(false, Some(OsString::from("")), opt(&home), None, None),
        Some(
            home.join(".local")
                .join("state")
                .join("cortexkit")
                .join("cingulate")
        )
    );
    assert_eq!(resolve_state_dir(false, None, None, None, None), None);

    assert_eq!(
        resolve_state_dir(
            true,
            opt(&xdg),
            opt(&home),
            opt(&local_app_data),
            opt(&user_profile)
        ),
        Some(local_app_data.join("cortexkit-state").join("cingulate"))
    );
    assert_eq!(
        resolve_state_dir(true, None, None, None, opt(&user_profile)),
        Some(
            user_profile
                .join("AppData")
                .join("Local")
                .join("cortexkit-state")
                .join("cingulate")
        )
    );
    assert_eq!(resolve_state_dir(true, None, None, None, None), None);
}

#[cfg(unix)]
#[test]
fn time_machine_plist_and_xattr_are_valid() {
    assert_eq!(TIME_MACHINE_PLIST.len(), 61);
    assert_eq!(&TIME_MACHINE_PLIST[..8], b"bplist00");
    assert_eq!(&TIME_MACHINE_PLIST[11..28], b"com.apple.backupd");
    assert_eq!(
        TIME_MACHINE_XATTR,
        "com.apple.metadata:com_apple_backup_excludeItem"
    );
}

#[cfg(unix)]
#[test]
fn set_xattr_sets_an_attribute_on_unix() {
    let dir = tempfile::tempdir().unwrap();
    set_xattr(dir.path(), "user.cingulate-went-back-test", b"value")
        .expect("user xattr can be set on a temp folder");
}

#[cfg(target_os = "macos")]
#[test]
fn time_machine_exclusion_sets_the_apple_attribute_on_macos() {
    let dir = tempfile::tempdir().unwrap();
    exclude_from_time_machine(dir.path());
    let mut value = [0u8; 128];
    let size = rustix::fs::getxattr(dir.path(), TIME_MACHINE_XATTR, &mut value[..])
        .expect("exclusion xattr is present after setting it");
    assert_eq!(&value[..size], TIME_MACHINE_PLIST);
}

#[cfg(unix)]
#[tokio::test]
async fn mark_file_and_folder_are_owner_only_without_leftover_temp_files() {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::new();
    // Pre-create a too-wide folder to verify startup narrows it.
    std::fs::create_dir_all(&fx.state_dir).unwrap();
    std::fs::set_permissions(&fx.state_dir, Permissions::from_mode(0o755)).unwrap();
    let h = fx.start().await;
    assert_eq!(
        std::fs::metadata(&fx.state_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(fx.file_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let entries: Vec<_> = std::fs::read_dir(&fx.state_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from(MARK_FILE_NAME)]);
    let raw: Value = serde_json::from_slice(&std::fs::read(fx.file_path()).unwrap()).unwrap();
    assert_eq!(raw, json!({"number": 1, "marked_at_ms": T0}));
    drop(h);
}

#[test]
fn manifest_lists_went_back_capability_title_and_no_confirmation() {
    let manifest = crate::manifest();
    let capabilities = manifest.capabilities.as_ref().unwrap();
    assert!(capabilities.provides.iter().any(|cap| cap == CAPABILITY));
    assert!(crate::OPERATIONS.iter().any(|(name, kind)| *name == SEEN
        && *kind == subc_protocol::manifest::ManagementOperationKind::Mutate));
    assert!(manifest
        .operation_titles
        .get(SEEN)
        .is_some_and(|t| !t.is_empty()));
    let wire = serde_json::to_value(&manifest).unwrap();
    let phone_ops = wire["provider_declarations"]["callosum"]["phone_operations"]
        .as_array()
        .unwrap();
    assert!(phone_ops
        .iter()
        .any(|op| op["name"] == SEEN && op["audience"] == json!(["phone", "app"])));
    assert!(manifest
        .confirm_operations
        .as_ref()
        .is_none_or(|ops| !ops.iter().any(|op| op == SEEN)));
    assert!(manifest
        .routine_operations
        .as_ref()
        .is_none_or(|ops| !ops.iter().any(|op| op == SEEN)));
    assert!(manifest.validate_confirm_operations().is_ok());
}

struct WatchClock(tokio::sync::watch::Sender<i64>);

#[async_trait]
impl Clock for WatchClock {
    fn now_ms(&self) -> i64 {
        *self.0.borrow()
    }

    async fn sleep_until(&self, until: i64) {
        let mut rx = self.0.subscribe();
        while *rx.borrow_and_update() < until {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }
}

#[tokio::test]
async fn the_existing_sweep_timer_writes_the_ten_minute_mark() {
    let fx = Fixture::new();
    let (tx, _rx) = tokio::sync::watch::channel(T0);
    let handler = Handler::new(Options {
        clock: Arc::new(WatchClock(tx.clone())),
        number_floor: Some(Arc::new(|| 0)),
        sweep_timer: true,
        data_home: fx.data_dir.to_str().unwrap().into(),
        went_back_dir: Some(fx.state_dir.clone()),
        ..Options::default()
    });
    handler.set_permissions_runtime(Arc::new(ProviderRuntime));
    fx.open(&handler).await;
    assert_eq!(fx.file_mark().unwrap().number, 1);

    tx.send_replace(T0 + 5 * 60 * 1_000);
    tokio::task::yield_now().await;
    assert_eq!(fx.file_mark().unwrap().number, 1);

    tx.send_replace(T0 + MARK_INTERVAL_MS);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if fx.db_state(&handler).await.mark.unwrap().number == 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("sweep timer wrote the ten-minute mark");
    assert_eq!(fx.file_mark().unwrap().number, 2);
    handler.stop_timer();
}
