//! A handler with a private store, a manual clock and a count of registered waits.
use async_trait::async_trait;
use cingulate_store::{Isolation, StorageBackend, StorageDescriptor};
use ck_cingulate::{AccessRuntime, AwaitHook, Clock, Handler, Options};
use serde_json::json;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use subc_protocol::ModuleHelloAckBody;
use tokio::sync::watch;

pub struct TestClock(pub watch::Sender<i64>);
#[async_trait]
impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        *self.0.borrow()
    }
    async fn sleep_until(&self, until: i64) {
        let mut rx = self.0.subscribe();
        while *rx.borrow_and_update() < until {
            rx.changed().await.unwrap();
        }
    }
}

pub struct WaitHook(pub watch::Sender<usize>);
#[async_trait]
impl AwaitHook for WaitHook {
    async fn after_register(&self, _: &Handler, _: &str) {
        self.0.send_modify(|n| *n += 1);
    }
}

pub struct Scratch {
    pub handler: Handler,
    pub path: PathBuf,
    pub clock: Arc<TestClock>,
    pub hook: Arc<WaitHook>,
    pub dir: tempfile::TempDir,
}

pub async fn open(runtime: Arc<dyn AccessRuntime>, options: Options) -> Scratch {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store.sqlite");
    let clock = Arc::new(TestClock(watch::channel(1000).0));
    let hook = Arc::new(WaitHook(watch::channel(0).0));
    let handler = Handler::new(Options {
        clock: clock.clone(),
        await_hook: Some(hook.clone()),
        sweep_timer: false,
        data_home: dir.path().to_str().unwrap().into(),
        ..options
    });
    handler.set_access_runtime(runtime);
    handler.hello_ack(&ack(&path)).await;
    Scratch {
        handler,
        path,
        clock,
        hook,
        dir,
    }
}

pub fn ack(path: &Path) -> ModuleHelloAckBody {
    let descriptor = StorageDescriptor {
        module_id: "cingulate".into(),
        storage_namespace: "main".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    };
    serde_json::from_value(
        json!({"negotiated_ver":1,"subc_ops":[],"subc_capabilities":[],"storage":descriptor}),
    )
    .unwrap()
}
