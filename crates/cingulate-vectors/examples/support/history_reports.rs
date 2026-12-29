//! Run each set of reports against its own scratch store.
use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use async_trait::async_trait;
use ck_cingulate::{Clock, Handler, Options, Stamp};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;
use subc_protocol::ModuleHelloAckBody;

pub(super) const NOW: i64 = 1_798_355_500_000;

struct SampleClock;

#[async_trait]
impl Clock for SampleClock {
    fn now_ms(&self) -> i64 {
        NOW
    }

    async fn sleep_until(&self, _: i64) {
        std::future::pending().await
    }
}

pub(super) fn row(id: &str, agent: &str, label: &str) -> Value {
    json!({"id":id,"holder":{"kind":"agent","agent_id":agent},"scope_label":label})
}

pub(super) fn stamp(principal: &str) -> Stamp {
    Stamp {
        principal: Some(principal.into()),
        ..Stamp::default()
    }
}

async fn call(handler: &Handler, route: &Stamp, request: &Value) -> Value {
    match handler
        .handle_stamped(route, &serde_json::to_vec(request).unwrap())
        .await
    {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        HandlerOutcome::Error { code, message } => json!({"error":{"code":code,"message":message}}),
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
            ..
        } => json!({"error":{"code":code,"message":message,"detail":detail}}),
        other => panic!("unexpected outcome {other:?}"),
    }
}

pub(super) async fn sample(
    route: Stamp,
    requests: impl IntoIterator<Item = Value>,
    break_store: bool,
) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let descriptor = cingulate_store::storage_descriptor(None, dir.path().to_str().unwrap());
    let handler = Handler::new(Options {
        clock: Arc::new(SampleClock),
        sweep_timer: false,
        data_home: dir.path().to_str().unwrap().into(),
        number_floor: Some(Arc::new(|| 0)),
        ..Options::default()
    });
    handler
        .hello_ack(&ModuleHelloAckBody {
            negotiated_ver: 1,
            subc_ops: vec![],
            subc_capabilities: vec![],
            storage: Some(serde_json::to_value(&descriptor).unwrap()),
            machine_id: None,
            resume_token: None,
        })
        .await;
    if break_store {
        let cingulate_store::StorageBackend::Sqlite { path } = descriptor.backend else {
            panic!("expected a scratch SQLite store");
        };
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER no_history BEFORE INSERT ON answer_history
             BEGIN SELECT RAISE(ABORT, 'no room for the entry'); END;",
            )
            .unwrap();
    }
    let mut calls = Vec::new();
    for request in requests {
        let reply = call(&handler, &route, &request).await;
        calls.push(json!({"call":request,"reply":reply}));
    }
    let operator = Stamp {
        operator_surface: true,
        ..stamp("reserved:callosum")
    };
    let request = json!({"method":"consent.history","params":{}});
    let history = call(&handler, &operator, &request).await;
    json!({"reporter":{"principal":route.principal,"scoped":route.scope.is_some(),"harness":route.harness},
        "reports":calls,"history":{"call":request,"reply":history}})
}

pub(super) fn write(files: &mut BTreeMap<String, Vec<u8>>, name: &str, value: Value) {
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
    bytes.push(b'\n');
    files.insert(format!("{name}.json"), bytes);
}

pub(super) fn pin(files: &mut BTreeMap<String, Vec<u8>>, readme: PathBuf) {
    files.insert("README.md".into(), std::fs::read(readme).unwrap());
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
}
