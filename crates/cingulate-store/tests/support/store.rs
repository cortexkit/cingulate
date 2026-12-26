//! A fresh database for one store test. Drop it after closing the store.
use cingulate_decode::ConsentRequest;
use cingulate_store::{
    ConsentStore, ElicitationRecord, Isolation, StorageBackend, StorageDescriptor,
};
use rusqlite::Connection;
use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

pub struct Scratch {
    pub root: PathBuf,
    pub descriptor: StorageDescriptor,
}

impl Scratch {
    pub fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "cingulate-store-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&root).unwrap();
        let descriptor = StorageDescriptor {
            module_id: "cingulate".into(),
            storage_namespace: "test".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.join("chosen.db").to_str().unwrap().into(),
            },
        };
        Self { root, descriptor }
    }

    pub fn sql(&self) -> Connection {
        let StorageBackend::Sqlite { path } = &self.descriptor.backend else {
            unreachable!()
        };
        Connection::open(path).unwrap()
    }

    /// With small numbers, so that tests can name ids and positions.
    pub fn open(&self, now: i64) -> (ConsentStore, Vec<ElicitationRecord>) {
        ConsentStore::open_with_number_floor(&self.descriptor, now, Arc::new(|| 0)).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

pub fn request() -> ConsentRequest {
    ConsentRequest::decode(
        serde_json::from_str(include_str!(
            "../../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
        ))
        .unwrap(),
    )
    .unwrap()
}
