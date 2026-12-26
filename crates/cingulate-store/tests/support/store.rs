//! A fresh database for one store test. Drop it after closing the store.
use cingulate_decode::ConsentRequest;
use cingulate_store::{
    ConsentStore, ElicitationRecord, Isolation, StorageBackend, StorageDescriptor,
};
use rusqlite::Connection;
use std::{path::Path, sync::Arc};

#[path = "../../src/test_support.rs"]
mod test_support;
use test_support::ScratchDir;

const DB_FILE: &str = "chosen.db";

pub struct Scratch {
    root: ScratchDir,
    pub descriptor: StorageDescriptor,
}

impl Scratch {
    pub fn new() -> Self {
        let root = ScratchDir::new("cingulate-store-");
        let descriptor = StorageDescriptor {
            module_id: "cingulate".into(),
            storage_namespace: "test".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: root.path().join(DB_FILE).to_str().unwrap().into(),
            },
        };
        Self { root, descriptor }
    }

    pub fn root(&self) -> &Path {
        self.root.path()
    }

    pub fn sql(&self) -> Connection {
        Connection::open(self.root().join(DB_FILE)).unwrap()
    }

    /// With small numbers, so that tests can name ids and positions.
    pub fn open(&self, now: i64) -> (ConsentStore, Vec<ElicitationRecord>) {
        ConsentStore::open_with_number_floor(&self.descriptor, now, Arc::new(|| 0)).unwrap()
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
