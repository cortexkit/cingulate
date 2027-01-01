use std::{fs, sync::Arc};

use cortexkit_store_types::StorageBackend;
use rusqlite::{ffi, Error as Sqlite};

use crate::{storage_descriptor, test_support::ScratchDir, ConsentStore, Error, Result};

/// What is left of the write-ahead log when a store closes whose query failed with `code`.
fn log_after(code: i32) -> u64 {
    let dir = ScratchDir::new("cingulate-damage");
    let descriptor = storage_descriptor(None, dir.path().to_str().unwrap());
    let (store, _) =
        ConsentStore::open_with_number_floor(&descriptor, 1000, Arc::new(|| 0)).unwrap();
    let StorageBackend::Sqlite { path } = &descriptor.backend else {
        unreachable!()
    };
    let log = || fs::metadata(format!("{path}-wal")).map_or(0, |log| log.len());
    let write = "UPDATE cingulate_id_seq SET value=value+1";
    store.read(|conn| Ok(conn.execute(write, [])?)).unwrap();
    assert!(log() > 0);
    let met: Result<()> = store.read(|_| {
        Err(Error::Sqlite(Sqlite::SqliteFailure(
            ffi::Error::new(code),
            None,
        )))
    });
    assert!(met.is_err());
    drop(store);
    log()
}

#[test]
fn a_store_that_met_damage_keeps_its_log_for_a_repair() {
    assert_eq!(log_after(ffi::SQLITE_BUSY), 0);
    assert!(log_after(ffi::SQLITE_CORRUPT) > 0);
}
