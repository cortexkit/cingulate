use cingulate_decode::ConsentRequest;

use crate::{
    storage_descriptor, test_support::scratch_dir, AnswerOutcome, ConsentStore, RequestIdentity,
    State, StoreTrouble, Subject,
};

#[test]
fn an_answer_that_does_not_fit_on_the_disk_is_refused_and_leaves_the_card_waiting() {
    let root = scratch_dir("cingulate-storage-full");
    let descriptor = storage_descriptor(None, root.path().to_str().unwrap());
    let store = ConsentStore::open(&descriptor, 100).unwrap().0;
    let owner = RequestIdentity {
        quick_session: false,
        owner: r#"["direct","session"]"#.into(),
        requester: "direct".into(),
        subject: Subject {
            agent_id: None,
            head_agent_id: String::new(),
            label: "an unverified local process".into(),
            via_worker: false,
            worker_title: None,
            federated: None,
        },
        resolved_name: None,
        asker: None,
        head: None,
        project_id: None,
    };
    let request = ConsentRequest::decode(
        serde_json::from_str(include_str!(
            "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let id = store
        .create(&owner, request, 100)
        .unwrap()
        .record
        .elicitation_id;
    let limit_pages = |pages: i64| {
        store
            .read(|conn| {
                Ok(
                    conn.query_row(&format!("PRAGMA max_page_count = {pages}"), [], |row| {
                        row.get::<_, i64>(0)
                    })?,
                )
            })
            .unwrap()
    };

    // SQLite reports the same error for its page limit as for a full disk. Use
    // up the free pages inside the file too, so that the answer needs a new one.
    store
        .read(|conn| Ok(conn.execute_batch("CREATE TABLE filler (body BLOB)")?))
        .unwrap();
    limit_pages(1);
    while store
        .read(|conn| Ok(conn.execute("INSERT INTO filler VALUES (zeroblob(3000))", [])?))
        .is_ok()
    {}

    let device = "d".repeat(20_000);
    let error = store
        .answer_from_device(&id, "allow_once", Some(&device), 101)
        .unwrap_err();
    assert_eq!(error.code(), "elicitation_store_error");
    assert!(
        error.to_string().contains("database or disk is full"),
        "{error}"
    );
    assert_eq!(error.trouble(), StoreTrouble::Full);
    let waiting = store.get_phone(&id, 102).unwrap().unwrap();
    assert_eq!(waiting.state, State::Pending);
    assert_eq!(waiting.answered_at_ms, None);
    assert!(store
        .answers(&owner.owner, 0, 102)
        .unwrap()
        .records
        .is_empty());

    limit_pages(1_000_000);
    let answered = store
        .answer_from_device(&id, "allow_once", Some(&device), 103)
        .unwrap()
        .value;
    assert!(
        matches!(answered, AnswerOutcome::Answered(_)),
        "{answered:?}"
    );
    drop(store);
    root.close().unwrap();
}

#[test]
fn trouble_classifies_sqlite_error_codes() {
    use rusqlite::{ffi, Error as SqliteError};

    let trouble_for = |code: i32| {
        crate::Error::Sqlite(SqliteError::SqliteFailure(ffi::Error::new(code), None)).trouble()
    };
    assert_eq!(trouble_for(ffi::SQLITE_FULL), StoreTrouble::Full);
    for code in [
        ffi::SQLITE_CORRUPT,
        ffi::SQLITE_CORRUPT_VTAB,
        ffi::SQLITE_CORRUPT_INDEX,
        ffi::SQLITE_NOTADB,
    ] {
        assert_eq!(trouble_for(code), StoreTrouble::Damaged, "code {code}");
    }
    for code in [ffi::SQLITE_BUSY, ffi::SQLITE_LOCKED] {
        assert_eq!(trouble_for(code), StoreTrouble::InUse, "code {code}");
    }
    assert_eq!(trouble_for(ffi::SQLITE_ERROR), StoreTrouble::Unavailable);
}
