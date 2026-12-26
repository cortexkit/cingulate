use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

use rusqlite::Connection;

use crate::{
    access, open_cards::OPEN_CARDS, storage_descriptor, test_support::scratch_dir, ConsentStore,
    StorageBackend, ANSWERED_WITH_CONTENT, CHANGE_LOG_ROWS, OPEN_CARDS_OF_OWNER, OWNER_FEED,
    RETENTION_MS,
};

const CLOSED_CARDS: i64 = 20_000;

/// What runs every second, or for every list and answer, must not take longer
/// with every card that was ever filed. The clean-up is measured in SQLite's
/// own steps, because time depends on the machine.
#[test]
fn routine_work_does_not_grow_with_the_number_of_closed_cards() {
    let root = scratch_dir("cingulate-growth");
    let descriptor = storage_descriptor(None, root.path().to_str().unwrap());
    let now = 10 * RETENTION_MS;
    drop(ConsentStore::open(&descriptor, now).unwrap());
    let StorageBackend::Sqlite { path } = &descriptor.backend else {
        unreachable!()
    };
    let mut conn = Connection::open(path).unwrap();
    let closed_at = now - 2 * RETENTION_MS;
    let tx = conn.transaction().unwrap();
    for sql in [
        "INSERT INTO elicitation_records(elicitation_id,owner,state,settled_at_ms) \
         VALUES ('el_old_'||?1,'somebody','answered',?2)",
        "INSERT INTO elicitation_answers(elicitation_id,owner,settled_at_ms) \
         VALUES ('el_old_'||?1,'somebody',?2)",
        "INSERT INTO access_asks(elicitation_id,principal,owner,state,record_json) \
         VALUES ('acc_old_'||?1,'reserved:aft','{}','settled',?2)",
        "INSERT INTO access_notices(elicitation_id,purpose,body_json,status,closed_at_ms) \
         VALUES ('el_old_'||?1,'settled','','delivered',?2)",
        "INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) \
         VALUES ('el_old_'||?1,?2,1,'{}')",
    ] {
        let mut insert = tx.prepare(sql).unwrap();
        for number in 0..CLOSED_CARDS {
            insert.execute((number, closed_at)).unwrap();
        }
    }
    // Cuts the change log that the rows above have filled.
    crate::prune(&tx, now, CHANGE_LOG_ROWS).unwrap();
    tx.commit().unwrap();

    let steps = Arc::new(AtomicU64::new(0));
    let count = steps.clone();
    conn.progress_handler(
        100,
        Some(move || {
            count.fetch_add(100, Ordering::Relaxed);
            false
        }),
    )
    .unwrap();
    crate::prune(&conn, now, CHANGE_LOG_ROWS).unwrap();
    let steps = steps.load(Ordering::Relaxed);
    // Reading each closed card once takes several times as many.
    assert!(steps < CLOSED_CARDS as u64, "a sweep took {steps} steps");

    // A read may only walk through an index that holds the open rows alone. The list
    // of open cards reads two tables, one after the other.
    let statements: [(&str, &[&str]); 7] = [
        (OWNER_FEED, &["elicitation_answers_owner"]),
        (ANSWERED_WITH_CONTENT, &["elicitation_answered_content"]),
        (OPEN_CARDS_OF_OWNER, &["elicitation_expiry"]),
        (access::OPEN_REQUESTS, &["access_asks_open"]),
        (access::OPEN_REQUESTS_PAGE, &["access_asks_open"]),
        (access::DUE_NOTICES, &["access_notices_waiting"]),
        (OPEN_CARDS, &["elicitation_expiry", "access_asks_open"]),
    ];
    for (sql, indexes) in statements {
        let mut explain = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let nulls = vec![rusqlite::types::Null; explain.parameter_count()];
        let plan: Vec<String> = explain
            .query_map(rusqlite::params_from_iter(nulls), |row| row.get(3))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let mut reads = plan
            .iter()
            .filter(|step| step.starts_with("SCAN ") || step.starts_with("SEARCH "));
        for index in indexes {
            let read = reads.next().unwrap();
            assert!(read.contains(index), "{sql}: {plan:?}");
        }
    }
    drop(conn);
    root.close().unwrap();
}
