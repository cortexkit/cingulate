//! What a store that has been in use for a long time removes, and how migration
//! 37 takes over the rows of older stores.
use super::*;
use cingulate_store::{CLOSED_RETENTION_MS, MIGRATIONS};

/// A store as the release before migration 37 left it.
fn version_36(scratch: &Scratch) -> Connection {
    let old = cortexkit_store::open_sqlite(&scratch.descriptor).unwrap();
    old.with_conn(|conn| {
        conn.create_scalar_function(
            "cingulate_migration14_normalize_audit",
            1,
            rusqlite::functions::FunctionFlags::SQLITE_UTF8,
            |ctx| ctx.get::<String>(0),
        )
    })
    .unwrap();
    old.migrate(MIGRATION_NAMESPACE, &MIGRATIONS[..36]).unwrap();
    drop(old);
    scratch.sql()
}

type NoticeRow = (String, String, String, Option<i64>);

/// Card, purpose, text and closing time of every notice.
fn notices(conn: &Connection) -> Vec<NoticeRow> {
    conn.prepare(
        "SELECT elicitation_id,purpose,body_json,closed_at_ms FROM access_notices ORDER BY rowid",
    )
    .unwrap()
    .query_map([], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
    })
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

fn count(conn: &Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
        row.get(0)
    })
    .unwrap()
}

fn seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn migration_gives_every_notice_its_closing_time_and_empties_finished_ones() {
    let scratch = Scratch::new();
    let conn = version_36(&scratch);
    // The cards and requests need no content here: only their state counts.
    conn.execute_batch(
        r#"INSERT INTO elicitation_records(elicitation_id,owner,state,settled_at_ms) VALUES
             ('el_open','o','pending',NULL),('el_closed','o','answered',5000);
           INSERT INTO access_asks(elicitation_id,principal,owner,state,record_json) VALUES
             ('acc_open','p','{}','pending:user','{}'),
             ('acc_closed','p','{}','settled','{"settled_at_ms":7000}'),
             ('acc_no_time','p','{}','settled','{}');
           INSERT INTO access_notices(elicitation_id,purpose,body_json,status) VALUES
             ('el_open','escalated','{"a":1}','delivered'),
             ('el_closed','escalated','{"a":2}','superseded'),
             ('el_closed','settled','{"a":3}','pending'),
             ('acc_open','user_ask','{"a":4}','pending'),
             ('acc_closed','user_ask','{"a":5}','delivered'),
             ('acc_closed','settled','{"a":6}','unclaimed'),
             ('acc_no_time','settled','{"a":7}','refused'),
             ('el_removed','settled','{"a":8}','pending');
           INSERT INTO fleet_revoke_rows(module,row_id,grant_id,row_key,row_json) VALUES
             ('plexus','row','grant','key','{}');
           INSERT INTO grant_card_outbox VALUES
             ('late','el_a','{"record":{"deliver_until_ms":8000}}','unpublished',NULL,900,3),
             ('sent','el_a','{"record":{"deliver_until_ms":9000}}','published',850,0,0),
             ('other','el_b',X'00FF','conflict',NULL,0,0);"#,
    )
    .unwrap();
    let before = seconds() * 1000;
    let store = cortexkit_store::open_sqlite(&scratch.descriptor).unwrap();
    store
        .migrate(MIGRATION_NAMESPACE, &MIGRATIONS[..37])
        .unwrap();
    let after = seconds() * 1000;

    let rows = notices(&conn);
    let expected = [
        ("el_open", "", None),
        ("el_closed", "", Some(5000)),
        ("el_closed", r#"{"a":3}"#, Some(5000)),
        ("acc_open", r#"{"a":4}"#, None),
        ("acc_closed", "", Some(7000)),
        ("acc_closed", "", Some(7000)),
    ];
    for (row, (id, body, closed)) in rows.iter().zip(expected) {
        assert_eq!((row.0.as_str(), row.2.as_str(), row.3), (id, body, closed));
    }
    assert_eq!(
        super::rows(
            &conn,
            "(SELECT grant_id,elicitation_id,state,published_at_ms,retry_at_ms,failed_attempts,deliver_until_ms \
              FROM grant_card_outbox)"
        ),
        [
            json!(["late", "el_a", "unpublished", null, 900, 3, 8000]),
            json!(["other", "el_b", "conflict", null, 0, 0, null]),
            json!(["sent", "el_a", "published", 850, 0, 0, 9000]),
        ]
        .map(|row| row.as_array().unwrap().clone())
    );
    // Without a known closing time the migration's own time counts.
    assert_eq!(rows[6].2, "");
    assert_eq!(rows[7].2, r#"{"a":8}"#);
    let requested: i64 = conn
        .query_row("SELECT requested_at_ms FROM fleet_revoke_rows", [], |row| {
            row.get(0)
        })
        .unwrap();
    for at in [rows[6].3.unwrap(), rows[7].3.unwrap(), requested] {
        assert!((before..=after).contains(&at), "{at}");
    }
}

#[test]
fn an_interrupted_migration_leaves_the_old_store_and_starts_again() {
    let scratch = Scratch::new();
    let conn = version_36(&scratch);
    conn.execute_batch(
        r#"INSERT INTO elicitation_records(elicitation_id,owner,state,settled_at_ms)
             VALUES ('el_closed','o','answered',5000);
           INSERT INTO access_notices(elicitation_id,purpose,body_json,status)
             VALUES ('el_closed','settled','{"a":1}','delivered');
           -- Stops the migration after it has changed the notices.
           CREATE INDEX elicitation_answers_sealed ON elicitation_answers(owner);"#,
    )
    .unwrap();
    let version = || -> i64 {
        conn.query_row(
            "SELECT MAX(version) FROM cortexkit_schema_version WHERE namespace=?1",
            [MIGRATION_NAMESPACE],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert!(ConsentStore::open(&scratch.descriptor, 6000).is_err());
    assert_eq!(version(), 36);
    assert_eq!(
        conn.query_row("SELECT body_json FROM access_notices", [], |row| row
            .get::<_, String>(0))
            .unwrap(),
        r#"{"a":1}"#
    );
    assert!(conn
        .prepare("SELECT closed_at_ms FROM access_notices")
        .is_err());

    conn.execute_batch("DROP INDEX elicitation_answers_sealed")
        .unwrap();
    drop(ConsentStore::open(&scratch.descriptor, 6000).unwrap());
    assert_eq!(version(), i64::from(MIGRATIONS.last().unwrap().version));
    assert_eq!(notices(&conn)[0].3, Some(5000));
}

#[test]
fn closed_cards_nobody_acknowledged_are_removed_after_thirty_days() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(0);
    let owner = identity("direct", "ended");
    let settled = store.create(&owner, request(), 0).unwrap().record;
    let open = store.create(&owner, request(), 0).unwrap().record;
    store
        .answer(&settled.elicitation_id, "allow_once", 10)
        .unwrap();
    let last = store.answers(&owner.owner, 0, 10).unwrap().cursor;

    // A day later the row has no content, and still tells its requester.
    store.sweep(10 + CLOSED_RETENTION_MS - 1).unwrap();
    let conn = scratch.sql();
    let feed = store
        .answers(&owner.owner, 0, 10 + CLOSED_RETENTION_MS - 1)
        .unwrap();
    assert_eq!(feed.records[0]["elicitation_id"], settled.elicitation_id);
    assert_eq!(
        notices(&conn)
            .iter()
            .filter(|notice| notice.0 == settled.elicitation_id)
            .count(),
        2
    );

    store.sweep(10 + CLOSED_RETENTION_MS).unwrap();
    assert!(store.owner(&settled.elicitation_id).unwrap().is_none());
    assert!(notices(&conn)
        .iter()
        .all(|notice| notice.0 == open.elicitation_id));
    // The second card expired only in that first late sweep.
    assert!(store.owner(&open.elicitation_id).unwrap().is_some());
    // Positions stay above everything that was ever given out.
    let feed = store
        .answers(&owner.owner, last, 10 + CLOSED_RETENTION_MS)
        .unwrap();
    assert!(feed.cursor > last);
}

fn file_request(
    store: &ConsentStore,
    key: &str,
) -> Result<cingulate_store::AccessMutation, cingulate_store::Error> {
    let asker = cingulate_store::AccessIdentity {
        principal: "reserved:aft".into(),
        scope_owner: Some("reserved:prefrontal".into()),
        asker: cingulate_store::ScopeIdentity {
            scope_ref: "head".into(),
            scope_epoch: 1,
            agent_id: Some("agent".into()),
        },
        scope_kind: "head".into(),
        harness: "test".into(),
        head: None,
        project: None,
        worker_title: None,
    };
    let request = cingulate_decode::AccessRequest::decode(json!({
        "kind":"tool_permission","call_key":key,"tool":"read","operation":"read",
        "paths":["/tmp/file"],"reason":"Read file","args_hash":"hash","pattern":"/tmp/file"
    }))
    .unwrap();
    store.access_create(asker, request, None, Default::default(), 0)
}

#[test]
fn permission_requests_stay_when_their_notices_are_removed() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(0);
    let ask = |key: &str| file_request(&store, key).unwrap().record.elicitation_id;
    let (closed, open) = (ask("closed"), ask("open"));
    for notice in store.access_notices(1).unwrap() {
        let body = store.access_notice_body(&notice).unwrap().unwrap();
        store.access_notice_result(&notice, &body, "ok", 1).unwrap();
    }
    store.access_withdraw("reserved:aft", &closed, 5).unwrap();
    let conn = scratch.sql();
    store.sweep(6).unwrap();
    let bodies: Vec<_> = notices(&conn)
        .into_iter()
        .map(|(id, purpose, body, closed)| (id, purpose, body.is_empty(), closed))
        .collect();
    assert_eq!(
        bodies,
        [
            (closed.clone(), "user_ask".into(), true, Some(5)),
            (open.clone(), "user_ask".into(), true, None),
            (closed.clone(), "withdrawn".into(), false, Some(5)),
        ],
        "only the notice that still has to be sent keeps its text"
    );

    store.sweep(5 + CLOSED_RETENTION_MS).unwrap();
    assert_eq!(notices(&conn).len(), 1);
    assert_eq!(notices(&conn)[0].0, open);
    assert_eq!(count(&conn, "access_asks"), 2);
    assert_eq!(
        store.access_get(&closed).unwrap().unwrap().outcome,
        Some("access_withdrawn".into())
    );
}

#[test]
fn settled_permission_with_an_old_scope_owner_survives_read_and_sweep() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(0);
    let id = file_request(&store, "settled")
        .unwrap()
        .record
        .elicitation_id;
    let answer = cingulate_store::AccessAnswer {
        via: None,
        surface: "user".into(),
        principal: "reserved:callosum".into(),
        answer: "deny".into(),
        note: None,
        answered_by: None,
    };
    assert_eq!(
        store
            .access_answer(&id, answer, 5)
            .unwrap()
            .unwrap()
            .record
            .state,
        "settled"
    );
    scratch.sql().execute(
        "UPDATE access_asks SET record_json=json_set(record_json,'$.identity.scope_owner','reserved:prefrontal-core') WHERE elicitation_id=?1",
        [&id],
    ).unwrap();
    drop(store);

    let (store, _) = scratch.open(6);
    store.sweep(5 + CLOSED_RETENTION_MS).unwrap();
    let record = store.access_get(&id).unwrap().unwrap();
    assert_eq!(
        record.identity.scope_owner.as_deref(),
        Some("reserved:prefrontal-core")
    );
    assert_eq!(record.outcome.as_deref(), Some("deny"));
}

#[test]
fn a_kept_fleet_removal_remembers_when_the_person_asked() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(0);
    let mut row = cingulate_store::FleetRevokeRow {
        module: "plexus".into(),
        row_id: "row".into(),
        grant_id: "grant".into(),
        row_key: "key".into(),
        row: json!({}),
        revoke_id: None,
        record: None,
        completion: None,
        fleet_error_code: None,
        requested_at_ms: None,
        confirmed: false,
    };
    let requested = || store.fleet_revoke_rows().unwrap()[0].requested_at_ms;
    store.save_local_fleet_revoke(&row, 100).unwrap();
    assert_eq!(requested(), Some(100));
    // Asking again for this computer only changes nothing that was kept.
    store.save_local_fleet_revoke(&row, 200).unwrap();
    assert_eq!(requested(), Some(100));
    // Removing it from all computers is a new request.
    row.row = json!({"id":"row"});
    store
        .enqueue_revoke("plexus", "row", None, 300, Some((&row, true)), None)
        .unwrap();
    assert_eq!(requested(), Some(300));
}

/// Everything the store has given out: ids, positions and versions.
#[derive(Debug, Default)]
struct GivenOut {
    ids: Vec<String>,
    positions: Vec<i64>,
    versions: Vec<i64>,
    lists: Vec<i64>,
}

impl GivenOut {
    /// File and answer one card and one permission request, and note all numbers.
    fn note(&mut self, store: &ConsentStore, now: i64) {
        let owner = identity("direct", "s");
        let known = store.changes_after(0, 1000).unwrap().head;
        let card = store.create(&owner, request(), now).unwrap().record;
        let id = card.elicitation_id;
        self.lists.push(store.pending_revision().unwrap());
        store.answer(&id, "allow_once", now).unwrap();
        self.lists.push(store.pending_revision().unwrap());
        self.positions
            .push(store.answers(&owner.owner, 0, now).unwrap().cursor);
        let revoke = store
            .enqueue_grant_revoke("plexus", &id, None, now)
            .unwrap();
        let number = revoke.event.revoke_id.split('_').nth(1).unwrap().to_owned();
        self.ids.extend([id, format!("rvk_{number}")]);
        let changes = store.changes_after(known, 1000).unwrap().changes;
        self.versions
            .extend(changes.iter().map(|change| change.version));
    }
}

#[test]
fn a_restored_store_gives_out_no_number_twice() {
    let scratch = Scratch::new();
    let clock = Arc::new(std::sync::atomic::AtomicI64::new(1_000_000));
    let open = || {
        let clock = clock.clone();
        let floor = Arc::new(move || clock.load(Ordering::Relaxed));
        ConsentStore::open_with_number_floor(&scratch.descriptor, 100, floor)
            .unwrap()
            .0
    };
    let StorageBackend::Sqlite { path } = &scratch.descriptor.backend else {
        unreachable!()
    };
    let backup = scratch.root().join("backup.db");
    let mut given = GivenOut::default();

    let store = open();
    given.note(&store, 100);
    let kept = *given.versions.last().unwrap();
    drop(store);
    fs::copy(path, &backup).unwrap();

    // What modules and apps have seen after the backup.
    let store = open();
    for _ in 0..5 {
        clock.fetch_add(1000, Ordering::Relaxed);
        given.note(&store, 100);
    }
    let lost = *given.versions.last().unwrap();
    assert!(store.changes_after(lost, 64).unwrap().known);
    drop(store);

    fs::copy(&backup, path).unwrap();
    clock.fetch_add(1000, Ordering::Relaxed);
    let store = open();
    assert!(!store.changes_after(lost, 64).unwrap().known);
    assert!(store.changes_after(kept, 64).unwrap().known);
    for _ in 0..5 {
        given.note(&store, 100);
    }
    let page = store.changes_after(lost, 64).unwrap();
    assert!(!page.known && page.head > lost, "{page:?}");
    assert!(store.changes_after(kept, 64).unwrap().known);

    let unique: HashSet<_> = given.ids.iter().collect();
    assert_eq!(unique.len(), given.ids.len(), "{:?}", given.ids);
    for numbers in [&given.positions, &given.versions, &given.lists] {
        assert!(
            numbers.windows(2).all(|pair| pair[0] < pair[1]),
            "{given:?}"
        );
    }
}

#[test]
fn a_reader_that_is_ahead_of_a_restored_store_misses_no_answer() {
    let scratch = Scratch::new();
    let open = |floor: i64| {
        ConsentStore::open_with_number_floor(&scratch.descriptor, 100, Arc::new(move || floor))
            .unwrap()
            .0
    };
    let StorageBackend::Sqlite { path } = &scratch.descriptor.backend else {
        unreachable!()
    };
    let backup = scratch.root().join("backup.db");
    let owner = identity("direct", "s");
    let settle = |store: &ConsentStore| {
        let card = store.create(&owner, request(), 100).unwrap().record;
        store
            .answer(&card.elicitation_id, "allow_once", 100)
            .unwrap();
        card.elicitation_id
    };

    let store = open(5000);
    settle(&store);
    let page = store.answers(&owner.owner, 0, 100).unwrap();
    store.ack(&owner.owner, page.cursor).unwrap();
    drop(store);
    fs::copy(path, &backup).unwrap();
    let store = open(9000);
    settle(&store);
    let seen = store.answers(&owner.owner, 5000, 100).unwrap().cursor;
    assert_eq!(seen, 9000);
    assert_eq!(store.outcomes(0, 100).unwrap().cursor, seen);
    drop(store);

    // The clock was wrong before the restore and is right now, so the next
    // position is smaller than the one that the readers have kept.
    fs::copy(&backup, path).unwrap();
    let store = open(1000);
    let missed = settle(&store);
    // The acknowledgement of what was read before the restore can arrive after it.
    store.ack(&owner.owner, seen).unwrap();
    let answers = store.answers(&owner.owner, seen, 100).unwrap();
    let outcomes = store.outcomes(seen, 100).unwrap();
    // Only outcomes show what the requester has acknowledged.
    for (feed, records) in [(answers, 1), (outcomes, 2)] {
        assert_eq!(feed.records.len(), records);
        assert_eq!(feed.records.last().unwrap()["elicitation_id"], missed);
        // Some readers refuse a cursor that is below theirs.
        assert_eq!(feed.cursor, seen + 1);
    }
    store.ack(&owner.owner, seen + 1).unwrap();
    let next = store.answers(&owner.owner, 0, 100).unwrap();
    assert!(next.records.is_empty());
    let id = settle(&store);
    let next = store.answers(&owner.owner, seen + 1, 100).unwrap();
    assert_eq!((next.cursor, next.records.len()), (seen + 2, 1));
    assert_eq!(next.records[0]["elicitation_id"], id);
    // A senseless number moves nothing.
    let far = store.answers(&owner.owner, i64::MAX, 100).unwrap();
    assert_eq!(far.cursor, seen + 2);
    drop(store);

    // The restored copy can be from before the very first answer.
    let empty = Scratch::new();
    let (store, _) = empty.open(100);
    assert_eq!(
        store.answers(&owner.owner, seen, 100).unwrap().cursor,
        seen + 1
    );
    drop(store);

    // Another owner can bring the global position past the lost one before
    // either reader returns. Try polling with and without a delayed ack, and with
    // a lost cursor that lies among the new positions.
    for (late_ack, seen) in [(false, seen), (true, seen), (true, 6500)] {
        fs::copy(&backup, path).unwrap();
        let store = open(6000);
        let missed = settle(&store);
        drop(store);
        let store = open(9001);
        let other = identity("direct", "other");
        let card = store.create(&other, request(), 100).unwrap().record;
        store
            .answer(&card.elicitation_id, "allow_once", 100)
            .unwrap();
        assert_eq!(store.answers(&other.owner, 0, 100).unwrap().cursor, 9001);
        if late_ack {
            store.ack(&owner.owner, seen).unwrap();
            assert!(store.get(&missed, 100).unwrap().is_some());
        }
        let answers = store.answers(&owner.owner, seen, 100).unwrap();
        assert_eq!(answers.cursor, 9001);
        assert_eq!(answers.records.len(), 1);
        assert_eq!(answers.records[0]["elicitation_id"], missed);
        let outcomes = store.outcomes(seen, 100).unwrap();
        assert_eq!(outcomes.records.len(), 3);
        assert_eq!(outcomes.records[1]["elicitation_id"], missed);
        drop(store);

        // These pages can get lost on their way. The readers come back as before.
        let store = open(9001);
        assert_eq!(store.answers(&owner.owner, seen, 100).unwrap(), answers);
        assert_eq!(store.outcomes(seen, 100).unwrap(), outcomes);
        store.ack(&owner.owner, seen).unwrap();
        assert_eq!(store.answers(&owner.owner, seen, 100).unwrap(), answers);
        // Now one arrives, and what it brought can be acknowledged.
        assert!(store
            .answers(&owner.owner, answers.cursor, 100)
            .unwrap()
            .records
            .is_empty());
        store.ack(&owner.owner, answers.cursor).unwrap();
        let again = store.answers(&owner.owner, 0, 100).unwrap();
        assert!(again.records.is_empty());
    }
}

#[test]
fn a_feed_position_survives_upgrade_and_only_a_nonempty_page_advances_it() {
    let scratch = Scratch::new();
    let owner = identity("direct", "reader");
    let settle = |store: &ConsentStore| {
        let id = store
            .create(&owner, request(), 100)
            .unwrap()
            .record
            .elicitation_id;
        store.answer(&id, "allow_once", 101).unwrap();
        id
    };
    let (store, _) = scratch.open(100);
    let old = settle(&store);
    drop(store);
    revert_answer_migration(&scratch.sql());
    let (store, _) = scratch.open(101);
    let new = settle(&store);
    // At migration the last position was 1. A reader with no mark may
    // acknowledge that far, but must still see the newer settlement.
    store.ack(&owner.owner, 2).unwrap();
    assert!(store.get(&old, 101).unwrap().is_none());
    assert!(store.get(&new, 101).unwrap().is_some());
    let db = scratch.sql();
    assert_eq!(store.answers("absent", 0, 101).unwrap().cursor, 2);
    assert_eq!(count(&db, "answer_feed_positions"), 1);
    db.execute_batch(
        "CREATE TRIGGER fail_mark BEFORE INSERT ON answer_feed_positions
                      BEGIN SELECT RAISE(ABORT, 'no room'); END;",
    )
    .unwrap();
    let page = store.answers(&owner.owner, 2, 101).unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0]["elicitation_id"], new);
    db.execute_batch("DROP TRIGGER fail_mark").unwrap();
    assert_eq!(store.answers(&owner.owner, 2, 101).unwrap(), page);
    assert!(store
        .answers(&owner.owner, 2, 101)
        .unwrap()
        .records
        .is_empty());
    assert_eq!(store.outcomes(1, 101).unwrap().records.len(), 1);
    assert_eq!(count(&db, "answer_feed_positions"), 3);
    let writes = store.write_count();
    assert_eq!(store.answers(&owner.owner, 0, 101).unwrap(), page);
    assert_eq!(store.write_count(), writes);
    store.ack(&owner.owner, 2).unwrap();
    store.sweep(101 + RETENTION_MS).unwrap();
    assert_eq!(count(&db, "answer_feed_positions"), 2);
    assert_eq!(count(&db, "answer_feed_positions WHERE feed='outcomes'"), 1);
}

#[test]
fn numbers_keep_rising_when_the_clock_goes_back() {
    let scratch = Scratch::new();
    let open = |floor: i64| {
        ConsentStore::open_with_number_floor(&scratch.descriptor, 100, Arc::new(move || floor))
            .unwrap()
            .0
    };
    let mut given = GivenOut::default();
    for floor in [5000, 1000, 1000, 6000] {
        given.note(&open(floor), 100);
    }
    for numbers in [&given.positions, &given.versions, &given.lists] {
        assert!(
            numbers.windows(2).all(|pair| pair[0] < pair[1]),
            "{given:?}"
        );
    }
    assert_eq!(given.positions, [5000, 5001, 5002, 6000]);
}

#[test]
fn changes_of_one_transaction_keep_their_own_versions() {
    let scratch = Scratch::new();
    let clock = Arc::new(std::sync::atomic::AtomicI64::new(5));
    let floor = clock.clone();
    let floor = Arc::new(move || floor.load(Ordering::Relaxed));
    let (store, _) = ConsentStore::open_with_number_floor(&scratch.descriptor, 0, floor).unwrap();
    let owner = identity("direct", "s");
    for _ in 0..4 {
        store.create(&owner, request(), 0).unwrap();
    }
    let head = store.changes_after(0, 64).unwrap().head;
    assert_eq!(head, 8, "four cards from 5 on");
    // Four cards expire together while the clock has hardly moved on, so that
    // the new versions overlap with the ones they had a moment before.
    clock.store(10, Ordering::Relaxed);
    assert_eq!(store.sweep(60_000).unwrap().len(), 4);
    let page = store.changes_after(head, 64).unwrap();
    assert_eq!((page.backlog, page.changes.len()), (4, 4));
    let versions: Vec<_> = page.changes.iter().map(|change| change.version).collect();
    assert!(
        versions.windows(2).all(|pair| pair[0] < pair[1]),
        "{versions:?}"
    );
    assert!(versions[0] >= 10);
    assert_eq!(page.head, *versions.last().unwrap());
}

#[test]
fn the_change_log_keeps_a_number_of_changes_not_a_range_of_versions() {
    let scratch = Scratch::new();
    let clock = Arc::new(std::sync::atomic::AtomicI64::new(0));
    let floor = clock.clone();
    let floor = Arc::new(move || floor.fetch_add(1_000_000, Ordering::Relaxed));
    let (mut store, _) =
        ConsentStore::open_with_number_floor(&scratch.descriptor, 0, floor).unwrap();
    store.set_change_log_rows(3);
    let owner = identity("direct", "s");
    for _ in 0..5 {
        store.create(&owner, request(), 0).unwrap();
    }
    let before: Vec<_> = store.changes_after(0, 64).unwrap().changes;
    store.sweep(0).unwrap();
    let page = store.changes_after(before[1].version, 64).unwrap();
    assert_eq!(page.pruned_through, before[1].version);
    assert!(page.known, "the boundary itself can be continued from");
    assert_eq!(page.changes, before[2..]);
}

#[test]
fn a_card_that_expired_during_a_long_sleep_can_still_be_read_for_a_day() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(0);
    let owner = identity("direct", "s");
    let id = store
        .create(&owner, request(), 0)
        .unwrap()
        .record
        .elicitation_id;
    // The computer sleeps from Friday, before the deadline, to Monday.
    let awake = 3 * RETENTION_MS;
    let expired = store.sweep(awake).unwrap();
    assert_eq!(expired[0].answered_at_ms, Some(60_000));
    let last = awake + RETENTION_MS - 1;
    for now in [awake, last] {
        store.sweep(now).unwrap();
        for record in [
            store.get_owned(&owner.owner, &id, now).unwrap(),
            store.get_phone(&id, now).unwrap().unwrap(),
        ] {
            assert_eq!(record.state, State::Expired);
            assert_eq!(record.answered_at_ms, Some(60_000), "still its deadline");
        }
        let feed = store.answers(&owner.owner, 0, now).unwrap();
        assert_eq!(feed.records[0]["answered_at_ms"], 60_000);
    }
    store.sweep(last + 1).unwrap();
    assert!(store.get_phone(&id, last + 1).unwrap().is_none());
    let tombstone = store.answers(&owner.owner, 0, last + 1).unwrap();
    assert_eq!(tombstone.records[0]["settled_at"], awake);
}

#[test]
fn a_database_from_a_newer_version_is_used_unless_that_version_says_no() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(0);
    let filed = store.create(&identity("reserved:aft", "s"), request(), 0);
    let id = filed.unwrap().record.elicitation_id;
    drop(store);
    // A later release has prepared the database once more.
    let conn = scratch.sql();
    let step = conn
        .execute(
            "UPDATE cortexkit_schema_version SET version=version+1 \
             WHERE namespace='cingulate' AND version=(SELECT MAX(version) \
             FROM cortexkit_schema_version WHERE namespace='cingulate')",
            [],
        )
        .unwrap();
    assert_eq!(step, 1);
    let (store, _) = scratch.open(1);
    assert!(store.get_phone(&id, 1).unwrap().is_some());
    drop(store);
    let reopen = || ConsentStore::open(&scratch.descriptor, 1).map(drop);
    conn.execute(
        "UPDATE store_floor SET step=(SELECT MAX(version) FROM cortexkit_schema_version)",
        [],
    )
    .unwrap();
    assert!(matches!(
        reopen(),
        Err(cingulate_store::Error::Newer { .. })
    ));
    conn.execute("DROP TABLE store_floor", []).unwrap();
    assert!(matches!(
        reopen(),
        Err(cingulate_store::Error::Newer { .. })
    ));
}

/// As a newer version would have stored it.
fn add_unknown_member(conn: &Connection, table: &str, id: &str) {
    let changed = conn
        .execute(
            &format!(
                "UPDATE {table} SET record_json=json_set(record_json,'$.request.newer_member','x') \
                 WHERE elicitation_id=?1"
            ),
            [id],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

#[test]
fn a_card_from_a_newer_version_is_left_out_and_still_ends_at_its_deadline() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(0);
    let owner = identity("reserved:aft", "s");
    let file = |store: &ConsentStore| {
        store
            .create(&owner, request(), 0)
            .unwrap()
            .record
            .elicitation_id
    };
    let (newer, known) = (file(&store), file(&store));
    let conn = scratch.sql();
    add_unknown_member(&conn, "elicitation_records", &newer);
    let listed = |store: &ConsentStore| -> Vec<String> {
        let cards = store.open_cards().unwrap();
        cards
            .into_iter()
            .filter_map(|card| store.get_phone(&card.elicitation_id, 1).unwrap())
            .map(|card| card.elicitation_id)
            .collect()
    };
    assert_eq!(listed(&store), [known.as_str()]);
    assert!(store.get_phone(&newer, 1).unwrap().is_none());
    assert_eq!(
        store.answer(&newer, "allow_once", 1).unwrap().value,
        AnswerOutcome::NotFound
    );
    // A restart backfills notices and sweeps, neither of which may fail.
    conn.execute("DELETE FROM access_notices", []).unwrap();
    drop(store);
    let (store, _) = scratch.open(1);
    assert_eq!(listed(&store), [known.as_str()]);

    let expired: Vec<_> = store
        .sweep(60_000)
        .unwrap()
        .into_iter()
        .map(|card| card.elicitation_id)
        .collect();
    assert_eq!(expired, [known.as_str()]);
    let feed = store.answers(&owner.owner, 0, 60_000).unwrap();
    assert_eq!(
        feed.records[0],
        json!({"elicitation_id":newer,"state":"expired","settled_at":60_000})
    );
    assert_eq!(feed.records[1]["elicitation_id"], known);
    assert_eq!(store.outcomes(0, 60_000).unwrap().records.len(), 2);
    let hints = store.card_settled_pending_for_reader("aft", 64).unwrap();
    assert_eq!(hints.len(), 2);
    // A newer version finds its own card closed, with nothing lost.
    let row: (String, String, i64, String) = conn
        .query_row(
            "SELECT state,record_json->>'$.state',record_json->>'$.answeredAtMs', \
             record_json->>'$.request.newer_member' FROM elicitation_records WHERE elicitation_id=?1",
            [&newer],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        row,
        ("expired".into(), "expired".into(), 60_000, "x".into())
    );
}

#[test]
fn filing_again_replaces_a_card_from_a_newer_version() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(0);
    let owner = identity("direct", "s");
    let mut keyed = request();
    keyed.dedup_key = Some("again".into());
    let newer = store.create(&owner, keyed.clone(), 0).unwrap().record;
    let conn = scratch.sql();
    add_unknown_member(&conn, "elicitation_records", &newer.elicitation_id);
    let filed = store.create(&owner, keyed, 1).unwrap();
    assert!(filed.created);
    assert_ne!(filed.record.elicitation_id, newer.elicitation_id);
    let state: String = conn
        .query_row(
            "SELECT state FROM elicitation_records WHERE elicitation_id=?1",
            [&newer.elicitation_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "withdrawn");
}

#[test]
fn a_permission_request_from_a_newer_version_leaves_the_others_usable() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(0);
    let file = |key: &str| file_request(&store, key);
    let newer = file("newer").unwrap().record.elicitation_id;
    let known = file("known").unwrap().record.elicitation_id;
    let notices = store.access_notices(1).unwrap();
    add_unknown_member(&scratch.sql(), "access_asks", &newer);
    let open = store.access_pending().unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].elicitation_id, known);
    assert_eq!(
        store
            .access_pending_page(None, 16, false)
            .unwrap()
            .records
            .len(),
        1
    );
    assert!(store.access_get(&newer).unwrap().is_none());
    // The requester's retry is refused, not answered with a card nobody sees.
    assert_eq!(file("newer").unwrap_err().code(), "elicitation_store_error");
    // Its notice can still be finished.
    let body = store.access_notice_body(&notices[0]).unwrap().unwrap();
    store
        .access_notice_result(&notices[0], &body, "ok", 1)
        .unwrap();
    assert_eq!(store.access_notices(1).unwrap().len(), 1);
}

#[test]
fn an_unreadable_page_does_not_hide_the_next_session_from_either_check() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(0);
    let user = file_request(&store, "user").unwrap().record.elicitation_id;
    let newer = file_request(&store, "newer").unwrap().record.elicitation_id;
    let known = file_request(&store, "known").unwrap().record.elicitation_id;
    let db = scratch.sql();
    db.execute("UPDATE access_asks SET state='pending:head', record_json=json_set(record_json,'$.state','pending:head') WHERE elicitation_id<>?1", [&user]).unwrap();
    add_unknown_member(&db, "access_asks", &newer);
    for heads_only in [true, false] {
        let start = (!heads_only).then_some(user.as_str());
        let page = store.access_pending_page(start, 1, heads_only).unwrap();
        assert!(page.records.is_empty());
        assert_eq!(page.after.as_deref(), Some(newer.as_str()));
        let next = store
            .access_pending_page(page.after.as_deref(), 1, heads_only)
            .unwrap();
        assert_eq!(next.records[0].elicitation_id, known);
    }
}

#[test]
fn a_waiting_notice_follows_its_card_when_it_is_refreshed() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(0);
    let owner = identity("direct", "s");
    let mut keyed = request();
    keyed.dedup_key = Some("again".into());
    let filed = store.create(&owner, keyed.clone(), 0).unwrap().record;
    let notice = store.access_notices(0).unwrap().remove(0);
    let deadline = || {
        let raw = store.access_notice_body(&notice).unwrap().unwrap();
        serde_json::from_str::<Value>(&raw).unwrap()["fields"]["expires_at_ms"].clone()
    };
    assert_eq!(deadline(), json!(60_000));
    let refreshed = store.create(&owner, keyed.clone(), 50_000).unwrap();
    assert_eq!(refreshed.record.elicitation_id, filed.elicitation_id);
    assert_eq!(deadline(), json!(110_000));

    // Once sent, a refresh neither sends it again nor brings its text back.
    let body = store.access_notice_body(&notice).unwrap().unwrap();
    store
        .access_notice_result(&notice, &body, "ok", 50_000)
        .unwrap();
    store.create(&owner, keyed, 60_000).unwrap();
    assert!(store.access_notices(60_000).unwrap().is_empty());
    assert_eq!(notices(&scratch.sql())[0].2, "");
}

#[test]
fn a_reply_for_the_old_deadline_leaves_the_new_notice_waiting() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(0);
    let owner = identity("direct", "s");
    let mut keyed = request();
    keyed.dedup_key = Some("again".into());
    store.create(&owner, keyed.clone(), 0).unwrap();
    let notice = store.access_notices(0).unwrap().remove(0);
    let sent = store.access_notice_body(&notice).unwrap().unwrap();
    store.create(&owner, keyed, 1_000).unwrap();
    for reply in ["transport", "ok"] {
        store
            .access_notice_result(&notice, &sent, reply, 1_000)
            .unwrap();
        let due = store.access_notices(1_000).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].attempts, 0);
        let body = store.access_notice_body(&due[0]).unwrap().unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["fields"]["expires_at_ms"],
            61_000
        );
    }
}

#[test]
fn work_put_off_by_a_clock_that_was_ahead_is_due_again() {
    let hours = 3 * 60 * 60 * 1000;
    let now = 10 * RETENTION_MS;
    let scratch = Scratch::new();
    let (store, _) = scratch.open(now + hours);
    let owner = identity("direct", "s");
    store.create(&owner, request(), now + hours).unwrap();
    let notice = store.access_notices(now + hours).unwrap().remove(0);
    let body = store.access_notice_body(&notice).unwrap().unwrap();
    store
        .access_notice_result(&notice, &body, "transport", now + hours)
        .unwrap();
    let conn = scratch.sql();
    conn.execute(
        "INSERT INTO grant_card_outbox(grant_id,elicitation_id,container,retry_at_ms) VALUES ('g','el',X'00',?1)",
        [now + hours + 60_000],
    )
    .unwrap();
    let revoke = store
        .enqueue_grant_revoke("plexus", "grant", None, now + hours)
        .unwrap();
    let event = revoke.event;
    store.grant_revoke_published(&event, now + hours).unwrap();
    let due = |now: i64| {
        store.sweep(now).unwrap();
        (
            store.access_notices(now).unwrap().len(),
            store.next_pending_grant(now).unwrap().unwrap().retry_at_ms <= now,
            store.grant_revokes_due(now - RETENTION_MS).unwrap().len(),
        )
    };
    assert_eq!(due(now + hours), (0, false, 0));
    // The clock is corrected.
    assert_eq!(due(now), (1, true, 1));
    // From now on the ordinary waiting times count again.
    store
        .access_notice_result(&notice, &body, "transport", now)
        .unwrap();
    store.grant_revoke_published(&event, now).unwrap();
    assert_eq!(due(now + 1), (0, true, 0));
}
