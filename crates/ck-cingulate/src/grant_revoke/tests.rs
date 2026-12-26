use super::*;
use std::sync::atomic::{AtomicBool, AtomicI64};

struct TestClock(AtomicI64);

#[async_trait]
impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::Relaxed)
    }
    async fn sleep_until(&self, _: i64) {
        panic!("the sweep timer is disabled");
    }
}

#[derive(Default)]
struct Publisher {
    calls: StdMutex<Vec<GrantRevoke>>,
    fail: AtomicBool,
    published: tokio::sync::Notify,
}

impl Publisher {
    async fn wait_for_calls(&self, count: usize) {
        tokio::time::timeout(Duration::from_millis(1), async {
            while self.calls.lock().unwrap().len() < count {
                self.published.notified().await;
            }
        })
        .await
        .expect("outbox should publish without waiting for another timer tick");
    }
}

#[async_trait]
impl GrantRevokePublisher for Publisher {
    async fn publish(&self, event: &GrantRevoke) -> Result<(), String> {
        self.calls.lock().unwrap().push(event.clone());
        self.published.notify_one();
        if self.fail.load(Ordering::Relaxed) {
            Err("fake publish failure".into())
        } else {
            Ok(())
        }
    }
}

/// The vault, in a version that can remove a permission on all computers.
struct Vault;

#[async_trait]
impl permissions::PermissionsRuntime for Vault {
    async fn catalog(&self) -> Result<permissions::PermissionsCatalog, String> {
        let provides = [CAPABILITY, permissions_fleet::CAPABILITY];
        let vault = json!({"module_id":"claustrum", "ready":true, "roles":[], "control_ops":[],
            "capabilities":{"provides":provides, "requires":[], "must_never_reach":[]}});
        Ok(permissions::PermissionsCatalog {
            list: serde_json::from_value(json!({"generation":1, "modules":[vault]})).unwrap(),
            complete: None,
        })
    }
    async fn call(
        &self,
        _: &str,
        _: &str,
        _: Value,
    ) -> Result<Value, permissions::PermissionsCallError> {
        panic!("a recorded confirmation needs no call");
    }
}

async fn setup() -> (tempfile::TempDir, Handler, Arc<TestClock>, Arc<Publisher>) {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(TestClock(AtomicI64::new(100)));
    let handler = Handler::new(Options {
        clock: clock.clone(),
        sweep_timer: false,
        data_home: dir.path().to_str().unwrap().into(),
        ..Options::default()
    });
    handler
        .try_open(&storage_descriptor(None, dir.path().to_str().unwrap()))
        .await
        .unwrap();
    let publisher = Arc::new(Publisher::default());
    handler.set_grant_revoke_publisher(publisher.clone());
    (dir, handler, clock, publisher)
}

#[tokio::test(start_paused = true)]
async fn a_stored_removal_goes_out_when_its_request_ends_early() {
    let (_dir, handler, _, publisher) = setup().await;
    let stored = handler
        .store_grant_revoke("aft", "grt", None, false)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(publisher.calls.lock().unwrap().is_empty());
    drop(stored);
    publisher.wait_for_calls(1).await;
}

#[tokio::test]
async fn retries_wait_for_every_direct_call_for_the_same_removal() {
    let (_dir, handler, clock, publisher) = setup().await;
    let hold = |checked| handler.store_grant_revoke("aft", "grt", None, checked);
    let first = hold(false).await.unwrap();
    let second = hold(true).await.unwrap();
    handler
        .republish_grant_revokes(clock.now_ms())
        .await
        .unwrap();
    assert!(publisher.calls.lock().unwrap().is_empty());
    second.send().await;
    handler
        .republish_grant_revokes(clock.now_ms())
        .await
        .unwrap();
    assert!(publisher.calls.lock().unwrap().is_empty());
    first.send().await;
    let sent = publisher.calls.lock().unwrap();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].check, Some(RevokeCheck::Device));
}

#[tokio::test]
async fn a_replacement_waits_for_the_direct_call_on_the_same_row() {
    let (_dir, handler, clock, publisher) = setup().await;
    handler
        .queue_grant_revoke("aft", "grt", None, false)
        .await
        .unwrap();
    let first = publisher.calls.lock().unwrap()[0].clone();

    // The permission was given again after the first request. The second
    // request reuses the pending event while its direct call is in progress.
    clock.0.store(200, Ordering::Relaxed);
    let held = handler
        .store_grant_revoke("aft", "grt", None, false)
        .await
        .unwrap();
    let confirmation = json!({"revoke_id":first.revoke_id, "grant_id":"grt",
        "outcome":"kept_regranted", "applied_at_ms":150});
    handler
        .record_grant_revoke_confirmation("aft", &serde_json::to_vec(&confirmation).unwrap())
        .await
        .unwrap();
    let pending = handler
        .with_store(|store| store.grant_revokes_due(i64::MAX))
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    let replacement = &pending[0].event;
    assert_ne!(replacement.revoke_id, first.revoke_id);
    assert_eq!(replacement.requested_at_ms, 200);
    handler
        .republish_grant_revokes(clock.now_ms())
        .await
        .unwrap();
    assert_eq!(publisher.calls.lock().unwrap().len(), 1);

    held.send().await;
    assert_eq!(
        publisher.calls.lock().unwrap().len(),
        2,
        "release sends the replacement without waiting for a retry"
    );
    handler
        .republish_grant_revokes(clock.now_ms())
        .await
        .unwrap();
    assert_eq!(
        publisher.calls.lock().unwrap().as_slice(),
        [first, replacement.clone()]
    );
}

#[tokio::test]
async fn wrong_module_confirmation_is_dropped_and_unknown_outcome_confirms() {
    let (_dir, handler, _, publisher) = setup().await;
    handler
        .queue_grant_revoke("aft", "grt", None, false)
        .await
        .unwrap();
    let event = publisher.calls.lock().unwrap()[0].clone();
    let body = serde_json::to_vec(&json!({"revoke_id":event.revoke_id, "grant_id":"grt",
        "outcome":"future_outcome", "applied_at_ms":101}))
    .unwrap();
    let pending = || handler.with_store(ConsentStore::pending_grant_revokes);
    handler
        .record_grant_revoke_confirmation("broca", &body)
        .await
        .unwrap();
    assert_eq!(pending().await.unwrap()["aft"]["grt"], 100);
    handler
        .record_grant_revoke_confirmation("aft", &body)
        .await
        .unwrap();
    assert!(pending().await.unwrap().is_empty());
}

#[tokio::test]
async fn claustrum_confirmation_clears_pending_revoke() {
    let (_dir, handler, _, publisher) = setup().await;
    handler
        .queue_grant_revoke("claustrum", "grt", None, false)
        .await
        .unwrap();
    let event = publisher.calls.lock().unwrap()[0].clone();
    let body = serde_json::to_vec(&json!({"revoke_id":event.revoke_id, "grant_id":"grt",
        "outcome":"revoked", "applied_at_ms":101}))
    .unwrap();
    assert_eq!(
        handler
            .with_store(ConsentStore::pending_grant_revokes)
            .await
            .unwrap()["claustrum"]["grt"],
        100
    );
    handler
        .record_confirmation_from_holder("claustrum", &body)
        .await
        .unwrap();
    assert!(handler
        .with_store(ConsentStore::pending_grant_revokes)
        .await
        .unwrap()
        .is_empty());
}

/// The vault recorded the requests it reads and the confirmations it publishes.
/// Approvals must send the same requests and settle a removal from each
/// confirmation, so that neither side only passes against its own samples.
#[tokio::test]
async fn vault_recorded_requests_and_confirmations_settle_each_removal() {
    let cases: BTreeMap<String, Value> = serde_json::from_str(include_str!(
        "../../tests/fixtures/claustrum-grant-revoke-v1/cases.json"
    ))
    .unwrap();
    assert_eq!(cases.len(), 9);
    for (name, case) in cases {
        let (_dir, handler, clock, publisher) = setup().await;
        handler.set_permissions_runtime(Arc::new(Vault));
        let request = &case["request"]["body"];
        let id = request["grant_id"].as_str().unwrap();
        let requested_at_ms = request["requested_at_ms"].as_i64().unwrap();
        clock.0.store(requested_at_ms, Ordering::Relaxed);
        let mut row = json!({"id":id});
        if let Some(at) = request.get("granted_at_ms") {
            row["granted_at_ms"] = at.clone();
        }
        let fleet = request.get("fleet").map(|fleet| {
            row["fleet"] = json!({"grant_id":fleet["grant_id"], "record_digest":"2".repeat(64),
                "row_key":fleet["row_key"], "computers":["3".repeat(32)]});
            permissions_fleet::Fleet::from_row(&row)
                .unwrap()
                .snapshot("claustrum", id, row.clone())
        });
        handler
            .inner
            .grant_revokes
            .observe_page("claustrum", 0, std::slice::from_ref(&row), false);
        handler
            .queue_grant_revoke(
                "claustrum",
                id,
                fleet.as_ref().map(|row| (row, true)),
                request.get("check").is_some(),
            )
            .await
            .unwrap();
        let sent = serde_json::to_value(&publisher.calls.lock().unwrap()[0]).unwrap();
        let mut expected = request.clone();
        expected["revoke_id"] = sent["revoke_id"].clone();
        assert_eq!(sent, expected, "{name}");

        let subject = case["confirmation"]["subject"].as_str().unwrap();
        assert_eq!(
            subject, "event.claustrum.grant_revoke_applied.v1.cingulate",
            "{name}"
        );
        let mut confirmation = case["confirmation"]["body"].clone();
        confirmation["revoke_id"] = sent["revoke_id"].clone();
        handler
            .record_confirmation_from_holder(
                "claustrum",
                &serde_json::to_vec(&confirmation).unwrap(),
            )
            .await
            .unwrap();
        assert!(
            handler
                .with_store(ConsentStore::pending_grant_revokes)
                .await
                .unwrap()
                .is_empty(),
            "{name}"
        );
        let kept = handler
            .with_store(ConsentStore::fleet_revoke_rows)
            .await
            .unwrap();
        assert_eq!(kept.len(), usize::from(fleet.is_some()), "{name}");
        for row in kept {
            assert_eq!(
                row.fleet_error_code.as_deref(),
                confirmation["fleet_error"]["code"].as_str(),
                "{name}"
            );
            assert_eq!(
                row.record.map(|record| record.digest).as_deref(),
                confirmation["fleet_revoke"]["digest"].as_str(),
                "{name}"
            );
        }
    }
}

/// The vault lists some of a bot's rights as rows of their own, for example starting
/// test runs. Such a row's id is the id of the bot's main row with a suffix.
#[tokio::test]
async fn a_bots_main_row_and_its_further_rows_are_removed_by_their_exact_ids() {
    let recorded = include_str!("../../tests/fixtures/claustrum-start-row-v1/cases.json");
    remove_recorded_rows(recorded, "list-before", 5).await;
    let recorded = include_str!("../../tests/fixtures/claustrum-delete-comments-v1/cases.json");
    remove_recorded_rows(recorded, "before-remove", 1).await;
}

async fn remove_recorded_rows(recorded: &str, list: &str, removals: usize) {
    let cases: Vec<Value> = serde_json::from_str(recorded).unwrap();
    assert_eq!(cases[0]["case"], list);
    let listed = cases[0]["reply"]["result"]["grants"].as_array().unwrap();
    let events: Vec<_> = cases
        .iter()
        .filter(|case| case.get("event").is_some())
        .collect();
    assert_eq!(events.len(), removals);
    for case in events {
        let name = &case["case"];
        let (_dir, handler, clock, publisher) = setup().await;
        let mut expected = case["event"].clone();
        let id = expected["grant_id"].as_str().unwrap().to_owned();
        let asked_at = expected["requested_at_ms"].as_i64().unwrap();
        clock.0.store(asked_at, Ordering::Relaxed);
        let mut rows = listed.clone();
        let row = rows.iter_mut().find(|row| row["id"] == id).unwrap();
        // In one recorded event, somebody asks before the permission was given. From the
        // list a person can only remove what is there, so the later time goes out.
        let granted_at = row["granted_at_ms"].as_i64().unwrap();
        expected["requested_at_ms"] = json!(asked_at.max(granted_at));
        // Every recorded scenario has its own grants.
        if let Some(fleet) = expected.get("fleet") {
            row["fleet"]["grant_id"] = fleet["grant_id"].clone();
        }
        let row = row.clone();
        let fleet = permissions_fleet::Fleet::from_row(&row)
            .map(|fleet| fleet.snapshot("claustrum", &id, row.clone()));
        handler
            .inner
            .grant_revokes
            .observe_page("claustrum", 0, &rows, false);
        handler
            .queue_grant_revoke(
                "claustrum",
                &id,
                fleet
                    .as_ref()
                    .map(|row| (row, expected.get("fleet").is_some())),
                false,
            )
            .await
            .unwrap();
        let sent = serde_json::to_value(&publisher.calls.lock().unwrap()[0]).unwrap();
        // For information only, so the recorded events leave it out.
        expected["granted_at_ms"] = row["granted_at_ms"].clone();
        expected["revoke_id"] = sent["revoke_id"].clone();
        assert_eq!(sent, expected, "{name}");

        let waiting = || handler.with_store(ConsentStore::pending_grant_revokes);
        // The other row of the bot isn't marked as waiting for its removal. The page shows
        // when the person asked, also where a later time went out.
        let only = BTreeMap::from([("claustrum".to_owned(), [(id.clone(), asked_at)].into())]);
        assert_eq!(waiting().await.unwrap(), only, "{name}");
        let mut confirmation = case["confirmation"].clone();
        confirmation["revoke_id"] = sent["revoke_id"].clone();
        handler
            .record_confirmation_from_holder(
                "claustrum",
                &serde_json::to_vec(&confirmation).unwrap(),
            )
            .await
            .unwrap();
        assert!(waiting().await.unwrap().is_empty(), "{name}");
    }
}

#[tokio::test]
async fn unlisted_holder_confirmation_is_dropped() {
    let (_dir, handler, _, publisher) = setup().await;
    handler
        .queue_grant_revoke("basal", "grt", None, false)
        .await
        .unwrap();
    let event = publisher.calls.lock().unwrap()[0].clone();
    let body = serde_json::to_vec(&json!({"revoke_id":event.revoke_id, "grant_id":"grt",
        "outcome":"revoked", "applied_at_ms":101}))
    .unwrap();
    handler
        .record_confirmation_from_holder("basal", &body)
        .await
        .unwrap();
    assert_eq!(
        handler
            .with_store(ConsentStore::pending_grant_revokes)
            .await
            .unwrap()["basal"]["grt"],
        100
    );
}

#[test]
fn confirmation_holders_match_bus_consumer_filters() {
    use std::collections::BTreeSet;
    let consumer = cortexkit_bus_naming::EVENT_CONSUMERS
        .iter()
        .find(|consumer| {
            consumer.durable == CONFIRMATION_DURABLE && consumer.module_id == MODULE_ID
        })
        .expect("confirmation consumer must exist");
    let publishers: BTreeSet<_> = consumer
        .filter_subjects
        .iter()
        .map(|filter| {
            let token = filter
                .strip_prefix("event.")
                .and_then(|s| s.strip_suffix(".grant_revoke_applied.v1.cingulate"))
                .expect("confirmation filter must be literal and addressed to cingulate");
            assert!(!token.is_empty() && !token.contains(['.', '*', '>']));
            token
        })
        .collect();
    assert_eq!(publishers.len(), consumer.filter_subjects.len());
    assert_eq!(publishers, CONFIRMATION_HOLDERS.into_iter().collect());
}

#[tokio::test]
async fn fleet_confirmation_binds_signed_removal_to_its_snapshot() {
    let (_dir, handler, _, publisher) = setup().await;
    let snapshot = FleetRevokeRow {
        module: "plexus".into(),
        row_id: "provider-row".into(),
        grant_id: "a".repeat(32),
        row_key: "computer|connection:example|*".into(),
        row: json!({"id":"provider-row","granted_at_ms":50}),
        revoke_id: None,
        confirmed: false,
        record: None,
        completion: None,
        fleet_error_code: None,
        requested_at_ms: None,
    };
    handler
        .queue_grant_revoke("plexus", "provider-row", Some((&snapshot, true)), false)
        .await
        .unwrap();
    let event = publisher.calls.lock().unwrap()[0].clone();
    let mut confirmation = json!({
        "revoke_id":event.revoke_id, "grant_id":"provider-row", "outcome":"revoked", "applied_at_ms":101,
        "fleet_revoke":{"id":"b".repeat(32),"digest":"c".repeat(64)}
    });
    let read = || handler.with_store(ConsentStore::fleet_revoke_rows);
    handler
        .record_grant_revoke_confirmation("broca", &serde_json::to_vec(&confirmation).unwrap())
        .await
        .unwrap();
    assert!(read().await.unwrap()[0].record.is_none());
    handler
        .record_grant_revoke_confirmation("plexus", &serde_json::to_vec(&confirmation).unwrap())
        .await
        .unwrap();
    let recorded = read().await.unwrap().pop().unwrap().record.unwrap();
    assert_eq!(json!(recorded), confirmation["fleet_revoke"]);
    confirmation["fleet_revoke"]["id"] = json!("d".repeat(32));
    handler
        .record_grant_revoke_confirmation("plexus", &serde_json::to_vec(&confirmation).unwrap())
        .await
        .unwrap();
    assert_eq!(read().await.unwrap()[0].record.as_ref(), Some(&recorded));
}

/// The clock was a day ahead when the permission was given, and is right again.
#[tokio::test]
async fn a_removal_counts_for_a_permission_dated_later_than_the_request() {
    let (_dir, handler, clock, publisher) = setup().await;
    let given = clock.now_ms() + 86_400_000;
    let snapshot = FleetRevokeRow {
        module: "plexus".into(),
        row_id: "row".into(),
        grant_id: "a".repeat(32),
        row_key: "computer|connection:example|*".into(),
        row: json!({"id":"row","granted_at_ms":given}),
        revoke_id: None,
        confirmed: false,
        record: None,
        completion: None,
        fleet_error_code: None,
        requested_at_ms: None,
    };
    handler
        .queue_grant_revoke("plexus", "row", Some((&snapshot, true)), false)
        .await
        .unwrap();
    let sent = publisher.calls.lock().unwrap()[0].clone();
    assert_eq!(sent.granted_at_ms, Some(given));
    assert_eq!(sent.requested_at_ms, given, "or its holder keeps it");
}

#[tokio::test(start_paused = true)]
async fn republish_retries_unpublished_revokes_then_waits_24_hours_after_ack() {
    let (_dir, handler, clock, publisher) = setup().await;
    publisher.fail.store(true, Ordering::Relaxed);
    handler
        .queue_grant_revoke("aft", "grt", None, false)
        .await
        .unwrap();
    handler.start_grant_revoke_tasks();
    publisher.wait_for_calls(2).await;
    let first = publisher.calls.lock().unwrap()[0].clone();
    let start_calls = publisher.calls.lock().unwrap().len();
    assert_eq!(
        start_calls, 2,
        "outbox retries an unpublished row on startup"
    );
    publisher.fail.store(false, Ordering::Relaxed);
    tokio::time::advance(Duration::from_secs(29)).await;
    tokio::task::yield_now().await;
    assert_eq!(publisher.calls.lock().unwrap().len(), start_calls);
    let published_at = 30_100;
    clock.0.store(published_at, Ordering::Relaxed);
    tokio::time::advance(Duration::from_secs(1)).await;
    publisher.wait_for_calls(3).await;
    assert_eq!(
        publisher.calls.lock().unwrap().as_slice(),
        [&first, &first, &first].map(Clone::clone)
    );

    let one_day = 86_400_000;
    clock.0.store(published_at + one_day - 1, Ordering::Relaxed);
    handler
        .republish_grant_revokes(clock.now_ms())
        .await
        .unwrap();
    assert_eq!(publisher.calls.lock().unwrap().len(), 3);
    clock.0.store(published_at + one_day, Ordering::Relaxed);
    handler
        .republish_grant_revokes(clock.now_ms())
        .await
        .unwrap();
    assert_eq!(
        publisher.calls.lock().unwrap().as_slice(),
        [first.clone(), first.clone(), first.clone(), first]
    );
    handler.inner.stopping.send_replace(true);
}

#[tokio::test]
async fn checked_revoke_event_and_its_republish_carry_the_device_check() {
    let (_dir, handler, clock, publisher) = setup().await;
    handler
        .queue_grant_revoke("plexus", "deny", None, true)
        .await
        .unwrap();
    handler
        .queue_grant_revoke("aft", "allow", None, false)
        .await
        .unwrap();
    let sent = publisher.calls.lock().unwrap().clone();
    assert_eq!(serde_json::to_value(&sent[0]).unwrap()["check"], "device");
    assert!(serde_json::to_value(&sent[1])
        .unwrap()
        .get("check")
        .is_none());
    clock.0.store(100 + 86_400_000, Ordering::Relaxed);
    handler
        .republish_grant_revokes(clock.now_ms())
        .await
        .unwrap();
    let calls = publisher.calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 4);
    let republished = calls[2..]
        .iter()
        .find(|event| event.grant_id == "deny")
        .unwrap();
    assert_eq!(republished, &sent[0]);
    assert_eq!(republished.check, Some(RevokeCheck::Device));
}

#[tokio::test]
async fn check_required_outcome_confirms_and_clears_the_pending_revoke() {
    let (_dir, handler, _, publisher) = setup().await;
    handler
        .queue_grant_revoke("plexus", "deny", None, false)
        .await
        .unwrap();
    let event = publisher.calls.lock().unwrap()[0].clone();
    let body = serde_json::to_vec(&json!({"revoke_id":event.revoke_id, "grant_id":"deny",
        "outcome":"check_required", "applied_at_ms":101}))
    .unwrap();
    handler
        .record_grant_revoke_confirmation("plexus", &body)
        .await
        .unwrap();
    assert!(handler
        .with_store(ConsentStore::pending_grant_revokes)
        .await
        .unwrap()
        .is_empty());
}
