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
        record: None,
        completion: None,
        fleet_error_code: None,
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
