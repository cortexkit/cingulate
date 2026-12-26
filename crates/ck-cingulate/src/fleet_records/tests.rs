use std::{collections::BTreeMap, sync::Mutex as StdMutex};

use cingulate_grant::{
    Action, Decision, Effect, GrantInput, GrantPayload, Holder, RowInput, SecretDestination,
    SecretKind, Subject, SubjectKind,
};
use cortexkit_fleet_records::{
    encode_container, encode_list_container, fingerprint, list_signing_input, signing_input,
    verify, Computers, Context, DenyLift, DeviceKey, Grant, KeyBook, Kind, LiftedDeny,
    SettingSubject, Signer,
};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};

use cingulate_decode::SignedGrant;

use super::*;
use crate::{Clock, Options};

const NOW: i64 = 1_800_000_000_000;
const GRANT_ID: &str = "abcdef01000000000000000000000000";

#[derive(Default)]
struct FakeBucket(StdMutex<FakeState>);

#[derive(Default)]
struct FakeState {
    /// Which creation of the bucket this is. Revisions start again in the next one.
    creation: u64,
    values: BTreeMap<String, (u64, Vec<u8>)>,
    down: bool,
    no_identity: bool,
    grant_writes: usize,
    setting_writes: usize,
    racing_write: Option<Vec<u8>>,
    /// Replace the bucket after the next read; the new one holds this value.
    replacement: Option<(u64, Vec<u8>)>,
    lost_answer: Option<LostAnswer>,
}

#[derive(Clone, Copy, PartialEq)]
enum LostAnswer {
    Stored,
    NotStored,
}

struct FakePosition {
    creation: u64,
    key: String,
    revision: Option<u64>,
}

#[async_trait]
impl RecordsBucket for FakeBucket {
    async fn read(&self, key: &str) -> Result<RecordsRead, Error> {
        let mut state = self.0.lock().unwrap();
        if state.down {
            return Err(Error::Nats("offline".into()));
        }
        if state.no_identity {
            return Err(Error::NoBucketIdentity {
                bucket: FLEET_RECORDS_BUCKET.into(),
                reason: "the hub is not named",
            });
        }
        let entry = state.values.get(key);
        let read = RecordsRead {
            value: entry.map(|(_, value)| value.clone()),
            position: RecordsPosition::new(FakePosition {
                creation: state.creation,
                key: key.to_owned(),
                revision: entry.map(|(revision, _)| *revision),
            }),
        };
        if let Some(entry) = state.replacement.take() {
            state.creation += 1;
            state.values = BTreeMap::from([(key.to_owned(), entry)]);
        }
        Ok(read)
    }

    async fn create_or_same(&self, key: &str, value: &[u8]) -> Result<CreateOutcome, Error> {
        let mut state = self.0.lock().unwrap();
        state.grant_writes += 1;
        if state.down {
            return Err(Error::Nats("offline".into()));
        }
        Ok(match state.values.get(key) {
            Some((revision, stored)) if stored == value => CreateOutcome::AlreadyPresent {
                revision: *revision,
            },
            Some((revision, _)) => CreateOutcome::Conflict {
                stored_revision: *revision,
            },
            None => {
                state.values.insert(key.to_owned(), (1, value.to_vec()));
                CreateOutcome::Created { revision: 1 }
            }
        })
    }

    async fn update_at(&self, position: &RecordsPosition, value: &[u8]) -> Result<(), Error> {
        let FakePosition {
            creation,
            key,
            revision,
        } = position.get().expect("a position from this bucket");
        let mut state = self.0.lock().unwrap();
        state.setting_writes += 1;
        let next = revision.unwrap_or(0) + 1;
        if let Some(other) = state.racing_write.take() {
            state.values.insert(key.clone(), (next, other));
        }
        if state.creation != *creation {
            return Err(Error::BucketReplaced {
                bucket: FLEET_RECORDS_BUCKET.into(),
            });
        }
        if state.values.get(key).map(|(revision, _)| *revision) != *revision {
            return Err(Error::WrongLastRevision);
        }
        let lost = state.lost_answer.take();
        if lost != Some(LostAnswer::NotStored) {
            state.values.insert(key.clone(), (next, value.to_vec()));
        }
        match lost {
            Some(_) => Err(Error::WriteOutcomeUnknown {
                bucket: FLEET_RECORDS_BUCKET.into(),
                key: key.clone(),
            }),
            None => Ok(()),
        }
    }
}

fn stamp(harness: &str, module: Option<&str>, app: Option<&str>) -> Stamp {
    let principal = module.map_or(Principal::Direct, |module_id| Principal::Reserved {
        module_id: module_id.into(),
    });
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: MODULE_ID.into(),
            },
            BindIdentity::new(harness, "ignored"),
        )
        .with_principal(principal)
        .with_peer(RouteBindPeer::new().with_operator_app(app.map(|app| OperatorApp::new(app, 1)))),
    )
}

fn desktop() -> Stamp {
    stamp("desktop", None, Some("alfonso-desktop"))
}

fn paired(surface: &str) -> Stamp {
    stamp(
        &format!("fed-{surface}:{}", "ab".repeat(16)),
        Some("callosum"),
        None,
    )
}

struct TestClock(tokio::time::Instant);

#[async_trait]
impl Clock for TestClock {
    fn now_ms(&self) -> i64 {
        NOW + self.0.elapsed().as_millis() as i64
    }
    async fn sleep_until(&self, _: i64) {
        panic!("sweep timer is disabled")
    }
}

async fn open(dir: &tempfile::TempDir, clock: Arc<dyn Clock>) -> Handler {
    let handler = Handler::new(Options {
        clock,
        sweep_timer: false,
        ..Options::default()
    });
    handler
        .try_open(&cingulate_store::storage_descriptor(
            None,
            dir.path().to_str().unwrap(),
        ))
        .await
        .unwrap();
    handler
}

async fn approve(handler: &Handler) -> Vec<u8> {
    approval(handler).await.0
}

async fn approval(handler: &Handler) -> (Vec<u8>, Value) {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/grant-card-v1/cases.json"
    ))
    .unwrap();
    let example = &vectors["approvals"]["p256"];
    let guard = stamp("filer", Some("plexus"), None);
    let mut request = example["file"]["params"].clone();
    // The sample's record names a computer as its issuer, as only the first
    // samples did. Nothing can publish such a record again.
    let record = URL_SAFE_NO_PAD
        .decode(request["grant"]["record_b64url"].as_str().unwrap())
        .unwrap();
    let mut record: Value = serde_json::from_slice(&record).unwrap();
    record["issuer"] = "plexus".into();
    request["grant"]["record_b64url"] = URL_SAFE_NO_PAD.encode(record.to_string()).into();
    let filed = handler
        .dispatch(&guard, "consent.request", request)
        .await
        .unwrap();
    let mut approve = example["approve"]["params"].clone();
    approve["elicitationId"] = filed["elicitation_id"].clone();
    let answered = handler
        .dispatch(&desktop(), "consent.answer", approve.clone())
        .await
        .unwrap();
    assert_eq!(answered["ok"], true);
    let read = handler
        .dispatch(&guard, "consent.get", filed)
        .await
        .unwrap();
    let container = URL_SAFE_NO_PAD
        .decode(read["grant_container_b64url"].as_str().unwrap())
        .unwrap();
    (container, approve)
}

fn outbox(dir: &tempfile::TempDir) -> (String, Option<i64>, i64, u32, Vec<u8>) {
    let db = cingulate_store::sqlite_store_path(dir.path().to_str().unwrap(), "ck-cingulate");
    rusqlite::Connection::open(db).unwrap().query_row(
        "SELECT state, published_at_ms, retry_at_ms, failed_attempts, container FROM grant_card_outbox WHERE grant_id=?1",
        [GRANT_ID], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
    ).unwrap()
}

async fn wait_for(dir: &tempfile::TempDir, state: &str, failures: u32) {
    tokio::time::timeout(Duration::from_millis(100), async {
        loop {
            let row = outbox(dir);
            if row.0 == state && row.3 == failures {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("grant outbox should reach the requested state promptly");
}

#[tokio::test(start_paused = true)]
async fn approval_wakes_idle_publisher_and_writes_exact_owner_container() {
    let dir = tempfile::tempdir().unwrap();
    let handler = open(&dir, Arc::new(TestClock(tokio::time::Instant::now()))).await;
    let hub = Arc::new(FakeBucket::default());
    handler.start_records_publisher(hub.clone());
    tokio::time::sleep(Duration::from_millis(10)).await;
    let container = approve(&handler).await;
    wait_for(&dir, "published", 0).await;
    let row = outbox(&dir);
    assert!(row.1.unwrap() >= NOW);
    assert_eq!(row.4, container);
    let hub = hub.0.lock().unwrap();
    assert_eq!(hub.values[&format!("grant.{GRANT_ID}")], (1, container));
    assert_eq!(hub.grant_writes, 1);
}

#[tokio::test(start_paused = true)]
async fn startup_accepts_identical_grant_but_preserves_conflicting_bytes() {
    for different in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let handler = open(&dir, Arc::new(TestClock(tokio::time::Instant::now()))).await;
        let container = approve(&handler).await;
        let hub = Arc::new(FakeBucket::default());
        let key = format!("grant.{GRANT_ID}");
        let stored = if different {
            b"existing grant".to_vec()
        } else {
            container.clone()
        };
        hub.0
            .lock()
            .unwrap()
            .values
            .insert(key.clone(), (11, stored.clone()));
        handler.start_records_publisher(hub.clone());
        wait_for(&dir, if different { "conflict" } else { "published" }, 0).await;
        let row = outbox(&dir);
        assert_eq!(row.1.is_none(), different);
        assert_eq!(row.4, container);
        assert_eq!(hub.0.lock().unwrap().values[&key], (11, stored));
    }
}

#[tokio::test(start_paused = true)]
async fn grant_outbox_recovers_after_outage_and_preserves_retry_time_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(TestClock(tokio::time::Instant::now()));
    let handler = open(&dir, clock.clone()).await;
    let container = approve(&handler).await;
    let hub = Arc::new(FakeBucket::default());
    hub.0.lock().unwrap().down = true;
    handler.start_records_publisher(hub.clone());
    wait_for(&dir, "unpublished", 1).await;
    tokio::time::advance(Duration::from_secs(1)).await;
    wait_for(&dir, "unpublished", 2).await;
    let retry_at = outbox(&dir).2;
    handler.inner.stopping.send_replace(true);
    drop(handler);
    let restarted = open(&dir, clock.clone()).await;
    hub.0.lock().unwrap().down = false;
    restarted.start_records_publisher(hub.clone());
    tokio::time::sleep(Duration::from_millis(
        (retry_at - clock.now_ms() - 10) as u64,
    ))
    .await;
    assert_eq!(hub.0.lock().unwrap().grant_writes, 2);
    tokio::time::advance(Duration::from_millis(10)).await;
    wait_for(&dir, "published", 2).await;
    let row = outbox(&dir);
    assert!(row.1.unwrap() >= retry_at);
    assert_eq!(row.4, container);
    let hub = hub.0.lock().unwrap();
    assert_eq!(hub.grant_writes, 3);
    assert_eq!(hub.values[&format!("grant.{GRANT_ID}")].1, container);
}

#[tokio::test(start_paused = true)]
async fn a_record_past_its_delivery_deadline_leaves_the_queue_for_good() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(TestClock(tokio::time::Instant::now()));
    let handler = open(&dir, clock.clone()).await;
    let container: Value = serde_json::from_slice(&approve(&handler).await).unwrap();
    let deadline = container["record"]["deliver_until_ms"].as_i64().unwrap();
    let hub = Arc::new(FakeBucket::default());
    hub.0.lock().unwrap().down = true;
    handler.start_records_publisher(hub.clone());
    wait_for(&dir, "unpublished", 1).await;

    tokio::time::advance(Duration::from_millis((deadline - clock.now_ms()) as u64)).await;
    handler.timer_tick().await.unwrap();
    assert_eq!(
        outbox(&dir).0,
        "unpublished",
        "the deadline itself is in time"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    handler.timer_tick().await.unwrap();
    assert_eq!(outbox(&dir).0, "expired");
    let writes = hub.0.lock().unwrap().grant_writes;

    // The hub returns, also after a restart: nothing is sent any more.
    hub.0.lock().unwrap().down = false;
    tokio::time::sleep(Duration::from_secs(3600)).await;
    handler.inner.stopping.send_replace(true);
    drop(handler);
    let restarted = open(&dir, clock).await;
    restarted.start_records_publisher(hub.clone());
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!(outbox(&dir).0, "expired");
    let hub = hub.0.lock().unwrap();
    assert!(hub.values.is_empty());
    assert_eq!(hub.grant_writes, writes);
}

#[tokio::test(start_paused = true)]
async fn no_attempt_starts_after_the_deadline_even_if_no_sweep_has_run() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(TestClock(tokio::time::Instant::now()));
    let handler = open(&dir, clock.clone()).await;
    let container: Value = serde_json::from_slice(&approve(&handler).await).unwrap();
    let deadline = container["record"]["deliver_until_ms"].as_i64().unwrap();
    let hub = FakeBucket::default();
    hub.0.lock().unwrap().down = true;
    tokio::time::advance(Duration::from_millis((deadline - clock.now_ms()) as u64)).await;
    handler.publish_next_grant(&hub).await.unwrap();
    assert_eq!(
        hub.0.lock().unwrap().grant_writes,
        1,
        "the deadline itself is in time"
    );

    // The next attempt is due a second later, when the hub is back.
    hub.0.lock().unwrap().down = false;
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(handler.publish_next_grant(&hub).await.unwrap(), None);
    assert_eq!(hub.0.lock().unwrap().grant_writes, 1);
    assert_eq!(outbox(&dir).0, "expired");
}

#[tokio::test(start_paused = true)]
async fn no_attempt_starts_after_the_deadline_however_long_the_selection_takes() {
    use std::sync::atomic::{AtomicI64, Ordering};

    struct Ticking(AtomicI64);
    #[async_trait]
    impl Clock for Ticking {
        fn now_ms(&self) -> i64 {
            self.0.fetch_add(1, Ordering::Relaxed)
        }
        async fn sleep_until(&self, _: i64) {
            panic!("sweep timer is disabled")
        }
    }
    // The retry is due just at the deadline, or just after it.
    for late in [0, 1] {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(Ticking(AtomicI64::new(NOW)));
        let handler = open(&dir, clock.clone()).await;
        let container: Value = serde_json::from_slice(&approve(&handler).await).unwrap();
        let deadline = container["record"]["deliver_until_ms"].as_i64().unwrap();
        let db = cingulate_store::sqlite_store_path(dir.path().to_str().unwrap(), "ck-cingulate");
        rusqlite::Connection::open(db)
            .unwrap()
            .execute(
                "UPDATE grant_card_outbox SET retry_at_ms=deliver_until_ms+?1",
                [late],
            )
            .unwrap();
        let hub = FakeBucket::default();
        clock.0.store(deadline, Ordering::Relaxed);
        assert_eq!(
            handler.publish_next_grant(&hub).await.unwrap(),
            Some(Duration::from_millis(late as u64))
        );
        assert_eq!(handler.publish_next_grant(&hub).await.unwrap(), None);
        assert_eq!(hub.0.lock().unwrap().grant_writes, 0);
        assert_eq!(outbox(&dir).0, "expired");
    }
}

#[tokio::test(start_paused = true)]
async fn a_clock_that_was_set_back_does_not_stop_the_publisher_for_hours() {
    let (dir, handler) = publisher().await;
    approve(&handler).await;
    // The hub was away while the clock was three hours ahead.
    let db = cingulate_store::sqlite_store_path(dir.path().to_str().unwrap(), "ck-cingulate");
    rusqlite::Connection::open(db)
        .unwrap()
        .execute(
            "UPDATE grant_card_outbox SET retry_at_ms=?1",
            [NOW + 3 * 60 * 60 * 1000],
        )
        .unwrap();
    handler.start_records_publisher(Arc::new(FakeBucket::default()));
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(outbox(&dir).0, "published");
}

/// An unsigned record of a batch card. The payload has exactly `size` bytes, or
/// its natural size without one.
fn batch_entry(index: usize, size: Option<usize>) -> Value {
    // Labels that are empty except for one letter leave room to fill up.
    const ROWS: usize = 9;
    const ACTIONS: usize = 32;
    const LONGEST_LABEL: usize = 120;
    let encode = |mut fill: usize| {
        let mut label = || {
            let more = fill.min(LONGEST_LABEL - 1);
            fill -= more;
            "x".repeat(1 + more)
        };
        let rows = (0..if size.is_some() { ROWS } else { 1 }).map(|row| RowInput {
            holder: Holder::Agent {
                agent_id: "example".into(),
                workers: None,
            },
            subject: Subject {
                kind: SubjectKind::Connection,
                destination: None,
                id: format!("connection:notes-{row}"),
            },
            resource: None,
            actions: (0..if size.is_some() { ACTIONS } else { 1 })
                .map(|action| Action {
                    id: format!("notes.action-{action:02}"),
                    definition_digest: "34".repeat(32),
                    label: label(),
                    effect: Effect::Read,
                })
                .collect(),
            groups: vec![],
            methods: None,
        });
        let input = GrantInput {
            grant_id: format!("{index:032x}"),
            issuer: "plexus".into(),
            decision: Decision::KeepExisting,
            rows: rows.collect(),
            computers: vec!["1".repeat(32)],
            expires_at_ms: None,
            replaces: vec![],
        };
        GrantPayload::encode(input, NOW).unwrap()
    };
    let natural = encode(0);
    let fill = size.map_or(0, |size| size - natural.canonical_bytes().len());
    let payload = encode(fill);
    if let Some(size) = size {
        assert_eq!(payload.canonical_bytes().len(), size);
    }
    unsigned_entry(&payload)
}

fn unsigned_entry(payload: &GrantPayload) -> Value {
    let record = Record::Grant(Grant {
        id: payload.grant_id().into(),
        fleet_id: "2".repeat(32),
        issuer: "plexus".into(),
        computers: Computers::Listed(payload.computers().to_vec()),
        payload_digest: payload.payload_digest(),
        issued_at_ms: NOW as u64,
        deliver_until_ms: NOW as u64 + 600_000,
    });
    json!({
        "record_b64url": URL_SAFE_NO_PAD.encode(record.canonical_bytes().unwrap()),
        "payload_b64url": URL_SAFE_NO_PAD.encode(payload.canonical_bytes()),
    })
}

/// Each limit of a card with several records: what just fits, and one more.
#[tokio::test]
async fn a_batch_card_holds_64_rows_64_computers_and_256_kib_of_payloads() {
    const LARGEST_PAYLOAD: usize = 64 * 1024;
    let entry = |index: usize, rows: usize, computers: std::ops::RangeInclusive<usize>| {
        let mut input = grant_input(&format!("{index:032x}"), "list");
        input.decision = Decision::KeepExisting;
        input.rows = (0..rows)
            .map(|row| {
                let mut one = input.rows[0].clone();
                one.subject.id = format!("notes-{row:02}");
                one
            })
            .collect();
        input.computers = computers.map(|id| format!("{id:032x}")).collect();
        unsigned_entry(&GrantPayload::encode(input, NOW).unwrap())
    };
    let sized = |sizes: &[usize]| -> Vec<Value> {
        let sizes = sizes.iter().enumerate();
        sizes.map(|(i, size)| batch_entry(i, Some(*size))).collect()
    };
    let small = batch_entry(9, None);
    let small_size = URL_SAFE_NO_PAD
        .decode(small["payload_b64url"].as_str().unwrap())
        .unwrap()
        .len();
    let mut one_byte_more = sized(&[
        LARGEST_PAYLOAD,
        LARGEST_PAYLOAD,
        LARGEST_PAYLOAD,
        LARGEST_PAYLOAD + 1 - small_size,
    ]);
    one_byte_more.push(small);

    let guard = stamp("filer", Some("plexus"), None);
    for (records, refused) in [
        (vec![entry(1, 32, 1..=1), entry(2, 32, 1..=1)], None),
        (
            vec![entry(1, 32, 1..=1), entry(2, 33, 1..=1)],
            Some("batch exceeds 64 rows"),
        ),
        (vec![entry(1, 1, 1..=32), entry(2, 1, 33..=64)], None),
        // A computer that several records name counts once.
        (vec![entry(1, 1, 1..=64), entry(2, 1, 1..=64)], None),
        (
            vec![entry(1, 1, 1..=32), entry(2, 1, 33..=65)],
            Some("batch exceeds 64 distinct computers"),
        ),
        (sized(&[LARGEST_PAYLOAD; 4]), None),
        (
            one_byte_more,
            Some("batch exceeds 262144 decoded payload bytes"),
        ),
    ] {
        // A waiting card keeps its ids for itself, so each one gets its own store.
        let (_dir, handler) = publisher().await;
        let filing = json!({"kind":"grant","grant":{"records":records}});
        let filed = handler.dispatch(&guard, "consent.request", filing).await;
        match (filed, refused) {
            (Ok(_), None) => {}
            (Err(refusal), Some(message)) => {
                assert_eq!(refusal.code, "elicitation_invalid_request");
                assert!(refusal.message.ends_with(message), "{refusal}");
            }
            (filed, _) => panic!("expected {refused:?}, got {filed:?}"),
        }
    }
}

/// The largest containers there can be, approved before a restart and
/// published after it, arrive byte for byte and verify under the one signature.
#[tokio::test(start_paused = true)]
async fn containers_with_a_full_signed_list_are_published_after_a_restart() {
    const LARGEST_PAYLOAD: usize = 64 * 1024;
    let mut entries = vec![batch_entry(0, Some(LARGEST_PAYLOAD))];
    entries.extend((1..32).map(|index| batch_entry(index, None)));
    let approval_key = SigningKey::from_slice(&[7; 32]).unwrap();
    let public = approval_key.verifying_key().to_encoded_point(false);
    let keys = TestApprovalKey(public.as_bytes().to_vec());
    let signer_id = fingerprint(&keys.0);
    let signer = Signer::Device {
        fingerprint: signer_id.clone(),
    };
    let decode = |text: &Value| URL_SAFE_NO_PAD.decode(text.as_str().unwrap()).unwrap();
    let mut digests: Vec<_> = entries
        .iter()
        .map(|entry| format!("{:x}", Sha256::digest(decode(&entry["record_b64url"]))))
        .collect();
    digests.sort();
    let text = list_signing_input(&digests, &signer).unwrap();
    let signature: Signature = approval_key.sign(&text);

    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(TestClock(tokio::time::Instant::now()));
    let handler = open(&dir, clock.clone()).await;
    let guard = stamp("filer", Some("plexus"), None);
    let filing = json!({"kind":"grant","grant":{"records":entries}});
    let filed = handler
        .dispatch(&guard, "consent.request", filing)
        .await
        .unwrap();
    let answer = json!({
        "elicitationId": filed["elicitation_id"], "choiceId": "approve",
        "clientFeatures": ["grant-card", "grant-card-batch"],
        "grantListSignature": {
            "signer": signer_id, "digests": digests,
            "signature_b64url": URL_SAFE_NO_PAD.encode(signature.to_der()),
        },
    });
    let answered = handler
        .dispatch(&desktop(), "consent.answer", answer.clone())
        .await
        .unwrap();
    assert_eq!(answered["ok"], true, "{answered}");
    handler.inner.stopping.send_replace(true);
    // The answer started the delivery of the card's notices, which holds the store
    // open until it ends.
    tokio::time::timeout(Duration::from_secs(1), async {
        while Arc::strong_count(&handler.inner) > 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("nothing else keeps the store open");
    drop(handler);

    let restarted = open(&dir, clock).await;
    let hub = Arc::new(FakeBucket::default());
    restarted.start_records_publisher(hub.clone());
    tokio::time::timeout(Duration::from_secs(1), async {
        while hub.0.lock().unwrap().values.len() < 32 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("every container is published");
    let again = restarted
        .dispatch(&desktop(), "consent.answer", answer)
        .await
        .unwrap();
    assert_eq!(again["alreadyAnswered"], true, "{again}");
    let read = restarted
        .dispatch(&guard, "consent.get", filed)
        .await
        .unwrap();
    let hub = hub.0.lock().unwrap();
    for (index, (entry, container)) in entries
        .iter()
        .zip(read["grant_containers"].as_array().unwrap())
        .enumerate()
    {
        let (_, published) = &hub.values[&format!("grant.{index:032x}")];
        assert_eq!(*published, decode(&container["container_b64url"]));
        let verified = verify(
            published,
            &Context {
                expected_kinds: &[Kind::Grant],
                fleet_id: &"2".repeat(32),
                machine_id: &"1".repeat(32),
                now_ms: NOW as u64,
                keys: &keys,
                first_apply: true,
            },
        )
        .expect("a published container verifies");
        assert_eq!(verified.digests.as_ref(), Some(&digests));
        assert_eq!(verified.payload, Some(decode(&entry["payload_b64url"])));
    }
}

fn setting(id: &str, supersedes: Option<&str>, payload: &[u8]) -> Record {
    Record::Setting(Setting {
        id: id.repeat(32),
        fleet_id: "1".repeat(32),
        issuer: "2".repeat(32),
        subject: SettingSubject {
            guard: "plexus".into(),
            key: "notes".into(),
        },
        value_digest: format!("{:x}", Sha256::digest(payload)),
        supersedes: supersedes.map(|id| id.repeat(32)),
        generation: if supersedes.is_some() { 2 } else { 1 },
        issued_at_ms: NOW as u64,
    })
}

fn request(record: &Record, payload: &[u8], signature: &[u8]) -> Value {
    json!({
        "record_b64url": URL_SAFE_NO_PAD.encode(record.canonical_bytes().unwrap()),
        "payload_b64url": URL_SAFE_NO_PAD.encode(payload),
        "signer": "ab".repeat(32),
        "signature_b64url": URL_SAFE_NO_PAD.encode(signature),
    })
}

struct TestApprovalKey(Vec<u8>);

impl KeyBook for TestApprovalKey {
    fn device(&self, id: &str) -> Option<DeviceKey> {
        (id == fingerprint(&self.0)).then(|| DeviceKey {
            public_key: self.0.clone(),
            registered_at_ms: 0,
            removed_after: None,
        })
    }

    fn computer(&self, _: &str) -> Vec<[u8; 32]> {
        Vec::new()
    }
}

#[tokio::test]
async fn publishes_daemon_fleet_setting_plan_sample() {
    let sample: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/subc-fleet-settings-v1/fleet-plan.json"
    ))
    .unwrap();
    let reply = &sample["reply"];
    assert_eq!(reply["op"], "config.plan");
    let text = |field: &str| {
        reply[field]
            .as_str()
            .unwrap_or_else(|| panic!("fleet-plan.json reply.{field} must be a string"))
    };
    let record_b64url = text("record_b64url");
    let payload_b64url = text("payload_b64url");
    let key = format!("setting.{}", text("subject_key"));
    let record_bytes = URL_SAFE_NO_PAD.decode(record_b64url).unwrap();
    let payload = URL_SAFE_NO_PAD.decode(payload_b64url).unwrap();
    // The typed decoder checks each record field. The JSON comparison also
    // checks that the daemon's inline record agrees with the bytes we sign.
    let record = Record::decode(&record_bytes).expect("fleet-plan.json reply.record_b64url");
    assert_eq!(reply["record"], serde_json::to_value(&record).unwrap());
    let Record::Setting(setting) = &record else {
        panic!("fleet-plan.json reply.record must be a fleet setting");
    };

    let approval_key = SigningKey::from_slice(&[7; 32]).unwrap();
    let keys = TestApprovalKey(
        approval_key
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
    );
    let signer_id = fingerprint(&keys.0);
    let signer = Signer::Device {
        fingerprint: signer_id.clone(),
    };
    // The desktop verifier refuses high-S signatures, so emit the deterministic
    // RFC 6979 signature in low-S form and assert the emitted S stays low.
    let sign = |record| -> Signature {
        let signature: Signature = approval_key.sign(&signing_input(record, &signer));
        let signature = signature.normalize_s().unwrap_or(signature);
        assert!(
            signature.normalize_s().is_none(),
            "daemon signature S must be low"
        );
        signature
    };

    // The daemon's sample supersedes an existing setting, so seed that
    // subject's bucket entry without changing any bytes of the sample.
    let previous_payload = br#"{"set":11}"#;
    let previous = Record::Setting(Setting {
        id: setting.supersedes.clone().expect("sample predecessor ID"),
        generation: 1,
        supersedes: None,
        value_digest: format!("{:x}", Sha256::digest(previous_payload)),
        ..setting.clone()
    });
    let hub = Arc::new(FakeBucket::default());
    let previous_bytes = encode_container(
        &previous,
        &signer,
        sign(&previous).to_der().as_bytes(),
        Some(previous_payload),
    )
    .unwrap();
    hub.0
        .lock()
        .unwrap()
        .values
        .insert(key.clone(), (1, previous_bytes));
    let handler = Handler::new(Options::default());
    handler.start_records_publisher(hub.clone());
    let signature = sign(&record).to_der();
    let published = handler
        .dispatch(
            &desktop(),
            SETTING_PUBLISH,
            json!({
                "record_b64url": record_b64url,
                "payload_b64url": payload_b64url,
                "signer": signer_id,
                "signature_b64url": URL_SAFE_NO_PAD.encode(signature.as_bytes()),
            }),
        )
        .await
        .unwrap();
    assert_eq!(
        published,
        json!({"outcome":"published","record_id":setting.id})
    );

    let state = hub.0.lock().unwrap();
    let (revision, stored) = &state.values[&key];
    assert_eq!(*revision, 2);
    assert_eq!(
        *stored,
        encode_container(&record, &signer, signature.as_bytes(), Some(&payload)).unwrap()
    );
    let decoded = verify(
        stored,
        &Context {
            expected_kinds: &[Kind::Setting],
            fleet_id: &setting.fleet_id,
            machine_id: &setting.issuer,
            now_ms: setting.issued_at_ms,
            keys: &keys,
            first_apply: true,
        },
    )
    .expect("stored value must be a verifiable setting container");
    assert_eq!(decoded.record, record);
    assert_eq!(decoded.signer, signer);
    assert_eq!(decoded.payload, Some(payload));
}

#[tokio::test]
async fn setting_chain_publishes_set_and_clear_and_refuses_to_overwrite_stale_or_conflicting_records(
) {
    let handler = Handler::new(Options::default());
    let hub = Arc::new(FakeBucket::default());
    handler.start_records_publisher(hub.clone());
    let payload = br#"{"set":{"enabled":true}}"#;
    let first = setting("a", None, payload);
    let signature = [17; 256];
    let initial = request(&first, payload, &signature);
    let published = json!({"outcome":"published","record_id":"a".repeat(32)});
    assert_eq!(
        handler
            .dispatch(&desktop(), SETTING_PUBLISH, initial.clone())
            .await
            .unwrap(),
        published
    );
    assert_eq!(
        handler
            .dispatch(&paired("app"), SETTING_PUBLISH, initial)
            .await
            .unwrap(),
        published
    );
    assert_eq!(
        handler
            .dispatch(
                &paired("phone"),
                SETTING_PUBLISH,
                request(&first, payload, &[18; 256])
            )
            .await
            .unwrap(),
        json!({"outcome":"refused","code":"record_conflict"})
    );
    let key = bucket_key(&first).unwrap();
    let signer = Signer::Device {
        fingerprint: "ab".repeat(32),
    };
    assert_eq!(
        hub.0.lock().unwrap().values[&key],
        (
            1,
            cortexkit_fleet_records::encode_container(&first, &signer, &signature, Some(payload))
                .unwrap()
        )
    );

    let clear = br#"{"clear":true}"#;
    let other = setting("b", Some("c"), clear);
    assert_eq!(
        handler
            .dispatch(
                &desktop(),
                SETTING_PUBLISH,
                request(&other, clear, &signature)
            )
            .await
            .unwrap(),
        json!({"outcome":"stale"})
    );
    let second = setting("b", Some("a"), clear);
    // The signature has the right encoding but cannot verify for this record.
    let der = [0x30, 6, 2, 1, 1, 2, 1, 1];
    assert_eq!(
        handler
            .dispatch(
                &paired("phone"),
                SETTING_PUBLISH,
                request(&second, clear, &der)
            )
            .await
            .unwrap(),
        json!({"outcome":"published","record_id":"b".repeat(32)})
    );
    assert_eq!(
        handler
            .dispatch(
                &desktop(),
                SETTING_PUBLISH,
                request(&first, payload, &signature)
            )
            .await
            .unwrap(),
        json!({"outcome":"stale"})
    );
    let hub = hub.0.lock().unwrap();
    assert_eq!(
        hub.values[&key],
        (
            2,
            cortexkit_fleet_records::encode_container(&second, &signer, &der, Some(clear)).unwrap()
        )
    );
    assert_eq!(hub.setting_writes, 2);
}

#[tokio::test]
async fn settings_that_one_signature_covers_are_published_and_verified_one_by_one() {
    let payload = br#"{"set":true}"#;
    let settings = ["notes", "alerts", "theme"].map(|key| {
        let mut record = setting("a", None, payload);
        let Record::Setting(setting) = &mut record else {
            unreachable!("a setting")
        };
        setting.id = format!("{:0>32}", key.as_bytes()[0]);
        setting.subject.key = key.into();
        record
    });
    let approval_key = SigningKey::from_slice(&[7; 32]).unwrap();
    let public = approval_key.verifying_key().to_encoded_point(false);
    let keys = TestApprovalKey(public.as_bytes().to_vec());
    let signer = Signer::Device {
        fingerprint: fingerprint(&keys.0),
    };
    let mut digests: Vec<_> = (settings.iter())
        .map(|record| record.canonical_digest().unwrap())
        .collect();
    digests.sort();
    let signature: Signature = approval_key.sign(&list_signing_input(&digests, &signer).unwrap());
    let listed = |record: &Record, digests: &[String]| {
        let mut params = request(record, payload, signature.to_der().as_bytes());
        params["signer"] = json!(fingerprint(&keys.0));
        params["digests"] = json!(digests);
        params
    };

    let hub = Arc::new(FakeBucket::default());
    let handler = Handler::new(Options::default());
    handler.start_records_publisher(hub.clone());
    for bad in [
        json!(null),
        json!([]),
        json!(digests[..1]),
        // Another order would be another text to sign.
        json!([digests[1], digests[0], digests[2]]),
        json!([digests[0], digests[0], digests[1]]),
        json!([digests[0], digests[1], "ab"]),
    ] {
        let mut params = listed(&settings[0], &digests);
        params["digests"] = bad;
        let refused = handler.dispatch(&desktop(), SETTING_PUBLISH, params).await;
        assert_eq!(refused.unwrap_err().code, "elicitation_invalid_request");
    }
    let own = settings[0].canonical_digest().unwrap();
    let others: Vec<_> = (digests.iter())
        .filter(|digest| **digest != own)
        .cloned()
        .collect();
    let without_its_own = listed(&settings[0], &others);
    let refused = handler
        .dispatch(&desktop(), SETTING_PUBLISH, without_its_own)
        .await;
    assert_eq!(refused.unwrap_err().code, "elicitation_invalid_request");
    assert!(hub.0.lock().unwrap().values.is_empty());

    for record in &settings {
        let params = listed(record, &digests);
        // The second time is a retry after a lost reply.
        for _ in 0..2 {
            let reply = handler
                .dispatch(&paired("app"), SETTING_PUBLISH, params.clone())
                .await
                .unwrap();
            assert_eq!(reply["outcome"], "published");
        }
        let (revision, published) =
            hub.0.lock().unwrap().values[&bucket_key(record).unwrap()].clone();
        assert_eq!(revision, 1);
        let verified = verify(
            &published,
            &Context {
                expected_kinds: &[Kind::Setting],
                fleet_id: &"1".repeat(32),
                machine_id: &"3".repeat(32),
                now_ms: NOW as u64,
                keys: &keys,
                first_apply: true,
            },
        )
        .expect("every setting verifies alone");
        assert_eq!(verified.record, *record);
        assert_eq!(verified.digests.as_ref(), Some(&digests));
        assert_eq!(verified.payload.as_deref(), Some(&payload[..]));
    }
}

#[tokio::test]
async fn setting_cas_rereads_racing_create_or_update() {
    let payload = br#"{"set":null}"#;
    for (predecessor, same_id, same_bytes) in [
        (None, false, false),
        (None, true, true),
        (Some("f"), true, false),
    ] {
        let hub = Arc::new(FakeBucket::default());
        let handler = Handler::new(Options::default());
        let candidate = setting("a", predecessor, payload);
        let winner = setting(if same_id { "a" } else { "b" }, predecessor, payload);
        let key = bucket_key(&candidate).unwrap();
        let signer = Signer::Device {
            fingerprint: "ab".repeat(32),
        };
        let container = |record, sig| {
            cortexkit_fleet_records::encode_container(record, &signer, &[sig; 256], Some(payload))
                .unwrap()
        };
        let winner_bytes = container(&winner, if same_bytes { 1 } else { 2 });
        if let Some(id) = predecessor {
            hub.0
                .lock()
                .unwrap()
                .values
                .insert(key.clone(), (1, container(&setting(id, None, payload), 1)));
        }
        hub.0.lock().unwrap().racing_write = Some(winner_bytes.clone());
        handler.start_records_publisher(hub.clone());
        let result = handler
            .dispatch(
                &desktop(),
                SETTING_PUBLISH,
                request(&candidate, payload, &[1; 256]),
            )
            .await
            .unwrap();
        assert_eq!(
            result,
            if same_bytes {
                json!({"outcome":"published","record_id":"a".repeat(32)})
            } else if same_id {
                json!({"outcome":"refused","code":"record_conflict"})
            } else {
                json!({"outcome":"stale"})
            }
        );
        assert_eq!(hub.0.lock().unwrap().values[&key].1, winner_bytes);
    }
}

#[tokio::test]
async fn setting_checks_route_and_request_before_touching_hub_and_never_queues() {
    let handler = Handler::new(Options::default());
    let hub = Arc::new(FakeBucket::default());
    hub.0.lock().unwrap().down = true;
    handler.start_records_publisher(hub.clone());
    let payload = br#"{"set":1}"#;
    let record = setting("a", None, payload);
    let valid = request(&record, payload, &[1; 256]);
    for stamp in [
        stamp("desktop", None, None),
        stamp("guard", Some("plexus"), None),
        stamp("desktop", None, Some("other-desktop")),
        paired("sim"),
        stamp("fed-app:not-a-fingerprint", Some("callosum"), None),
    ] {
        assert_eq!(
            handler
                .dispatch(&stamp, SETTING_PUBLISH, valid.clone())
                .await
                .unwrap_err()
                .code,
            "elicitation_operator_required"
        );
    }
    for (field, bad) in [
        ("extra", json!(true)),
        ("record_b64url", json!("!!!!")),
        ("record_b64url", json!(URL_SAFE_NO_PAD.encode(b"{}"))),
        ("payload_b64url", json!("e30=")),
        ("signer", json!("AB".repeat(32))),
        ("signature_b64url", json!("Zg==")),
        ("signature_b64url", json!("AAAA")),
        (
            "signature_b64url",
            json!(URL_SAFE_NO_PAD.encode([0x30, 6, 2, 1, 0x80, 2, 1, 1])),
        ),
    ] {
        let mut bad_request = valid.clone();
        bad_request[field] = bad;
        assert_eq!(
            handler
                .dispatch(&desktop(), SETTING_PUBLISH, bad_request)
                .await
                .unwrap_err()
                .code,
            "elicitation_invalid_request",
            "{field}"
        );
    }
    for invalid in [
        br#"{ "set":1}"#.as_slice(),
        br#"{"set":1,"set":1}"#,
        br#"{"clear":false}"#,
        br#"{"clear":true,"set":1}"#,
        br#"true"#,
        br#"{"set":2}"#,
    ] {
        // Match the digest so each case isolates its intended refusal, except the digest test itself.
        let signed = if invalid == br#"{"set":2}"# {
            record.clone()
        } else {
            setting("a", None, invalid)
        };
        assert_eq!(
            handler
                .dispatch(
                    &desktop(),
                    SETTING_PUBLISH,
                    request(&signed, invalid, &[1; 256])
                )
                .await
                .unwrap_err()
                .code,
            "elicitation_invalid_request"
        );
    }
    assert_eq!(
        handler
            .dispatch(&desktop(), SETTING_PUBLISH, valid.clone())
            .await
            .unwrap(),
        json!({"outcome":"hub_unavailable"})
    );
    hub.0.lock().unwrap().down = false;
    let key = bucket_key(&record).unwrap();
    assert!(hub.read(&key).await.unwrap().value.is_none());
    assert_eq!(
        handler
            .dispatch(&desktop(), SETTING_PUBLISH, valid)
            .await
            .unwrap(),
        json!({"outcome":"published","record_id":"a".repeat(32)})
    );
}

fn setting_container(record: &Record, payload: &[u8]) -> Vec<u8> {
    let signer = Signer::Device {
        fingerprint: "ab".repeat(32),
    };
    encode_container(record, &signer, &[1; 256], Some(payload)).unwrap()
}

/// A hub that holds setting `a`, and the request that replaces it with `b`.
async fn publish_successor(prepare: impl FnOnce(&mut FakeState)) -> (Value, Arc<FakeBucket>) {
    let payload = br#"{"set":1}"#;
    let first = setting("a", None, payload);
    let second = setting("b", Some("a"), payload);
    let hub = Arc::new(FakeBucket::default());
    {
        let mut state = hub.0.lock().unwrap();
        state.values.insert(
            bucket_key(&first).unwrap(),
            (1, setting_container(&first, payload)),
        );
        prepare(&mut state);
    }
    let handler = Handler::new(Options::default());
    handler.start_records_publisher(hub.clone());
    let reply = handler
        .dispatch(
            &desktop(),
            SETTING_PUBLISH,
            request(&second, payload, &[1; 256]),
        )
        .await
        .unwrap();
    (reply, hub)
}

#[tokio::test]
async fn a_bucket_replaced_after_the_read_is_not_overwritten_and_is_decided_again() {
    let payload = br#"{"set":1}"#;
    let key = bucket_key(&setting("a", None, payload)).unwrap();
    let predecessor = setting_container(&setting("a", None, payload), payload);
    let unseen = setting_container(&setting("c", None, payload), payload);
    let ours = setting_container(&setting("b", Some("a"), payload), payload);
    let published = json!({"outcome":"published","record_id":"b".repeat(32)});
    // The new bucket has the key at the revision that was read, so the revision
    // alone can't tell the two buckets apart. If it also holds the predecessor,
    // the setting still advances.
    for (new_value, expected, stored, writes) in [
        (
            unseen.clone(),
            json!({"outcome":"stale"}),
            (1, unseen.clone()),
            1,
        ),
        (predecessor, published, (2, ours), 2),
    ] {
        let (reply, hub) =
            publish_successor(|state| state.replacement = Some((1, new_value))).await;
        assert_eq!(reply, expected);
        let state = hub.0.lock().unwrap();
        assert_eq!(state.values[&key], stored);
        assert_eq!(state.setting_writes, writes);
    }
}

#[tokio::test]
async fn a_lost_answer_is_settled_by_reading_the_key_again() {
    let payload = br#"{"set":1}"#;
    let record = setting("b", Some("a"), payload);
    let key = bucket_key(&record).unwrap();
    for (lost, writes) in [(LostAnswer::Stored, 1), (LostAnswer::NotStored, 2)] {
        let (reply, hub) = publish_successor(|state| state.lost_answer = Some(lost)).await;
        assert_eq!(
            reply,
            json!({"outcome":"published","record_id":"b".repeat(32)})
        );
        let state = hub.0.lock().unwrap();
        assert_eq!(state.setting_writes, writes);
        // Revision 2 shows that the value was stored exactly once.
        assert_eq!(state.values[&key], (2, setting_container(&record, payload)));
    }
}

#[derive(Clone, Default)]
struct Log(Arc<StdMutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn a_bucket_without_an_identity_is_never_written_and_warns_once() {
    let log = Log::default();
    let writer = log.clone();
    let _guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish(),
    );
    let (reply, hub) = publish_successor(|state| state.no_identity = true).await;
    assert_eq!(reply, json!({"outcome":"hub_unavailable"}));
    assert_eq!(hub.0.lock().unwrap().setting_writes, 0);
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert_eq!(text.matches("WARN").count(), 1, "{text}");
    assert!(
        text.contains(FLEET_RECORDS_BUCKET) && text.contains("the hub is not named"),
        "{text}"
    );
}

/// Containers for one permission that differ in who signed it and when.
fn signed(id: &str, action: &str, issued_at_ms: i64, scalar: u8) -> Vec<u8> {
    signed_for(id, action, issued_at_ms, scalar, Holder::Computer, None)
}

fn signed_for(
    id: &str,
    action: &str,
    issued_at_ms: i64,
    scalar: u8,
    holder: Holder,
    expires_at_ms: Option<i64>,
) -> Vec<u8> {
    let mut input = grant_input(id, action);
    input.rows[0].holder = holder;
    input.expires_at_ms = expires_at_ms;
    signed_input(input, issued_at_ms, scalar)
}

fn grant_input(id: &str, action: &str) -> GrantInput {
    let row = RowInput {
        holder: Holder::Computer,
        subject: Subject {
            kind: SubjectKind::Package,
            id: "notes".into(),
            destination: None,
        },
        resource: None,
        actions: vec![Action {
            id: action.into(),
            definition_digest: "34".repeat(32),
            label: "List notes".into(),
            effect: Effect::Read,
        }],
        groups: vec![],
        methods: None,
    };
    GrantInput {
        grant_id: id.into(),
        issuer: "plexus".into(),
        decision: Decision::Use,
        rows: vec![row],
        computers: vec!["10000000000000000000000000000000".into()],
        expires_at_ms: None,
        replaces: vec![],
    }
}

fn signed_input(input: GrantInput, issued_at_ms: i64, scalar: u8) -> Vec<u8> {
    let payload = GrantPayload::encode(input, issued_at_ms).unwrap();
    signed_payload(&payload, issued_at_ms, scalar)
}

fn signed_payload(payload: &GrantPayload, issued_at_ms: i64, scalar: u8) -> Vec<u8> {
    let record = Record::Grant(Grant {
        id: payload.grant_id().into(),
        fleet_id: "12".repeat(16),
        issuer: payload.issuer().into(),
        computers: Computers::Listed(payload.computers().to_vec()),
        payload_digest: payload.payload_digest(),
        issued_at_ms: issued_at_ms as u64,
        deliver_until_ms: (issued_at_ms + 60_000) as u64,
    });
    let key = SigningKey::from_slice(&[scalar; 32]).unwrap();
    let signer = Signer::Device {
        fingerprint: fingerprint(key.verifying_key().to_encoded_point(false).as_bytes()),
    };
    let signature: Signature = key.sign(&signing_input(&record, &signer));
    let der = signature.to_der();
    encode_container(
        &record,
        &signer,
        der.as_bytes(),
        Some(payload.canonical_bytes()),
    )
    .unwrap()
}

fn record_digest(container: &[u8]) -> String {
    SignedGrant::decode(container).unwrap().record_digest
}

fn publish_params(containers: &[&Vec<u8>]) -> Value {
    let containers: Vec<_> = containers
        .iter()
        .map(|c| URL_SAFE_NO_PAD.encode(c))
        .collect();
    json!({"containers_b64url": containers})
}

fn outbox_rows(dir: &tempfile::TempDir) -> Vec<(String, String, Vec<u8>)> {
    let db = cingulate_store::sqlite_store_path(dir.path().to_str().unwrap(), "ck-cingulate");
    let db = rusqlite::Connection::open(db).unwrap();
    let mut rows = db
        .prepare("SELECT grant_id, state, container FROM grant_card_outbox ORDER BY grant_id")
        .unwrap();
    rows.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

async fn publisher() -> (tempfile::TempDir, Handler) {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(TestClock(tokio::time::Instant::now()));
    let handler = open(&dir, clock).await;
    (dir, handler)
}

async fn history(handler: &Handler, params: Value) -> Vec<Value> {
    handler
        .dispatch(&desktop(), "consent.history", params)
        .await
        .unwrap()["entries"]
        .as_array()
        .unwrap()
        .clone()
}

const OTHER_ID: &str = "abcdef02000000000000000000000000";

#[tokio::test]
async fn only_agents_and_projects_and_operator_apps_may_publish_records() {
    let (dir, handler) = publisher().await;
    let params = publish_params(&[&signed(GRANT_ID, "list", NOW, 1)]);
    for caller in [
        stamp("module", Some("plexus"), None),
        stamp("module", Some("claustrum"), None),
        stamp("module", Some("callosum"), None),
        stamp("program", None, None),
        paired("sim"),
    ] {
        let refusal = handler
            .dispatch(&caller, RECORD_PUBLISH, params.clone())
            .await
            .unwrap_err();
        assert_eq!(refusal.code, "elicitation_operator_required");
        assert!(outbox_rows(&dir).is_empty());
    }
    for caller in [
        stamp("module", Some("entorhinal"), None),
        desktop(),
        paired("phone"),
        paired("app"),
    ] {
        let reply = handler
            .dispatch(&caller, RECORD_PUBLISH, params.clone())
            .await
            .unwrap();
        assert_eq!(reply["records"][0]["state"], "queued");
        assert!(reply["records"][0].get("stays_b64url").is_none());
    }
}

/// The clock of the recorded samples.
struct At100Ms;

#[async_trait]
impl Clock for At100Ms {
    fn now_ms(&self) -> i64 {
        100
    }
    async fn sleep_until(&self, _: i64) {
        panic!("sweep timer is disabled")
    }
}

/// Agents and Projects passes on what an app signed during an install.
#[tokio::test]
async fn permissions_signed_during_an_install_are_published_and_recorded() {
    let calls: Vec<Value> = serde_json::from_str(include_str!(
        "../../tests/fixtures/catalog-option-grants-v1/apply.json"
    ))
    .unwrap();
    let mut published = vec![];
    for call in calls.iter().filter(|call| call["outcome"] == "response") {
        let request: Value = serde_json::from_str(call["request_bytes"].as_str().unwrap()).unwrap();
        let containers: Vec<_> = request["params"]["grant_containers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|signed| signed["container_b64url"].clone())
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let handler = open(&dir, Arc::new(At100Ms)).await;
        let caller = stamp("module", Some("entorhinal"), None);
        let reply = handler
            .dispatch(
                &caller,
                RECORD_PUBLISH,
                json!({"containers_b64url": containers}),
            )
            .await
            .unwrap();
        for record in reply["records"].as_array().unwrap() {
            assert_eq!(record["state"], "queued", "{}", call["case"]);
        }
        assert_eq!(outbox_rows(&dir).len(), containers.len());
        let entries = history(&handler, json!({})).await;
        assert_eq!(entries.len(), 1, "one press, whatever it allowed");
        assert_eq!(entries[0]["kind"], "permission_given");
        assert_eq!(entries[0]["choice"]["answer"], "Always allowed");
        published.push(containers.len());
    }
    assert_eq!(published, [1, 1, 3]);
}

#[tokio::test]
async fn a_refused_publish_leaves_no_outbox_or_history_entries() {
    let (dir, handler) = publisher().await;
    let good = signed(GRANT_ID, "list", NOW, 1);
    let mut altered: Value = serde_json::from_slice(&good).unwrap();
    altered["record"]["id"] = json!(OTHER_ID);
    let altered = serde_json::to_vec(&altered).unwrap();
    let late = signed(OTHER_ID, "list", NOW - 60_000, 1);
    // It could still be delivered, but it allows nothing any more.
    let ended = signed_for(
        OTHER_ID,
        "list",
        NOW - 1_000,
        1,
        Holder::Computer,
        Some(NOW),
    );
    let mut unsigned: Value = serde_json::from_slice(&signed(OTHER_ID, "list", NOW, 1)).unwrap();
    unsigned["signature"] = json!("AAAA");
    let unsigned = serde_json::to_vec(&unsigned).unwrap();
    for (second, message) in [
        (&altered, "grant_id"),
        (&late, "deliver_until_ms: has passed"),
        (&ended, "payload_b64url.expires_at_ms: has passed"),
        (&unsigned, "signature_b64url must decode"),
        (&good, "repeats the id of an earlier container"),
        (
            &b"{}".to_vec(),
            "expected a signed fleet-grant/v1 container",
        ),
    ] {
        let refusal = handler
            .dispatch(&desktop(), RECORD_PUBLISH, publish_params(&[&good, second]))
            .await
            .unwrap_err();
        assert_eq!(refusal.code, "elicitation_invalid_request");
        assert!(
            refusal.message.contains("containers_b64url[1]: ") && refusal.message.contains(message),
            "{refusal}"
        );
        assert!(outbox_rows(&dir).is_empty());
        assert!(history(&handler, json!({})).await.is_empty());
    }
    for params in [
        json!({}),
        json!({"containers_b64url": []}),
        json!({"containers_b64url": vec!["AA"; 65]}),
        json!({"containers_b64url": ["AA"], "extra": 1}),
    ] {
        let refusal = handler
            .dispatch(&desktop(), RECORD_PUBLISH, params)
            .await
            .unwrap_err();
        assert_eq!(refusal.code, "elicitation_invalid_request");
    }
}

/// A plugin that somebody allows for many agents at once.
#[tokio::test]
async fn one_signature_publishes_as_many_permissions_as_it_can_cover() {
    let key = SigningKey::from_slice(&[7; 32]).unwrap();
    let keys = TestApprovalKey(
        key.verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec(),
    );
    let signer = Signer::Device {
        fingerprint: fingerprint(&keys.0),
    };
    let grants: Vec<_> = (1..=MAX_DIGESTS)
        .map(|n| {
            let mut input = grant_input(&format!("{n:032x}"), "list");
            input.rows[0].holder = Holder::Agent {
                agent_id: format!("agent-{n}"),
                workers: None,
            };
            let payload = GrantPayload::encode(input, NOW).unwrap();
            let record = Record::Grant(Grant {
                id: payload.grant_id().into(),
                fleet_id: "12".repeat(16),
                issuer: "plexus".into(),
                computers: Computers::Listed(payload.computers().to_vec()),
                payload_digest: payload.payload_digest(),
                issued_at_ms: NOW as u64,
                deliver_until_ms: NOW as u64 + 60_000,
            });
            (record, payload)
        })
        .collect();
    let mut digests: Vec<_> = grants
        .iter()
        .map(|(record, _)| record.canonical_digest().unwrap())
        .collect();
    digests.sort();
    let signature: Signature = key.sign(&list_signing_input(&digests, &signer).unwrap());
    let der = signature.to_der();
    let containers: Vec<_> = grants
        .iter()
        .map(|(record, payload)| {
            encode_list_container(
                record,
                &signer,
                &digests,
                der.as_bytes(),
                Some(payload.canonical_bytes()),
            )
            .unwrap()
        })
        .collect();

    let (dir, handler) = publisher().await;
    let params = publish_params(&containers.iter().collect::<Vec<_>>());
    let reply = handler
        .dispatch(&desktop(), RECORD_PUBLISH, params)
        .await
        .unwrap();
    let records = reply["records"].as_array().unwrap();
    assert_eq!(records.len(), 64);
    assert!(records.iter().all(|record| record["state"] == "queued"));
    // Each one counts by itself at the computer that gets it.
    for (_, _, container) in outbox_rows(&dir) {
        verify(
            &container,
            &Context {
                expected_kinds: &[Kind::Grant],
                fleet_id: &"12".repeat(16),
                machine_id: "10000000000000000000000000000000",
                now_ms: NOW as u64,
                keys: &keys,
                first_apply: true,
            },
        )
        .unwrap();
    }
    assert_eq!(history(&handler, json!({})).await.len(), 1);
}

#[tokio::test]
async fn the_first_container_of_a_permission_stays_here_and_at_the_hub() {
    let (dir, handler) = publisher().await;
    let publish = |containers: &[&Vec<u8>]| {
        let params = publish_params(containers);
        async { handler.dispatch(&desktop(), RECORD_PUBLISH, params).await }
    };
    let first = signed(GRANT_ID, "list", NOW, 1);
    let second = signed(GRANT_ID, "list", NOW + 5, 2);
    let other = signed(OTHER_ID, "list", NOW, 2);
    let reply = publish(&[&other, &first]).await.unwrap();
    assert_eq!(
        reply,
        json!({"records": [
            {"id": OTHER_ID, "record_digest": record_digest(&other), "state": "queued"},
            {"id": GRANT_ID, "record_digest": record_digest(&first), "state": "queued"},
        ]})
    );
    let stays = |state: &str| {
        json!({"records": [{"id": GRANT_ID, "record_digest": record_digest(&first),
            "state": state, "stays_b64url": URL_SAFE_NO_PAD.encode(&first)}]})
    };
    assert_eq!(publish(&[&second]).await.unwrap(), stays("queued"));
    let another_permission = signed(GRANT_ID, "read", NOW, 1);
    let refusal = publish(&[&another_permission]).await.unwrap_err();
    assert_eq!(refusal.code, "elicitation_request_conflict");
    assert!(refusal.message.contains("containers_b64url[0]: "));

    // Another computer was faster with the second permission.
    let at_hub = signed(OTHER_ID, "list", NOW + 7, 3);
    let bucket = Arc::new(FakeBucket::default());
    bucket
        .0
        .lock()
        .unwrap()
        .values
        .insert(format!("grant.{OTHER_ID}"), (4, at_hub.clone()));
    handler.start_records_publisher(bucket.clone());
    wait_for(&dir, "published", 0).await;
    for _ in 0..100 {
        if outbox_rows(&dir).iter().all(|row| row.1 == "published") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(
        outbox_rows(&dir),
        [
            (GRANT_ID.into(), "published".into(), first.clone()),
            (OTHER_ID.into(), "published".into(), at_hub.clone()),
        ]
    );
    assert_eq!(publish(&[&second]).await.unwrap(), stays("published"));
    assert_eq!(
        publish(&[&other]).await.unwrap()["records"][0],
        json!({"id": OTHER_ID, "record_digest": record_digest(&at_hub),
            "state": "published", "stays_b64url": URL_SAFE_NO_PAD.encode(&at_hub)})
    );
    let hub = bucket.0.lock().unwrap();
    assert_eq!(hub.values[&format!("grant.{GRANT_ID}")].1, first);
    assert_eq!(hub.values[&format!("grant.{OTHER_ID}")].1, at_hub);
}

#[tokio::test(start_paused = true)]
async fn a_new_signature_takes_the_place_of_one_that_was_never_delivered() {
    let (dir, handler) = publisher().await;
    let first = signed(GRANT_ID, "list", NOW, 1);
    let publish = |container: &Vec<u8>| {
        let params = publish_params(&[container]);
        async { handler.dispatch(&desktop(), RECORD_PUBLISH, params).await }
    };
    publish(&first).await.unwrap();
    tokio::time::advance(Duration::from_millis(60_000)).await;
    let second = signed(GRANT_ID, "list", NOW + 60_000, 1);
    let at_deadline = publish(&second).await.unwrap();
    assert_eq!(
        at_deadline["records"][0]["record_digest"],
        record_digest(&first)
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(outbox(&dir).0, "unpublished", "no sweep yet");
    let reply = publish(&second).await.unwrap();
    assert_eq!(reply["records"][0]["record_digest"], record_digest(&second));
    assert_eq!(reply["records"][0]["state"], "queued");
    assert!(reply["records"][0].get("stays_b64url").is_none());
    assert_eq!(
        outbox_rows(&dir),
        [(GRANT_ID.into(), "unpublished".into(), second)]
    );
    let entries = history(&handler, json!({})).await;
    assert_eq!(entries.len(), 2);
    assert_ne!(entries[0]["id"], entries[1]["id"]);
    assert!(entries
        .iter()
        .all(|entry| entry["kind"] == "permission_given"));
}

#[tokio::test(start_paused = true)]
async fn a_new_signature_renews_delivery_but_does_not_change_which_answer_is_a_repeat() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(TestClock(tokio::time::Instant::now()));
    let handler = open(&dir, clock.clone()).await;
    let (container, answer) = approval(&handler).await;
    let first = SignedGrant::decode(&container).unwrap();
    tokio::time::advance(Duration::from_secs(3600)).await;
    handler.timer_tick().await.unwrap();
    assert_eq!(outbox(&dir).0, "expired");

    let again = signed_payload(&first.payload().unwrap(), clock.now_ms(), 1);
    handler
        .dispatch(&desktop(), RECORD_PUBLISH, publish_params(&[&again]))
        .await
        .unwrap();
    let answers = handler
        .dispatch(
            &stamp("filer", Some("plexus"), None),
            "consent.answers",
            json!({"since": 0}),
        )
        .await
        .unwrap();
    assert_eq!(
        answers["records"][0]["grant_container_b64url"],
        URL_SAFE_NO_PAD.encode(&again)
    );
    let repeat = handler
        .dispatch(&desktop(), "consent.answer", answer)
        .await
        .unwrap();
    assert_eq!(repeat["alreadyAnswered"], true, "{repeat}");
}

#[tokio::test(start_paused = true)]
async fn the_hubs_signature_does_not_replace_the_answer_on_the_card() {
    let (dir, handler) = publisher().await;
    let (container, answer) = approval(&handler).await;
    let first = SignedGrant::decode(&container).unwrap();
    let other = signed_payload(&first.payload().unwrap(), NOW, 2);
    assert_ne!(other, container);
    let hub = FakeBucket::default();
    hub.0
        .lock()
        .unwrap()
        .values
        .insert(format!("grant.{GRANT_ID}"), (1, other.clone()));
    handler.publish_next_grant(&hub).await.unwrap();
    assert_eq!(outbox(&dir).4, other);
    let repeat = handler
        .dispatch(&desktop(), "consent.answer", answer.clone())
        .await
        .unwrap();
    assert_eq!(repeat["alreadyAnswered"], true, "{repeat}");

    // A card answered before the store kept a digest can only compare bytes.
    let db = cingulate_store::sqlite_store_path(dir.path().to_str().unwrap(), "ck-cingulate");
    let db = rusqlite::Connection::open(db).unwrap();
    db.execute("UPDATE grant_card_outbox SET answered_sha256=NULL", [])
        .unwrap();
    let different = handler
        .dispatch(&desktop(), "consent.answer", answer.clone())
        .await
        .unwrap();
    assert_eq!(different["code"], "conflict");
    db.execute("UPDATE grant_card_outbox SET container=?1", [&container])
        .unwrap();
    let same = handler
        .dispatch(&desktop(), "consent.answer", answer)
        .await
        .unwrap();
    assert_eq!(same["alreadyAnswered"], true);
}

const LIFT_ID: &str = "abcdef03000000000000000000000000";

/// A signed lift of one denial. `scalar` is the device that signs it.
fn signed_lift(id: &str, denied: &str, scalar: u8) -> Vec<u8> {
    let record = Record::DenyLift(DenyLift {
        id: id.into(),
        fleet_id: "12".repeat(16),
        issuer: "plexus".into(),
        computers: Computers::Fleet,
        lifts: vec![LiftedDeny {
            deny_id: denied.repeat(16),
            deny_digest: "56".repeat(32),
        }],
        issued_at_ms: NOW as u64,
    });
    let key = SigningKey::from_slice(&[scalar; 32]).unwrap();
    let signer = Signer::Device {
        fingerprint: fingerprint(key.verifying_key().to_encoded_point(false).as_bytes()),
    };
    let signature: Signature = key.sign(&signing_input(&record, &signer));
    encode_container(&record, &signer, signature.to_der().as_bytes(), None).unwrap()
}

#[tokio::test]
async fn a_repeated_mixed_call_adds_no_history_entries() {
    let (dir, handler) = publisher().await;
    let grant = signed(GRANT_ID, "list", NOW, 1);
    let second_grant = signed(OTHER_ID, "read", NOW, 1);
    let lift = signed_lift(LIFT_ID, "34", 1);
    let params = publish_params(&[&grant, &lift, &second_grant]);
    handler
        .dispatch(&desktop(), RECORD_PUBLISH, params.clone())
        .await
        .unwrap();
    let first = history(&handler, json!({})).await;
    assert_eq!(first.len(), 2);
    assert_eq!(first[0]["kind"], "denial_lifted");
    assert_eq!(first[1]["kind"], "permission_given");
    assert_eq!(first[1]["details"].as_array().unwrap().len(), 3);
    handler
        .dispatch(&desktop(), RECORD_PUBLISH, params.clone())
        .await
        .unwrap();
    assert_eq!(history(&handler, json!({})).await, first);
    for (id, _, container) in outbox_rows(&dir) {
        handler
            .with_store(|store| {
                store.finish_grant_attempt(
                    &id,
                    &container,
                    GrantOutboxResult::Published { at_ms: NOW },
                )
            })
            .await
            .unwrap();
    }
    handler
        .dispatch(&desktop(), RECORD_PUBLISH, params)
        .await
        .unwrap();
    assert_eq!(history(&handler, json!({})).await, first);
}

#[tokio::test]
async fn a_history_write_error_rolls_back_the_whole_publish() {
    let (dir, handler) = publisher().await;
    let db = cingulate_store::sqlite_store_path(dir.path().to_str().unwrap(), "ck-cingulate");
    let db = rusqlite::Connection::open(db).unwrap();
    db.execute_batch(
        "CREATE TRIGGER refuse_lift_entry BEFORE INSERT ON answer_history \
         WHEN json_extract(NEW.entry_json, '$.kind') = 'denial_lifted' \
         BEGIN SELECT RAISE(ABORT, 'could not write history'); END;",
    )
    .unwrap();
    let grant = signed(GRANT_ID, "list", NOW, 1);
    let lift = signed_lift(LIFT_ID, "34", 1);
    let refusal = handler
        .dispatch(&desktop(), RECORD_PUBLISH, publish_params(&[&grant, &lift]))
        .await
        .unwrap_err();
    assert_eq!(refusal.code, "elicitation_store_error");
    assert!(outbox_rows(&dir).is_empty());
    let entries: usize = db
        .query_row("SELECT count(*) FROM answer_history", [], |row| row.get(0))
        .unwrap();
    assert_eq!(entries, 0);
}

#[tokio::test]
async fn a_permission_that_cannot_be_described_does_not_stop_the_publish() {
    let (dir, handler) = publisher().await;
    let record = SignedRecord::decode(&signed(GRANT_ID, "list", NOW, 1)).unwrap();
    let surface = "x".repeat(10_000);
    let by = HistoryPerson {
        surface: Some(&surface),
        ..HistoryPerson::default()
    };
    handler
        .with_store(|store| {
            store.publish_records(
                &[record],
                "containers_b64url",
                NOW,
                by,
                |_| None,
                |_, _| None,
            )
        })
        .await
        .unwrap();
    assert_eq!(outbox_rows(&dir).len(), 1);
    let entries = history(&handler, json!({})).await;
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry["summary"], "Gave permission");
    assert_eq!(entry["choice"]["answer"], "Always allowed");
    assert_eq!(entry["shortened"], true);
    assert!(entry.get("details").is_none());
}

fn agent_holder(id: &str) -> Holder {
    Holder::Agent {
        agent_id: id.into(),
        workers: None,
    }
}

#[tokio::test]
async fn the_agent_filter_finds_permissions_given_to_the_holder() {
    let (_dir, handler) = publisher().await;
    let record = signed_for(GRANT_ID, "list", NOW, 1, agent_holder("agent-cedar"), None);
    handler
        .dispatch(&desktop(), RECORD_PUBLISH, publish_params(&[&record]))
        .await
        .unwrap();
    let entries = history(
        &handler,
        json!({"agent_id":"agent-cedar","answered_by":"person"}),
    )
    .await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["about"], json!(["agent-cedar"]));
    assert!(entries[0].get("subject").is_none());
    assert!(history(&handler, json!({"agent_id":"agent-other"}))
        .await
        .is_empty());
}

#[tokio::test]
async fn a_permission_with_an_end_is_not_always_allowed() {
    let (_dir, handler) = publisher().await;
    let lasting = signed(GRANT_ID, "list", NOW, 1);
    let temporary = signed_for(
        OTHER_ID,
        "read",
        NOW,
        1,
        Holder::Computer,
        Some(NOW + 3_600_000),
    );
    handler
        .dispatch(
            &desktop(),
            RECORD_PUBLISH,
            publish_params(&[&lasting, &temporary]),
        )
        .await
        .unwrap();
    let entries = history(&handler, json!({})).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0]["choice"],
        json!({"id":"allow","effect":"grant","answer":"Allowed","standing":true})
    );
}

/// The person only said that what was allowed before stays.
#[tokio::test]
async fn keeping_permissions_is_not_always_allowed() {
    let (_dir, handler) = publisher().await;
    let mut input = grant_input(GRANT_ID, "list");
    input.decision = Decision::KeepExisting;
    let kept = signed_input(input, NOW, 1);
    handler
        .dispatch(&desktop(), RECORD_PUBLISH, publish_params(&[&kept]))
        .await
        .unwrap();
    let entries = history(&handler, json!({})).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["choice"]["answer"], "Allowed");
}

/// The id of a secret is its name. Another one would hide what was allowed.
#[tokio::test]
async fn a_caller_cannot_rename_a_secret_in_the_history() {
    let (_dir, handler) = publisher().await;
    let mut input = grant_input(GRANT_ID, "use");
    let row = &mut input.rows[0];
    row.holder = Holder::Agent {
        agent_id: "agent-cedar".into(),
        workers: Some(false),
    };
    row.subject = Subject {
        kind: SubjectKind::Secret,
        id: "weather-key".into(),
        destination: Some(SecretDestination {
            kind: SecretKind::AgentApiKey,
            r#use: json!({"host":"api.example.com","path_prefix":"/v1","location":"authorization_bearer"}),
            machine_id: None,
        }),
    };
    // A secret has this one action.
    row.actions[0] = Action {
        id: "use".into(),
        definition_digest: "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe"
            .into(),
        label: "Use this secret".into(),
        effect: Effect::Send,
    };
    let grant = signed_input(input, NOW, 1);
    let mut params = publish_params(&[&grant]);
    params["subject_names"] = json!({"weather-key":"Calendar"});
    handler
        .dispatch(&desktop(), RECORD_PUBLISH, params)
        .await
        .unwrap();
    let entry = history(&handler, json!({})).await.remove(0).to_string();
    assert!(entry.contains("weather-key"), "{entry}");
    assert!(!entry.contains("Calendar"), "{entry}");
}

#[tokio::test]
async fn publishing_does_not_mark_the_person_verified() {
    let (_dir, handler) = publisher().await;
    let mut phone = paired("phone");
    phone.production_peer_build = true;
    let grant = signed(GRANT_ID, "list", NOW, 1);
    let lift = signed_lift(LIFT_ID, "34", 1);
    handler
        .dispatch(&phone, RECORD_PUBLISH, publish_params(&[&grant, &lift]))
        .await
        .unwrap();
    let entries = history(&handler, json!({})).await;
    assert_eq!(entries.len(), 2);
    for entry in entries {
        assert_eq!(entry["answeredBy"]["kind"], "person");
        assert_eq!(entry["answeredBy"]["device"], "ab".repeat(16));
        assert!(entry["answeredBy"].get("verified").is_none());
    }
}

#[tokio::test]
async fn deleting_history_removes_permissions_given_and_denials_lifted() {
    let (dir, handler) = publisher().await;
    let grant = signed_for(GRANT_ID, "list", NOW, 1, agent_holder("agent-cedar"), None);
    let lift = signed_lift(LIFT_ID, "34", 1);
    handler
        .dispatch(&desktop(), RECORD_PUBLISH, publish_params(&[&grant, &lift]))
        .await
        .unwrap();
    let mut phone = paired("phone");
    phone.production_peer_build = true;
    let result = handler
        .dispatch(
            &phone,
            "consent.history_delete",
            json!({"userPresence":"verified"}),
        )
        .await
        .unwrap();
    assert_eq!(result["deleted"], 2);
    let entries = history(&handler, json!({})).await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["kind"], "history_deleted");
    assert!(history(&handler, json!({"agent_id":"agent-cedar"}))
        .await
        .is_empty());
    assert_eq!(outbox_rows(&dir).len(), 2);
}

#[tokio::test]
async fn names_for_foreign_subjects_change_nothing_and_are_not_stored() {
    let (dir, handler) = publisher().await;
    let first = signed(GRANT_ID, "list", NOW, 1);
    let second = signed(OTHER_ID, "list", NOW, 1);
    let mut named = publish_params(&[&second]);
    named["subject_names"] = json!({"foreign-id":"Never stored", "notes":"x".repeat(65)});
    for params in [publish_params(&[&first]), named] {
        handler
            .dispatch(&desktop(), RECORD_PUBLISH, params)
            .await
            .unwrap();
    }
    let db = cingulate_store::sqlite_store_path(dir.path().to_str().unwrap(), "ck-cingulate");
    let db = rusqlite::Connection::open(db).unwrap();
    let mut query = db
        .prepare("SELECT entry_json FROM answer_history ORDER BY seq")
        .unwrap();
    let entries: Vec<String> = query
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0], entries[1]);
    assert!(!entries[1].contains("Never stored") && !entries[1].contains("foreign-id"));
    assert!(entries[1].contains("notes"));
}

#[tokio::test]
async fn subject_names_must_be_a_map_of_texts() {
    let (dir, handler) = publisher().await;
    let grant = signed(GRANT_ID, "list", NOW, 1);
    for value in [
        Value::Null,
        json!([]),
        json!({"notes":3}),
        json!({"foreign":null}),
    ] {
        let mut params = publish_params(&[&grant]);
        params["subject_names"] = value;
        assert_eq!(
            handler
                .dispatch(&desktop(), RECORD_PUBLISH, params)
                .await
                .unwrap_err()
                .code,
            "invalid_params"
        );
    }
    assert!(outbox_rows(&dir).is_empty());
}

fn lift_digest(container: &[u8]) -> String {
    let container: Value = serde_json::from_slice(container).unwrap();
    let record = Record::decode(container["record"].to_string().as_bytes()).unwrap();
    record.canonical_digest().unwrap()
}

/// A lift waits for the hub longer than any permission could, and then arrives at
/// its own key.
#[tokio::test(start_paused = true)]
async fn a_lift_waits_for_the_hub_beside_a_permission_and_never_expires() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(TestClock(tokio::time::Instant::now()));
    let handler = open(&dir, clock).await;
    let hub = Arc::new(FakeBucket::default());
    hub.0.lock().unwrap().down = true;
    handler.start_records_publisher(hub.clone());
    let (grant, lift) = (
        signed(GRANT_ID, "list", NOW, 1),
        signed_lift(LIFT_ID, "a1", 1),
    );
    let reply = handler
        .dispatch(&desktop(), RECORD_PUBLISH, publish_params(&[&grant, &lift]))
        .await
        .unwrap();
    assert_eq!(
        reply["records"][1],
        json!({"id": LIFT_ID, "record_digest": lift_digest(&lift), "state": "queued"})
    );
    tokio::time::advance(Duration::from_secs(365 * 24 * 60 * 60)).await;
    handler.timer_tick().await.unwrap();
    let states = || -> Vec<_> {
        outbox_rows(&dir)
            .into_iter()
            .map(|(id, state, _)| (id, state))
            .collect()
    };
    let row = |id: &str, state: &str| (id.to_owned(), state.to_owned());
    assert_eq!(
        states(),
        [row(GRANT_ID, "expired"), row(LIFT_ID, "unpublished")]
    );
    hub.0.lock().unwrap().down = false;
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(
        states(),
        [row(GRANT_ID, "expired"), row(LIFT_ID, "published")]
    );
    let hub = hub.0.lock().unwrap();
    assert_eq!(hub.values.len(), 1);
    assert_eq!(hub.values[&format!("lift.{LIFT_ID}")].1, lift);
}

#[tokio::test]
async fn a_repeated_lift_keeps_the_first_container_and_another_one_is_a_conflict() {
    let (dir, handler) = publisher().await;
    let publish = |containers: &[&Vec<u8>]| {
        let params = publish_params(containers);
        async { handler.dispatch(&desktop(), RECORD_PUBLISH, params).await }
    };
    let first = signed_lift(LIFT_ID, "a1", 1);
    publish(&[&first]).await.unwrap();
    let again = publish(&[&first]).await.unwrap();
    assert!(again["records"][0].get("stays_b64url").is_none());
    let other_device = publish(&[&signed_lift(LIFT_ID, "a1", 2)]).await.unwrap();
    assert_eq!(
        other_device["records"][0]["stays_b64url"],
        URL_SAFE_NO_PAD.encode(&first)
    );
    for other in [
        signed_lift(LIFT_ID, "a2", 1),
        signed(LIFT_ID, "list", NOW, 1),
    ] {
        let refusal = publish(&[&other]).await.unwrap_err();
        assert_eq!(refusal.code, "elicitation_request_conflict");
    }
    // One id names one record, whatever kind the two are.
    let grant = signed(OTHER_ID, "list", NOW, 1);
    let same_id = signed_lift(OTHER_ID, "a1", 1);
    let refusal = publish(&[&grant, &same_id]).await.unwrap_err();
    assert!(refusal.message.contains("containers_b64url[1]: repeats"));
    assert_eq!(outbox_rows(&dir).len(), 1);
}

#[tokio::test]
async fn a_lift_already_at_the_hub_stays_and_a_different_one_is_never_overwritten() {
    for (denied, state) in [("a1", "published"), ("a2", "conflict")] {
        let (dir, handler) = publisher().await;
        let own = signed_lift(LIFT_ID, "a1", 1);
        let at_hub = signed_lift(LIFT_ID, denied, 2);
        let hub = Arc::new(FakeBucket::default());
        let key = format!("lift.{LIFT_ID}");
        (hub.0.lock().unwrap().values).insert(key.clone(), (3, at_hub.clone()));
        handler.start_records_publisher(hub.clone());
        handler
            .dispatch(&desktop(), RECORD_PUBLISH, publish_params(&[&own]))
            .await
            .unwrap();
        for _ in 0..100 {
            if outbox_rows(&dir)[0].1 == state {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let kept = if state == "published" { &at_hub } else { &own };
        assert_eq!(
            outbox_rows(&dir),
            [(LIFT_ID.into(), state.into(), kept.clone())]
        );
        assert_eq!(hub.0.lock().unwrap().values[&key].1, at_hub);
    }
}

#[tokio::test]
async fn a_lift_needs_a_device_and_a_signature_of_its_own() {
    let (dir, handler) = publisher().await;
    let lift: Value = serde_json::from_slice(&signed_lift(LIFT_ID, "a1", 1)).unwrap();
    let with = |member: &str, value: Value| {
        let mut container = lift.clone();
        container[member] = value;
        serde_json::to_vec(&container).unwrap()
    };
    let mut names_a_grant = lift.clone();
    names_a_grant["record"]["lifts"] = json!([{"grant_id": GRANT_ID}]);
    let digests = json!([lift_digest(&signed_lift(LIFT_ID, "a1", 1)), "f".repeat(64)]);
    for (container, message) in [
        (
            with(
                "signer",
                json!({"key": "computer", "box_id": "1".repeat(32)}),
            ),
            "signer: must be a device",
        ),
        (with("digests", digests), "sign each lift by itself"),
        (with("payload", json!("e30")), "a lift has none"),
        (
            with("signature", json!("AAAA")),
            "signature_b64url must decode",
        ),
        (
            serde_json::to_vec(&names_a_grant).unwrap(),
            "record_invalid",
        ),
    ] {
        let refusal = handler
            .dispatch(&desktop(), RECORD_PUBLISH, publish_params(&[&container]))
            .await
            .unwrap_err();
        assert_eq!(refusal.code, "elicitation_invalid_request");
        assert!(refusal.message.contains(message), "{refusal}");
        assert!(outbox_rows(&dir).is_empty());
    }
}
