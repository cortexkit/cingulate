use std::{collections::BTreeMap, sync::Mutex as StdMutex};

use cortexkit_fleet_records::{SettingSubject, Signer};
use subc_client_rs::{RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};

use super::*;
use crate::{Clock, Options};

const NOW: i64 = 1_800_000_000_000;
const GRANT_ID: &str = "abcdef01000000000000000000000000";

#[derive(Default)]
struct FakeBucket(StdMutex<FakeState>);

#[derive(Default)]
struct FakeState {
    values: BTreeMap<String, (u64, Vec<u8>)>,
    down: bool,
    grant_writes: usize,
    setting_writes: usize,
    racing_write: Option<Vec<u8>>,
}

#[async_trait]
impl RecordsBucket for FakeBucket {
    async fn get(&self, key: &str) -> Result<Option<RecordsEntry>, Error> {
        let state = self.0.lock().unwrap();
        if state.down {
            return Err(Error::Nats("offline".into()));
        }
        Ok(state.values.get(key).map(|(revision, value)| RecordsEntry {
            value: value.clone(),
            revision: *revision,
        }))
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

    async fn compare_and_set(
        &self,
        key: &str,
        value: &[u8],
        revision: Option<u64>,
    ) -> Result<(), Error> {
        let mut state = self.0.lock().unwrap();
        state.setting_writes += 1;
        if let Some(other) = state.racing_write.take() {
            state
                .values
                .insert(key.to_owned(), (revision.unwrap_or(0) + 1, other));
        }
        let current = state.values.get(key).map(|(revision, _)| *revision);
        if current != revision {
            return Err(if revision.is_none() {
                Error::KeyExists
            } else {
                Error::WrongLastRevision
            });
        }
        state
            .values
            .insert(key.to_owned(), (revision.unwrap_or(0) + 1, value.to_vec()));
        Ok(())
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

async fn open(dir: &tempfile::TempDir, clock: Arc<TestClock>) -> Handler {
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
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../test-vectors/grant-card-v1/cases.json"
    ))
    .unwrap();
    let example = &vectors["approvals"]["p256"];
    let guard = stamp("filer", Some("plexus"), None);
    let filed = handler
        .dispatch(&guard, "consent.request", example["file"]["params"].clone())
        .await
        .unwrap();
    let mut approve = example["approve"]["params"].clone();
    approve["elicitationId"] = filed["elicitation_id"].clone();
    let answered = handler
        .dispatch(&desktop(), "consent.answer", approve)
        .await
        .unwrap();
    assert_eq!(answered["ok"], true);
    let read = handler
        .dispatch(&guard, "consent.get", filed)
        .await
        .unwrap();
    URL_SAFE_NO_PAD
        .decode(read["grant_container_b64url"].as_str().unwrap())
        .unwrap()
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
    assert!(hub.get(&key).await.unwrap().is_none());
    assert_eq!(
        handler
            .dispatch(&desktop(), SETTING_PUBLISH, valid)
            .await
            .unwrap(),
        json!({"outcome":"published","record_id":"a".repeat(32)})
    );
}
