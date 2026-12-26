use std::{
    any::Any,
    future::pending,
    sync::{atomic::Ordering, Arc, OnceLock},
    time::Duration,
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::{signed_digests, GrantSignature, Refusal, SignedRecord};
use cingulate_store::{GrantOutboxResult, HistoryPerson};
use cortexkit_bus_client::{
    BucketPosition, BusClientOptions, CreateOutcome, Error, HubBucket, HubClient,
};
use cortexkit_bus_naming::federation::FLEET_RECORDS_BUCKET;
use cortexkit_fleet_records::{bucket_key, Record, Setting, MAX_DIGESTS};
use serde::Deserialize;
use serde_json::{json, value::RawValue, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Notify};

use crate::{invalid, operator, DaemonAccessRuntime, Handler, Reply, Stamp, MODULE_ID};

#[cfg(test)]
mod tests;

pub(super) const SETTING_PUBLISH: &str = "fleet.setting_publish";
/// One signature may cover several settings (`digests`). The CortexKit service of every
/// computer has to verify such a list, which it does with `cortexkit-fleet-records`
/// 0.2.7.
pub(super) const SETTING_LIST_CAPABILITY: &str = "fleet-setting-list/v1";
pub(super) const RECORD_PUBLISH: &str = "fleet.record_publish";
pub(super) const PUBLISH_NAMES_CAPABILITY: &str = "fleet-record-publish-names/v1";
/// Agents and Projects takes the signatures of a review that it shows itself.
const REVIEWS: &str = "reserved:entorhinal";
const HUB_TIMEOUT: Duration = Duration::from_secs(5);

/// A fleet-records KV value is the exact fleet-records container with its
/// payload embedded, not a second envelope. Reads extract only the record;
/// comparing revisions does not confer trust on the signature or payload.
struct BucketValue(Vec<u8>);

impl BucketValue {
    fn from_container(container: Vec<u8>) -> Self {
        Self(container)
    }

    fn record(&self) -> Option<Record> {
        #[derive(Deserialize)]
        struct Envelope<'a> {
            #[serde(borrow)]
            record: &'a RawValue,
        }
        let value: Envelope<'_> = serde_json::from_slice(&self.0).ok()?;
        Record::decode(value.record.get().as_bytes()).ok()
    }
}

/// Where a key was read: in which bucket, and which state of the key there. Only
/// the bucket that returned a position can interpret it.
pub struct RecordsPosition(Box<dyn Any + Send + Sync>);

impl RecordsPosition {
    pub fn new(position: impl Any + Send + Sync) -> Self {
        Self(Box::new(position))
    }

    pub fn get<T: Any>(&self) -> Option<&T> {
        self.0.downcast_ref()
    }
}

pub struct RecordsRead {
    /// None if the key is absent.
    pub value: Option<Vec<u8>>,
    /// An absent key has a position too, tied to the bucket that was read.
    pub position: RecordsPosition,
}

/// A fleet records bucket. Conditional writes must never replace a value on a failed comparison.
#[async_trait]
pub trait RecordsBucket: Send + Sync {
    async fn read(&self, key: &str) -> Result<RecordsRead, Error>;
    async fn create_or_same(&self, key: &str, value: &[u8]) -> Result<CreateOutcome, Error>;
    /// Write the key that `position` was read from, only if the bucket is still
    /// the one that was read and the key hasn't changed there.
    async fn update_at(&self, position: &RecordsPosition, value: &[u8]) -> Result<(), Error>;
}

struct Hub {
    runtime: Arc<DaemonAccessRuntime>,
    client: Mutex<Option<Arc<HubClient>>>,
}

impl Hub {
    fn new(runtime: Arc<DaemonAccessRuntime>) -> Self {
        Self {
            runtime,
            client: Mutex::new(None),
        }
    }

    async fn bucket(&self) -> Result<(HubBucket, Arc<HubClient>), Error> {
        let mut cached = self.client.lock().await;
        if cached
            .as_ref()
            .is_some_and(|client| client.connection_changes().has_changed().is_err())
        {
            *cached = None;
        }
        if cached.is_none() {
            let consumer = self.runtime.consumer().await.map_err(Error::Nats)?;
            let client = HubClient::connect(consumer, BusClientOptions::new(MODULE_ID)?).await?;
            *cached = Some(Arc::new(client));
        }
        let client = cached.as_ref().expect("hub client connected");
        Ok((client.bucket(FLEET_RECORDS_BUCKET), client.clone()))
    }
}

#[async_trait]
impl RecordsBucket for Hub {
    async fn read(&self, key: &str) -> Result<RecordsRead, Error> {
        let (bucket, _client) = self.bucket().await?;
        let read = bucket.read(key).await?;
        Ok(RecordsRead {
            value: read.entry.map(|entry| entry.value.to_vec()),
            position: RecordsPosition::new(read.position),
        })
    }

    async fn create_or_same(&self, key: &str, value: &[u8]) -> Result<CreateOutcome, Error> {
        let (bucket, _client) = self.bucket().await?;
        bucket.create_or_same(key, value.to_vec()).await
    }

    async fn update_at(&self, position: &RecordsPosition, value: &[u8]) -> Result<(), Error> {
        let position = position
            .get::<BucketPosition>()
            .ok_or(Error::Reply("position is not from the hub"))?;
        let (bucket, _client) = self.bucket().await?;
        bucket.update_at(position, value.to_vec()).await.map(|_| ())
    }
}

#[derive(Default)]
pub(super) struct State {
    bucket: OnceLock<Arc<dyn RecordsBucket>>,
    new_grant: Arc<Notify>,
}

impl State {
    pub(super) fn wake(&self) {
        self.new_grant.notify_one();
    }
}

impl Handler {
    pub(super) fn start_fleet_records_publisher(&self, runtime: Arc<DaemonAccessRuntime>) {
        self.start_records_publisher(Arc::new(Hub::new(runtime)));
    }

    /// Start publishing against a supplied bucket, for embedders and conformance tests.
    pub fn start_records_publisher(&self, bucket: Arc<dyn RecordsBucket>) {
        let state = &self.inner.fleet_records;
        if state.bucket.set(bucket.clone()).is_err() {
            return;
        }
        let inner = Arc::downgrade(&self.inner);
        let wake = state.new_grant.clone();
        let mut stopping = self.inner.stopping.subscribe();
        tokio::spawn(async move {
            if *stopping.borrow() {
                return;
            }
            loop {
                let Some(inner) = inner.upgrade() else { return };
                let handler = Handler { inner };
                // Run once at startup, even if nobody is approving new cards.
                let result = tokio::select! {
                    _ = stopping.changed() => return,
                    result = handler.publish_next_grant(bucket.as_ref()) => result,
                };
                drop(handler);
                let delay = match result {
                    Ok(Some(delay)) if delay.is_zero() => continue,
                    Ok(delay) => delay,
                    Err(error) => {
                        tracing::debug!(%error, "grant outbox not ready; will retry");
                        Some(Duration::from_secs(1))
                    }
                };
                tokio::select! {
                    _ = stopping.changed() => return,
                    _ = wake.notified() => {},
                    _ = async { match delay {
                        Some(delay) => tokio::time::sleep(delay).await,
                        None => pending().await,
                    } } => {},
                }
            }
        });
    }

    /// Returns the wait until the next attempt; None waits for an approval.
    async fn publish_next_grant(
        &self,
        bucket: &dyn RecordsBucket,
    ) -> Result<Option<Duration>, Refusal> {
        let clock = &self.inner.options.clock;
        // Check expiry and retry against the same instant under the lock.
        // Otherwise a retry due after the deadline can become due mid-read.
        let (row, now) = self
            .with_store(|store| {
                let now = clock.now_ms();
                Ok((store.next_pending_grant(now)?, now))
            })
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        if cingulate_store::retry_waits(row.retry_at_ms, now) {
            return Ok(Some(Duration::from_millis(
                row.retry_at_ms.saturating_sub(now) as u64,
            )));
        }
        // Reading it can take a while on a busy disk or across a sleep.
        if (row.deliver_until_ms).is_some_and(|deadline| clock.now_ms() > deadline) {
            return Ok(Some(Duration::ZERO));
        }
        let id = row.id;
        let value = BucketValue::from_container(row.container);
        let failed_attempts = row.failed_attempts;
        let result = match write_grant(bucket, &id, &value).await {
            Ok(GrantWrite::Published) => GrantOutboxResult::Published {
                at_ms: self.inner.options.clock.now_ms(),
            },
            Ok(GrantWrite::AlreadyThere(container)) => GrantOutboxResult::AlreadyThere {
                at_ms: self.inner.options.clock.now_ms(),
                container,
            },
            Ok(GrantWrite::Conflict { stored_revision }) => {
                tracing::error!(grant_id = %id, stored_revision, "fleet records conflict; existing value was not overwritten");
                GrantOutboxResult::Conflict
            }
            Err(_) => {
                let retry_delay_ms = (1000_i64 << failed_attempts.min(6)).min(60_000);
                tracing::debug!(grant_id = %id, retry_delay_ms, "could not publish a signed record; will retry");
                GrantOutboxResult::Retry {
                    at_ms: self
                        .inner
                        .options
                        .clock
                        .now_ms()
                        .saturating_add(retry_delay_ms),
                }
            }
        };
        self.with_store(|store| store.finish_grant_attempt(&id, &value.0, result))
            .await?;
        Ok(Some(Duration::ZERO))
    }

    /// `fleet.record_publish`: queue permissions, and lifts of shared denials, that a
    /// person signed where no card was shown. Approvals decides nothing here. A record
    /// counts only where its module has verified the signature.
    pub(super) async fn fleet_record_publish(&self, stamp: &Stamp, params: &Value) -> Reply {
        let reviews = stamp.label() == REVIEWS && crate::federated::facts(stamp)?.is_none();
        if !reviews {
            operator(stamp)?;
        }
        const FIELD: &str = "containers_b64url";
        const NAMES: &str = "subject_names";
        let fields = params
            .as_object()
            .filter(|fields| {
                fields
                    .keys()
                    .all(|key| matches!(key.as_str(), FIELD | NAMES))
            })
            .ok_or_else(|| {
                invalid("fleet.record_publish takes containers_b64url and optional subject_names")
            })?;
        let containers = fields
            .get(FIELD)
            .and_then(Value::as_array)
            .filter(|containers| (1..=MAX_DIGESTS).contains(&containers.len()))
            .ok_or_else(|| invalid("containers_b64url must have 1 to 64 containers"))?;
        let names = fields
            .get(NAMES)
            .map(|value| {
                value
                    .as_object()
                    .filter(|map| map.values().all(Value::is_string))
                    .ok_or_else(|| {
                        Refusal::new(
                            "invalid_params",
                            "subject_names: expected a map of names by subject id",
                        )
                        .reason("param_type")
                    })
            })
            .transpose()?;
        let mut records = Vec::new();
        for (index, container) in containers.iter().enumerate() {
            let bytes = container
                .as_str()
                .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
                .ok_or_else(|| invalid(format!("{FIELD}[{index}]: must be unpadded base64url")))?;
            records.push(SignedRecord::decode(&bytes).map_err(|refusal| Refusal {
                message: format!("{FIELD}[{index}]: {}", refusal.message),
                ..refusal
            })?);
        }
        let by = if reviews {
            HistoryPerson::default()
        } else {
            crate::history::person(stamp, false)
        };
        let denials = self.history_denials(&records);
        let generation = self.inner.history_generation.load(Ordering::Relaxed);
        let results = self
            .with_store(|store| {
                store.publish_records(
                    &records,
                    FIELD,
                    self.inner.options.clock.now_ms(),
                    by,
                    |id| {
                        names?
                            .get(id)?
                            .as_str()
                            .filter(|name| crate::grant_card::fit_to_show(name))
                    },
                    |issuer, digest| denials.get(issuer, digest),
                )
            })
            .await?;
        self.inner.fleet_records.wake();
        self.keep_names_of_answer(stamp.answering_device(), generation);
        let records: Vec<_> = results
            .into_iter()
            .map(|result| {
                let mut record = json!({
                    "id": result.id,
                    "record_digest": result.record_digest,
                    "state": if result.published { "published" } else { "queued" },
                });
                if let Some(container) = result.stays {
                    record["stays_b64url"] = json!(URL_SAFE_NO_PAD.encode(container));
                }
                record
            })
            .collect();
        Ok(json!({"records": records}))
    }

    pub(super) async fn fleet_setting_publish(&self, stamp: &Stamp, params: &Value) -> Reply {
        operator(stamp)?;
        if !stamp.is_vault_statement_approver() {
            return Err(Refusal::new(
                "elicitation_operator_required",
                "trusted or paired operator required",
            ));
        }
        let setting = SettingPublish::decode(params)?;
        let Some(bucket) = self.inner.fleet_records.bucket.get() else {
            return Ok(json!({"outcome": "hub_unavailable"}));
        };
        Ok(
            match tokio::time::timeout(HUB_TIMEOUT, setting.publish(bucket.as_ref())).await {
                Ok(Ok(reply)) => reply,
                Ok(Err(Error::NoBucketIdentity { bucket, reason })) => {
                    tracing::warn!(%bucket, reason, "could not publish a fleet setting: the hub bucket cannot be identified");
                    json!({"outcome": "hub_unavailable"})
                }
                _ => json!({"outcome": "hub_unavailable"}),
            },
        )
    }
}

enum GrantWrite {
    Published,
    /// The same record, signed on another device or, for a permission, at another
    /// moment.
    AlreadyThere(Vec<u8>),
    Conflict {
        stored_revision: u64,
    },
}

/// Write a permission or a lift if the hub has none under its id.
async fn write_grant(
    bucket: &dyn RecordsBucket,
    id: &str,
    value: &BucketValue,
) -> Result<GrantWrite, Error> {
    let record = value
        .record()
        .filter(|record| match record {
            Record::Grant(grant) => grant.id == id,
            Record::DenyLift(lift) => lift.id == id,
            _ => false,
        })
        .ok_or(Error::Reply(
            "outbox container does not match its record id",
        ))?;
    let key = bucket_key(&record).map_err(|error| Error::Nats(error.to_string()))?;
    let late = |_| Error::Reply("grant publish timed out");
    let outcome = tokio::time::timeout(HUB_TIMEOUT, bucket.create_or_same(&key, &value.0))
        .await
        .map_err(late)??;
    let stored_revision = match outcome {
        CreateOutcome::Created { .. } | CreateOutcome::AlreadyPresent { .. } => {
            return Ok(GrantWrite::Published)
        }
        CreateOutcome::Conflict { stored_revision } => stored_revision,
        _ => return Err(Error::Reply("unknown outcome of a grant publish")),
    };
    let stored = tokio::time::timeout(HUB_TIMEOUT, bucket.read(&key))
        .await
        .map_err(late)??
        .value
        // It was removed since; the next try writes ours.
        .ok_or(Error::Reply("the hub's record is gone"))?;
    let same = SignedRecord::decode(&stored).ok().is_some_and(|stored| {
        SignedRecord::decode(&value.0).is_ok_and(|own| own.same_effect(&stored))
    });
    Ok(if same {
        GrantWrite::AlreadyThere(stored)
    } else {
        GrantWrite::Conflict { stored_revision }
    })
}

struct SettingPublish {
    record: Setting,
    key: String,
    value: BucketValue,
}

impl SettingPublish {
    fn decode(params: &Value) -> Result<Self, Refusal> {
        let fields = params
            .as_object()
            .filter(|fields| {
                fields.keys().all(|key| {
                    matches!(
                        key.as_str(),
                        "record_b64url"
                            | "payload_b64url"
                            | "signer"
                            | "signature_b64url"
                            | "digests"
                    )
                })
            })
            .ok_or_else(|| invalid("fleet.setting_publish requires a closed request object"))?;
        let bytes = |name, max: usize| {
            fields
                .get(name)
                .and_then(Value::as_str)
                .filter(|text| text.len() <= (max * 4).div_ceil(3))
                .and_then(|text| URL_SAFE_NO_PAD.decode(text).ok())
                .filter(|bytes| bytes.len() <= max)
                .ok_or_else(|| {
                    invalid(format!(
                        "{name} must be unpadded base64url of at most {max} bytes"
                    ))
                })
        };
        let record = Record::decode(&bytes("record_b64url", 16 * 1024)?)
            .map_err(|error| invalid(format!("record_b64url: {}", error.code())))?;
        let Record::Setting(setting) = &record else {
            return Err(invalid("record_b64url: kind_unexpected"));
        };
        let payload = bytes("payload_b64url", 64 * 1024)?;
        let parsed: Value = serde_json::from_slice(&payload)
            .map_err(|_| invalid("payload_b64url must encode canonical JSON"))?;
        if !serde_jcs::to_vec(&parsed).is_ok_and(|canonical| canonical == payload) {
            return Err(invalid("payload_b64url must encode canonical JSON"));
        }
        if !parsed.as_object().is_some_and(|fields| {
            fields.len() == 1
                && (fields.contains_key("set") || fields.get("clear") == Some(&Value::Bool(true)))
        }) {
            return Err(invalid(
                "payload must be {\"set\": <value>} or {\"clear\": true}",
            ));
        }
        if format!("{:x}", Sha256::digest(&payload)) != setting.value_digest {
            return Err(invalid("payload_b64url: value_digest mismatch"));
        }
        let signature =
            GrantSignature::parse_fields(fields.get("signer"), fields.get("signature_b64url"))
                .map_err(invalid)?;
        // One signature can cover several settings that the person confirmed together.
        let digests = fields
            .get("digests")
            .map(|digests| signed_digests(Some(digests)))
            .transpose()
            .map_err(invalid)?;
        let container = signature
            .encode_container(&record, &payload, digests.as_deref())
            .map_err(|error| invalid(format!("setting container: {}", error.code())))?;
        let value = BucketValue::from_container(container);
        let key = bucket_key(&record).map_err(|error| invalid(error.to_string()))?;
        let Record::Setting(record) = record else {
            unreachable!("decoded setting")
        };
        Ok(Self { record, key, value })
    }

    fn published(&self) -> Value {
        json!({"outcome": "published", "record_id": self.record.id})
    }

    async fn publish(&self, bucket: &dyn RecordsBucket) -> Result<Value, Error> {
        loop {
            let current = bucket.read(&self.key).await?;
            match current.value {
                Some(value) if value == self.value.0 => return Ok(self.published()),
                Some(value) => match BucketValue(value).record() {
                    Some(Record::Setting(record)) if record.id == self.record.id => {
                        return Ok(json!({"outcome": "refused", "code": "record_conflict"}));
                    }
                    Some(Record::Setting(record))
                        if Some(&record.id) == self.record.supersedes.as_ref() => {}
                    _ => return Ok(json!({"outcome": "stale"})),
                },
                None if self.record.supersedes.is_none() => {}
                None => return Ok(json!({"outcome": "stale"})),
            }
            // A bucket that was recreated, or is on another hub, refuses this
            // position even if the key has the same revision there. The hub can't
            // check the bucket and store the value in one step, so a replacement
            // during that one round trip, or a hub restored from a backup that has
            // passed the revision again, can still be written to; receivers check
            // supersedes and generation too.
            match bucket.update_at(&current.position, &self.value.0).await {
                Ok(()) => return Ok(self.published()),
                // Read again and decide again. After a lost answer, the read shows
                // whether the write was stored. If it wasn't, writing again is safe
                // because the signed bytes are the same. The caller bounds the
                // entire loop.
                Err(
                    Error::KeyExists
                    | Error::WrongLastRevision
                    | Error::BucketReplaced { .. }
                    | Error::WriteOutcomeUnknown { .. },
                ) => continue,
                Err(error) => return Err(error),
            }
        }
    }
}
