//! Durable revokes share the module's bus connection with the card outbox.
use super::*;
use cingulate_store::{
    Confirmation, FleetRevokeRow, GrantRevoke, PendingRevoke, RevokeCheck, RevokeConfirmation,
};
use cortexkit_bus_client::{BusClient, EventItem, EventReader};

#[cfg(test)]
mod tests;

pub(super) const CAPABILITY: &str = "grant-revoke/v1";
const REVOKE_EVENT: &str = "grant_revoke";
const CONFIRMATION_EVENT: &str = "grant_revoke_applied";
const EVENT_VERSION: u32 = 1;
const CONFIRMATION_DURABLE: &str = "m_cingulate_revokes";
// Match the six literal publisher filters the daemon provisions for this reader.
const CONFIRMATION_HOLDERS: [&str; 6] = [
    "cerebellum",
    "aft",
    "plexus",
    "broca",
    "entorhinal",
    "claustrum",
];
const REPUBLISH_MS: i64 = 24 * 60 * 60 * 1000;
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_INTERVAL: Duration = Duration::from_secs(30);

#[async_trait]
pub trait GrantRevokePublisher: Send + Sync {
    /// Success means JetStream acknowledged storage, including a duplicate receipt.
    async fn publish(&self, event: &GrantRevoke) -> Result<(), String>;
}

#[async_trait]
impl GrantRevokePublisher for BusClient {
    async fn publish(&self, event: &GrantRevoke) -> Result<(), String> {
        let body = serde_json::to_vec(event).expect("grant revoke serialization");
        let receipt = self
            .publish_event(
                REVOKE_EVENT,
                EVENT_VERSION,
                Some(&event.module),
                &event.revoke_id,
                body,
            )
            .await
            .map_err(|error| error.to_string())?;
        // A retry can get a duplicate receipt if the original acknowledgement was lost.
        let _duplicate = receipt.duplicate();
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct State {
    pub(super) bus: watch::Sender<Option<Arc<BusClient>>>,
    publisher: StdMutex<Option<Arc<dyn GrantRevokePublisher>>>,
    observed: StdMutex<BTreeMap<String, BTreeMap<String, i64>>>,
    observed_fleet: StdMutex<BTreeMap<String, BTreeMap<String, FleetRevokeRow>>>,
}

impl State {
    pub(super) fn observe(&self, module: &str, rows: &[Value], filtered: bool) {
        let mut inventory = self.observed.lock().expect("grant inventory lock");
        let grants = inventory.entry(module.to_owned()).or_default();
        let mut fleet_inventory = self.observed_fleet.lock().expect("fleet inventory lock");
        let fleet_grants = fleet_inventory.entry(module.to_owned()).or_default();
        if !filtered {
            grants.clear();
            fleet_grants.clear();
        }
        for row in rows {
            if let Some(id) = row["id"].as_str() {
                if let Some(at) = row["granted_at_ms"].as_i64() {
                    grants.insert(id.to_owned(), at);
                } else {
                    grants.remove(id);
                }
                if let Some(fleet) = permissions_fleet::Fleet::from_row(row) {
                    fleet_grants.insert(id.to_owned(), fleet.snapshot(module, id, row.clone()));
                } else {
                    fleet_grants.remove(id);
                }
            }
        }
    }

    pub(super) fn fleet_row(&self, module: &str, id: &str) -> Option<FleetRevokeRow> {
        self.observed_fleet
            .lock()
            .expect("fleet inventory lock")
            .get(module)?
            .get(id)
            .cloned()
    }

    fn granted_at_ms(&self, module: &str, grant_id: &str) -> Option<i64> {
        self.observed
            .lock()
            .expect("grant inventory lock")
            .get(module)?
            .get(grant_id)
            .copied()
    }

    fn publisher(&self) -> Option<Arc<dyn GrantRevokePublisher>> {
        self.publisher
            .lock()
            .expect("grant revoke publisher lock")
            .clone()
            .or_else(|| {
                self.bus
                    .borrow()
                    .clone()
                    .map(|bus| bus as Arc<dyn GrantRevokePublisher>)
            })
    }
}

impl Handler {
    pub fn set_grant_revoke_publisher(&self, publisher: Arc<dyn GrantRevokePublisher>) {
        *self
            .inner
            .grant_revokes
            .publisher
            .lock()
            .expect("grant revoke publisher lock") = Some(publisher);
    }

    /// `checked` says the person passed the device check for this revoke, so
    /// its event may remove a standing denial.
    pub(super) async fn queue_grant_revoke(
        &self,
        module: &str,
        id: &str,
        fleet: Option<(&FleetRevokeRow, bool)>,
        checked: bool,
    ) -> Result<(), Refusal> {
        let granted_at_ms = fleet
            .map(|(row, _)| row.row["granted_at_ms"].as_i64())
            .unwrap_or_else(|| self.inner.grant_revokes.granted_at_ms(module, id));
        let row = self
            .with_store(|store| {
                store.enqueue_revoke(
                    module,
                    id,
                    granted_at_ms,
                    self.inner.options.clock.now_ms(),
                    fleet,
                    checked.then_some(RevokeCheck::Device),
                )
            })
            .await
            .map_err(|error| {
                tracing::warn!(%error, "could not enqueue grant revoke");
                Refusal::new(
                    "permissions_unavailable",
                    "grant revoke could not be stored",
                )
            })?;
        if row.last_published_at_ms.is_none() {
            if let Some(publisher) = self.inner.grant_revokes.publisher() {
                self.publish_grant_revoke(publisher.as_ref(), &row).await;
            }
        }
        Ok(())
    }

    /// Send an all-computers removal again with the device check when the
    /// guard may have kept the denial because the earlier revoke lacked it.
    /// See `ConsentStore::recheck_fleet_revoke`.
    pub(super) async fn recheck_fleet_revoke(
        &self,
        snapshot: &FleetRevokeRow,
        kept_revoke_id: &str,
    ) -> Result<(), Refusal> {
        let granted_at_ms = snapshot.row["granted_at_ms"].as_i64();
        let row = self
            .with_store(|store| {
                store.recheck_fleet_revoke(
                    snapshot,
                    kept_revoke_id,
                    granted_at_ms,
                    self.inner.options.clock.now_ms(),
                )
            })
            .await
            .map_err(|error| {
                tracing::warn!(%error, "could not queue checked grant revoke");
                Refusal::new(
                    "permissions_unavailable",
                    "grant revoke could not be stored",
                )
            })?;
        if let Some(row) = row.filter(|row| row.last_published_at_ms.is_none()) {
            if let Some(publisher) = self.inner.grant_revokes.publisher() {
                self.publish_grant_revoke(publisher.as_ref(), &row).await;
            }
        }
        Ok(())
    }

    async fn publish_grant_revoke(
        &self,
        publisher: &dyn GrantRevokePublisher,
        row: &PendingRevoke,
    ) {
        let event = &row.event;
        let result = tokio::time::timeout(PUBLISH_TIMEOUT, publisher.publish(event)).await;
        match result {
            Ok(Ok(())) => {
                if let Err(error) = self
                    .with_store(|store| {
                        store.grant_revoke_published(
                            &event.revoke_id,
                            self.inner.options.clock.now_ms(),
                        )
                    })
                    .await
                {
                    tracing::warn!(%error, revoke_id = %event.revoke_id, "could not mark grant revoke published");
                }
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, revoke_id = %event.revoke_id, "grant revoke publish failed; will retry")
            }
            Err(_) => {
                tracing::warn!(revoke_id = %event.revoke_id, "grant revoke publish timed out; will retry")
            }
        }
    }

    async fn republish_grant_revokes(&self, now_ms: i64) -> Result<(), Refusal> {
        let Some(publisher) = self.inner.grant_revokes.publisher() else {
            return Ok(());
        };
        let rows = self
            .with_store(|store| store.grant_revokes_due(now_ms.saturating_sub(REPUBLISH_MS)))
            .await?;
        // A guard may have been downgraded since enqueue. An old reader would
        // ignore the fleet identity and apply a local revoke to the wrong row.
        let fleet_guards = if rows.iter().any(|row| row.event.fleet.is_some()) {
            tokio::time::timeout(
                permissions::PROVIDER_TIMEOUT,
                self.permissions_runtime().catalog(),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .map(|catalog| {
                catalog
                    .list
                    .modules
                    .into_iter()
                    .filter_map(|entry| {
                        let provides = entry.capabilities?.provides;
                        (provides.iter().any(|cap| cap == CAPABILITY)
                            && provides
                                .iter()
                                .any(|cap| cap == permissions_fleet::CAPABILITY))
                        .then_some(entry.module_id)
                    })
                    .collect::<std::collections::BTreeSet<_>>()
            })
            .unwrap_or_default()
        } else {
            Default::default()
        };
        for row in &rows {
            if row.event.fleet.is_some() && !fleet_guards.contains(&row.event.module) {
                continue;
            }
            self.publish_grant_revoke(publisher.as_ref(), row).await;
        }
        Ok(())
    }

    pub(super) fn start_grant_revoke_tasks(&self) {
        let inner = Arc::downgrade(&self.inner);
        let mut stopping = self.inner.stopping.subscribe();
        let mut connections = self.inner.grant_revokes.bus.subscribe();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(RETRY_INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = stopping.changed() => return,
                    Ok(()) = connections.changed() => {},
                    _ = tick.tick() => {},
                }
                let Some(inner) = inner.upgrade() else { return };
                let handler = Handler { inner };
                let now_ms = handler.inner.options.clock.now_ms();
                // Log outside `select!`: the doctor's log manifest can't see
                // events inside another macro.
                let result = tokio::select! {
                    _ = stopping.changed() => return,
                    result = handler.republish_grant_revokes(now_ms) => result,
                };
                if let Err(error) = result {
                    tracing::warn!(%error, "could not read pending grant revokes");
                }
            }
        });

        let inner = Arc::downgrade(&self.inner);
        let mut stopping = self.inner.stopping.subscribe();
        let mut connections = self.inner.grant_revokes.bus.subscribe();
        tokio::spawn(async move {
            loop {
                let bus = connections.borrow_and_update().clone();
                let Some(bus) = bus else {
                    tokio::select! {
                        _ = stopping.changed() => return,
                        result = connections.changed() => if result.is_err() { return; },
                    }
                    continue;
                };
                let read = async {
                    let mut reader = bus.event_reader(CONFIRMATION_DURABLE).await?;
                    read_confirmations(&inner, &mut reader).await
                };
                let result = tokio::select! {
                    _ = stopping.changed() => return,
                    result = connections.changed() => {
                        if result.is_err() { return; }
                        continue;
                    }
                    result = read => result,
                };
                match result {
                    Ok(()) => return,
                    Err(error) => {
                        tracing::warn!(%error, "grant revoke confirmation reader unavailable; will retry");
                    }
                }
                tokio::select! {
                    _ = stopping.changed() => return,
                    result = connections.changed() => if result.is_err() { return; },
                    _ = tokio::time::sleep(RETRY_INTERVAL) => {},
                }
            }
        });
    }

    /// Start the real outbox tasks in a deterministic integration test.
    #[cfg(any(test, feature = "test-seams"))]
    pub fn start_grant_revoke_tasks_for_test(&self) {
        self.start_grant_revoke_tasks();
    }

    /// Record a holder's confirmation as if it arrived from the bus. Built
    /// only for tests and sample generators, which have no bus.
    #[cfg(any(test, feature = "test-seams"))]
    pub async fn ingest_grant_revoke_confirmation(
        &self,
        module: &str,
        body: &[u8],
    ) -> Result<(), Refusal> {
        self.record_grant_revoke_confirmation(module, body).await
    }

    async fn record_confirmation_from_holder(
        &self,
        module: &str,
        body: &[u8],
    ) -> Result<(), Refusal> {
        if !CONFIRMATION_HOLDERS.contains(&module) {
            tracing::warn!(
                module,
                "dropping unexpected grant revoke confirmation subject"
            );
            return Ok(());
        }
        self.record_grant_revoke_confirmation(module, body).await
    }

    async fn record_grant_revoke_confirmation(
        &self,
        module: &str,
        body: &[u8],
    ) -> Result<(), Refusal> {
        let mut event: RevokeConfirmation = match serde_json::from_slice(body) {
            Ok(event) => event,
            Err(error) => {
                tracing::warn!(%error, module, "dropping malformed grant revoke confirmation");
                return Ok(());
            }
        };
        if event.fleet_revoke.as_ref().is_some_and(|record| {
            !permissions_fleet::lower_hex(&record.id, 32)
                || !permissions_fleet::lower_hex(&record.digest, 64)
        }) {
            tracing::warn!(module, "dropping malformed fleet removal reference");
            event.fleet_revoke = None;
        }
        let disposition = self
            .with_store(|store| {
                store.confirm_grant_revoke(module, &event, self.inner.options.clock.now_ms())
            })
            .await?;
        match disposition {
            Confirmation::ReplacementQueued(row) => {
                if let Some(publisher) = self.inner.grant_revokes.publisher() {
                    self.publish_grant_revoke(publisher.as_ref(), &row).await;
                }
            }
            disposition => {
                if !matches!(
                    &disposition,
                    Confirmation::Recorded | Confirmation::AlreadyConfirmed
                ) {
                    tracing::warn!(module, revoke_id = %event.revoke_id, ?disposition, "dropping unmatched grant revoke confirmation");
                }
            }
        }
        Ok(())
    }
}

async fn read_confirmations(
    inner: &std::sync::Weak<Inner>,
    reader: &mut EventReader,
) -> cortexkit_bus_client::Result<()> {
    loop {
        match reader.next().await? {
            EventItem::Delivery(delivery) => {
                let subject = &delivery.subject;
                if subject.event != CONFIRMATION_EVENT
                    || subject.version != EVENT_VERSION
                    || subject.reader.as_deref() != Some(MODULE_ID)
                {
                    tracing::warn!(
                        ?subject,
                        "dropping unexpected grant revoke confirmation subject"
                    );
                } else {
                    let Some(inner) = inner.upgrade() else {
                        return Ok(());
                    };
                    if let Err(error) = (Handler { inner })
                        .record_confirmation_from_holder(&subject.module, &delivery.body)
                        .await
                    {
                        tracing::warn!(%error, "could not record grant revoke confirmation; will retry");
                        delivery.nak(RETRY_INTERVAL).await?;
                        continue;
                    }
                }
                delivery.ack().await?;
            }
            EventItem::Malformed(delivery) => {
                tracing::warn!(subject = %delivery.raw_subject, reason = ?delivery.reason, "dropping malformed grant revoke delivery");
                delivery.term().await?;
            }
            _ => {}
        }
    }
}
