//! Durable revokes share the module's bus connection with the card outbox.
use super::*;
use cingulate_store::{
    Confirmation, FleetRevoke, FleetRevokeRow, GrantRevoke, PendingRevoke, RevokeCheck,
    RevokeConfirmation,
};
use cortexkit_bus_client::{BusClient, EventItem, EventReader};
use std::{collections::BTreeSet, sync::atomic::AtomicU64};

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
    // Concurrent requests for the same removal share one outbox row.
    held: StdMutex<BTreeMap<String, (usize, PendingRevoke)>>,
    inventory_order: AtomicU64,
    inventory: StdMutex<Inventory>,
}

#[derive(Default)]
struct Inventory {
    last_complete_catalog: Option<(u64, BTreeSet<String>)>,
    reads: BTreeMap<String, LastRead>,
    // A removal can finish before even the first inventory read returns.
    removed_at: BTreeMap<String, u64>,
    // When each listed permission was given, by module and row id, for the
    // removal of a permission that no other computer shares. Only the page
    // fills it, so a read made for a removal doesn't change that event.
    page_granted_at_ms: BTreeMap<String, BTreeMap<String, i64>>,
}

#[derive(Clone)]
pub(super) struct LastRead {
    catalog_order: u64,
    order: u64,
    started_ms: i64,
    pub(super) read_at_ms: i64,
    pub(super) rows: Vec<Value>,
    pub(super) incomplete: bool,
}

impl State {
    pub(super) fn inventory_order(&self) -> u64 {
        self.inventory_order.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn observe_catalog(&self, order: u64, modules: BTreeSet<String>) {
        let mut inventory = self.inventory.lock().expect("grant inventory lock");
        if inventory
            .last_complete_catalog
            .as_ref()
            .is_some_and(|(previous, _)| *previous > order)
        {
            return;
        }
        inventory
            .reads
            .retain(|module, read| read.catalog_order > order || modules.contains(module));
        inventory
            .page_granted_at_ms
            .retain(|module, _| modules.contains(module));
        inventory
            .removed_at
            .retain(|module, removed| *removed > order || modules.contains(module));
        inventory.last_complete_catalog = Some((order, modules));
    }

    pub(super) fn remember(
        &self,
        module: &str,
        catalog_order: u64,
        order: u64,
        (started_ms, read_at_ms): (i64, i64),
        rows: &[Value],
        incomplete: bool,
    ) {
        let mut inventory = self.inventory.lock().expect("grant inventory lock");
        if inventory.excludes(catalog_order, module)
            || inventory
                .removed_at
                .get(module)
                .is_some_and(|removed| *removed > order)
            || inventory
                .reads
                .get(module)
                .is_some_and(|read| read.order > order)
        {
            return;
        }
        inventory.removed_at.remove(module);
        inventory.reads.insert(
            module.into(),
            LastRead {
                catalog_order,
                order,
                started_ms,
                read_at_ms,
                rows: rows.to_vec(),
                incomplete,
            },
        );
    }

    pub(super) fn last_read(&self, module: &str) -> Option<LastRead> {
        self.inventory
            .lock()
            .expect("grant inventory lock")
            .reads
            .get(module)
            .cloned()
    }

    pub(super) fn forget_removed_row(
        &self,
        module: &str,
        id: &str,
        applied_at_ms: Option<i64>,
        fleet: Option<&FleetRevoke>,
    ) {
        let mut inventory = self.inventory.lock().expect("grant inventory lock");
        if let Some(read) = inventory.reads.get_mut(module) {
            // A list requested before the removal can arrive afterwards. Only
            // a later request or a grant given again proves the row is newer.
            if applied_at_ms.is_some_and(|applied| applied < read.started_ms) {
                return;
            }
            read.rows.retain(|row| {
                row["id"] != id
                    || applied_at_ms.is_some_and(|applied| {
                        row["granted_at_ms"]
                            .as_i64()
                            .is_some_and(|given| given > applied)
                    })
                    || fleet.is_some_and(|fleet| {
                        row["fleet"]["grant_id"] != fleet.grant_id
                            || row["fleet"]["row_key"] != fleet.row_key
                    })
            });
        }
        inventory
            .removed_at
            .insert(module.to_owned(), self.inventory_order());
    }

    pub(super) fn observe_page(
        &self,
        module: &str,
        catalog_order: u64,
        rows: &[Value],
        filtered: bool,
    ) {
        let mut inventory = self.inventory.lock().expect("grant inventory lock");
        if inventory.excludes(catalog_order, module) {
            return;
        }
        let grants = inventory
            .page_granted_at_ms
            .entry(module.to_owned())
            .or_default();
        if !filtered {
            grants.clear();
        }
        for row in rows {
            if let Some(id) = row["id"].as_str() {
                match row["granted_at_ms"].as_i64() {
                    Some(at) => grants.insert(id.to_owned(), at),
                    None => grants.remove(id),
                };
            }
        }
    }

    fn granted_at_ms(&self, module: &str, grant_id: &str) -> Option<i64> {
        self.inventory
            .lock()
            .expect("grant inventory lock")
            .page_granted_at_ms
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

impl Inventory {
    fn excludes(&self, catalog_order: u64, module: &str) -> bool {
        self.last_complete_catalog
            .as_ref()
            .is_some_and(|(order, modules)| *order > catalog_order && !modules.contains(module))
    }
}

/// A removal that is stored and not yet sent over the message bus. It goes out when this
/// value is sent or dropped. If the program ends before, the outbox sends it later.
#[must_use]
pub(super) struct StoredRevoke(Option<(Handler, String)>);

impl StoredRevoke {
    fn release(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        let (handler, id) = self.0.take()?;
        let state = &handler.inner.grant_revokes;
        let row = {
            let mut held = state.held.lock().expect("held removals lock");
            let (count, _) = held.get_mut(&id).expect("stored removal is held");
            *count -= 1;
            if *count > 0 {
                return None;
            }
            held.remove(&id)?.1
        };
        if row.last_published_at_ms.is_some() {
            return None;
        }
        let publisher = state.publisher()?;
        Some(tokio::spawn(async move {
            handler.publish_grant_revoke(publisher.as_ref(), &row).await;
        }))
    }

    /// Send it and wait until the bus has it or the attempt has failed.
    pub(super) async fn send(mut self) {
        if let Some(sending) = self.release() {
            let _ = sending.await;
        }
    }
}

impl Drop for StoredRevoke {
    fn drop(&mut self) {
        // A cancelled direct call still leaves an accepted removal.
        drop(self.release());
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
        self.store_grant_revoke(module, id, fleet, checked)
            .await?
            .send()
            .await;
        Ok(())
    }

    /// Like `queue_grant_revoke`, but the removal goes out only when the result is sent
    /// or dropped. A caller that also asks the holder directly does that first:
    /// otherwise the event can win, and the holder answers that there is nothing to
    /// remove.
    pub(super) async fn store_grant_revoke(
        &self,
        module: &str,
        id: &str,
        fleet: Option<(&FleetRevokeRow, bool)>,
        checked: bool,
    ) -> Result<StoredRevoke, Refusal> {
        let granted_at_ms = fleet
            .map(|(row, _)| row.row["granted_at_ms"].as_i64())
            .unwrap_or_else(|| self.inner.grant_revokes.granted_at_ms(module, id));
        self.with_store(|store| {
            let row = store.enqueue_revoke(
                module,
                id,
                granted_at_ms,
                self.inner.options.clock.now_ms(),
                fleet,
                checked.then_some(RevokeCheck::Device),
            )?;
            // Register before releasing the store, even while the bus is down:
            // a reconnect can start a retry before the holder answers.
            let mut held = self
                .inner
                .grant_revokes
                .held
                .lock()
                .expect("held removals lock");
            // A repeat may add a device check. Send the newest row even if
            // the first direct call is the last one to finish.
            let id = row.event.revoke_id.clone();
            let count = held.get(&id).map_or(1, |(count, _)| count + 1);
            held.insert(id.clone(), (count, row));
            Ok(StoredRevoke(Some((self.clone(), id))))
        })
        .await
        .map_err(|error| {
            tracing::warn!(%error, "could not enqueue grant revoke");
            Refusal::new(
                "permissions_unavailable",
                "grant revoke could not be stored",
            )
        })
    }

    /// The person asked again to remove a permission on all computers. Send
    /// the removal again where the earlier one may not have removed it: see
    /// `ConsentStore::repeat_fleet_revoke`.
    pub(super) async fn repeat_fleet_revoke(
        &self,
        snapshot: &FleetRevokeRow,
        kept_revoke_id: &str,
        checked: bool,
    ) -> Result<(), Refusal> {
        let granted_at_ms = snapshot.row["granted_at_ms"].as_i64();
        let row = self
            .with_store(|store| {
                store.repeat_fleet_revoke(
                    snapshot,
                    kept_revoke_id,
                    granted_at_ms,
                    self.inner.options.clock.now_ms(),
                    checked.then_some(RevokeCheck::Device),
                )
            })
            .await
            .map_err(|error| {
                tracing::warn!(%error, "could not queue repeated grant revoke");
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
            if self
                .inner
                .grant_revokes
                .held
                .lock()
                .expect("held removals lock")
                .contains_key(&row.event.revoke_id)
            {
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
                let removed = matches!(event.outcome.as_str(), "revoked" | "not_found");
                let fleet = if removed {
                    store.grant_revoke_fleet(&event.revoke_id)?
                } else {
                    None
                };
                let disposition = store.confirm_grant_revoke(
                    module,
                    &event,
                    self.inner.options.clock.now_ms(),
                )?;
                if removed
                    && matches!(
                        &disposition,
                        Confirmation::Recorded | Confirmation::ReplacementQueued(_)
                    )
                {
                    self.inner.grant_revokes.forget_removed_row(
                        module,
                        &event.grant_id,
                        Some(event.applied_at_ms),
                        fleet.as_ref(),
                    );
                }
                Ok(disposition)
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
