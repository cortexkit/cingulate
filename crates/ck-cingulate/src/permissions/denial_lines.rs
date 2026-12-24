//! Read shared denial records for display, without extending the list deadline.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use serde_json::Value;
use tokio::{task::JoinSet, time::Instant};

use super::{inventory_grants_mut, prepare, PermissionsRuntime};
use crate::{permissions_sign::SharedDeny, Handler};

const MAX_RECORDS: usize = 256;
const MAX_READS: usize = 32;
const RETRY_AFTER: Duration = Duration::from_secs(60);

type Key = (String, String);

enum State {
    Reading,
    Ready(Arc<prepare::Read>),
    Failed(Instant),
}

struct Entry {
    state: State,
    listed: bool,
    observed: u64,
}

/// A digest is immutable. Keep only the checked records, not rendered text.
#[derive(Clone, Default)]
pub(crate) struct Cache(Arc<Mutex<BTreeMap<Key, Entry>>>);

impl Cache {
    pub(super) fn observe_catalog(
        &self,
        order: u64,
        providers: &BTreeMap<String, super::Provider>,
    ) {
        for ((module, _), entry) in self.0.lock().expect("denial record cache").iter_mut() {
            if entry.observed <= order && !providers.contains_key(module) {
                entry.listed = false;
                entry.observed = order;
            }
        }
    }

    fn observe(&self, module: &str, order: u64, listed: &BTreeSet<&str>, full: bool) {
        for ((issuer, digest), entry) in self.0.lock().expect("denial record cache").iter_mut() {
            if issuer == module
                && entry.observed <= order
                && (full || listed.contains(digest.as_str()))
            {
                entry.listed = listed.contains(digest.as_str());
                entry.observed = order;
            }
        }
    }

    fn reserve(&self, key: Key, order: u64) -> Option<Fetch> {
        let mut entries = self.0.lock().expect("denial record cache");
        let now = Instant::now();
        if let Some(entry) = entries.get_mut(&key) {
            if !matches!(entry.state, State::Failed(until) if until <= now) {
                return None;
            }
            entry.state = State::Reading;
        } else {
            if entries.len() == MAX_RECORDS {
                // Keep listed records first. Don't evict an active read or let
                // eviction make a failed read eligible before its retry time.
                let forget = entries
                    .iter()
                    .filter(|(_, entry)| match entry.state {
                        State::Reading => false,
                        State::Failed(until) => until <= now,
                        State::Ready(_) => true,
                    })
                    .min_by_key(|(_, entry)| (entry.listed, entry.observed))
                    .map(|(key, _)| key.clone())?;
                entries.remove(&forget);
            }
            entries.insert(
                key.clone(),
                Entry {
                    state: State::Reading,
                    listed: true,
                    observed: order,
                },
            );
        }
        Some(Fetch {
            cache: self.clone(),
            key: Some(key),
        })
    }
}

/// Hold the slot while reading, including if two page requests overlap.
struct Fetch {
    cache: Cache,
    key: Option<Key>,
}

impl Fetch {
    fn finish(&mut self, record: Option<prepare::Read>) {
        if let Some(key) = self.key.take() {
            let mut entries = self.cache.0.lock().expect("denial record cache");
            entries.get_mut(&key).expect("reserved record slot").state = match record {
                Some(record) => State::Ready(Arc::new(record)),
                None => State::Failed(Instant::now() + RETRY_AFTER),
            };
        }
    }
}

impl Drop for Fetch {
    fn drop(&mut self) {
        self.finish(None);
    }
}

pub(super) struct ListReads<'a> {
    cache: &'a Cache,
    deadline: Instant,
    remaining: usize,
    calls: JoinSet<()>,
}

impl<'a> ListReads<'a> {
    pub(super) fn new(cache: &'a Cache, deadline: Instant) -> Self {
        Self {
            cache,
            deadline,
            remaining: MAX_READS,
            calls: JoinSet::new(),
        }
    }

    pub(super) fn observe(
        &mut self,
        runtime: &Arc<dyn PermissionsRuntime>,
        module: &str,
        order: u64,
        rows: &[Value],
        full: bool,
    ) {
        let denials: Vec<_> = rows
            .iter()
            .filter_map(|row| {
                let id = row.get("id")?.as_str().filter(|id| !id.is_empty())?;
                Some((id, SharedDeny::from_row(row)?))
            })
            .collect();
        let listed = denials
            .iter()
            .map(|(_, deny)| deny.record_digest.as_str())
            .collect();
        self.cache.observe(module, order, &listed, full);
        for (id, deny) in denials {
            if self.remaining == 0 || Instant::now() >= self.deadline {
                break;
            }
            let key = (module.to_owned(), deny.record_digest);
            let Some(mut slot) = self.cache.reserve(key.clone(), order) else {
                continue;
            };
            self.remaining -= 1;
            let (runtime, id, deadline) = (runtime.clone(), id.to_owned(), self.deadline);
            self.calls.spawn(async move {
                let (module, digest) = key;
                let record = prepare::read_record(
                    runtime.as_ref(),
                    prepare::Action::Lift,
                    &module,
                    &id,
                    &digest,
                    deadline,
                )
                .await
                .ok()
                .filter(|record| record.issued_by(&module));
                slot.finish(record);
            });
        }
    }

    pub(super) async fn finish(mut self) {
        while self.calls.join_next().await.is_some() {}
    }
}

impl Handler {
    pub(super) async fn join_denial_lines(&self, modules: &mut [Value]) {
        let (rows, records) = {
            let cache = self
                .inner
                .denial_records
                .0
                .lock()
                .expect("denial record cache");
            let mut rows = Vec::new();
            let mut records = BTreeMap::new();
            for entry in modules {
                let module = entry["module"]
                    .as_str()
                    .expect("inventory module id")
                    .to_owned();
                for row in inventory_grants_mut(entry).into_iter().flatten() {
                    let Some(deny) = SharedDeny::from_row(row) else {
                        continue;
                    };
                    let key = (module.clone(), deny.record_digest.clone());
                    if let Some(Entry {
                        state: State::Ready(read),
                        ..
                    }) = cache.get(&key)
                    {
                        if read.holds_denial(&module, &deny) {
                            records.entry(key.clone()).or_insert_with(|| read.clone());
                            rows.push((row, key, deny.row_key));
                        }
                    }
                }
            }
            (rows, records)
        };
        let names = self
            .record_holder_names(records.values().map(Arc::as_ref))
            .await;
        let mut lines = BTreeMap::new();
        for (row, key, row_key) in rows {
            let record = &records[&key];
            let lines = lines
                .entry(key)
                .or_insert_with(|| record.denial_lines(&names));
            if let Some(line) = lines.get(&row_key) {
                row["line"] = Value::String(line.clone());
            }
        }
    }
}
