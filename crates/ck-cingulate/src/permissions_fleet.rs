//! Join fleet grant and removal records without treating missing answers as success.
use super::*;
use cingulate_grant::{render_computers, Names};
use cingulate_store::{FleetRecordRef, FleetRevokeRow, FleetStatusTarget, RETENTION_MS};
use serde::Deserialize;
use std::collections::{BTreeSet, HashSet};
use std::sync::Mutex;

use crate::permissions::{
    inventory_grants_mut, PendingRevokes, PermissionsRuntime, PROVIDER_TIMEOUT,
};
use crate::permissions_sign::{self as sign, SharedDeny, Waiting};
use cortexkit_fleet_records::Computers;

pub(super) const CAPABILITY: &str = "grant-revoke-fleet/v1";
const STATUS_BATCH: usize = 64;
pub(super) const CONNECTED_DEVICES: &str = "callosum";
/// Served in place of a guard's own code when a guard confirmed a removal on
/// all computers without a removal record and without saying why.
/// Shown before a removal of a permission whose `fleet` member this version can't read.
const UNREADABLE_FLEET: &str = "This may also count on your other computers. This version of CortexKit can only revoke it on this computer.";
const NO_REMOVAL_RECORD: &str = "no_removal_record";

/// Warnings about the rows of a module, each given once per module: a page
/// reads every row every few seconds.
#[derive(Default)]
pub(super) struct ModuleWarnings {
    bound: Mutex<HashSet<String>>,
    fleet: Mutex<HashSet<String>>,
    waiting: Mutex<HashSet<String>>,
}

impl ModuleWarnings {
    /// Take off what only Approvals may say about a row, and `fleet` metadata
    /// that it can't read, for example from a module that is newer. `false` means
    /// that the row can't be shown at all.
    pub(super) fn sanitize(&self, module: &str, row: &mut Value) -> bool {
        let shared_deny = SharedDeny::from_row(row).is_some();
        let Some(fields) = row.as_object_mut() else {
            return true;
        };
        fields.remove("fleet_status_unavailable");
        fields.remove("revoke");
        crate::permissions::row_words::forget_line(fields);
        // A `deny_id` that isn't a readable shared denial must not pass as a permission.
        let malformed = !shared_deny
            && fields.get("fleet").is_some_and(|fleet| {
                fleet.get("deny_id").is_some()
                    || !serde_json::from_value::<Fleet>(fleet.clone())
                        .is_ok_and(|fleet| fleet.valid())
            });
        if malformed {
            fields.remove("fleet");
            fields.insert("removal_note".into(), json!(UNREADABLE_FLEET));
            crate::permissions::row_words::written(fields, "removal_note", "revoke_only_here");
            let first = self
                .fleet
                .lock()
                .expect("fleet warnings lock")
                .insert(module.to_owned());
            if first {
                tracing::warn!(
                    module,
                    "dropping malformed provider fleet permission metadata"
                );
            }
        }
        let waiting = sign::sanitize_waiting(row);
        if waiting != Waiting::Fine
            && self
                .waiting
                .lock()
                .expect("waiting warnings lock")
                .insert(module.to_owned())
        {
            tracing::warn!(
                module,
                "dropping malformed waiting state of provider permissions"
            );
        }
        waiting != Waiting::Unreadable
    }

    pub(super) fn bind(&self, module: &str, row: &mut Value) {
        let Some(fields) = row.as_object_mut() else {
            return;
        };
        if fields
            .get("module")
            .and_then(Value::as_str)
            .is_some_and(|sent| !sent.is_empty() && sent != module)
            && self
                .bound
                .lock()
                .expect("module warnings lock")
                .insert(module.to_owned())
        {
            tracing::warn!(
                module,
                cause = "module_mismatch",
                "overwriting provider permission row module"
            );
        }
        fields.insert("module".into(), Value::String(module.to_owned()));
    }
}

#[cfg(test)]
mod module_warning_tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tracing_subscriber::{layer::Context, prelude::*, Layer};

    struct CountWarnings(Arc<AtomicUsize>);

    impl<S: tracing::Subscriber> Layer<S> for CountWarnings {
        fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
            if *event.metadata().level() == tracing::Level::WARN {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    #[test]
    fn provider_row_module_is_bound_and_mismatch_warns_once() {
        let count = Arc::new(AtomicUsize::new(0));
        let subscriber = tracing_subscriber::registry().with(CountWarnings(count.clone()));
        tracing::subscriber::with_default(subscriber, || {
            let warnings = ModuleWarnings::default();
            let mut rows = vec![
                json!({"module":"other"}),
                json!({"module":"wrong"}),
                json!({}),
                json!({"module":""}),
                json!({"module":null}),
                json!({"module":"provider"}),
            ];
            for row in &mut rows {
                warnings.bind("provider", row);
                assert_eq!(row["module"], "provider");
            }
            assert_eq!(count.load(Ordering::SeqCst), 1);
            warnings.bind("second", &mut json!({"module":"other"}));
            assert_eq!(count.load(Ordering::SeqCst), 2);
        });
    }

    #[test]
    fn unreadable_fleet_metadata_is_dropped_from_every_row_and_warns_once_per_module() {
        let count = Arc::new(AtomicUsize::new(0));
        let subscriber = tracing_subscriber::registry().with(CountWarnings(count.clone()));
        tracing::subscriber::with_default(subscriber, || {
            let warnings = ModuleWarnings::default();
            for (read, module) in ["newer", "newer", "other"].into_iter().enumerate() {
                for id in ["a", "b"] {
                    let mut row = json!({"id":id,"fleet":{"row_key":"a new kind"},"revoke":{}});
                    warnings.sanitize(module, &mut row);
                    // The person still learns that the permission may count elsewhere.
                    let note = row.as_object_mut().unwrap().remove("removal_note");
                    assert!(note.is_some_and(|note| note.is_string()), "read {read}");
                    assert_eq!(row, json!({"id":id}), "read {read}");
                }
            }
            assert_eq!(count.load(Ordering::SeqCst), 2);
        });
    }
}

#[derive(Clone, Debug, Deserialize)]
pub(super) struct Fleet {
    pub grant_id: String,
    pub record_digest: String,
    pub row_key: String,
    pub computers: Vec<String>,
}

/// Whether these can be the `computers` of a shared row.
pub(super) fn sorted_machine_ids(ids: &[String]) -> bool {
    (1..=64).contains(&ids.len())
        && ids.iter().all(|id| lower_hex(id, 32))
        && ids.windows(2).all(|pair| pair[0] < pair[1])
}

pub(super) fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

impl Fleet {
    pub(super) fn from_row(row: &Value) -> Option<Self> {
        serde_json::from_value(row.get("fleet")?.clone()).ok()
    }

    fn valid(&self) -> bool {
        lower_hex(&self.grant_id, 32)
            && lower_hex(&self.record_digest, 64)
            && cingulate_grant::valid_row_key(&self.row_key)
            && sorted_machine_ids(&self.computers)
    }

    fn record(&self) -> FleetRecordRef {
        FleetRecordRef {
            id: self.grant_id.clone(),
            digest: self.record_digest.clone(),
        }
    }

    pub(super) fn snapshot(&self, module: &str, id: &str, mut row: Value) -> FleetRevokeRow {
        sign::forget_waiting(&mut row);
        FleetRevokeRow {
            module: module.into(),
            row_id: id.into(),
            grant_id: self.grant_id.clone(),
            row_key: self.row_key.clone(),
            row,
            revoke_id: None,
            confirmed: false,
            record: None,
            completion: None,
            fleet_error_code: None,
            requested_at_ms: None,
        }
    }
}

#[derive(Deserialize)]
struct StatusReply {
    records: Vec<StatusRecord>,
}

#[derive(Deserialize)]
struct StatusRecord {
    #[serde(flatten)]
    record: FleetRecordRef,
    known: bool,
    targets: Option<Vec<FleetStatusTarget>>,
}

type Statuses = BTreeMap<FleetRecordRef, Vec<FleetStatusTarget>>;

/// Read what every computer reports about these records. All batches share one
/// deadline and the first failure ends the read, so a page waits for Connected
/// Devices once, however many permissions are shared. Rows without an answer
/// say that their status is unavailable.
async fn read_statuses(runtime: &dyn PermissionsRuntime, records: &[FleetRecordRef]) -> Statuses {
    let deadline = tokio::time::Instant::now() + PROVIDER_TIMEOUT;
    let mut statuses = BTreeMap::new();
    for batch in records.chunks(STATUS_BATCH) {
        let read = tokio::time::timeout_at(deadline, read_status_batch(runtime, batch));
        let Ok(Some(reply)) = read.await else {
            break;
        };
        statuses.extend(reply);
    }
    statuses
}

async fn read_status_batch(
    runtime: &dyn PermissionsRuntime,
    records: &[FleetRecordRef],
) -> Option<Statuses> {
    let reply = runtime
        .call(
            CONNECTED_DEVICES,
            "callosum.fleet_record_status",
            json!({"records":records}),
        )
        .await
        .ok()?;
    let reply: StatusReply = serde_json::from_value(reply).ok()?;
    let mut statuses = BTreeMap::new();
    for status in reply.records {
        let targets = if status.known {
            status.targets?
        } else {
            Vec::new()
        };
        if statuses.insert(status.record, targets).is_some() {
            return None;
        }
    }
    (statuses.len() == records.len() && records.iter().all(|key| statuses.contains_key(key)))
        .then_some(statuses)
}

fn status_for<'a>(
    targets: Option<&'a [FleetStatusTarget]>,
    id: &str,
) -> Option<&'a FleetStatusTarget> {
    targets?.iter().find(|target| target.machine_id == id)
}

fn deny_record(deny: &SharedDeny) -> FleetRecordRef {
    FleetRecordRef {
        id: deny.deny_id.clone(),
        digest: deny.record_digest.clone(),
    }
}

fn computer_rows(
    computers: &[String],
    names: &Names,
    status: Option<&[FleetStatusTarget]>,
    observed_local: Option<&str>,
    stamped_local: Option<&str>,
) -> Vec<Value> {
    render_computers(computers, names)
        .into_iter()
        .map(|computer| {
            let target = status_for(status, &computer.machine_id);
            let state = target.map_or_else(
                || {
                    if status.is_none() && observed_local == Some(&computer.machine_id) {
                        "applied"
                    } else {
                        "unconfirmed"
                    }
                },
                |target| target.state.as_str(),
            );
            let mut row = json!({
                "machine_id":computer.machine_id,"name":computer.name,"name_source":computer.name_source,
                "state":state,"reason":target.and_then(|target| target.reason.as_deref()),
                "result_at_ms":target.and_then(|target| target.result_at_ms),
                "revision":target.and_then(|target| target.revision)
            });
            if stamped_local == Some(&computer.machine_id) {
                row["this_computer"] = json!(true);
            }
            row
        })
        .collect()
}

fn live_row_matches(row: &Value, snapshot: &FleetRevokeRow) -> bool {
    row["id"] == snapshot.row_id
        && row["fleet"]["grant_id"] == snapshot.grant_id
        && row["fleet"]["row_key"] == snapshot.row_key
}

/// Whether the module lists a newer grant in place of the removed one. The row key
/// doesn't tell, because it names no action: the permission to use a plugin and the one
/// to use a single tool of it without asking have the same key.
fn is_replacement(row: &Value, snapshot: &FleetRevokeRow) -> bool {
    !sign::is_shared_deny(row)
        && row["id"] == snapshot.row_id
        && row["fleet"]["grant_id"] != snapshot.grant_id
}

/// How long a removed permission stays on the page for a computer that is no
/// longer paired with this one. Its answer will never come.
const FORGET_UNPAIRED_MS: i64 = 30 * RETENTION_MS;

fn settled(
    fleet: &Fleet,
    kept: &FleetRevokeRow,
    local: Option<&str>,
    grant: Option<&[FleetStatusTarget]>,
    removal: Option<&[FleetStatusTarget]>,
    now: i64,
) -> bool {
    let forget_unpaired =
        (kept.requested_at_ms).is_some_and(|at| now.saturating_sub(at) >= FORGET_UNPAIRED_MS);
    let unpaired = |targets, id| {
        status_for(targets, id).is_some_and(|target| {
            target.state == "unverifiable" && target.reason.as_deref() == Some("not_paired")
        })
    };
    fleet.computers.iter().all(|id| {
        (kept.revoke_id.is_none() && local == Some(id))
            || status_for(grant, id).is_some_and(|target| {
                matches!(target.state.as_str(), "removed" | "expired" | "superseded")
            })
            || status_for(removal, id).is_some_and(|target| target.state == "applied")
            || (forget_unpaired && (unpaired(grant, id) || unpaired(removal, id)))
    })
}

/// What a page read already knows when shared permissions are joined to it.
pub(super) struct PageRead<'a> {
    pub kept: Vec<FleetRevokeRow>,
    pub agent_id: Option<&'a str>,
    /// Whether Connected Devices can answer, as far as the module list says.
    pub devices_ready: bool,
    pub pending: &'a PendingRevokes,
    /// The modules that couldn't read some of their permissions.
    pub partial: BTreeSet<String>,
}

impl Handler {
    pub(super) async fn join_fleet_permissions(
        &self,
        runtime: &dyn PermissionsRuntime,
        modules: &mut [Value],
        page: PageRead<'_>,
    ) -> Result<Option<i64>, Refusal> {
        let mut records = BTreeSet::new();
        let mut machines = BTreeSet::new();
        // The denials that count on every computer. Which ones that are is only
        // known once Connected Devices has answered.
        let mut everywhere = Vec::new();
        let mut kept_by_module = BTreeMap::<_, Vec<_>>::new();
        let now = self.inner.options.clock.now_ms();
        let mut finished = Vec::new();
        let mut ignored = Vec::new();
        for snapshot in page.kept {
            // After its own end a permission counts on no computer, whatever
            // the others last reported.
            let ended = snapshot.row["expires_at_ms"]
                .as_i64()
                .is_some_and(|at| at <= now);
            let completed_long_ago = snapshot
                .completion
                .as_ref()
                .is_some_and(|completion| now.saturating_sub(completion.at_ms) >= RETENTION_MS);
            if ended || completed_long_ago {
                finished.push(snapshot);
            } else if (page.agent_id).is_none_or(|id| snapshot.row["agent_id"] == id) {
                kept_by_module
                    .entry(snapshot.module.clone())
                    .or_default()
                    .push(snapshot);
            }
        }
        let mut additions = BTreeMap::<_, Vec<_>>::new();
        for module in modules.iter() {
            let live = module["status"] == "ok";
            let grants = if live {
                &module["grants"]
            } else {
                &module["last_read"]["grants"]
            };
            let Some(grants) = grants.as_array() else {
                continue;
            };
            let module_id = module["module"].as_str().expect("inventory module id");
            for fleet in grants.iter().filter_map(Fleet::from_row) {
                records.insert(fleet.record());
                machines.extend(fleet.computers);
            }
            for deny in grants.iter().filter_map(SharedDeny::from_row) {
                let record = deny_record(&deny);
                match deny.computers {
                    Computers::Listed(ids) => machines.extend(ids),
                    Computers::Fleet => everywhere.push(record.clone()),
                }
                records.insert(record);
            }
            // A kept revoke row describes fleet state, not what the stopped
            // holder listed. It cannot add rows to that holder's last read.
            if !live {
                continue;
            }
            for snapshot in kept_by_module.remove(module_id).unwrap_or_default() {
                if grants.iter().any(|row| live_row_matches(row, &snapshot)) {
                    if snapshot.confirmed
                        && snapshot.record.is_none()
                        && snapshot.fleet_error_code.is_none()
                    {
                        ignored.extend(snapshot.revoke_id);
                    }
                    continue;
                }
                let replaced = grants.iter().any(|row| is_replacement(row, &snapshot));
                if replaced && snapshot.completion.is_some() {
                    finished.push(snapshot);
                    continue;
                }
                if let Some(fleet) = Fleet::from_row(&snapshot.row) {
                    records.insert(fleet.record());
                    records.extend(snapshot.record.iter().cloned());
                    machines.extend(fleet.computers.iter().cloned());
                    additions
                        .entry(module_id.to_owned())
                        .or_default()
                        .push((snapshot, fleet, replaced));
                }
            }
        }
        if !ignored.is_empty() {
            self.with_store(|store| store.reopen_grant_revokes(&ignored, now))
                .await?;
        }
        if !finished.is_empty() {
            self.with_store(|store| store.forget_fleet_revoke_rows(&finished))
                .await?;
            finished.clear();
        }
        if records.is_empty() {
            return Ok(None);
        }

        let records = records.into_iter().collect::<Vec<_>>();
        let (statuses, (mut names, mut named_local)) = tokio::join!(
            async {
                if page.devices_ready {
                    read_statuses(runtime, &records).await
                } else {
                    Statuses::new()
                }
            },
            self.lookup_grant_computers(machines.clone()),
        );
        let more: BTreeSet<_> = everywhere
            .iter()
            .filter_map(|record| statuses.get(record))
            .flatten()
            .map(|target| target.machine_id.clone())
            .filter(|id| !machines.contains(id))
            .collect();
        if !more.is_empty() {
            let (found, local) = self.lookup_grant_computers(more).await;
            names.computers.extend(found.computers);
            named_local = named_local.or(local);
        }
        let now = self.inner.options.clock.now_ms();
        let read_at = {
            let mut last = self
                .inner
                .fleet_status_read_at_ms
                .lock()
                .expect("fleet status timestamp lock");
            if !statuses.is_empty() {
                *last = Some(now);
            }
            *last
        };
        let stamped_local = self.inner.machine_id.lock().expect("machine lock").clone();
        let local = stamped_local.as_deref().or(named_local.as_deref());
        for module in modules {
            let module_id = module["module"]
                .as_str()
                .expect("inventory module id")
                .to_owned();
            let live = module["status"] == "ok";
            // A permission missing from a partial list may still be there.
            let partial = page.partial.contains(&module_id);
            let Some(grants) = inventory_grants_mut(module) else {
                continue;
            };
            for row in grants.iter_mut() {
                if let Some(fleet) = Fleet::from_row(row) {
                    // A permission that waits is listed and still doesn't count here.
                    let counts_here = live && !sign::waits_for_check(row);
                    join_grant(
                        row,
                        &fleet,
                        &names,
                        &statuses,
                        local.filter(|_| counts_here),
                        stamped_local.as_deref(),
                    );
                } else if let Some(deny) = SharedDeny::from_row(row) {
                    join_deny(
                        row,
                        &deny,
                        &names,
                        &statuses,
                        local.filter(|_| live),
                        stamped_local.as_deref(),
                    );
                }
            }
            for (mut snapshot, fleet, replaced) in additions.remove(&module_id).unwrap_or_default()
            {
                let removal = snapshot
                    .record
                    .as_ref()
                    .and_then(|record| statuses.get(record).map(Vec::as_slice));
                if snapshot.completion.is_none() {
                    let applied = fleet
                        .computers
                        .iter()
                        .map(|id| {
                            status_for(removal, id)
                                .filter(|target| target.state == "applied")
                                .cloned()
                        })
                        .collect::<Option<Vec<_>>>();
                    if let Some(targets) = applied {
                        if replaced {
                            finished.push(snapshot);
                            continue;
                        }
                        snapshot.completion = self
                            .with_store(|store| {
                                store.complete_fleet_revoke_row(&snapshot, now, &targets)
                            })
                            .await?;
                        if snapshot.completion.is_none() {
                            continue;
                        }
                    } else if !partial
                        && settled(
                            &fleet,
                            &snapshot,
                            local,
                            statuses.get(&fleet.record()).map(Vec::as_slice),
                            removal,
                            now,
                        )
                    {
                        finished.push(snapshot);
                        continue;
                    }
                }
                let mut row = snapshot.row;
                if let Some(fields) = row.as_object_mut() {
                    crate::permissions::row_words::forget_line(fields);
                }
                self.inner.module_warnings.bind(&module_id, &mut row);
                self.inner
                    .email_scope_warnings
                    .sanitize(&module_id, &mut row);
                if partial {
                    // The module may only have failed to read this permission,
                    // so an unconfirmed removal is still open.
                    page.pending.mark(&module_id, &mut row);
                } else if let Some(fields) = row.as_object_mut() {
                    fields.remove("revoke_pending");
                }
                join_grant(
                    &mut row,
                    &fleet,
                    &names,
                    &statuses,
                    None,
                    stamped_local.as_deref(),
                );
                if snapshot.revoke_id.is_some() {
                    let saved = snapshot
                        .completion
                        .as_ref()
                        .map(|completion| completion.targets.as_slice());
                    row["revoke"] = json!({
                        "scope":"all_computers", "computers":computer_rows(&fleet.computers, &names, saved.or(removal), None, stamped_local.as_deref())
                    });
                    if saved.is_some() {
                        row["revoke"]["complete"] = json!(true);
                    }
                    if let Some(record) = snapshot.record {
                        row["revoke"]["record"] = json!(record);
                        if removal.is_none() {
                            row["fleet_status_unavailable"] = json!(true);
                        }
                    } else if saved.is_none() {
                        let unrecorded = snapshot.confirmed.then_some(NO_REMOVAL_RECORD);
                        if let Some(code) = snapshot.fleet_error_code.as_deref().or(unrecorded) {
                            row["revoke"]["failed"] = json!({"code": code});
                        }
                    }
                } else {
                    row["revoke"] = json!({"scope":"this_computer"});
                }
                grants.push(row);
            }
        }
        if !finished.is_empty() {
            self.with_store(|store| store.forget_fleet_revoke_rows(&finished))
                .await?;
        }
        Ok(read_at)
    }
}

/// Mark the shared rows of a guard that takes a removal on all computers, so an
/// app can offer it instead of learning from `scope_unsupported`. A kept row
/// whose removal everywhere was already asked for has nothing left to offer,
/// and one with a replacement would be refused as changed.
pub(super) fn offer_all_computers(module: &mut Value) {
    let Some(rows) = inventory_grants_mut(module) else {
        return;
    };
    // Only kept rows have `revoke`. A listed row with the id of a kept one is always
    // its replacement: the same grant would not be kept.
    let replaced = |kept: &Value| {
        rows.iter().any(|row| {
            row.get("revoke").is_none() && !sign::is_shared_deny(row) && row["id"] == kept["id"]
        })
    };
    let offered: Vec<_> = rows
        .iter()
        .map(|row| {
            // Only a lift ends a shared denial.
            !sign::is_shared_deny(row)
                && row
                    .get("revoke")
                    .is_none_or(|revoke| revoke["scope"] == "this_computer" && !replaced(row))
        })
        .collect();
    for (row, offered) in rows.iter_mut().zip(offered) {
        if let Some(fleet) = row.get_mut("fleet").and_then(Value::as_object_mut) {
            if offered {
                fleet.insert("revoke_all".into(), json!(true));
            }
        }
    }
}

fn join_grant(
    row: &mut Value,
    fleet: &Fleet,
    names: &Names,
    statuses: &Statuses,
    observed_local: Option<&str>,
    stamped_local: Option<&str>,
) {
    let status = statuses.get(&fleet.record()).map(Vec::as_slice);
    row["fleet"] = json!({
        "grant_id":fleet.grant_id,"record_digest":fleet.record_digest,"row_key":fleet.row_key,
        "computers":computer_rows(&fleet.computers, names, status, observed_local, stamped_local)
    });
    if status.is_none() {
        row["fleet_status_unavailable"] = json!(true);
    }
}

fn join_deny(
    row: &mut Value,
    deny: &SharedDeny,
    names: &Names,
    statuses: &Statuses,
    observed_local: Option<&str>,
    stamped_local: Option<&str>,
) {
    let status = statuses.get(&deny_record(deny)).map(Vec::as_slice);
    let computers = match &deny.computers {
        Computers::Listed(ids) => Some(ids.clone()),
        Computers::Fleet => status.map(|targets| {
            let ids: BTreeSet<_> = targets
                .iter()
                .map(|target| target.machine_id.clone())
                .collect();
            ids.into_iter().collect()
        }),
    };
    let computers =
        computers.map(|ids| computer_rows(&ids, names, status, observed_local, stamped_local));
    row["fleet"] = sign::joined(deny, computers);
    if status.is_none() {
        row["fleet_status_unavailable"] = json!(true);
    }
}

#[cfg(test)]
mod fixture_tests {
    use super::StatusReply;
    use serde_json::Value;

    #[test]
    fn published_fleet_status_replies_parse() {
        for (version, bytes) in [
            (
                "v1",
                include_bytes!("../tests/fixtures/fleet-record-status-v1/cases.json").as_slice(),
            ),
            (
                "v1.1",
                include_bytes!("../tests/fixtures/fleet-record-status-v1.1/cases.json").as_slice(),
            ),
        ] {
            let fixture: Value = serde_json::from_slice(bytes).unwrap();
            for case in fixture["cases"].as_array().unwrap() {
                if let Some(reply) = case.get("reply") {
                    serde_json::from_value::<StatusReply>(reply.clone())
                        .unwrap_or_else(|error| panic!("{version} {}: {error}", case["name"]));
                } else {
                    assert!(case.get("error").is_some(), "{version} {}", case["name"]);
                }
            }
            for (index, notice) in fixture["watch"]["notices"]
                .as_array()
                .unwrap()
                .iter()
                .enumerate()
            {
                serde_json::from_value::<StatusReply>(notice.clone())
                    .unwrap_or_else(|error| panic!("{version} watch notice {index}: {error}"));
            }
        }
    }
}
