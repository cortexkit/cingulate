//! `consent.history` and `consent.history_delete`: the answers that were given, for
//! the apps.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

use cingulate_decode::{lowercase_hex, Refusal};
use cingulate_store::{
    DeviceName, HistoryDevice, HistoryFilter, HistoryNames, HistoryPerson, HistoryPosition,
    RemovedPermission,
};
use serde::Serialize;
use serde_json::{json, Map, Value};
use subc_client_rs::RequestCtx;

use crate::{
    confirm_on_route,
    grant_card::{computer_name, NAME_TIMEOUT},
    integer, invalid, text, Handler, Reply, Stamp,
};

pub(super) const HISTORY: &str = "consent.history";
pub(super) const DELETE: &str = "consent.history_delete";
pub(super) const CAPABILITY: &str = "answer-history/v1";

const DELETE_QUESTION: &str = "Delete the history of answers on this computer?";

const DEFAULT_LIMIT: i64 = 50;
const MAX_LIMIT: i64 = 100;
/// The largest reply, and what its members beside the entries and names can take.
const MAX_REPLY_BYTES: usize = 256 * 1024;
const REPLY_FRAME_BYTES: usize = 512;

struct Query<'a> {
    filter: HistoryFilter<'a>,
    before: Option<HistoryPosition>,
    limit: usize,
}

impl<'a> Query<'a> {
    fn parse(params: &'a Value) -> Result<Self, Refusal> {
        let refuse = |message: &str| invalid(message).reason("param_type");
        let given = |member: &str| params.get(member).is_some_and(|value| !value.is_null());
        let limit = if given("limit") {
            integer(params, "limit")?
        } else {
            DEFAULT_LIMIT
        };
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(refuse("limit must be from 1 to 100"));
        }
        let before = given("before")
            .then(|| {
                HistoryPosition::parse(text(params, "before")?)
                    .ok_or_else(|| refuse("before must be the next_before of an earlier page"))
            })
            .transpose()?;
        let by_person = given("answered_by")
            .then(|| match text(params, "answered_by")? {
                "person" => Ok(true),
                "fonso" => Ok(false),
                _ => Err(refuse("answered_by must be person or fonso")),
            })
            .transpose()?;
        let agent_id = given("agent_id")
            .then(|| text(params, "agent_id"))
            .transpose()?;
        if agent_id.is_some_and(|id| id.trim().is_empty()) {
            return Err(refuse("agent_id must not be empty"));
        }
        Ok(Self {
            filter: HistoryFilter {
                by_person,
                agent_id,
            },
            before,
            limit: limit as usize,
        })
    }
}

fn json_bytes(value: &impl Serialize) -> usize {
    serde_json::to_vec(value)
        .expect("history serialization")
        .len()
}

pub(super) fn person(stamp: &Stamp, verified: bool) -> HistoryPerson<'_> {
    HistoryPerson {
        surface: stamp.operator_app.as_ref().map(|_| "operator_app"),
        device: stamp.answering_device(),
        verified,
    }
}

impl Handler {
    pub(super) async fn history(&self, params: &Value) -> Reply {
        let query = Query::parse(params)?;
        let (page, generation) = self
            .with_store(|store| {
                let page = store.history(query.filter, query.before, query.limit)?;
                Ok((page, self.inner.history_generation.load(Ordering::Relaxed)))
            })
            .await?;

        // Names are looked up without the store lock.
        let (mut agents, mut computers) = (BTreeSet::new(), BTreeSet::new());
        let mut devices = BTreeSet::new();
        for entry in &page.entries {
            devices.extend(entry.device().map(str::to_owned));
            agents.extend(entry.agents().map(str::to_owned));
            entry.collect_named(&mut agents, &mut computers);
        }
        let (agents, computers, devices) = tokio::join!(
            self.lookup_grant_agents(agents),
            self.history_computers(computers),
            self.device_names(devices, generation)
        );
        let known = HistoryNames {
            agents: agents
                .into_iter()
                .map(|(id, name)| (id, name.name))
                .collect(),
            computers,
            devices,
        };

        let (mut entries, mut names) = (Vec::new(), Map::new());
        let mut bytes = REPLY_FRAME_BYTES;
        let mut last = None;
        let mut more = page.more;
        for entry in page.entries {
            let position = entry.position();
            let mut added = Map::new();
            for id in entry.agents().filter(|id| !names.contains_key(*id)) {
                if let Some(name) = known.agents.get(id) {
                    added.insert(id.to_owned(), json!(name));
                }
            }
            let shown = entry.show(&known);
            bytes += json_bytes(&shown) + 1 + json_bytes(&added);
            if bytes > MAX_REPLY_BYTES && !entries.is_empty() {
                more = true;
                break;
            }
            names.append(&mut added);
            entries.push(shown);
            last = Some(position);
        }
        let mut reply = json!({
            "entries": entries,
            "names": names,
            "servedAtMs": self.inner.options.clock.now_ms(),
        });
        if let Some(last) = last.filter(|_| more) {
            reply["next_before"] = json!(last.to_string());
        }
        Ok(reply)
    }

    /// The names of these computers, by the same ids: a machine id, or
    /// `fed-computer:` and the computer's fingerprint.
    async fn history_computers(&self, ids: BTreeSet<String>) -> BTreeMap<String, String> {
        if ids.is_empty() {
            return BTreeMap::new();
        }
        // Connected Devices can filter only by machine id, so ask for all.
        let read = self.read_connected_computers(json!({})).await;
        let computers = read
            .into_iter()
            .flat_map(|read| std::iter::once(read.local).chain(read.computers));
        let mut names = BTreeMap::new();
        for computer in computers {
            let member = format!("fed-computer:{}", computer.fingerprint);
            for id in [computer.machine_id, member] {
                if let Some(name) = computer.name.clone().filter(|_| ids.contains(&id)) {
                    names.entry(id).or_insert(name);
                }
            }
        }
        names
    }

    /// What is known about these devices: the names that Connected Devices gives
    /// out now, and for the others the last one it gave out before.
    async fn device_names(
        &self,
        fingerprints: BTreeSet<String>,
        generation: u64,
    ) -> BTreeMap<String, HistoryDevice> {
        if fingerprints.is_empty() {
            return BTreeMap::new();
        }
        let paired = self.paired_device_names(&fingerprints, generation).await;
        let mut kept = self
            .with_store(|store| store.device_names(fingerprints.iter().map(String::as_str)))
            .await
            .unwrap_or_default();
        fingerprints
            .into_iter()
            .map(|id| {
                let paired = paired.as_ref();
                let known = (paired.and_then(|paired| paired.get(&id)?.clone()))
                    .or_else(|| Some(kept.remove(&id)?.0));
                let (name, class) = known.map(|device| (device.name, device.class)).unzip();
                let device = HistoryDevice {
                    name,
                    class: class.flatten(),
                    removed: paired.is_some_and(|paired| !paired.contains_key(&id)),
                };
                (id, device)
            })
            .collect()
    }

    /// Ask Connected Devices for the names of these devices and keep them.
    async fn paired_device_names(
        &self,
        fingerprints: &BTreeSet<String>,
        generation: u64,
    ) -> Option<BTreeMap<String, Option<DeviceName>>> {
        let named = self.ask_device_names(fingerprints).await?;
        let seen = (named.iter())
            .filter_map(|(id, device)| Some((id.clone(), device.clone()?)))
            .collect();
        let now_ms = self.inner.options.clock.now_ms();
        // Without the copy the name is still shown, as long as the device is paired.
        let _ = self
            .with_store(|store| {
                // Deletion and this check share the store lock. A late reply
                // must not put a name back after its entry was deleted.
                if self.inner.history_generation.load(Ordering::Relaxed) != generation {
                    return Ok(());
                }
                store.keep_device_names(&seen, now_ms)
            })
            .await;
        Some(named)
    }

    /// Ask Connected Devices for the names of these devices. It names only devices
    /// that are paired now; one without a name that can be shown is `None`. `None`
    /// for all of them means that it gave no answer.
    pub(super) async fn ask_device_names(
        &self,
        fingerprints: &BTreeSet<String>,
    ) -> Option<BTreeMap<String, Option<DeviceName>>> {
        let ids: Vec<_> = fingerprints
            .iter()
            .filter(|id| lowercase_hex(id, 32))
            .collect();
        let runtime = self.permissions_runtime();
        let params = json!({ "fingerprints": ids });
        let call = runtime.call("callosum", "callosum.device_names", params);
        let reply = tokio::time::timeout(NAME_TIMEOUT, call).await.ok()?.ok()?;
        let named = reply
            .get("names")?
            .as_object()?
            .iter()
            .filter(|(id, _)| fingerprints.contains(*id))
            .map(|(id, device)| {
                let text = |member: &str| device.get(member).and_then(Value::as_str);
                let name = text("name").and_then(computer_name);
                let class = text("class").map(|class| class.chars().take(32).collect());
                (id.clone(), name.map(|name| DeviceName { name, class }))
            })
            .collect();
        Some(named)
    }

    /// Keep the name of a device that has just answered, in case it is unpaired
    /// before anybody reads the history. Nothing waits for this.
    pub(super) fn keep_answering_device(&self, fingerprint: &str) {
        let handler = self.clone();
        let fingerprints = [fingerprint.to_owned()].into();
        let generation = self.inner.history_generation.load(Ordering::Relaxed);
        tokio::spawn(async move { handler.paired_device_names(&fingerprints, generation).await });
    }

    /// Write down a permission that the person removed. The removal already counts,
    /// so a failure here changes nothing for them.
    pub(super) async fn record_removed_permission(
        &self,
        stamp: &Stamp,
        removed: RemovedPermission<'_>,
        verified: bool,
    ) {
        let by = person(stamp, verified);
        let now_ms = self.inner.options.clock.now_ms();
        let written = self
            .with_store(|store| store.record_removed_permission(removed, by, now_ms))
            .await;
        if let Err(error) = written {
            tracing::warn!(
                code = error.code,
                "could not write a removed permission into the history"
            );
        }
        if let Some(device) = by.device {
            self.keep_answering_device(device);
        }
    }

    /// Delete the history, after the person has verified who they are on the device
    /// in their hand.
    pub(super) async fn delete_history(
        &self,
        stamp: &Stamp,
        params: &Value,
        ctx: Option<&RequestCtx>,
    ) -> Reply {
        let verified = if stamp.paired_phone_device().is_some() {
            stamp.verified_phone_presence(params)
        } else {
            confirm_on_route(ctx, DELETE_QUESTION).await
        };
        if !verified {
            return Err(Refusal::new(
                "elicitation_presence_required",
                "the history is deleted only after \"Verify it's you\"",
            ));
        }
        let now_ms = self.inner.options.clock.now_ms();
        let deleted = self
            .with_store(|store| {
                let deleted = store.delete_history(person(stamp, true), now_ms)?;
                self.inner
                    .history_generation
                    .fetch_add(1, Ordering::Relaxed);
                Ok(deleted)
            })
            .await?;
        // The names were deleted, too. The entry that stays names this device.
        if let Some(device) = stamp.answering_device() {
            self.keep_answering_device(device);
        }
        Ok(json!({ "deleted": deleted }))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;

    use super::*;
    use crate::{Options, PermissionsCallError, PermissionsCatalog, PermissionsRuntime};

    /// Answers a recorded request with its recorded reply.
    struct Recorded(Value);

    #[async_trait]
    impl PermissionsRuntime for Recorded {
        async fn catalog(&self) -> Result<PermissionsCatalog, String> {
            unreachable!("names need no catalog")
        }

        async fn call(
            &self,
            module: &str,
            method: &str,
            params: Value,
        ) -> Result<Value, PermissionsCallError> {
            assert_eq!(module, "callosum");
            let request = &self.0["request"];
            assert_eq!(request["method"], method);
            assert_eq!(params.as_object().unwrap().len(), 1);
            assert_eq!(fingerprints(&params), fingerprints(&request["params"]));
            Ok(self.0["reply"].clone())
        }
    }

    fn fingerprints(params: &Value) -> BTreeSet<String> {
        serde_json::from_value(params["fingerprints"].clone()).unwrap()
    }

    #[tokio::test]
    async fn a_name_requested_before_deletion_does_not_return_to_the_store() {
        #[derive(Default)]
        struct Names {
            started: tokio::sync::Notify,
            resume: tokio::sync::Notify,
        }
        #[async_trait]
        impl PermissionsRuntime for Names {
            async fn catalog(&self) -> Result<PermissionsCatalog, String> {
                unreachable!()
            }
            async fn call(
                &self,
                _: &str,
                method: &str,
                params: Value,
            ) -> Result<Value, PermissionsCallError> {
                assert_eq!(method, "callosum.device_names");
                let id = params["fingerprints"][0].as_str().unwrap();
                if id == "11".repeat(16) {
                    self.started.notify_one();
                    self.resume.notified().await;
                }
                Ok(json!({"names":{(id):{"name":"Phone","class":"phone"}}}))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let handler = Handler::new(Options {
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
        let old = "11".repeat(16);
        let current = "22".repeat(16);
        let phone = Stamp {
            principal: Some("reserved:callosum".into()),
            harness: format!("fed-phone:{current}"),
            production_peer_build: true,
            ..Stamp::default()
        };
        let generation = handler.inner.history_generation.load(Ordering::Relaxed);
        let runtime = Arc::new(Names::default());
        handler.set_permissions_runtime(runtime.clone());
        let devices = [old.clone()].into();
        let (reply, ()) = tokio::join!(handler.paired_device_names(&devices, generation), async {
            runtime.started.notified().await;
            handler
                .delete_history(&phone, &json!({"userPresence":"verified"}), None)
                .await
                .unwrap();
            runtime.resume.notify_one();
        });
        assert!(reply.unwrap().contains_key(&old));
        let page = handler.history(&json!({})).await.unwrap();
        assert_eq!(page["entries"][0]["answeredBy"]["deviceName"], "Phone");
        let names = handler
            .with_store(|store| store.device_names([old.as_str(), current.as_str()]))
            .await
            .unwrap();
        assert!(names.contains_key(&current));
        assert!(!names.contains_key(&old));
    }

    #[tokio::test]
    async fn the_names_that_connected_devices_recorded_are_read() {
        let cases: Value =
            serde_json::from_str(include_str!("../tests/fixtures/device-names-v1/cases.json"))
                .unwrap();
        let mut read = 0;
        for case in cases["cases"].as_array().unwrap() {
            let Some(names) = case["reply"]["names"].as_object() else {
                continue;
            };
            let handler = Handler::new(Options::default());
            handler.set_permissions_runtime(Arc::new(Recorded(case.clone())));
            let asked = fingerprints(&case["request"]["params"]);
            let expected = names
                .iter()
                .map(|(id, device)| {
                    let text = |member: &str| device[member].as_str().unwrap().to_owned();
                    let device = DeviceName {
                        name: text("name"),
                        class: Some(text("class")),
                    };
                    (id.clone(), Some(device))
                })
                .collect();
            assert_eq!(
                handler.ask_device_names(&asked).await,
                Some(expected),
                "{}",
                case["name"]
            );
            assert!(
                names.len() < asked.len(),
                "a device without a name is left out"
            );
            read += 1;
        }
        assert_eq!(read, 2);
    }
}
