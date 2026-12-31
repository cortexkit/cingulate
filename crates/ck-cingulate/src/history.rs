//! `consent.history` and `consent.history_delete`: the answers that were given, for
//! the apps.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

use cingulate_decode::{lowercase_hex, Refusal};
use cingulate_grant::{Name, Names};
use cingulate_store::{
    DeviceName, HistoryDevice, HistoryFilter, HistoryNames, HistoryPermission, HistoryPerson,
    HistoryPosition,
};
use serde::Serialize;
use serde_json::{json, Map, Value};
use subc_client_rs::RequestCtx;

use crate::{
    confirm_on_route,
    grant_card::{computer_name, fit_to_show, NAME_TIMEOUT},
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
        place: None,
        verified,
    }
}

impl Handler {
    pub(super) async fn history(&self, stamp: &Stamp, params: &Value) -> Reply {
        let query = Query::parse(params)?;
        let route = stamp.transfer_route(params);
        let (page, generation) = self
            .with_store(|store| {
                let page =
                    store.history_for(query.filter, query.before, query.limit, route.as_ref())?;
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
            self.inner.options.resolver.history_names(agents),
            self.history_computers(computers, generation),
            self.device_names(devices, generation)
        );
        let known = HistoryNames {
            agents: agents
                .into_iter()
                .filter(|(_, name)| fit_to_show(name))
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
    /// `fed-computer:` and the computer's fingerprint. Connected Devices knows this
    /// computer and the paired ones; for others it's the last name it gave out before.
    async fn history_computers(
        &self,
        ids: BTreeSet<String>,
        generation: u64,
    ) -> BTreeMap<String, String> {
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
        let bare = |id: &str| id.strip_prefix("fed-computer:").unwrap_or(id).to_owned();
        let seen = (names.iter())
            .map(|(id, name)| {
                let (name, class) = (name.clone(), Some("computer".into()));
                (bare(id), DeviceName { name, class })
            })
            .collect();
        self.keep_names(&seen, generation).await;
        let gone: BTreeMap<_, _> = (ids.into_iter())
            .filter(|id| !names.contains_key(id))
            .map(|id| (bare(&id), id))
            .collect();
        if !gone.is_empty() {
            let kept = self
                .with_store(|store| store.device_names(gone.keys().map(String::as_str)))
                .await
                .unwrap_or_default();
            names
                .extend((kept.into_iter()).map(|(key, (kept, _))| (gone[&key].clone(), kept.name)));
        }
        names
    }

    /// The names of these computers for the Permissions page, by machine id, and this
    /// computer's own id. A computer that left the account keeps the last name that
    /// Connected Devices gave out: its rows stay while a removal waits for it.
    pub(super) async fn lookup_known_computers(
        &self,
        machine_ids: BTreeSet<String>,
    ) -> (Names, Option<String>) {
        let generation = self.inner.history_generation.load(Ordering::Relaxed);
        let (mut names, local) = self.lookup_grant_computers(machine_ids.clone()).await;
        let seen = (names.computers.iter())
            .map(|(id, name)| {
                let (name, class) = (name.name.clone(), Some("computer".into()));
                (id.clone(), DeviceName { name, class })
            })
            .collect();
        self.keep_names(&seen, generation).await;
        let gone: Vec<_> = (machine_ids.iter())
            .filter(|id| !names.computers.contains_key(*id))
            .map(String::as_str)
            .collect();
        if !gone.is_empty() {
            let kept = self
                .with_store(|store| store.device_names(gone))
                .await
                .unwrap_or_default();
            for (id, (kept, _)) in kept {
                let source = "last_known".into();
                let name = Name {
                    name: kept.name,
                    source,
                };
                names.computers.insert(id, name);
            }
        }
        (names, local)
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
        self.keep_names(&seen, generation).await;
        Some(named)
    }

    /// Keep names for the time when Connected Devices no longer knows them. Without
    /// the copy they're still shown, as long as it does.
    async fn keep_names(&self, seen: &BTreeMap<String, DeviceName>, generation: u64) {
        if seen.is_empty() {
            return;
        }
        let now_ms = self.inner.options.clock.now_ms();
        let _ = self
            .with_store(|store| {
                // Deletion and this check share the store lock. A late reply
                // must not put a name back after its entry was deleted.
                if self.inner.history_generation.load(Ordering::Relaxed) != generation {
                    return Ok(());
                }
                store.keep_device_names(seen, now_ms)
            })
            .await;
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

    /// Keep the names that the newest entry needs: of the paired device that has just
    /// answered, and of the computers it's about. They can be gone before anybody
    /// reads the history. Nothing waits for this.
    pub(super) fn keep_names_of_answer(&self, device: Option<&str>, generation: u64) {
        let handler = self.clone();
        let devices: BTreeSet<_> = device.map(str::to_owned).into_iter().collect();
        tokio::spawn(async move {
            let newest = handler
                .with_store(|store| store.history(HistoryFilter::default(), None, 1))
                .await;
            let mut computers = BTreeSet::new();
            for entry in newest.into_iter().flat_map(|page| page.entries) {
                entry.collect_named(&mut BTreeSet::new(), &mut computers);
            }
            handler.history_computers(computers, generation).await;
            if !devices.is_empty() {
                handler.paired_device_names(&devices, generation).await;
            }
        });
    }

    /// Write down a permission that the person removed. The removal already counts,
    /// so a failure here changes nothing for them.
    pub(super) async fn record_removed_permission(
        &self,
        stamp: &Stamp,
        removed: HistoryPermission<'_>,
        ended: &[&Value],
        verified: bool,
    ) {
        let by = person(stamp, verified);
        let now_ms = self.inner.options.clock.now_ms();
        let written = self
            .with_store(|store| match removed.row {
                Some(pressed) if !ended.is_empty() => {
                    let rows: Vec<_> = std::iter::once(pressed)
                        .chain(ended.iter().copied())
                        .collect();
                    store.record_grouped_revoke(removed, &rows, by, now_ms)
                }
                _ => store.record_removed_permission(removed, by, now_ms),
            })
            .await;
        if let Err(error) = written {
            tracing::warn!(
                code = error.code,
                "could not write a removed permission into the history"
            );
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
            )
            .with_causes(crate::causes::not_verified()));
        }
        let now_ms = self.inner.options.clock.now_ms();
        let route = stamp.transfer_route(params);
        let (deleted, generation) = self
            .with_store(|store| {
                let deleted =
                    store.delete_history_for(person(stamp, true), now_ms, route.as_ref())?;
                let previous = self
                    .inner
                    .history_generation
                    .fetch_add(1, Ordering::Relaxed);
                Ok((deleted, previous.wrapping_add(1)))
            })
            .await?;
        // The names were deleted, too. The entry that stays names this device.
        if let Some(device) = stamp.answering_device() {
            self.keep_names_of_answer(Some(device), generation);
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
    async fn history_page_counts_words_and_keeps_one_oversized_entry() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        let handler = Handler::new(Options {
            sweep_timer: false,
            ..Options::default()
        });
        handler
            .try_open(&cingulate_store::storage_descriptor(None, root))
            .await
            .unwrap();
        let db =
            rusqlite::Connection::open(cingulate_store::sqlite_store_path(root, "ck-cingulate"))
                .unwrap();
        let insert = |at: i64, blocks: usize| {
            let part = json!({"written":"x".repeat(400)});
            let block = json!({"join":"lines","of": vec![part;32]});
            let english = vec![vec!["x".repeat(400); 32].join("\n"); blocks].join("\n\n");
            db.execute(
                "INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES(?1,?2,1,?3)",
                rusqlite::params![format!("el_{at}"), at, json!({
                    "v":1,"kind":"consent","requester":"garden","summary":"Water the garden",
                    "title":"Water the garden","prompt":english,
                    "choice":{"id":"allow","effect":"grant"},"answered_by":{"kind":"person"},
                    "said":{"card":{"title":"as_written","prompt":{"join":"paragraphs","of":vec![block;blocks]}}}
                }).to_string()],
            ).unwrap();
        };
        for at in 1..=16 {
            insert(at, 1);
        }
        let page = handler
            .history(&Stamp::default(), &json!({"limit":16}))
            .await
            .unwrap();
        let entries = page["entries"].as_array().unwrap();
        assert!(entries.iter().all(|entry| entry["words"].is_object()));
        assert!(entries.len() < 16, "English alone would fit all 16 entries");
        assert!(json_bytes(&page) <= MAX_REPLY_BYTES);
        let rest = handler
            .history(&Stamp::default(), &json!({"before":page["next_before"]}))
            .await
            .unwrap();
        assert_eq!(
            entries.len() + rest["entries"].as_array().unwrap().len(),
            16
        );
        assert!(rest.get("next_before").is_none());

        insert(17, 21);
        let page = handler
            .history(&Stamp::default(), &json!({}))
            .await
            .unwrap();
        assert_eq!(page["entries"].as_array().unwrap().len(), 1);
        assert_eq!(page["entries"][0]["id"], "el_17");
        assert!(page["entries"][0]["words"].is_object());
        assert!(json_bytes(&page) > MAX_REPLY_BYTES);
        assert!(page["next_before"].is_string());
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
        let page = handler
            .history(&Stamp::default(), &json!({}))
            .await
            .unwrap();
        assert_eq!(page["entries"][0]["answeredBy"]["deviceName"], "Phone");
        let names = handler
            .with_store(|store| store.device_names([old.as_str(), current.as_str()]))
            .await
            .unwrap();
        assert!(names.contains_key(&current));
        assert!(!names.contains_key(&old));
    }

    /// An entry can be about a computer that is sold or unpaired before anybody
    /// reads the history. Its name was kept when the answer came.
    #[tokio::test]
    async fn a_computer_that_is_gone_keeps_its_name_in_the_history() {
        #[derive(Default)]
        struct Computers(std::sync::atomic::AtomicBool);
        #[async_trait]
        impl PermissionsRuntime for Computers {
            async fn catalog(&self) -> Result<PermissionsCatalog, String> {
                unreachable!()
            }
            async fn call(
                &self,
                _: &str,
                method: &str,
                _: Value,
            ) -> Result<Value, PermissionsCallError> {
                if method == "callosum.device_names" {
                    return Ok(json!({"names": {}}));
                }
                assert_eq!(method, "callosum.computers_read");
                let computer = |digit: &str, name: &str| {
                    json!({
                        "machine_id": format!("1{digit}").repeat(16),
                        "fingerprint": format!("2{digit}").repeat(16),
                        "name": name,
                    })
                };
                let paired = match self.0.load(Ordering::Relaxed) {
                    false => vec![computer("b", "Study")],
                    true => Vec::new(),
                };
                Ok(json!({"self": computer("a", "Kitchen"), "computers": paired}))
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
        let (machine, member) = ("1b".repeat(16), "2b".repeat(16));
        let path = cingulate_store::sqlite_store_path(dir.path().to_str().unwrap(), "ck-cingulate");
        rusqlite::Connection::open(path)
            .unwrap()
            .execute(
                "INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) \
                 VALUES('el_1',1,1,?1)",
                [json!({
                    "v": 1, "kind": "grant", "summary": format!("Allowed on {{computer:{machine}}}"),
                    "details": [{
                        "label": "sudo", "value": format!("Used by sudo on {{computer:fed-computer:{member}}}"),
                    }],
                    "choice": {"id":"allow"}, "answered_by": {"kind":"person"},
                })
                .to_string()],
            )
            .unwrap();
        let runtime = Arc::new(Computers::default());
        handler.set_permissions_runtime(runtime.clone());
        let kept = || async {
            handler
                .with_store(|store| store.device_names([machine.as_str(), member.as_str()]))
                .await
                .unwrap()
                .len()
        };
        let generation = handler.inner.history_generation.load(Ordering::Relaxed);
        handler.keep_names_of_answer(None, generation);
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while kept().await < 2 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("both names are kept without anybody reading the history");

        runtime.0.store(true, Ordering::Relaxed);
        let page = handler
            .history(&Stamp::default(), &json!({}))
            .await
            .unwrap();
        let entry = &page["entries"][0];
        assert_eq!(entry["summary"], "Allowed on Study");
        assert_eq!(entry["details"][0]["value"], "Used by sudo on Study");

        // Deleting the history takes the names along.
        let phone = Stamp {
            principal: Some("reserved:callosum".into()),
            harness: format!("fed-phone:{}", "33".repeat(16)),
            production_peer_build: true,
            ..Stamp::default()
        };
        handler
            .delete_history(&phone, &json!({"userPresence":"verified"}), None)
            .await
            .unwrap();
        assert_eq!(kept().await, 0);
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
