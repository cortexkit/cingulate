//! What a person signs on the page: rows that wait or that deny on all computers,
//! the records that `permissions.prepare` builds from them, and their publication.
use std::sync::atomic::AtomicI64;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_decode::SignedGrant;
use cingulate_grant::{
    Action, Decision, DenyComputers, DenyHolder, DenyInput, DenyPayload, DenyRecordFacts,
    DenyRowInput, DenySubject, Effect, GrantInput, GrantPayload, Holder, RecordFacts, Resource,
    ResourceKind, RowInput, Subject, SubjectKind,
};
use cortexkit_fleet_records::{
    denies_in_force, encode_container, fingerprint, signing_input, Computers, Deny, DenyLift,
    Grant, LiftedDeny, Record, Signer,
};
use p256::ecdsa::{signature::Signer as _, Signature, SigningKey};
use subc_protocol::manifest::{Concurrency, ManagementOperation, ManagementOperationKind};

use super::*;

const NOW: i64 = 1_800_000_000_000;
const STUDIO: &str = "10000000000000000000000000000000";
const LAPTOP: &str = "20000000000000000000000000000000";
const MAIL: &str = "connection:mail";

struct SetClock(AtomicI64);

#[async_trait]
impl Clock for SetClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }

    async fn sleep_until(&self, _: i64) {
        panic!("the sweep timer is off")
    }
}

/// Modules with scripted rows and containers, by module id and row id.
#[derive(Default)]
struct Modules {
    /// `None` stands for a module that doesn't answer.
    rows: StdMutex<BTreeMap<String, Option<Vec<Value>>>>,
    records: StdMutex<BTreeMap<(String, String), Result<Value, PermissionsCallError>>>,
    hanging_records: StdMutex<BTreeSet<String>>,
    list_delays: StdMutex<BTreeMap<String, Duration>>,
    advance_on_names: StdMutex<Option<Arc<SetClock>>>,
    stopped: StdMutex<BTreeSet<String>>,
    /// What Connected Devices reports, by record id. `None`: it doesn't answer.
    states: StdMutex<Option<BTreeMap<String, Value>>>,
    without_removal_everywhere: AtomicBool,
    laptop_left_the_account: AtomicBool,
    calls: StdMutex<Vec<String>>,
}

#[async_trait]
impl PermissionsRuntime for Modules {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        let role = ProviderRole::ManagementSurface {
            operations: vec![ManagementOperation {
                name: "permissions.list".into(),
                kind: ManagementOperationKind::Query,
                description: None,
            }],
            config_schema: json!({}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        };
        let mut provides = vec!["permissions/v1", grant_revoke::CAPABILITY];
        if !self.without_removal_everywhere.load(Ordering::SeqCst) {
            provides.push(permissions_fleet::CAPABILITY);
        }
        let modules: Vec<_> = (self.rows.lock().unwrap().keys())
            .map(|module| {
                let ready = !self.stopped.lock().unwrap().contains(module);
                json!({"module_id":module,"ready":ready,"roles":[role],"control_ops":[],
                "capabilities":{"provides":provides,"requires":[],"must_never_reach":[]}})
            })
            .collect();
        Ok(PermissionsCatalog {
            list: serde_json::from_value(json!({"generation":1,"modules":modules})).unwrap(),
            complete: None,
        })
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("{module} {method}"));
        match method {
            "permissions.list" => {
                let delay = self.list_delays.lock().unwrap().get(module).copied();
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }
                (self.rows.lock().unwrap()[module].clone())
                    .map(|rows| json!({"grants":rows}))
                    .ok_or(PermissionsCallError::Unreachable)
            }
            "permissions.record" => {
                let id = params["id"].as_str().unwrap();
                let hangs = self.hanging_records.lock().unwrap().contains(id);
                if hangs {
                    std::future::pending::<()>().await;
                }
                let key = (module.to_owned(), id.to_owned());
                self.records
                    .lock()
                    .unwrap()
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| Err(PermissionsCallError::Refused("not_found".into())))
            }
            "callosum.fleet_record_status" => {
                let states = self.states.lock().unwrap().clone();
                let states = states.ok_or(PermissionsCallError::Unreachable)?;
                let records: Vec<_> = (params["records"].as_array().unwrap().iter())
                    .map(|record| {
                        let mut record = record.clone();
                        let targets = states.get(record["id"].as_str().unwrap());
                        record["known"] = json!(targets.is_some());
                        if let Some(targets) = targets {
                            record["targets"] = targets.clone();
                        }
                        record
                    })
                    .collect();
                Ok(json!({"records":records}))
            }
            "callosum.computers_read" => {
                if let Some(clock) = self.advance_on_names.lock().unwrap().take() {
                    clock.0.fetch_add(1, Ordering::SeqCst);
                }
                let mut read = json!({
                    "self":{"machine_id":STUDIO,"fingerprint":STUDIO,"name":"Studio"},
                    "computers":[{"machine_id":LAPTOP,"fingerprint":LAPTOP,"name":"Laptop"}],
                });
                if self.laptop_left_the_account.load(Ordering::SeqCst) {
                    read["computers"] = json!([]);
                }
                Ok(read)
            }
            _ => Err(PermissionsCallError::Unreachable),
        }
    }
}

struct Page {
    modules: Arc<Modules>,
    clock: Arc<SetClock>,
    handler: Handler,
}

impl Page {
    fn new() -> Self {
        Self::with_resolver(Arc::new(UnavailableResolver))
    }

    fn with_resolver(resolver: Arc<dyn Resolver>) -> Self {
        let clock = Arc::new(SetClock(AtomicI64::new(NOW)));
        let handler = Handler::new(Options {
            clock: clock.clone(),
            resolver,
            sweep_timer: false,
            ..Options::default()
        });
        let modules = Arc::new(Modules::default());
        *modules.states.lock().unwrap() = Some(BTreeMap::new());
        handler.set_permissions_runtime(modules.clone());
        *handler.inner.machine_id.lock().unwrap() = Some(STUDIO.into());
        Self {
            modules,
            clock,
            handler,
        }
    }

    async fn with_store() -> (tempfile::TempDir, Self) {
        let dir = tempfile::tempdir().unwrap();
        let page = Self::new();
        page.handler
            .try_open(&storage_descriptor(None, dir.path().to_str().unwrap()))
            .await
            .unwrap();
        (dir, page)
    }

    fn list(&self, module: &str, row: Value) {
        let mut rows = self.modules.rows.lock().unwrap();
        let rows = rows.entry(module.into()).or_insert(Some(vec![]));
        rows.as_mut().unwrap().push(row);
    }

    fn holds(&self, module: &str, id: &Value, container: &[u8]) {
        self.answers(
            module,
            id,
            Ok(json!({"container_b64url":URL_SAFE_NO_PAD.encode(container)})),
        );
    }

    fn answers(&self, module: &str, id: &Value, answer: Result<Value, PermissionsCallError>) {
        let key = (module.to_owned(), id.as_str().unwrap().to_owned());
        self.modules.records.lock().unwrap().insert(key, answer);
    }

    /// List a waiting permission and hold its record, one row for each of its keys.
    fn waiting(&self, module: &str, permission: &Permission) -> Vec<Value> {
        let (rows, container) = (permission.rows(), permission.container());
        for row in &rows {
            self.list(module, row.clone());
            self.holds(module, &row["id"], &container);
        }
        rows
    }

    fn denied(&self, module: &str, refusal: &Refused) -> Value {
        let row = refusal.row();
        self.list(module, row.clone());
        self.holds(module, &row["id"], &refusal.container());
        row
    }

    fn named_denial(&self, row: &Value, refusal: &Refused) {
        self.answers(
            refusal.module,
            &row["id"],
            Ok(json!({
                "container_b64url":URL_SAFE_NO_PAD.encode(refusal.container()),
                "subject_names":{MAIL:"Gmail"},
            })),
        );
    }

    async fn call(&self, method: &str, params: Value) -> Reply {
        self.handler.dispatch(&direct(), method, params).await
    }

    async fn page(&self, features: &[&str]) -> Value {
        self.call("permissions.list_all", json!({"clientFeatures":features}))
            .await
            .unwrap()
    }

    async fn prepare(&self, action: &str, rows: &[Value]) -> Reply {
        self.call(sign::PREPARE, params(action, rows)).await
    }

    fn take_calls(&self) -> Vec<String> {
        std::mem::take(&mut self.modules.calls.lock().unwrap())
    }

    fn take_record_reads(&self) -> usize {
        self.take_calls()
            .iter()
            .filter(|call| call.ends_with(" permissions.record"))
            .count()
    }
}

fn direct() -> Stamp {
    let mut stamp = Stamp::from_principal(Some(&Principal::Direct));
    // The local desktop, so that it may also publish.
    stamp.operator_surface = true;
    stamp
}

fn params(action: &str, rows: &[Value]) -> Value {
    let targets: Vec<_> = rows
        .iter()
        .map(|row| json!({"module":row["module"],"id":row["id"],"record_digest":row["fleet"]["record_digest"]}))
        .collect();
    json!({"action":action,"clientFeatures":[sign::FEATURE],"targets":targets})
}

fn named(rows: &[&Value]) -> Vec<Value> {
    rows.iter()
        .map(|row| json!({"module":row["module"],"id":row["id"]}))
        .collect()
}

struct Permission {
    id: u8,
    module: &'static str,
    agents: Vec<&'static str>,
    computers: Vec<String>,
    expires_at_ms: Option<i64>,
    label: String,
    replaces: Vec<String>,
    issued_at_ms: i64,
}

impl Permission {
    fn new(id: u8) -> Self {
        Self {
            id,
            module: "plexus",
            agents: vec!["agent-cedar"],
            computers: vec![STUDIO.into(), LAPTOP.into()],
            expires_at_ms: None,
            label: "Send email".into(),
            replaces: vec![],
            issued_at_ms: NOW - 1_000,
        }
    }

    fn payload(&self) -> GrantPayload {
        let input = GrantInput {
            grant_id: format!("{:02x}", self.id).repeat(16),
            issuer: self.module.into(),
            decision: Decision::Use,
            rows: self
                .agents
                .iter()
                .map(|agent| RowInput {
                    holder: Holder::Agent {
                        agent_id: (*agent).into(),
                        workers: None,
                    },
                    subject: Subject {
                        kind: SubjectKind::Connection,
                        id: MAIL.into(),
                        destination: None,
                    },
                    resource: None,
                    actions: vec![Action {
                        id: "mail.send".into(),
                        definition_digest: "34".repeat(32),
                        label: self.label.clone(),
                        effect: Effect::Send,
                    }],
                    groups: vec![],
                    methods: None,
                })
                .collect(),
            computers: self.computers.clone(),
            expires_at_ms: self.expires_at_ms,
            replaces: self.replaces.clone(),
        };
        GrantPayload::encode(input, self.issued_at_ms).unwrap()
    }

    fn record(&self) -> Record {
        let payload = self.payload();
        Record::Grant(Grant {
            id: payload.grant_id().into(),
            fleet_id: "12".repeat(16),
            issuer: self.module.into(),
            computers: Computers::Listed(self.computers.clone()),
            payload_digest: payload.payload_digest(),
            issued_at_ms: self.issued_at_ms as u64,
            deliver_until_ms: NOW as u64 + 120_000,
        })
    }

    fn container(&self) -> Vec<u8> {
        signed(&self.record(), Some(self.payload().canonical_bytes()), 1)
    }

    fn rows(&self) -> Vec<Value> {
        let payload = self.payload();
        let digest = self.record().canonical_digest().unwrap();
        payload
            .rows()
            .iter()
            .enumerate()
            .map(|(index, row)| {
                json!({"id":format!("perm-{}-{index}", self.id),"module":self.module,
                    "scope_label":"send email","granted_at_ms":1,
                    "fleet":{"grant_id":payload.grant_id(),
                        "record_digest":digest,
                        "row_key":row.row_key(),"computers":self.computers},
                    "waiting":{"reason":"needs_check"}})
            })
            .collect()
    }
}

struct Refused {
    id: u8,
    module: &'static str,
    computers: DenyComputers,
    addresses: Vec<&'static str>,
    holder: DenyHolder,
    actions: Option<Vec<cingulate_grant::DenyAction>>,
    /// Refuse this secret in the place of the addresses.
    secret: Option<&'static str>,
    issued_at_ms: i64,
}

impl Refused {
    fn new(id: u8) -> Self {
        Self {
            id,
            module: "plexus",
            computers: DenyComputers::Fleet,
            addresses: vec!["press@example.com"],
            holder: DenyHolder::EveryAgent,
            actions: None,
            secret: None,
            issued_at_ms: NOW - 1_000,
        }
    }

    fn payload(&self) -> DenyPayload {
        let secret = self.secret.map(|id| DenyRowInput {
            holder: DenyHolder::EveryAgent,
            subject: DenySubject {
                kind: SubjectKind::Secret,
                id: id.into(),
            },
            resource: None,
            actions: None,
        });
        let addresses = self.addresses.iter().filter(|_| secret.is_none());
        DenyPayload::encode(DenyInput {
            deny_id: format!("{:02x}", self.id).repeat(16),
            issuer: self.module.into(),
            computers: self.computers.clone(),
            rows: addresses
                .map(|address| {
                    let key = format!("exact:{address}");
                    DenyRowInput {
                        holder: self.holder.clone(),
                        subject: DenySubject {
                            kind: SubjectKind::Connection,
                            id: MAIL.into(),
                        },
                        resource: Some(Resource {
                            kind: ResourceKind::Email,
                            label: cingulate_grant::resource_label(ResourceKind::Email, &key)
                                .unwrap(),
                            key,
                        }),
                        actions: self.actions.clone(),
                    }
                })
                .chain(secret.clone())
                .collect(),
        })
        .unwrap()
    }

    fn deny(&self) -> Deny {
        let payload = self.payload();
        Deny {
            id: payload.deny_id().into(),
            fleet_id: "12".repeat(16),
            issuer: self.module.into(),
            computers: match &self.computers {
                DenyComputers::Listed(ids) => Computers::Listed(ids.clone()),
                DenyComputers::Fleet => Computers::Fleet,
            },
            payload_digest: payload.payload_digest(),
            issued_at_ms: self.issued_at_ms as u64,
        }
    }

    fn container(&self) -> Vec<u8> {
        let payload = self.payload();
        signed(
            &Record::Deny(self.deny()),
            Some(payload.canonical_bytes()),
            1,
        )
    }

    fn row(&self) -> Value {
        json!({"id":format!("deny-{}", self.id),"module":self.module,"effect":"deny",
            "scope_label":"never send email there","granted_at_ms":1,
            "fleet":{"deny_id":self.payload().deny_id(),
                "record_digest":Record::Deny(self.deny()).canonical_digest().unwrap(),
                "row_key":self.payload().rows()[0].row_key(),"computers":self.computers}})
    }
}

/// Sign a record with one of a person's devices.
fn signed(record: &Record, payload: Option<&[u8]>, device: u8) -> Vec<u8> {
    let key = SigningKey::from_slice(&[device; 32]).unwrap();
    let signer = Signer::Device {
        fingerprint: fingerprint(key.verifying_key().to_encoded_point(false).as_bytes()),
    };
    let signature: Signature = key.sign(&signing_input(record, &signer));
    encode_container(record, &signer, signature.to_der().as_bytes(), payload).unwrap()
}

fn bytes(text: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text.as_str().unwrap()).unwrap()
}

fn prepared_grant(record: &Value) -> (Grant, GrantPayload) {
    let Record::Grant(grant) = Record::decode(&bytes(&record["record_b64url"])).unwrap() else {
        panic!("a confirmation is a permission")
    };
    let Computers::Listed(computers) = &grant.computers else {
        panic!("a permission lists its computers")
    };
    let payload = GrantPayload::decode(
        &bytes(&record["payload_b64url"]),
        RecordFacts {
            id: &grant.id,
            computers,
            payload_digest: &grant.payload_digest,
            issued_at_ms: grant.issued_at_ms as i64,
        },
    )
    .unwrap();
    (grant, payload)
}

fn prepared_lift(record: &Value) -> DenyLift {
    match Record::decode(&bytes(&record["record_b64url"])).unwrap() {
        Record::DenyLift(lift) => lift,
        other => panic!("not a lift: {other:?}"),
    }
}

fn rows_of(page: &Value) -> Vec<Value> {
    page["modules"][0]["grants"].as_array().unwrap().clone()
}

// The list.

#[tokio::test]
async fn each_shared_denial_row_gets_only_its_own_sentence() {
    let page = Page::new();
    let mut refusal = Refused::new(1);
    refusal.addresses.push("news@example.com");
    let payload = refusal.payload();
    let first = refusal.row();
    let mut second = first.clone();
    second["id"] = json!("deny-1-second");
    second["fleet"]["row_key"] = json!(payload.rows()[1].row_key());
    for row in [&second, &first] {
        page.list("plexus", row.clone());
        page.named_denial(row, &refusal);
    }
    let rows = rows_of(&page.page(&[sign::FEATURE]).await);
    assert_eq!(
        rows[0]["line"],
        "No Fonso may email press@example.com with Gmail."
    );
    assert_eq!(
        rows[1]["line"],
        "No Fonso may email news@example.com with Gmail."
    );
    assert_eq!(page.take_record_reads(), 1);
    let lift = page.prepare("lift", &[second]).await.unwrap();
    assert_eq!(
        lift["records"][0]["lines"],
        json!([rows[1]["line"], rows[0]["line"]])
    );
}

#[tokio::test]
async fn a_denial_sentence_requires_the_matching_id_digest_key_and_issuer() {
    let page = Page::new();
    let refusal = Refused::new(1);
    let valid = page.denied("plexus", &refusal);
    for (field, value) in [
        ("deny_id", "53".repeat(16)),
        ("record_digest", "42".repeat(32)),
        ("row_key", "every_agent|connection:mail|*".to_owned()),
    ] {
        let mut row = valid.clone();
        row["id"] = json!(field);
        row["fleet"][field] = json!(value);
        page.list("plexus", row.clone());
        page.holds("plexus", &row["id"], &refusal.container());
    }
    page.list("other", valid.clone());
    page.holds("other", &valid["id"], &refusal.container());
    let list = page.page(&[sign::FEATURE]).await;
    let rows = list["modules"][1]["grants"].as_array().unwrap();
    assert!(rows[0]["line"].is_string());
    assert!(rows[1..].iter().all(|row| row.get("line").is_none()));
    assert!(list["modules"][0]["grants"][0].get("line").is_none());
}

#[tokio::test]
async fn a_line_written_by_a_module_is_never_served() {
    let page = Page::new();
    let mut shared = Refused::new(1).row();
    shared["line"] = json!("invented for a shared denial");
    let mut waiting = Permission::new(2).rows().remove(0);
    waiting["line"] = json!("invented for a permission that waits");
    for row in [
        shared,
        waiting,
        json!({"id":"local","effect":"deny","line":"invented for a local denial"}),
        json!({"id":"ordinary","line":"invented for a permission"}),
    ] {
        page.list("plexus", row);
    }
    for (features, count) in [(&[][..], 3), (&[sign::FEATURE][..], 4)] {
        let rows = rows_of(&page.page(features).await);
        assert_eq!(rows.len(), count);
        assert!(rows.iter().all(|row| row.get("line").is_none()));
    }
}

#[tokio::test]
async fn only_apps_with_permissions_sign_get_a_shared_denial_sentence() {
    let page = Page::new();
    page.denied("plexus", &Refused::new(1));
    assert!(rows_of(&page.page(&[]).await)[0].get("line").is_none());
    assert_eq!(page.take_record_reads(), 0);
    assert!(rows_of(&page.page(&[sign::FEATURE]).await)[0]["line"].is_string());
    assert!(rows_of(&page.page(&[]).await)[0].get("line").is_none());
}

#[tokio::test(start_paused = true)]
async fn a_failed_record_read_keeps_the_row_and_backs_off_for_a_minute() {
    let page = Page::new();
    let refusal = Refused::new(1);
    let row = refusal.row();
    page.list("plexus", row.clone());
    let first = page.page(&[sign::FEATURE]).await;
    let denied = &rows_of(&first)[0];
    assert_eq!(denied["id"], row["id"]);
    assert_eq!(denied["effect"], "deny");
    assert!(denied.get("line").is_none());
    assert_eq!(page.take_record_reads(), 1);

    page.named_denial(&row, &refusal);
    tokio::time::advance(Duration::from_secs(59)).await;
    let read_again = || {
        page.call(
            "permissions.list_all",
            json!({
                "clientFeatures":[sign::FEATURE], "since_version":first["version"],
            }),
        )
    };
    assert_eq!(read_again().await.unwrap()["unchanged"], true);
    assert_eq!(page.take_record_reads(), 0);
    tokio::time::advance(Duration::from_secs(1)).await;
    let found = read_again().await.unwrap();
    assert_ne!(found["version"], first["version"]);
    assert_eq!(
        rows_of(&found)[0]["line"],
        "No Fonso may email press@example.com with Gmail."
    );
    assert_eq!(page.take_record_reads(), 1);
}

#[tokio::test]
async fn a_known_denial_digest_is_not_read_again() {
    let page = Page::new();
    let row = page.denied("plexus", &Refused::new(1));
    let first = page.page(&[sign::FEATURE]).await;
    assert!(rows_of(&first)[0]["line"].is_string());
    assert_eq!(page.take_record_reads(), 1);
    page.modules.records.lock().unwrap().clear();
    let mut renamed = row;
    renamed["id"] = json!("new-row-id");
    page.modules
        .rows
        .lock()
        .unwrap()
        .insert("plexus".into(), Some(vec![renamed]));
    let second = rows_of(&page.page(&[sign::FEATURE]).await);
    assert_eq!(second[0]["id"], "new-row-id");
    assert_eq!(second[0]["line"], rows_of(&first)[0]["line"]);
    assert_eq!(page.take_record_reads(), 0);
}

#[tokio::test]
async fn at_most_thirty_two_records_are_read_per_page() {
    let page = Page::new();
    for id in 1..=34 {
        page.denied("plexus", &Refused::new(id));
    }
    let first = rows_of(&page.page(&[sign::FEATURE]).await);
    assert_eq!(first.len(), 34);
    assert_eq!(
        first.iter().filter(|row| row["line"].is_string()).count(),
        32
    );
    assert_eq!(page.take_record_reads(), 32);

    let second = rows_of(&page.page(&[sign::FEATURE]).await);
    assert!(second.iter().all(|row| row["line"].is_string()));
    assert_eq!(page.take_record_reads(), 2);
}

#[tokio::test(start_paused = true)]
async fn unanswered_record_reads_do_not_extend_the_module_list_deadline() {
    let page = Page::new();
    for id in 1..=3 {
        page.denied("plexus", &Refused::new(id));
    }
    page.modules
        .hanging_records
        .lock()
        .unwrap()
        .extend(["deny-1".into(), "deny-2".into()]);
    page.modules
        .list_delays
        .lock()
        .unwrap()
        .insert("plexus".into(), Duration::from_secs(4));
    let started = tokio::time::Instant::now();
    let rows = rows_of(&page.page(&[sign::FEATURE]).await);
    assert!(started.elapsed() <= PROVIDER_TIMEOUT + Duration::from_millis(10));
    assert_eq!(rows.len(), 3);
    assert!(rows[..2].iter().all(|row| row.get("line").is_none()));
    assert!(rows[2]["line"].is_string());
    assert_eq!(page.take_record_reads(), 3);
}

#[tokio::test]
async fn a_stopped_module_keeps_the_sentence_of_its_last_read_without_a_call() {
    let (_dir, page) = Page::with_store().await;
    page.denied("plexus", &Refused::new(1));
    let features = &[sign::FEATURE, LAST_READ_FEATURE];
    let live = rows_of(&page.page(features).await);
    assert!(live[0]["line"].is_string());
    page.take_calls();
    page.modules.stopped.lock().unwrap().insert("plexus".into());
    let stopped = page.page(features).await;
    assert_eq!(
        stopped["modules"][0]["last_read"]["grants"][0]["line"],
        live[0]["line"]
    );
    assert!(page
        .take_calls()
        .iter()
        .all(|call| !call.starts_with("plexus ")));
}

#[tokio::test]
async fn a_denial_for_a_project_names_it_in_the_list_and_before_it_is_lifted() {
    struct Projects;
    #[async_trait]
    impl Resolver for Projects {
        async fn resolve(&self, _: &str) -> Result<Option<ResolvedAgent>, String> {
            Ok(None)
        }

        async fn project_names_by_root(&self, roots: BTreeSet<String>) -> BTreeMap<String, String> {
            assert_eq!(roots, BTreeSet::from(["/work/garden".into()]));
            BTreeMap::from([("/work/garden".into(), "Garden".into())])
        }
    }
    let page = Page::with_resolver(Arc::new(Projects));
    let mut refusal = Refused::new(1);
    refusal.holder = DenyHolder::Project {
        project_root: "/work/garden".into(),
    };
    let row = page.denied("plexus", &refusal);
    page.named_denial(&row, &refusal);
    let sentence = "No Fonso in Garden may email press@example.com with Gmail.";
    assert_eq!(
        rows_of(&page.page(&[sign::FEATURE]).await)[0]["line"],
        sentence
    );
    let lift = page.prepare("lift", &[row]).await.unwrap();
    assert_eq!(lift["records"][0]["lines"], json!([sentence]));
}

#[tokio::test]
async fn renaming_an_agent_changes_the_sentence_and_the_list_version() {
    struct Names(StdMutex<&'static str>);
    #[async_trait]
    impl Resolver for Names {
        async fn resolve(&self, id: &str) -> Result<Option<ResolvedAgent>, String> {
            assert_eq!(id, "agent-cedar");
            Ok(Some(ResolvedAgent {
                name: Some((*self.0.lock().unwrap()).into()),
                retired: false,
            }))
        }
    }
    let names = Arc::new(Names(StdMutex::new("Cedar")));
    let page = Page::with_resolver(names.clone());
    let mut refusal = Refused::new(1);
    refusal.holder = DenyHolder::Agent {
        agent_id: "agent-cedar".into(),
    };
    let row = page.denied("plexus", &refusal);
    page.named_denial(&row, &refusal);
    let first = page.page(&[sign::FEATURE]).await;
    let unchanged = |version: &Value| {
        page.call(
            "permissions.list_all",
            json!({
                "clientFeatures":[sign::FEATURE], "since_version":version,
            }),
        )
    };
    assert_eq!(
        rows_of(&first)[0]["line"],
        "Cedar may not email press@example.com with Gmail."
    );
    let old_client = page.page(&[]).await;
    assert_eq!(page.take_record_reads(), 1);

    *names.0.lock().unwrap() = "Juniper";
    let second = unchanged(&first["version"]).await.unwrap();
    assert_eq!(
        rows_of(&second)[0]["line"],
        "Juniper may not email press@example.com with Gmail."
    );
    assert_ne!(first["version"], second["version"]);
    assert_eq!(
        unchanged(&second["version"]).await.unwrap()["unchanged"],
        true
    );
    assert_eq!(page.page(&[]).await["version"], old_client["version"]);
    assert_eq!(page.take_record_reads(), 0);
}

#[tokio::test]
async fn a_waiting_permission_is_served_only_to_an_app_that_can_confirm_it() {
    let page = Page::new();
    let mut row = Permission::new(1).rows().remove(0);
    row["waiting"]["since"] = json!(5);
    page.list("plexus", row);
    page.list("plexus", json!({"id":"plain","scope_label":"read files"}));

    let old = page.page(&[]).await;
    assert_eq!(rows_of(&old).len(), 1);
    assert_eq!(rows_of(&old)[0]["id"], "plain");
    let new = page.page(&[sign::FEATURE]).await;
    assert_eq!(rows_of(&new)[0]["waiting"], json!({"reason":"needs_check"}));
    // An app that learns the feature must not hear "unchanged" for the old form.
    assert_ne!(old["version"], new["version"]);
    let later = page
        .call(
            "permissions.list_all",
            json!({"clientFeatures":[sign::FEATURE],"since_version":old["version"]}),
        )
        .await
        .unwrap();
    assert_eq!(later["modules"], new["modules"]);
}

#[tokio::test]
async fn a_permission_that_waits_for_something_unknown_is_shown_to_nobody() {
    let page = Page::new();
    let mut row = Permission::new(1).rows().remove(0);
    row["waiting"] = json!({"reason":"needs_update"});
    page.list("plexus", row);
    for features in [&[][..], &[sign::FEATURE][..]] {
        assert!(rows_of(&page.page(features).await).is_empty());
    }
}

#[tokio::test]
async fn a_waiting_permission_never_counts_as_applied_on_this_computer() {
    let page = Page::new();
    let mut waiting = Permission::new(1).rows().remove(0);
    page.list("plexus", waiting.clone());
    waiting["id"] = json!("in-force");
    waiting.as_object_mut().unwrap().remove("waiting");
    page.list("plexus", waiting);
    *page.modules.states.lock().unwrap() = None;
    let rows = rows_of(&page.page(&[sign::FEATURE]).await);
    let state = |row: &Value| row["fleet"]["computers"][0]["state"].clone();
    assert_eq!(rows[0]["fleet"]["computers"][0]["this_computer"], true);
    assert_eq!(state(&rows[0]), "unconfirmed");
    assert_eq!(state(&rows[1]), "applied");
}

#[tokio::test]
async fn a_shared_denial_has_its_computers_states_and_nothing_an_older_app_would_misread() {
    let page = Page::new();
    let mut listed = Refused::new(1);
    listed.computers = DenyComputers::Listed(vec![STUDIO.into(), LAPTOP.into()]);
    page.list("plexus", listed.row());
    let everywhere = Refused::new(2);
    page.list("plexus", everywhere.row());
    let applied =
        |id: &str| json!({"machine_id":id,"state":"applied","result_at_ms":7,"revision":1});
    *page.modules.states.lock().unwrap() = Some(BTreeMap::from([
        ("01".repeat(16), json!([applied(LAPTOP)])),
        ("02".repeat(16), json!([applied(LAPTOP), applied(STUDIO)])),
    ]));

    let rows = rows_of(&page.page(&[sign::FEATURE]).await);
    let computer = |id: &str, name: &str, state: &str| {
        let mut row = json!({"machine_id":id,"name":name,"name_source":"paired","state":state,
            "reason":null,"result_at_ms":null,"revision":null});
        if state == "applied" {
            row["result_at_ms"] = json!(7);
            row["revision"] = json!(1);
        }
        if id == STUDIO {
            row["this_computer"] = json!(true);
        }
        row
    };
    let mut expected = listed.row()["fleet"].clone();
    expected["computers"] = json!([
        computer(STUDIO, "Studio", "unconfirmed"),
        computer(LAPTOP, "Laptop", "applied")
    ]);
    // It isn't offered to be removed, on one computer or on all.
    assert_eq!(rows[0]["fleet"], expected);
    let mut expected = everywhere.row()["fleet"].clone();
    expected["states"] = json!([
        computer(STUDIO, "Studio", "applied"),
        computer(LAPTOP, "Laptop", "applied")
    ]);
    assert_eq!(rows[1]["fleet"], expected);
    assert_eq!(rows[1]["fleet"]["computers"], "fleet");
    assert!(rows[1].get("fleet_status_unavailable").is_none());

    // Without an answer it says so, instead of naming no computers.
    *page.modules.states.lock().unwrap() = None;
    let unread = rows_of(&page.page(&[sign::FEATURE]).await);
    assert!(unread[1]["fleet"].get("states").is_none());
    assert_eq!(unread[1]["fleet_status_unavailable"], true);

    for row in rows_of(&page.page(&[]).await) {
        assert_eq!(row["effect"], "deny");
        assert!(row.get("fleet").is_none() && row.get("fleet_status_unavailable").is_none());
    }
}

#[tokio::test]
async fn an_unreadable_shared_denial_stays_as_a_denial_without_its_record() {
    let page = Page::new();
    let mut row = Refused::new(1).row();
    row["fleet"]["grant_id"] = json!("01".repeat(16));
    page.list("plexus", row);
    let rows = rows_of(&page.page(&[sign::FEATURE]).await);
    assert_eq!(rows[0]["effect"], "deny");
    assert!(rows[0].get("fleet").is_none());
}

#[tokio::test]
async fn signed_lines_replace_provider_line_words_or_leave_the_whole_row_in_english() {
    let page = Page::new();
    for id in 1..=4 {
        let mut deny = Refused::new(id);
        if id == 3 {
            deny.actions = Some(vec![
                cingulate_grant::DenyAction {
                    id: "read".into(),
                    label: "Read notes".into(),
                },
                cingulate_grant::DenyAction {
                    id: "send".into(),
                    label: "Send notes".into(),
                },
            ]);
        }
        let mut row = deny.row();
        row["line"] = json!("The provider's unverified sentence");
        if id != 2 {
            row["words"] =
                json!({"scope_label":{"code":"never_send"},"line":{"code":"provider_line"}});
        }
        page.list("plexus", row.clone());
        if id != 4 {
            page.named_denial(&row, &deny);
        }
    }
    let rows = rows_of(&page.page(&[sign::FEATURE]).await);
    assert_eq!(
        rows[0]["line"],
        "No Fonso may email press@example.com with Gmail."
    );
    assert_eq!(
        rows[0]["words"],
        json!({
            "scope_label":{"code":"never_send"},
            "line":{"module":"cingulate-grant","code":"may_not_email","values":{
                "holder":"every_fonso","subject":"Gmail","to":"address","address":"press@example.com"}}
        })
    );
    assert_eq!(rows[1]["line"], rows[0]["line"]);
    assert!(rows[1].get("words").is_none());
    assert!(rows[2]["line"]
        .as_str()
        .unwrap()
        .contains("read notes or send notes"));
    assert!(rows[2].get("words").is_none());
    assert!(rows[3].get("line").is_none());
    assert_eq!(
        rows[3]["words"],
        json!({"scope_label":{"code":"never_send"}})
    );
}

/// A list for one agent leaves out the denial for every agent, and a module can leave
/// one out that this Approvals or app can't handle.
#[tokio::test]
async fn a_permission_says_that_it_is_stopped_when_the_denial_is_not_in_the_list() {
    let page = Page::new();
    let deny = Refused::new(1).row();
    let catching_up = json!({"reason":"catching_up","text":"Doesn't count yet."});
    page.list("plexus", json!({"id":"a","stopped_by":deny["id"]}));
    page.list("plexus", json!({"id":"b","stopped_by":"elsewhere"}));
    page.list("plexus", json!({"id":"c","stopped_by":7}));
    page.list(
        "plexus",
        json!({"id":"d","stopped_by":"elsewhere","problem":catching_up}),
    );
    page.list("plexus", deny);
    let rows = rows_of(&page.page(&[]).await);
    let problem = |id: &str| {
        let row = rows.iter().find(|row| row["id"] == id).unwrap();
        row.get("problem").cloned().unwrap_or_default()
    };
    assert_eq!(problem("a"), Value::Null, "the app shows the denial itself");
    assert_eq!(
        problem("b"),
        json!({"reason":"stopped","text":"Has no effect now: a \"Don't allow\" stops it."})
    );
    assert_eq!(problem("c"), Value::Null);
    assert_eq!(problem("d"), catching_up);
}

#[tokio::test]
async fn stopped_by_names_only_a_row_that_the_same_app_gets() {
    let page = Page::new();
    let deny = Refused::new(1).row();
    page.list("plexus", json!({"id":"a","stopped_by":deny["id"]}));
    page.list("plexus", json!({"id":"b","stopped_by":"gone"}));
    page.list("plexus", json!({"id":"c","stopped_by":7}));
    let waiting = Permission::new(1).rows().remove(0);
    page.list("plexus", json!({"id":"d","stopped_by":waiting["id"]}));
    page.list("plexus", deny.clone());
    page.list("plexus", waiting.clone());
    let stopped = |page: Value| -> Vec<Value> {
        ["a", "b", "c", "d"]
            .iter()
            .map(|id| {
                let rows = rows_of(&page);
                let row = rows.iter().find(|row| row["id"] == *id).unwrap();
                row.get("stopped_by").cloned().unwrap_or_default()
            })
            .collect()
    };
    let missing = Value::Null;
    assert_eq!(
        stopped(page.page(&[sign::FEATURE]).await),
        [
            deny["id"].clone(),
            missing.clone(),
            missing.clone(),
            waiting["id"].clone()
        ]
    );
    assert_eq!(
        stopped(page.page(&[]).await),
        [
            deny["id"].clone(),
            missing.clone(),
            missing.clone(),
            missing
        ]
    );
}

/// A denial can have the key of a permission that was removed here. It neither gives
/// the permission back nor ends the record of its removal.
#[tokio::test]
async fn a_shared_denial_is_no_replacement_of_a_removed_permission() {
    let (_dir, page) = Page::with_store().await;
    let row = Permission::new(1).rows().remove(0);
    let fleet = Fleet::from_row(&row).unwrap();
    let kept = fleet.snapshot("plexus", "perm-1-0", row);
    assert!(
        kept.row.get("waiting").is_none(),
        "nothing is left to confirm"
    );
    page.handler
        .with_store(|store| store.save_local_fleet_revoke(&kept, NOW))
        .await
        .unwrap();
    let mut deny = Refused::new(2).row();
    deny["fleet"]["row_key"] = json!(kept.row_key);
    page.list("plexus", deny);
    let rows = rows_of(&page.page(&[]).await);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["revoke"], json!({"scope":"this_computer"}));
    assert_eq!(rows[1]["fleet"]["revoke_all"], true, "{}", rows[1]);
}

// The removal.

/// A finished removal leaves the page when the permission is given again. A denial with
/// the same key is no such permission.
#[tokio::test]
async fn a_shared_denial_does_not_take_a_finished_removal_off_the_page() {
    let (_dir, page) = Page::with_store().await;
    let mut row = Permission::new(1).rows().remove(0);
    row["line"] = json!("invented by the module");
    let removed = Fleet::from_row(&row)
        .unwrap()
        .snapshot("plexus", "perm-1-0", row);
    let record = cingulate_store::FleetRecordRef {
        id: "ab".repeat(16),
        digest: "cd".repeat(32),
    };
    page.handler
        .with_store(|store| {
            let queued = store.enqueue_revoke(
                "plexus",
                "perm-1-0",
                Some(1),
                NOW,
                Some((&removed, true)),
                None,
            )?;
            let confirmed = cingulate_store::RevokeConfirmation {
                revoke_id: queued.event.revoke_id,
                grant_id: "perm-1-0".into(),
                outcome: "revoked".into(),
                applied_at_ms: NOW,
                fleet_revoke: Some(record.clone()),
                fleet_error_code: None,
            };
            store.confirm_grant_revoke("plexus", &confirmed, NOW)
        })
        .await
        .unwrap();
    let applied = [STUDIO, LAPTOP].map(|computer| {
        json!({"machine_id":computer,"state":"applied","reason":null,
            "result_at_ms":NOW,"revision":1})
    });
    *page.modules.states.lock().unwrap() = Some(BTreeMap::from([(record.id, json!(applied))]));
    let mut deny = Refused::new(2).row();
    deny["fleet"]["row_key"] = json!(removed.row_key);
    page.list("plexus", deny);
    for read in ["the read that finishes it", "the next one"] {
        let rows = rows_of(&page.page(&[]).await);
        assert_eq!(rows.len(), 2, "{read}");
        assert_eq!(rows[1]["revoke"]["complete"], true, "{read}: {}", rows[1]);
        assert!(rows[1].get("line").is_none(), "{read}: {}", rows[1]);
    }
}

#[tokio::test]
async fn a_shared_denial_can_only_be_lifted_in_every_scope() {
    for removal_everywhere in [true, false] {
        let (_dir, page) = Page::with_store().await;
        page.modules
            .without_removal_everywhere
            .store(!removal_everywhere, Ordering::SeqCst);
        let row = page.denied("plexus", &Refused::new(1));
        let single = json!({"module":"plexus","id":row["id"]});
        if !removal_everywhere {
            // Nothing was read yet, and a refusal asks no module.
            let everywhere = json!({"scope":"all_computers","targets":[single]});
            let reply = page.call(REVOKE, everywhere).await.unwrap();
            assert_eq!(reply["results"][0]["code"], "scope_unsupported");
            assert!(page.take_calls().is_empty());
        }
        page.page(&[]).await;
        page.take_calls();
        assert_eq!(
            page.call(REVOKE, single.clone()).await.unwrap(),
            json!({"outcome":"refused","code":"lift_required"})
        );
        for scope in ["this_computer", "all_computers"] {
            for grant_id in [None, Some(&row["fleet"]["deny_id"])] {
                let mut target = single.clone();
                if let Some(id) = grant_id {
                    target["grant_id"] = id.clone();
                }
                let reply = page
                    .call(REVOKE, json!({"scope":scope,"targets":[target]}))
                    .await
                    .unwrap();
                assert_eq!(
                    reply["results"][0]["outcome"], "refused",
                    "{scope}: {reply}"
                );
                assert_eq!(reply["results"][0]["code"], "lift_required", "{scope}");
            }
        }
        assert!(page
            .take_calls()
            .iter()
            .all(|call| call == "plexus permissions.list"));
        let queued = page
            .handler
            .with_store(|store| store.pending_permission_revokes())
            .await
            .unwrap();
        assert!(queued.is_empty());
    }
}

#[tokio::test]
async fn a_shared_denial_still_needs_a_lift_while_its_module_is_away() {
    let (_dir, page) = Page::with_store().await;
    let row = page.denied("plexus", &Refused::new(1));
    page.page(&[]).await;
    page.modules
        .rows
        .lock()
        .unwrap()
        .insert("plexus".into(), None);
    let reply = page
        .call(REVOKE, json!({"module":"plexus","id":row["id"]}))
        .await
        .unwrap();
    assert_eq!(reply["code"], "lift_required");
}

#[tokio::test]
async fn a_denial_on_this_computer_is_still_removed_after_the_check() {
    let page = Page::new();
    page.list(
        "plexus",
        json!({"id":"local","effect":"deny","scope_label":"no"}),
    );
    let reply = page
        .call(REVOKE, json!({"module":"plexus","id":"local"}))
        .await
        .unwrap();
    // Nobody can pass the check on a route without a daemon.
    assert_eq!(reply["code"], "operator_confirmation_declined");
}

// Confirming.

#[tokio::test]
async fn every_target_of_a_permission_that_ends_during_name_lookup_is_reported_as_changed() {
    let page = Page::new();
    let mut permission = Permission::new(1);
    permission.expires_at_ms = Some(NOW + 1);
    permission.agents.push("agent-oak");
    let mut rows = page.waiting("plexus", &permission);
    rows.extend(page.waiting("plexus", &Permission::new(2)));
    *page.modules.advance_on_names.lock().unwrap() = Some(page.clock.clone());
    assert_eq!(
        page.prepare("confirm", &rows).await.unwrap(),
        json!({"outcome":"refused", "code":"row_changed", "targets":named(&[&rows[0], &rows[1]])}),
    );
}

#[tokio::test]
async fn a_confirmation_is_the_same_permission_with_an_id_made_from_the_old_record() {
    let page = Page::new();
    let mut permission = Permission::new(1);
    permission.expires_at_ms = Some(NOW + 9_000_000_000);
    let rows = page.waiting("plexus", &permission);
    let reply = page.prepare("confirm", &rows).await.unwrap();
    assert_eq!(reply["publish_accepts"], json!(["subject_names"]));
    let (grant, payload) = prepared_grant(&reply["records"][0]);
    let old = permission.payload();

    let digest = rows[0]["fleet"]["record_digest"].as_str().unwrap();
    let id = format!("{:x}", Sha256::digest(format!("ck-confirm/v1:{digest}")));
    assert_eq!(grant.id, id[..32]);
    assert_eq!(payload.replaces(), [old.grant_id()]);
    assert_eq!(payload.rows(), old.rows());
    assert_eq!(payload.computers(), old.computers());
    assert_eq!(payload.expires_at_ms(), old.expires_at_ms());
    assert_eq!(payload.decision(), old.decision());
    assert_eq!(grant.fleet_id, "12".repeat(16));
    assert_eq!(grant.issuer, "plexus");
    assert_eq!(grant.issued_at_ms, NOW as u64);
    assert_eq!(grant.deliver_until_ms, NOW as u64 + 7 * 24 * 60 * 60 * 1000);
    assert_eq!(
        reply["records"][0]["lines"],
        json!(["agent-cedar may send email with connection:mail."])
    );
    assert_eq!(reply["records"][0]["card"]["title"], "Allow this access?");
    assert!(reply["records"][0].get("denies").is_none());
    // The app compares the new record with the one that the person pressed.
    let confirms = &reply["records"][0]["confirms"];
    let bytes = |member: &str| {
        URL_SAFE_NO_PAD
            .decode(confirms[member].as_str().unwrap())
            .unwrap()
    };
    assert_eq!(confirms["grant_id"], old.grant_id());
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes("record_b64url"))),
        digest
    );
    assert_eq!(bytes("payload_b64url"), old.canonical_bytes());
    assert_eq!(
        reply["computers"],
        json!({STUDIO:{"name":"Studio","name_source":"paired"},
            LAPTOP:{"name":"Laptop","name_source":"paired"}})
    );
    assert_eq!(reply["names"], json!({}));
    assert!(reply.get("subject_names").is_none());
}

#[tokio::test]
async fn a_computer_that_left_the_account_keeps_its_name_in_the_reply_for_signing() {
    let (_dir, page) = Page::with_store().await;
    let rows = page.waiting("plexus", &Permission::new(1));
    page.prepare("confirm", &rows).await.unwrap();
    page.modules
        .laptop_left_the_account
        .store(true, Ordering::SeqCst);
    let reply = page.prepare("confirm", &rows).await.unwrap();
    assert_eq!(
        reply["computers"],
        json!({STUDIO:{"name":"Studio","name_source":"paired"},
            LAPTOP:{"name":"Laptop","name_source":"last_known"}})
    );
}

/// The old permission never took effect where it waits, so there the ones that it
/// replaced are still in force. Only the confirmation can take their place.
#[tokio::test]
async fn a_confirmation_also_replaces_what_the_old_permission_replaced() {
    let page = Page::new();
    let mut permission = Permission::new(5);
    permission.replaces = vec!["01".repeat(16), "ee".repeat(16)];
    let rows = page.waiting("plexus", &permission);
    let reply = page.prepare("confirm", &rows).await.unwrap();
    let (grant, payload) = prepared_grant(&reply["records"][0]);
    let old = "05".repeat(16);
    assert_eq!(
        payload.replaces(),
        ["01".repeat(16), old.clone(), "ee".repeat(16)]
    );

    // On the computer where it waited, nothing but the confirmation is left.
    let facts = |id: &str, replaces: &[String], issued_at_ms| cortexkit_fleet_records::GrantFacts {
        grant_id: id.into(),
        issued_at_ms,
        expires_at_ms: None,
        replaces: replaces.to_vec(),
        rows: vec![cortexkit_fleet_records::RowFacts {
            row_key: payload.rows()[0].row_key().into(),
            subject: format!("connection:{MAIL}"),
            actions: ["mail.send".to_owned()].into(),
        }],
    };
    let earlier = facts(&"01".repeat(16), &[], 1);
    let confirmed = facts(&grant.id, payload.replaces(), grant.issued_at_ms);
    let left = cortexkit_fleet_records::effective(&[earlier, confirmed], &[], NOW as u64);
    let left = &left.0[payload.rows()[0].row_key()]["mail.send"];
    assert_eq!(*left, [grant.id.clone()].into());

    // A permission takes 16 ids. One more can't be signed.
    let mut full = Permission::new(6);
    full.replaces = (0x10..0x1f)
        .map(|id| format!("{id:02x}").repeat(16))
        .collect();
    let rows = page.waiting("plexus", &full);
    let reply = page.prepare("confirm", &rows).await.unwrap();
    assert_eq!(prepared_grant(&reply["records"][0]).1.replaces().len(), 16);
    let mut over = Permission::new(7);
    over.replaces = (0x10..0x20)
        .map(|id| format!("{id:02x}").repeat(16))
        .collect();
    let rows = page.waiting("plexus", &over);
    let refusal = page.prepare("confirm", &rows).await.unwrap_err();
    assert_eq!(refusal.code, "elicitation_request_too_large");
}

#[tokio::test]
async fn a_confirmation_is_never_older_than_the_permission_that_it_confirms() {
    let page = Page::new();
    let mut permission = Permission::new(1);
    permission.issued_at_ms = NOW + 60_000;
    let rows = page.waiting("plexus", &permission);
    let reply = page.prepare("confirm", &rows).await.unwrap();
    let (grant, _) = prepared_grant(&reply["records"][0]);
    assert_eq!(grant.issued_at_ms, NOW as u64 + 60_000);
    assert_eq!(
        grant.deliver_until_ms,
        NOW as u64 + 60_000 + 7 * 24 * 60 * 60 * 1000
    );
}

#[tokio::test]
async fn rows_of_one_record_make_one_confirmation_of_the_whole_record() {
    let page = Page::new();
    let mut shared = Permission::new(1);
    shared.agents = vec!["agent-birch", "agent-cedar", "agent-marble"];
    let mut rows = page.waiting("plexus", &shared);
    rows.pop();
    let mut other = Permission::new(2);
    other.module = "claustrum";
    rows.splice(0..0, page.waiting("claustrum", &other));
    page.take_calls();
    let reply = page.prepare("confirm", &rows).await.unwrap();
    let records = reply["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["lines"].as_array().unwrap().len(), 1);
    assert_eq!(prepared_grant(&records[0]).0.issuer, "claustrum");
    // The person pressed on two rows and signs all three.
    assert_eq!(records[1]["lines"].as_array().unwrap().len(), 3);
    let reads = page.take_calls();
    let reads = reads
        .iter()
        .filter(|call| call.ends_with("permissions.record"));
    assert_eq!(reads.count(), 2);
}

/// Two devices, also on two computers, confirm at different moments. Both records get
/// the same id, so the one that is published first stays and the other is dropped.
#[tokio::test]
async fn two_devices_that_confirm_one_record_make_one_permission() {
    let (_dir, page) = Page::with_store().await;
    let rows = page.waiting("plexus", &Permission::new(1));
    let first = page.prepare("confirm", &rows).await.unwrap();
    page.clock.0.store(NOW + 5_000, Ordering::SeqCst);
    let second = page.prepare("confirm", &rows).await.unwrap();
    let sign = |reply: &Value, device| {
        let record = Record::decode(&bytes(&reply["records"][0]["record_b64url"])).unwrap();
        signed(
            &record,
            Some(&bytes(&reply["records"][0]["payload_b64url"])),
            device,
        )
    };
    let (one, two) = (sign(&first, 1), sign(&second, 2));
    let decode = |container: &[u8]| SignedGrant::decode(container).unwrap();
    assert_eq!(decode(&one).grant_id, decode(&two).grant_id);
    assert_eq!(decode(&one).payload_digest, decode(&two).payload_digest);
    assert_ne!(decode(&one).record_digest, decode(&two).record_digest);

    let publish = |container: &[u8]| {
        let params = json!({"containers_b64url":[URL_SAFE_NO_PAD.encode(container)]});
        page.call(fleet_records::RECORD_PUBLISH, params)
    };
    let kept = publish(&one).await.unwrap();
    assert!(kept["records"][0].get("stays_b64url").is_none());
    let late = publish(&two).await.unwrap();
    assert_eq!(
        late["records"][0]["stays_b64url"],
        URL_SAFE_NO_PAD.encode(&one)
    );
    assert_eq!(
        late["records"][0]["record_digest"],
        decode(&one).record_digest
    );
}

#[tokio::test]
async fn only_what_the_person_saw_can_be_confirmed() {
    type Change = fn(&Page, &mut Vec<Value>, &Permission);
    let changes: [(&str, Change); 13] = [
        ("an older digest", |_, sent, _| {
            sent[0]["fleet"]["record_digest"] = json!("0".repeat(64));
        }),
        ("a row that is gone", |_, sent, _| {
            sent[0]["id"] = json!("gone");
        }),
        ("a permission that doesn't wait", |page, _, _| {
            let mut rows = page.modules.rows.lock().unwrap();
            let rows = rows.get_mut("plexus").unwrap().as_mut().unwrap();
            rows[0].as_object_mut().unwrap().remove("waiting");
        }),
        ("a container without the listed row", |page, _, _| {
            let mut rows = page.modules.rows.lock().unwrap();
            let rows = rows.get_mut("plexus").unwrap().as_mut().unwrap();
            rows[0]["fleet"]["row_key"] = json!("agent:agent-marble|connection:mail|*");
        }),
        ("a row with other computers", |page, _, _| {
            let mut rows = page.modules.rows.lock().unwrap();
            let rows = rows.get_mut("plexus").unwrap().as_mut().unwrap();
            rows[0]["fleet"]["computers"] = json!([STUDIO]);
        }),
        ("a row with another record's id", |page, _, _| {
            let mut rows = page.modules.rows.lock().unwrap();
            let rows = rows.get_mut("plexus").unwrap().as_mut().unwrap();
            rows[0]["fleet"]["grant_id"] = json!("0".repeat(32));
        }),
        ("another record's container", |page, sent, _| {
            page.holds("plexus", &sent[0]["id"], &Permission::new(9).container());
        }),
        ("other content under the same id", |page, sent, _| {
            let mut other = Permission::new(1);
            other.expires_at_ms = Some(NOW + 50_000);
            other.label = "Send and delete email".into();
            page.holds("plexus", &sent[0]["id"], &other.container());
        }),
        ("a row that has another record since", |page, _, _| {
            // The module still answers with the record that the person saw.
            let mut rows = page.modules.rows.lock().unwrap();
            let rows = rows.get_mut("plexus").unwrap().as_mut().unwrap();
            rows[0]["fleet"]["record_digest"] = json!("0".repeat(64));
        }),
        ("a changed payload", |page, sent, permission| {
            let mut container: Value = serde_json::from_slice(&permission.container()).unwrap();
            container["payload"] =
                json!(URL_SAFE_NO_PAD.encode(Permission::new(9).payload().canonical_bytes()));
            page.holds("plexus", &sent[0]["id"], container.to_string().as_bytes());
        }),
        ("an answer without a container", |page, sent, _| {
            page.answers("plexus", &sent[0]["id"], Ok(json!({})));
        }),
        ("a record that the module no longer has", |page, sent, _| {
            let gone = PermissionsCallError::Refused("not_found".into());
            page.answers("plexus", &sent[0]["id"], Err(gone));
        }),
        ("a permission that has ended", |page, _, _| {
            page.clock.0.store(NOW + 50_000, Ordering::SeqCst);
        }),
    ];
    for (what, change) in changes {
        let page = Page::new();
        let mut permission = Permission::new(1);
        permission.expires_at_ms = Some(NOW + 50_000);
        let mut sent = page.waiting("plexus", &permission);
        let good = page.waiting("plexus", &Permission::new(2)).remove(0);
        change(&page, &mut sent, &permission);
        sent.push(good.clone());
        assert_eq!(
            page.prepare("confirm", &sent).await.unwrap(),
            json!({"outcome":"refused","code":"row_changed","targets":named(&[&sent[0]])}),
            "{what}"
        );
        // The app can go on with the others.
        assert_eq!(
            page.prepare("confirm", &[good]).await.unwrap()["records"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
}

#[tokio::test]
async fn every_changed_row_is_named_at_once() {
    let page = Page::new();
    let mut rows = page.waiting("plexus", &Permission::new(1));
    rows.extend(page.waiting("plexus", &Permission::new(2)));
    rows.extend(page.waiting("plexus", &Permission::new(3)));
    rows[0]["fleet"]["record_digest"] = json!("0".repeat(64));
    // Only the read of the container shows that this one is gone.
    page.answers("plexus", &rows[2]["id"], Ok(json!({"outcome":"not_found"})));
    assert_eq!(
        page.prepare("confirm", &rows).await.unwrap()["targets"],
        json!(named(&[&rows[0], &rows[2]]))
    );
}

/// A new denial is listed at once, but can only be lifted when its signed record is there.
#[tokio::test]
async fn a_denial_without_its_signed_record_can_be_lifted_later() {
    let page = Page::new();
    let refusal = Refused::new(1);
    let row = page.denied("plexus", &refusal);
    let gone = PermissionsCallError::Refused("not_found".into());
    for answer in [Ok(json!({"outcome":"not_found"})), Err(gone)] {
        page.answers("plexus", &row["id"], answer);
        let reply = page.prepare("lift", std::slice::from_ref(&row)).await;
        assert_eq!(
            reply.unwrap(),
            json!({"outcome":"refused","code":"record_not_ready","targets":named(&[&row])})
        );
    }
    page.holds("plexus", &row["id"], &refusal.container());
    let reply = page.prepare("lift", &[row]).await.unwrap();
    assert_eq!(reply["records"].as_array().unwrap().len(), 1);
}

/// A lift may not be older than its denial. Signed now, it would count only hours later,
/// and an app would take its date for a wrong clock of its own.
#[tokio::test]
async fn a_denial_that_is_dated_ahead_can_be_lifted_from_its_date_on() {
    let page = Page::new();
    let denied = |id: u8, ahead: i64| {
        let mut refusal = Refused::new(id);
        refusal.issued_at_ms = NOW + ahead;
        page.denied("plexus", &refusal)
    };
    let hour = 3_600_000;
    let rows = [denied(1, 2 * hour), denied(2, 60_000), denied(3, 3 * hour)];
    let refused = |from_ms: i64, rows: &[&Value]| json!({"outcome":"refused","code":"dated_ahead","targets":named(rows),"from_ms":from_ms});
    assert_eq!(
        page.prepare("lift", &rows).await.unwrap(),
        refused(NOW + 3 * hour, &[&rows[0], &rows[2]]),
        "the time from which all of them can be lifted"
    );
    assert_eq!(
        page.prepare("lift", &rows[..1]).await.unwrap(),
        refused(NOW + 2 * hour, &[&rows[0]])
    );
    let reply = page.prepare("lift", &rows[1..2]).await.unwrap();
    assert_eq!(reply["records"].as_array().unwrap().len(), 1, "{reply}");
    page.clock.0.store(NOW + 3 * hour, Ordering::SeqCst);
    let reply = page.prepare("lift", &rows).await.unwrap();
    assert!(reply["records"].is_array(), "{reply}");
}

/// A module can only list what it enforces itself: its rows must not make a person
/// sign a permission of another module.
#[tokio::test]
async fn a_module_cannot_offer_another_modules_record() {
    let page = Page::new();
    let mut foreign = Permission::new(1);
    foreign.module = "claustrum";
    let mut rows = page.waiting("plexus", &foreign);
    rows[0]["module"] = json!("plexus");
    let reply = page.prepare("confirm", &rows).await.unwrap();
    assert_eq!(reply["code"], "row_changed");
}

#[tokio::test]
async fn a_module_that_does_not_answer_and_one_without_permissions_are_told_apart() {
    let page = Page::new();
    let rows = page.waiting("plexus", &Permission::new(1));
    let mut away = Permission::new(2);
    away.module = "claustrum";
    let away = away.rows().remove(0);
    page.modules
        .rows
        .lock()
        .unwrap()
        .insert("claustrum".into(), None);
    let mut unknown = away.clone();
    unknown["module"] = json!("indexer");
    let refused =
        |code: &str, row: &Value| json!({"outcome":"refused","code":code,"targets":named(&[row])});
    let sent = [rows[0].clone(), away.clone(), unknown.clone()];
    assert_eq!(
        page.prepare("confirm", &sent).await.unwrap(),
        refused("not_a_provider", &unknown)
    );
    assert_eq!(
        page.prepare("confirm", &sent[..2]).await.unwrap(),
        refused("module_unreachable", &away)
    );
    for error in [
        PermissionsCallError::Unreachable,
        PermissionsCallError::Refused("unknown_method".into()),
    ] {
        page.answers("plexus", &rows[0]["id"], Err(error));
        assert_eq!(
            page.prepare("confirm", &rows).await.unwrap(),
            refused("module_unreachable", &rows[0])
        );
    }
}

#[tokio::test]
async fn a_module_names_only_the_subjects_of_its_own_record() {
    let page = Page::new();
    let permission = Permission::new(1);
    let rows = page.waiting("plexus", &permission);
    let with = |names: Value| {
        page.answers(
            "plexus",
            &rows[0]["id"],
            Ok(
                json!({"container_b64url":URL_SAFE_NO_PAD.encode(permission.container()),
                "subject_names":names}),
            ),
        );
        page.prepare("confirm", &rows)
    };
    let reply = with(json!({MAIL:"Gmail","connection:other":"Calendar"}))
        .await
        .unwrap();
    assert_eq!(reply["subject_names"], json!({MAIL:"Gmail"}));
    assert_eq!(
        reply["records"][0]["lines"],
        json!(["agent-cedar may send email with Gmail."])
    );
    assert_eq!(
        reply["records"][0]["card"]["rows"][0]["subject"]["name"],
        "Gmail"
    );
    for names in [
        json!({MAIL:"Gm\u{202e}ail"}),
        json!({MAIL:""}),
        json!(["Gmail"]),
    ] {
        let reply = with(names).await.unwrap();
        assert!(reply.get("subject_names").is_none());
        assert_eq!(
            reply["records"][0]["lines"],
            json!(["agent-cedar may send email with connection:mail."])
        );
    }
}

/// The id of a secret is its name, so another name would hide what the person signs.
#[tokio::test]
async fn a_module_cannot_rename_a_secret() {
    let page = Page::new();
    let mut refusal = Refused::new(1);
    refusal.secret = Some("weather-key");
    let row = page.denied("plexus", &refusal);
    page.answers(
        "plexus",
        &row["id"],
        Ok(
            json!({"container_b64url":URL_SAFE_NO_PAD.encode(refusal.container()),
            "subject_names":{"weather-key":"Calendar"}}),
        ),
    );
    let reply = page.prepare("lift", &[row]).await.unwrap();
    let lines = reply["records"][0]["lines"].to_string();
    assert!(lines.contains("weather-key"), "{lines}");
    assert!(!lines.contains("Calendar"), "{lines}");
    assert!(reply.get("subject_names").is_none());
}

// Lifting.

#[tokio::test]
async fn one_lift_ends_denials_of_the_same_computers_and_is_never_older_than_them() {
    let page = Page::new();
    let mut ahead = Refused::new(3);
    ahead.issued_at_ms = NOW + 60_000;
    ahead.addresses = vec!["a@example.com", "b@example.com"];
    let early = Refused::new(1);
    let rows = [page.denied("plexus", &ahead), page.denied("plexus", &early)];
    let reply = page.prepare("lift", &rows).await.unwrap();
    assert_eq!(reply["records"].as_array().unwrap().len(), 1);
    let record = &reply["records"][0];
    let lift = prepared_lift(record);
    let digest = |refusal: &Refused| Record::Deny(refusal.deny()).canonical_digest().unwrap();
    assert_eq!(lift.computers, Computers::Fleet);
    assert_eq!(lift.issuer, "plexus");
    assert_eq!(
        lift.lifts,
        [&early, &ahead].map(|deny| LiftedDeny {
            deny_id: deny.deny().id,
            deny_digest: digest(deny),
        })
    );
    assert_eq!(lift.issued_at_ms, NOW as u64 + 60_000);
    assert!(denies_in_force(&[early.deny(), ahead.deny()], &[lift]).is_empty());

    let press = "No Fonso may email press@example.com with connection:mail.";
    let both = [
        "No Fonso may email a@example.com with connection:mail.",
        "No Fonso may email b@example.com with connection:mail.",
    ];
    assert_eq!(record["lines"], json!([press, both[0], both[1]]));
    assert_eq!(record["denies"][0]["lines"], json!([press]));
    assert_eq!(record["denies"][1]["lines"], json!(both));
    assert!(record.get("card").is_none() && record.get("payload_b64url").is_none());
    // The app checks the denials themselves, from what was signed.
    for (served, deny) in record["denies"]
        .as_array()
        .unwrap()
        .iter()
        .zip([&early, &ahead])
    {
        assert_eq!(served["deny_id"], deny.deny().id);
        assert_eq!(
            bytes(&served["record_b64url"]),
            Record::Deny(deny.deny()).canonical_bytes().unwrap()
        );
        DenyPayload::decode(
            &bytes(&served["payload_b64url"]),
            DenyRecordFacts {
                id: &deny.deny().id,
                issuer: "plexus",
                computers: &deny.computers,
                payload_digest: &deny.deny().payload_digest,
            },
        )
        .unwrap();
    }

    page.clock.0.store(NOW + 90_000, Ordering::SeqCst);
    let again = page.prepare("lift", &rows).await.unwrap();
    let again = prepared_lift(&again["records"][0]);
    assert_eq!(again.issued_at_ms, NOW as u64 + 90_000);
    assert_ne!(again.id, prepared_lift(record).id);
}

fn signed_history_lift(prepared: &Value) -> String {
    let lift = Record::DenyLift(prepared_lift(&prepared["records"][0]));
    URL_SAFE_NO_PAD.encode(signed(&lift, None, 2))
}

#[tokio::test]
async fn a_lift_after_restart_still_has_a_history_entry_without_a_sentence() {
    let (dir, page) = Page::with_store().await;
    let row = page.denied("plexus", &Refused::new(1));
    let prepared = page.prepare("lift", &[row]).await.unwrap();
    assert_eq!(prepared["publish_accepts"], json!(["subject_names"]));
    let signed = signed_history_lift(&prepared);
    drop(page);

    let restarted = Page::new();
    restarted
        .handler
        .try_open(&storage_descriptor(None, dir.path().to_str().unwrap()))
        .await
        .unwrap();
    restarted
        .call(
            "fleet.record_publish",
            json!({"containers_b64url":[signed]}),
        )
        .await
        .unwrap();
    let result = restarted.call("consent.history", json!({})).await.unwrap();
    let entries = result["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert_eq!(entry["kind"], "denial_lifted");
    assert_eq!(
        entry["summary"],
        "Took back a \"Don't allow\" on all computers"
    );
    assert!(entry.get("details").is_none());
    assert_eq!(
        entry["choice"],
        json!({"id":"lift","effect":"lift","answer":"Allowed again"})
    );
}

#[tokio::test]
async fn a_name_from_the_denials_own_record_comes_before_the_callers() {
    let (_dir, page) = Page::with_store().await;
    let deny = Refused::new(1);
    let row = page.denied("plexus", &deny);
    page.named_denial(&row, &deny);
    let prepared = page.prepare("lift", &[row]).await.unwrap();
    page.call(
        "fleet.record_publish",
        json!({"containers_b64url":[signed_history_lift(&prepared)],
        "subject_names": {MAIL:"Another name"}}),
    )
    .await
    .unwrap();
    let result = page.call("consent.history", json!({})).await.unwrap();
    assert_eq!(
        result["entries"][0]["summary"],
        "Took back a \"Don't allow\" on all computers · Every Fonso · Gmail"
    );
}

#[tokio::test]
async fn a_lift_stores_the_agent_placeholder_and_reads_todays_name() {
    struct Names(StdMutex<&'static str>);
    #[async_trait]
    impl Resolver for Names {
        async fn resolve(&self, id: &str) -> Result<Option<ResolvedAgent>, String> {
            assert_eq!(id, "agent-cedar");
            Ok(Some(ResolvedAgent {
                name: Some((*self.0.lock().unwrap()).into()),
                retired: false,
            }))
        }
    }
    let names = Arc::new(Names(StdMutex::new("Cedar")));
    let page = Page::with_resolver(names.clone());
    let dir = tempfile::tempdir().unwrap();
    page.handler
        .try_open(&storage_descriptor(None, dir.path().to_str().unwrap()))
        .await
        .unwrap();
    let mut deny = Refused::new(1);
    deny.holder = DenyHolder::Agent {
        agent_id: "agent-cedar".into(),
    };
    let row = page.denied("plexus", &deny);
    let prepared = page.prepare("lift", &[row]).await.unwrap();
    assert_eq!(
        prepared["records"][0]["lines"][0],
        "Cedar may not email press@example.com with connection:mail."
    );
    page.take_calls();
    page.call(
        "fleet.record_publish",
        json!({"containers_b64url":[signed_history_lift(&prepared)],
        "subject_names": {MAIL:"Gmail"}}),
    )
    .await
    .unwrap();
    assert!(page.take_calls().is_empty());

    let db = cingulate_store::sqlite_store_path(dir.path().to_str().unwrap(), "ck-cingulate");
    let db = rusqlite::Connection::open(db).unwrap();
    let stored: String = db
        .query_row("SELECT entry_json FROM answer_history", [], |row| {
            row.get(0)
        })
        .unwrap();
    let stored: Value = serde_json::from_str(&stored).unwrap();
    let sentence = "{agent:agent-cedar} may not email press@example.com with Gmail.";
    assert_eq!(
        stored["details"][0],
        json!({"label":"No longer counts","value":sentence})
    );
    assert_eq!(
        stored["summary"],
        "Took back a \"Don't allow\" on all computers · {agent:agent-cedar} · Gmail"
    );
    assert!(stored["said"]["details"][0]["filed"]["values"]["fonso"]
        .get("name")
        .is_none());

    *names.0.lock().unwrap() = "Juniper";
    let result = page
        .call("consent.history", json!({"agent_id":"agent-cedar"}))
        .await
        .unwrap();
    let entries = result["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["about"], json!(["agent-cedar"]));
    assert_eq!(
        entries[0]["summary"],
        "Took back a \"Don't allow\" on all computers · Juniper · Gmail"
    );
    assert_eq!(
        entries[0]["words"]["details"][0]["value"]["values"]["fonso"],
        json!({"id":"agent-cedar","name":"Juniper"})
    );
    assert_eq!(
        entries[0]["details"][0]["value"],
        "Juniper may not email press@example.com with Gmail."
    );
}

/// What Service Connections really answers, from its page to the prepared lift.
#[tokio::test]
async fn a_shared_denial_of_service_connections_is_shown_and_lifted() {
    let recorded =
        |text: &str| serde_json::from_str::<Value>(text).unwrap()["reply"]["result"].clone();
    let list = recorded(include_str!(
        "../../tests/fixtures/service-shared-denials-v1/permissions-list.json"
    ));
    let denial = recorded(include_str!(
        "../../tests/fixtures/service-shared-denials-v1/permissions-record-deny.json"
    ));
    let permission = recorded(include_str!(
        "../../tests/fixtures/service-shared-denials-v1/permissions-record-permission.json"
    ));
    let not_found = recorded(include_str!(
        "../../tests/fixtures/service-shared-denials-v1/permissions-record-not-found.json"
    ));
    let (_dir, page) = Page::with_store().await;
    let rows = list["grants"].as_array().unwrap();
    let [birch, stopped, everybody, cedar] = &rows[..] else {
        panic!("four rows")
    };
    for row in rows {
        page.list("plexus", row.clone());
    }
    page.answers("plexus", &birch["id"], Ok(permission));
    page.answers("plexus", &stopped["id"], Ok(not_found.clone()));
    page.answers("plexus", &everybody["id"], Ok(denial));
    page.answers("plexus", &cedar["id"], Ok(not_found));

    let shown = rows_of(&page.page(&[sign::FEATURE]).await);
    let row = |id: &Value| shown.iter().find(|row| row["id"] == *id).unwrap();
    assert_eq!(shown.len(), 4);
    assert_eq!(
        row(&everybody["id"])["line"],
        "No Fonso may send email with Mail to press@example.com."
    );
    // Its record isn't among the samples, so the module's own sentence stays.
    assert!(row(&cedar["id"]).get("line").is_none());
    assert_eq!(row(&cedar["id"])["scope_label"], cedar["scope_label"]);
    assert_eq!(row(&stopped["id"])["stopped_by"], cedar["id"]);
    for listed in rows {
        assert!(listed["plugin"]["id"].is_string());
        assert_eq!(row(&listed["id"])["plugin"], listed["plugin"]);
    }

    let reply = page
        .prepare("lift", std::slice::from_ref(everybody))
        .await
        .unwrap();
    let lift = prepared_lift(&reply["records"][0]);
    assert_eq!(lift.computers, Computers::Fleet);
    assert_eq!(lift.lifts.len(), 1);
    assert_eq!(lift.lifts[0].deny_id, everybody["fleet"]["deny_id"]);
    assert_eq!(
        lift.lifts[0].deny_digest,
        everybody["fleet"]["record_digest"]
    );
    assert_eq!(
        reply["records"][0]["lines"],
        json!(["No Fonso may send email with Mail to press@example.com."])
    );

    // Neither a permission that counts nor a rule of this computer can be lifted.
    for row in [birch, stopped] {
        let reply = page.prepare("lift", std::slice::from_ref(row)).await;
        assert!(reply.is_err() || reply.unwrap()["outcome"] == "refused");
    }
    let revoked = page
        .call(
            "permissions.revoke",
            json!({"module":"plexus","id":everybody["id"]}),
        )
        .await
        .unwrap();
    assert_eq!(revoked["code"], "lift_required");
}

/// While Service Connections catches up with the other computers, its shared permissions
/// stay on the page, and each says why it doesn't count.
#[tokio::test]
async fn permissions_that_do_not_count_yet_say_so_to_every_app() {
    let list: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/service-shared-always-allow-v1/permissions-list-catching-up.json"
    ))
    .unwrap();
    let rows = list["reply"]["result"]["grants"].as_array().unwrap();
    let page = Page::new();
    for row in rows {
        page.list("plexus", row.clone());
    }
    for features in [&[][..], &[sign::FEATURE][..]] {
        let shown = rows_of(&page.page(features).await);
        assert_eq!(shown.len(), rows.len());
        for row in rows {
            let shown = shown.iter().find(|shown| shown["id"] == row["id"]).unwrap();
            for member in ["problem", "scope_label", "plugin"] {
                assert_eq!(shown.get(member), row.get(member), "{shown}");
            }
            assert!(shown["plugin"]["id"].is_string());
        }
    }
}

/// The facts behind a row's texts, `words`, reach every app as the service sent them,
/// for each of the sentences that Service Connections has for a permission.
#[tokio::test]
async fn the_words_of_a_row_reach_every_app() {
    let list: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/service-permission-words-v1/list.json"
    ))
    .unwrap();
    let rows = list["result"]["grants"].as_array().unwrap();
    assert_eq!(
        rows.iter().filter(|row| row.get("words").is_some()).count(),
        92
    );
    let page = Page::new();
    for row in rows {
        page.list("plexus", row.clone());
    }
    for features in [&[][..], &[sign::FEATURE][..]] {
        let shown = rows_of(&page.page(features).await);
        // A permission that waits for a check is only for an app that can say so.
        let rows: Vec<_> = rows
            .iter()
            .filter(|row| !features.is_empty() || row.get("waiting").is_none())
            .collect();
        assert_eq!(shown.len(), rows.len());
        for row in rows {
            let shown = shown.iter().find(|shown| shown["id"] == row["id"]).unwrap();
            for member in [
                "words",
                "subject_label",
                "scope_label",
                "problem",
                "plugin",
                "service",
            ] {
                assert_eq!(shown.get(member), row.get(member), "{shown}");
            }
        }
    }
}

/// The same for Agent Coordination, whose texts can be several sentences in a row.
#[tokio::test]
async fn words_of_several_sentences_reach_the_apps() {
    let list: Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/service-chat-permission-words-v1/list.json"
    ))
    .unwrap();
    for row in list["grants"].as_array().unwrap() {
        let page = Page::new();
        page.list("prefrontal", row.clone());
        let shown = rows_of(&page.page(&[]).await);
        for member in [
            "words",
            "subject_label",
            "scope_label",
            "removal_note",
            "problem",
        ] {
            assert_eq!(shown[0].get(member), row.get(member), "{shown:?}");
        }
    }
}

/// A plugin and one of its tools that the person allowed with a tap on another computer,
/// as Service Connections serves them, from the waiting rows to the confirmed ones.
#[tokio::test]
async fn tapped_permissions_of_service_connections_are_confirmed() {
    let recorded =
        |text: &str| serde_json::from_str::<Value>(text).unwrap()["reply"]["result"].clone();
    let waiting = recorded(include_str!(
        "../../tests/fixtures/service-permissions-by-tap-v1/permissions-list-waiting.json"
    ));
    let confirmed = recorded(include_str!(
        "../../tests/fixtures/service-permissions-by-tap-v1/permissions-list-confirmed.json"
    ));
    let records = [
        recorded(include_str!(
            "../../tests/fixtures/service-permissions-by-tap-v1/permissions-record-plugin.json"
        )),
        recorded(include_str!(
            "../../tests/fixtures/service-permissions-by-tap-v1/permissions-record-tool.json"
        )),
    ];
    let page = Page::new();
    page.clock.0.store(1_800_000_000_000, Ordering::SeqCst);
    let rows = waiting["grants"].as_array().unwrap();
    assert_eq!(rows.len(), records.len());
    for (row, record) in rows.iter().zip(records) {
        page.list("plexus", row.clone());
        page.answers("plexus", &row["id"], Ok(record));
    }
    let shown = rows_of(&page.page(&[sign::FEATURE]).await);
    assert_eq!(shown.len(), 2);
    for (shown, row) in shown.iter().zip(rows) {
        assert_eq!(shown["id"], row["id"]);
        assert_eq!(shown["waiting"], json!({"reason":"needs_check"}));
        assert_eq!(shown["scope_label"], row["scope_label"]);
        assert_eq!(shown["plugin"]["name"], "Mail");
        assert_eq!(shown["plugin"], row["plugin"]);
    }

    // Both rows have the same key, but each is a permission of its own.
    let reply = page.prepare("confirm", rows).await.unwrap();
    let prepared = reply["records"].as_array().unwrap();
    assert_eq!(prepared.len(), 2, "{reply}");
    for (waiting, confirmed) in rows.iter().zip(confirmed["grants"].as_array().unwrap()) {
        let old = &waiting["fleet"]["grant_id"];
        let record = prepared
            .iter()
            .find(|record| record["confirms"]["grant_id"] == *old)
            .unwrap();
        let (grant, payload) = prepared_grant(record);
        // The module lists the permission under the id that this Approvals gives it.
        assert_eq!(confirmed["fleet"]["grant_id"], grant.id);
        assert_eq!(confirmed["fleet"]["row_key"], waiting["fleet"]["row_key"]);
        assert_eq!(json!(payload.replaces()), json!([old]));
        assert_eq!(record["lines"].as_array().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn denials_of_other_computers_or_modules_get_a_lift_of_their_own() {
    let page = Page::new();
    let everywhere = Refused::new(1);
    let mut listed = Refused::new(2);
    listed.computers = DenyComputers::Listed(vec![STUDIO.into(), LAPTOP.into()]);
    let mut one = Refused::new(3);
    one.computers = DenyComputers::Listed(vec![LAPTOP.into()]);
    let mut other = Refused::new(4);
    other.module = "claustrum";
    let same = Refused::new(5);
    let rows = [
        page.denied("plexus", &everywhere),
        page.denied("plexus", &listed),
        page.denied("plexus", &one),
        page.denied("claustrum", &other),
        page.denied("plexus", &same),
    ];
    let reply = page.prepare("lift", &rows).await.unwrap();
    let lifts: Vec<_> = reply["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(prepared_lift)
        .collect();
    let ids = |lift: &DenyLift| -> Vec<String> {
        lift.lifts.iter().map(|deny| deny.deny_id.clone()).collect()
    };
    assert_eq!(lifts.len(), 4);
    for (lift, (denies, computers)) in lifts.iter().zip([
        (vec![&everywhere, &same], Computers::Fleet),
        (vec![&listed], listed.deny().computers),
        (vec![&one], one.deny().computers),
        (vec![&other], Computers::Fleet),
    ]) {
        assert_eq!(lift.computers, computers);
        assert_eq!(lift.issuer, denies[0].module);
        assert_eq!(
            ids(lift),
            denies.iter().map(|deny| deny.deny().id).collect::<Vec<_>>()
        );
    }
}

#[tokio::test]
async fn an_action_takes_only_its_own_kind_of_row() {
    let page = Page::new();
    let waiting = page.waiting("plexus", &Permission::new(1));
    let denied = [page.denied("plexus", &Refused::new(2))];
    let local = json!({"id":"local","module":"plexus","effect":"deny"});
    page.list("plexus", local.clone());
    let mut local = local;
    local["fleet"]["record_digest"] = json!("0".repeat(64));
    for (action, rows) in [
        ("lift", &waiting[..]),
        ("confirm", &denied),
        ("lift", &[local]),
    ] {
        let reply = page.prepare(action, rows).await.unwrap();
        assert_eq!(reply["code"], "row_changed", "{action}");
    }
    let mut container: Value = serde_json::from_slice(&Refused::new(2).container()).unwrap();
    container["payload"] =
        json!(URL_SAFE_NO_PAD.encode(Refused::new(3).payload().canonical_bytes()));
    page.holds("plexus", &denied[0]["id"], container.to_string().as_bytes());
    let reply = page.prepare("lift", &denied).await.unwrap();
    assert_eq!(reply["code"], "row_changed");
}

// The request.

#[tokio::test]
async fn a_request_that_cannot_be_read_asks_no_module() {
    let page = Page::new();
    let rows = page.waiting("plexus", &Permission::new(1));
    let good = params("confirm", &rows);
    let target = good["targets"][0].clone();
    let with = |member: &str, value: Value| {
        let mut params = good.clone();
        params[member] = value;
        params
    };
    let targets = |count: usize| -> Value {
        (0..count)
            .map(|index| {
                let mut target = target.clone();
                target["id"] = json!(index.to_string());
                target
            })
            .collect()
    };
    let mut extra = target.clone();
    extra["computers"] = json!([STUDIO]);
    let mut digest = target.clone();
    digest["record_digest"] = json!("A".repeat(64));
    for (what, params) in [
        ("no targets", with("targets", json!([]))),
        ("65 targets", with("targets", targets(65))),
        ("a repeated row", with("targets", json!([target, target]))),
        (
            "more than ids and a digest",
            with("targets", json!([extra])),
        ),
        ("no digest", with("targets", json!([digest]))),
        ("another action", with("action", json!("allow"))),
        ("another member", with("issued_at_ms", json!(1))),
        (
            "an app without the feature",
            with("clientFeatures", json!(["other"])),
        ),
        (
            "features that are no list",
            with("clientFeatures", json!("permissions-sign")),
        ),
    ] {
        let refusal = page.call(sign::PREPARE, params).await.unwrap_err();
        assert_eq!(refusal.code, "elicitation_invalid_request", "{what}");
    }
    assert!(page.take_calls().is_empty());
    // 64 are fine: these rows just aren't there.
    let reply = page
        .call(sign::PREPARE, with("targets", targets(64)))
        .await
        .unwrap();
    assert_eq!(reply["targets"].as_array().unwrap().len(), 64);
}

#[tokio::test]
async fn only_the_persons_own_apps_may_prepare() {
    let page = Page::new();
    let rows = page.waiting("plexus", &Permission::new(1));
    let module = |id: &str| Principal::Reserved {
        module_id: id.into(),
    };
    let mut phone = Stamp::from_principal(Some(&module("callosum")));
    phone.operator_surface = true;
    let mut simulator = Stamp::from_principal(Some(&module("callosum")));
    simulator.sim_surface = true;
    for (stamp, admitted) in [
        (phone, true),
        (Stamp::from_principal(Some(&Principal::Direct)), true),
        (simulator, false),
        (Stamp::from_principal(Some(&module("callosum"))), false),
        (Stamp::from_principal(Some(&module("plexus"))), false),
    ] {
        let reply = (page.handler)
            .dispatch(&stamp, sign::PREPARE, params("confirm", &rows))
            .await;
        match reply {
            Ok(reply) => assert!(admitted && reply["records"].is_array(), "{reply}"),
            Err(refusal) => {
                assert!(!admitted, "{refusal}");
                assert_eq!(refusal.code, "permissions_operator_required");
            }
        }
    }
}

/// The person must not sign what `fleet.record_publish` can't take afterwards.
#[tokio::test]
async fn more_than_one_publish_call_can_hold_is_refused_before_anybody_signs() {
    let page = Page::new();
    let agents: Vec<&'static str> = (0..64)
        .map(|index| &*Box::leak(format!("agent-{index}-{}", "x".repeat(100)).into_boxed_str()))
        .collect();
    let mut rows = Vec::new();
    for id in 1..=12 {
        let mut permission = Permission::new(id);
        permission.agents = agents.clone();
        permission.label = "y".repeat(120);
        rows.push(page.waiting("plexus", &permission).remove(0));
    }
    let refusal = page.prepare("confirm", &rows).await.unwrap_err();
    assert_eq!(refusal.code, "elicitation_request_too_large");
    assert!(page.prepare("confirm", &rows[..2]).await.is_ok());
}
