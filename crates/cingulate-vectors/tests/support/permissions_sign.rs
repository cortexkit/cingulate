//! Served samples for "Confirm" and "Allow again" on the Permissions page: the list,
//! the records that the real handler prepares, and the signed containers that it takes.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use cingulate_grant::{
    resource_label, Action, Decision, DenyAction, DenyComputers, DenyHolder, DenyInput,
    DenyPayload, DenyRowInput, DenySubject, Effect, GrantInput, GrantPayload, Holder, Resource,
    ResourceKind, RowInput, Subject, SubjectKind,
};
use ck_cingulate::{
    PermissionsCallError, PermissionsCatalog, PermissionsRuntime, ResolvedAgent, Resolver, Stamp,
};
use cortexkit_fleet_records::{
    encode_container, encode_list_container, list_signing_input, signing_input, verify, Computers,
    Context, Deny, Grant, Kind, Record,
};
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;
use subc_protocol::manifest::{
    Concurrency, ManagementOperation, ManagementOperationKind, ProviderRole,
};

use crate::{
    list_signature::{self, decode, encode, Device},
    support::{answer_routes, stamp, Fixture, NOW},
};

pub const CORPUS: &str = "permissions-sign-v1";
const FEATURE: &str = "permissions-sign";
const PREPARE: &str = "permissions.prepare";
const PUBLISH: &str = "fleet.record_publish";
const REVOKE: &str = "permissions.revoke";
const STUDIO: &str = "10000000000000000000000000000000";
const LAPTOP: &str = "20000000000000000000000000000000";
const MINI: &str = "30000000000000000000000000000000";
const GMAIL: &str = "connection:gmail-1";
const FLEET: &str = "12121212121212121212121212121212";

struct Names;

#[async_trait]
impl Resolver for Names {
    async fn resolve(&self, agent: &str) -> Result<Option<ResolvedAgent>, String> {
        let name = match agent {
            "agent-cedar" => "Cedar",
            "agent-marble" => "Marble",
            _ => return Ok(None),
        };
        Ok(Some(ResolvedAgent {
            name: Some(name.into()),
            retired: false,
        }))
    }
}

/// The modules of a computer as they answer Approvals.
#[derive(Default)]
struct Modules {
    rows: Mutex<BTreeMap<&'static str, Vec<Value>>>,
    records: Mutex<BTreeMap<String, Value>>,
    /// By record id. `None`: Connected Devices doesn't answer.
    states: Mutex<Option<BTreeMap<String, Value>>>,
    /// Modules that are listed and don't answer.
    away: Mutex<Vec<&'static str>>,
    calls: Mutex<Vec<Value>>,
}

#[async_trait]
impl PermissionsRuntime for Modules {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        let role = ProviderRole::ManagementSurface {
            operations: ["permissions.list", "permissions.record"]
                .map(|name| ManagementOperation {
                    name: name.into(),
                    kind: ManagementOperationKind::Query,
                    description: None,
                })
                .into(),
            config_schema: json!({}),
            observability: vec![],
            identity_scope: vec![],
            concurrency: Concurrency::ModuleManaged,
        };
        let modules: Vec<_> = (self.rows.lock().unwrap().keys())
            .map(|module| {
                json!({"module_id":module,"ready":true,"roles":[role],"control_ops":[],
                    "capabilities":{"provides":["permissions/v1","grant-revoke/v1","grant-revoke-fleet/v1"],
                        "requires":[],"must_never_reach":[]}})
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
        if self.away.lock().unwrap().contains(&module) {
            return Err(PermissionsCallError::Unreachable);
        }
        let reply = match method {
            "permissions.list" => json!({"grants":self.rows.lock().unwrap()[module]}),
            "permissions.record" => {
                let records = self.records.lock().unwrap();
                (records.get(params["id"].as_str().unwrap()).cloned())
                    .ok_or(PermissionsCallError::Refused("not_found".into()))?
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
                json!({"records":records})
            }
            "callosum.computers_read" => json!({
                "self":{"machine_id":STUDIO,"fingerprint":"78".repeat(32),"name":"Studio"},
                "computers":[{"machine_id":LAPTOP,"fingerprint":"90".repeat(32),"name":"Laptop"},
                    {"machine_id":MINI,"fingerprint":"9a".repeat(32),"name":"Mini"}]}),
            _ => return Err(PermissionsCallError::Refused("unknown_method".into())),
        };
        self.calls
            .lock()
            .unwrap()
            .push(json!({"module":module,"method":method,"params":params,"reply":reply}));
        Ok(reply)
    }
}

struct Scene {
    fixture: Fixture,
    modules: Arc<Modules>,
    phone: Stamp,
}

impl Scene {
    async fn new() -> Self {
        let fixture = Fixture::open_with_resolver(
            Some(STUDIO),
            cingulate_store::CHANGE_LOG_ROWS,
            Arc::new(Names),
        )
        .await;
        let ids = Mutex::new(0u8);
        // A real lift gets a random id.
        fixture
            .handler
            .set_preview_challenge_source(Arc::new(move || {
                let mut id = ids.lock().unwrap();
                *id += 1;
                [0xf0 + *id; 32]
            }));
        let modules = Arc::new(Modules::default());
        *modules.states.lock().unwrap() = Some(BTreeMap::new());
        fixture.handler.set_permissions_runtime(modules.clone());
        Self {
            fixture,
            modules,
            phone: Stamp::from_bind(&answer_routes::phone_bind()),
        }
    }

    fn list(&self, module: &'static str, rows: Vec<Value>) {
        let mut listed = self.modules.rows.lock().unwrap();
        listed.entry(module).or_default().extend(rows);
    }

    fn holds(&self, rows: &[Value], container: &[u8], names: Option<Value>) {
        let mut reply = json!({"container_b64url":encode(container)});
        if let Some(names) = names {
            reply["subject_names"] = names;
        }
        let mut records = self.modules.records.lock().unwrap();
        for row in rows {
            records.insert(row["id"].as_str().unwrap().into(), reply.clone());
        }
    }

    fn waiting(&self, permission: &Permission<'_>) -> Vec<Value> {
        let rows = permission.rows();
        self.list(permission.module, rows.clone());
        self.holds(&rows, &permission.container(), Some(json!({GMAIL:"Gmail"})));
        rows
    }

    fn denied(&self, refusal: &Refusal) -> Value {
        let row = refusal.row();
        self.list("plexus", vec![row.clone()]);
        self.holds(
            std::slice::from_ref(&row),
            &refusal.container(),
            Some(json!({GMAIL:"Gmail"})),
        );
        row
    }

    async fn call(&self, method: &str, params: Value) -> Value {
        list_signature::exchange(&self.fixture, &self.phone, method, params).await
    }

    /// Prepare, and show what the modules answered on the way.
    async fn prepare(&self, action: &str, rows: &[Value]) -> Value {
        self.modules.calls.lock().unwrap().clear();
        let mut case = self.call(PREPARE, params(action, rows)).await;
        // The modules are asked at the same time, so their answers have no order.
        let mut calls: Vec<_> = (self.modules.calls.lock().unwrap().iter())
            .filter(|call| call["method"] == "permissions.record")
            .cloned()
            .collect();
        calls.sort_by_key(|call| call["params"]["id"].to_string());
        case["module_records"] = json!(calls);
        case
    }

    /// Sign what was prepared as an app does, and send it.
    async fn sign_and_publish(&self, prepared: &Value, device: &Device) -> Value {
        let records: Vec<_> = prepared["reply"]["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|served| {
                let record = Record::decode(&decode(&served["record_b64url"])).unwrap();
                let payload = served.get("payload_b64url").map(decode);
                (record, payload)
            })
            .collect();
        let digests: Vec<_> = records
            .iter()
            .map(|(record, _)| record.canonical_digest().unwrap())
            .collect();
        let signer = device.signer();
        let several_grants = records.len() > 1 && matches!(records[0].0, Record::Grant(_));
        let mut signed = Vec::new();
        let containers: Vec<_> = if several_grants {
            let mut sorted = digests.clone();
            sorted.sort();
            let text = list_signing_input(&digests, &signer).unwrap();
            let signature = device.sign(&text);
            signed.push(json!({"digests":sorted,"text_b64url":encode(&text)}));
            records
                .iter()
                .map(|(record, payload)| {
                    encode_list_container(record, &signer, &sorted, &signature, payload.as_deref())
                        .unwrap()
                })
                .collect()
        } else {
            // Each lift needs a signature of its own.
            records
                .iter()
                .zip(&digests)
                .map(|((record, payload), digest)| {
                    let text = signing_input(record, &signer);
                    signed.push(json!({"record_digest":digest,"text_b64url":encode(&text)}));
                    encode_container(record, &signer, &device.sign(&text), payload.as_deref())
                        .unwrap()
                })
                .collect()
        };
        for container in &containers {
            verify(
                container,
                &Context {
                    expected_kinds: &[Kind::Grant, Kind::DenyLift],
                    fleet_id: FLEET,
                    machine_id: LAPTOP,
                    now_ms: NOW as u64,
                    keys: device,
                    first_apply: true,
                },
            )
            .unwrap();
        }
        let texts: Vec<_> = containers
            .iter()
            .map(|container| encode(container))
            .collect();
        let mut case = self.call(PUBLISH, json!({"containers_b64url":texts})).await;
        case["signed"] = json!(signed);
        case
    }
}

fn params(action: &str, rows: &[Value]) -> Value {
    let targets: Vec<_> = rows
        .iter()
        .map(|row| json!({"module":row["module"],"id":row["id"],"record_digest":row["fleet"]["record_digest"]}))
        .collect();
    json!({"action":action,"clientFeatures":[FEATURE],"targets":targets})
}

struct Permission<'a> {
    id: u8,
    module: &'static str,
    agents: Vec<&'a str>,
    address: &'static str,
    replaces: Vec<String>,
}

impl<'a> Permission<'a> {
    fn new(id: u8, agents: &[&'a str], address: &'static str) -> Self {
        Self {
            id,
            module: "plexus",
            agents: agents.to_vec(),
            address,
            replaces: vec![],
        }
    }

    fn payload(&self) -> GrantPayload {
        GrantPayload::encode(
            GrantInput {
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
                            id: GMAIL.into(),
                            destination: None,
                        },
                        resource: Some(email(self.address)),
                        actions: vec![Action {
                            id: "mail.send".into(),
                            definition_digest: "34".repeat(32),
                            label: "Send email".into(),
                            effect: Effect::Send,
                        }],
                        groups: vec![],
                        methods: None,
                    })
                    .collect(),
                computers: vec![STUDIO.into(), LAPTOP.into()],
                expires_at_ms: None,
                replaces: self.replaces.clone(),
            },
            NOW - 5_000,
        )
        .unwrap()
    }

    fn record(&self) -> Record {
        let payload = self.payload();
        Record::Grant(Grant {
            id: payload.grant_id().into(),
            fleet_id: FLEET.into(),
            issuer: self.module.into(),
            computers: Computers::Listed(payload.computers().to_vec()),
            payload_digest: payload.payload_digest(),
            issued_at_ms: (NOW - 5_000) as u64,
            deliver_until_ms: NOW as u64 + 600_000,
        })
    }

    fn container(&self) -> Vec<u8> {
        signed(&self.record(), self.payload().canonical_bytes())
    }

    fn rows(&self) -> Vec<Value> {
        let payload = self.payload();
        payload
            .rows()
            .iter()
            .zip(&self.agents)
            .map(|(row, agent)| {
                json!({"id":format!("mail-{}-{agent}", self.id),"module":self.module,"agent_id":agent,
                    "holder":{"kind":"agent","agent_id":agent},"subject_label":"Send email",
                    "scope":"target_rule","scope_label":format!("Sending email to {}", self.address),
                    "granted_at_ms":NOW - 5_000,
                    "fleet":{"grant_id":payload.grant_id(),
                        "record_digest":self.record().canonical_digest().unwrap(),
                        "row_key":row.row_key(),"computers":payload.computers()},
                    "waiting":{"reason":"needs_check"}})
            })
            .collect()
    }
}

/// Each reply comes from preparing valid, waiting permissions on the phone.
#[allow(dead_code)] // Only the cause samples use the raw refusals.
pub async fn prepare_size_refusals() -> [HandlerOutcome; 2] {
    async fn prepare(scene: &Scene, rows: &[Value]) -> HandlerOutcome {
        let body = json!({"method":PREPARE, "params":params("confirm", rows)});
        scene
            .fixture
            .handler
            .handle_stamped(&scene.phone, body.to_string().as_bytes())
            .await
    }

    let scene = Scene::new().await;
    // The confirmation needs to replace the old permission as well as all
    // the permissions the old one already replaced. Only 16 ids fit.
    let mut permission = Permission::new(1, &["agent-cedar"], "anna@example.com");
    permission.replaces = (0x10..0x20)
        .map(|id| format!("{id:02x}").repeat(16))
        .collect();
    let single = prepare(&scene, &scene.waiting(&permission)).await;

    let scene = Scene::new().await;
    // Each permission fits by itself. Preparing them together would make a
    // reply too large for the app to send back with its signatures.
    let agents: Vec<_> = (0..64)
        .map(|index| format!("agent-{index}-{}", "x".repeat(100)))
        .collect();
    let agents: Vec<_> = agents.iter().map(String::as_str).collect();
    let rows: Vec<_> = (1..=24)
        .map(|id| {
            scene
                .waiting(&Permission::new(id, &agents, "anna@example.com"))
                .remove(0)
        })
        .collect();
    assert!(matches!(
        prepare(&scene, &rows[..2]).await,
        HandlerOutcome::Response(_)
    ));
    let batch = prepare(&scene, &rows).await;
    [single, batch]
}

struct Refusal {
    id: u8,
    computers: DenyComputers,
    addresses: Vec<&'static str>,
    issued_at_ms: i64,
}

impl Refusal {
    fn new(id: u8, addresses: &[&'static str]) -> Self {
        Self {
            id,
            computers: DenyComputers::Fleet,
            addresses: addresses.to_vec(),
            issued_at_ms: NOW - 4_000,
        }
    }

    fn payload(&self) -> DenyPayload {
        DenyPayload::encode(DenyInput {
            deny_id: format!("{:02x}", self.id).repeat(16),
            issuer: "plexus".into(),
            computers: self.computers.clone(),
            rows: self
                .addresses
                .iter()
                .map(|address| DenyRowInput {
                    holder: DenyHolder::EveryAgent,
                    subject: DenySubject {
                        kind: SubjectKind::Connection,
                        id: GMAIL.into(),
                    },
                    resource: Some(email(address)),
                    actions: Some(vec![DenyAction {
                        id: "mail.send".into(),
                        label: "Send email".into(),
                    }]),
                })
                .collect(),
        })
        .unwrap()
    }

    fn record(&self) -> Record {
        let payload = self.payload();
        Record::Deny(Deny {
            id: payload.deny_id().into(),
            fleet_id: FLEET.into(),
            issuer: "plexus".into(),
            computers: match &self.computers {
                DenyComputers::Listed(ids) => Computers::Listed(ids.clone()),
                DenyComputers::Fleet => Computers::Fleet,
            },
            payload_digest: payload.payload_digest(),
            issued_at_ms: self.issued_at_ms as u64,
        })
    }

    fn container(&self) -> Vec<u8> {
        signed(&self.record(), self.payload().canonical_bytes())
    }

    fn row(&self) -> Value {
        let payload = self.payload();
        json!({"id":format!("no-{}", self.id),"module":"plexus","effect":"deny",
            "holder":{"kind":"every_agent","label":"Every Fonso"},"subject_label":"Send email",
            "scope":"target_rule","scope_label":format!("Sending email to {}", self.addresses.join(" or ")),
            "granted_at_ms":NOW - 4_000,
            "fleet":{"deny_id":payload.deny_id(),
                "record_digest":self.record().canonical_digest().unwrap(),
                "row_key":payload.rows()[0].row_key(),"computers":self.computers}})
    }
}

fn email(address: &str) -> Resource {
    let key = format!("exact:{address}");
    Resource {
        kind: ResourceKind::Email,
        label: resource_label(ResourceKind::Email, &key).unwrap(),
        key,
    }
}

/// How the module got the record: signed by the phone's second key, or by the
/// key of a computer.
fn signed(record: &Record, payload: &[u8]) -> Vec<u8> {
    let device = Device::p256(5);
    let signature = device.sign(&signing_input(record, &device.signer()));
    encode_container(record, &device.signer(), &signature, Some(payload)).unwrap()
}

async fn list() -> Value {
    let scene = Scene::new().await;
    let waiting = Permission::new(1, &["agent-cedar"], "anna@example.com");
    let everywhere = Refusal::new(2, &["press@example.com"]);
    let mut listed = Refusal::new(3, &["news@example.com"]);
    listed.computers = DenyComputers::Listed(vec![STUDIO.into(), LAPTOP.into()]);
    let mut stopped = waiting.rows().remove(0);
    let fields = stopped.as_object_mut().unwrap();
    fields.remove("waiting");
    fields.remove("fleet");
    stopped["id"] = json!("mail-local");
    stopped["scope_label"] = json!("Sending email to press@example.com");
    stopped["stopped_by"] = json!("no-2");
    let mut unknown = stopped.clone();
    unknown["id"] = json!("mail-local-2");
    unknown["stopped_by"] = json!("no-9");
    unknown["removal_note"] =
        json!("From now on, your Fonsos ask before each email to press@example.com.");
    let rows = vec![
        stopped,
        unknown,
        waiting.rows().remove(0),
        everywhere.row(),
        listed.row(),
    ];
    scene.list("plexus", rows.clone());
    for (row, refusal) in [(&rows[3], &everywhere), (&rows[4], &listed)] {
        scene.holds(
            std::slice::from_ref(row),
            &refusal.container(),
            Some(json!({GMAIL:"Gmail"})),
        );
    }
    let applied = |id: &str| json!({"machine_id":id,"state":"applied","result_at_ms":NOW - 1_000,"revision":1});
    let states = BTreeMap::from([
        (
            "01".repeat(16),
            json!([{"machine_id":STUDIO,"state":"pending"}, applied(LAPTOP)]),
        ),
        (
            "02".repeat(16),
            json!([applied(STUDIO), applied(LAPTOP), {"machine_id":MINI,"state":"unconfirmed"}]),
        ),
        ("03".repeat(16), json!([applied(STUDIO), applied(LAPTOP)])),
    ]);
    *scene.modules.states.lock().unwrap() = Some(states);
    let page =
        |features: Value| scene.call("permissions.list_all", json!({"clientFeatures":features}));
    let with = page(json!([FEATURE])).await;
    let without = page(json!([])).await;
    assert_ne!(with["reply"]["version"], without["reply"]["version"]);
    let after_an_update = scene
        .call(
            "permissions.list_all",
            json!({"clientFeatures":[FEATURE],"since_version":without["reply"]["version"]}),
        )
        .await;
    assert_eq!(
        after_an_update["reply"]["modules"],
        with["reply"]["modules"]
    );
    *scene.modules.states.lock().unwrap() = None;
    let unread = page(json!([FEATURE])).await;
    json!({"listed_by_the_module":rows,"with_the_feature":with,"without_the_feature":without,
        "version_of_the_older_form_after_an_update":after_an_update,
        "connected_devices_does_not_answer":unread})
}

async fn confirm() -> Value {
    let phone = Device::p256(7);
    let mut cases = BTreeMap::new();
    let mut replacement = Permission::new(4, &["agent-cedar"], "anna@example.com");
    replacement.replaces = vec!["01".repeat(16)];
    for (name, permissions) in [
        ("a_permission_that_replaced_another", vec![replacement]),
        (
            "one_permission",
            vec![Permission::new(1, &["agent-cedar"], "anna@example.com")],
        ),
        (
            "several_rows_of_one_record",
            vec![Permission::new(
                2,
                &["agent-cedar", "agent-marble"],
                "anna@example.com",
            )],
        ),
        (
            "two_records",
            vec![
                Permission::new(1, &["agent-cedar"], "anna@example.com"),
                Permission::new(3, &["agent-marble"], "ben@example.com"),
            ],
        ),
    ] {
        let scene = Scene::new().await;
        let rows: Vec<_> = permissions
            .iter()
            .flat_map(|permission| scene.waiting(permission))
            .collect();
        let prepared = scene.prepare("confirm", &rows).await;
        assert_eq!(
            prepared["reply"]["records"].as_array().unwrap().len(),
            permissions.len()
        );
        let published = scene.sign_and_publish(&prepared, &phone).await;
        let mut case = json!({"prepare":prepared,"publish":published});
        if name == "one_permission" {
            // The laptop had already prepared it when the phone published.
            scene.fixture.clock.set(NOW + 3_000);
            let later = scene.prepare("confirm", &rows).await;
            let again = scene.sign_and_publish(&later, &Device::p256(8)).await;
            assert_eq!(
                again["reply"]["records"][0]["stays_b64url"],
                case["publish"]["params"]["containers_b64url"][0]
            );
            case["confirmed_on_a_second_device"] = json!({"prepare":later,"publish":again});
        }
        cases.insert(name, case);
    }
    json!(cases)
}

async fn lift() -> Value {
    let phone = Device::p256(7);
    let first = Refusal::new(1, &["press@example.com"]);
    let mut second = Refusal::new(2, &["news@example.com", "sales@example.com"]);
    // The clock of the computer that wrote it is ahead.
    second.issued_at_ms = NOW + 2_000;
    let mut other = Refusal::new(3, &["anna@example.com"]);
    other.computers = DenyComputers::Listed(vec![LAPTOP.into()]);
    let mut cases = BTreeMap::new();
    for (name, refusals, records) in [
        (
            "two_denials_of_the_same_computers",
            vec![&first, &second],
            1,
        ),
        (
            "denials_of_other_computers",
            vec![&first, &second, &other],
            2,
        ),
    ] {
        let scene = Scene::new().await;
        let rows: Vec<_> = refusals
            .iter()
            .map(|refusal| scene.denied(refusal))
            .collect();
        let prepared = scene.prepare("lift", &rows).await;
        assert_eq!(
            prepared["reply"]["records"].as_array().unwrap().len(),
            records
        );
        let published = scene.sign_and_publish(&prepared, &phone).await;
        cases.insert(name, json!({"prepare":prepared,"publish":published}));
    }
    json!(cases)
}

async fn refusals() -> Value {
    let scene = Scene::new().await;
    let good = scene.waiting(&Permission::new(1, &["agent-cedar"], "anna@example.com"));
    let deny = scene.denied(&Refusal::new(2, &["press@example.com"]));
    let mut changed = good.clone();
    changed[0]["fleet"]["record_digest"] = json!("0".repeat(64));
    let mut in_force = good[0].clone();
    in_force["id"] = json!("mail-in-force");
    in_force.as_object_mut().unwrap().remove("waiting");
    let mut elsewhere = good[0].clone();
    elsewhere["id"] = json!("mail-other-record");
    elsewhere["fleet"]["row_key"] = json!(good[0]["fleet"]["row_key"]
        .as_str()
        .unwrap()
        .replace("agent-cedar", "agent-marble"));
    scene.list("plexus", vec![in_force.clone(), elsewhere.clone()]);
    let container = scene.modules.records.lock().unwrap()["mail-1-agent-cedar"].clone();
    scene
        .modules
        .records
        .lock()
        .unwrap()
        .insert("mail-other-record".into(), container);
    scene.list("cerebellum", vec![]);
    scene.modules.away.lock().unwrap().push("cerebellum");
    let at = |module: &str| {
        let mut row = good[0].clone();
        row["module"] = json!(module);
        row
    };

    let mut cases = BTreeMap::new();
    for (name, rows, code) in [
        (
            "outdated_digest",
            vec![changed[0].clone(), deny.clone()],
            "row_changed",
        ),
        (
            "not_waiting",
            vec![good[0].clone(), in_force],
            "row_changed",
        ),
        ("row_not_in_its_record", vec![elsewhere], "row_changed"),
        (
            "module_does_not_answer",
            vec![good[0].clone(), at("cerebellum")],
            "module_unreachable",
        ),
        (
            "not_a_provider",
            vec![good[0].clone(), at("indexer")],
            "not_a_provider",
        ),
    ] {
        let case = scene.prepare("confirm", &rows).await;
        assert_eq!(case["reply"]["code"], code, "{name}");
        cases.insert(format!("prepare_{name}"), case);
    }
    let valid = params("confirm", &good);
    let with = |member: &str, value: Value| {
        let mut params = valid.clone();
        params[member] = value;
        params
    };
    let many: Vec<_> = (0..65)
        .map(|index| json!({"module":"plexus","id":format!("mail-{index}"),"record_digest":"0".repeat(64)}))
        .collect();
    let target = &valid["targets"][0];
    for (name, params) in [
        ("without_the_feature", with("clientFeatures", json!([]))),
        ("no_targets", with("targets", json!([]))),
        ("more_than_64_targets", with("targets", json!(many))),
        ("a_repeated_row", with("targets", json!([target, target]))),
        ("another_action", with("action", json!("allow"))),
        ("another_member", with("rows", json!([]))),
    ] {
        let case = scene.call(PREPARE, params).await;
        assert_eq!(
            case["error"]["code"], "elicitation_invalid_request",
            "{name}"
        );
        cases.insert(format!("prepare_{name}"), case);
    }
    let module = list_signature::exchange(
        &scene.fixture,
        &stamp("reserved:plexus"),
        PREPARE,
        valid.clone(),
    )
    .await;
    assert_eq!(module["error"]["code"], "permissions_operator_required");
    cases.insert("prepare_from_a_module".into(), module);

    let row = json!({"module":"plexus","id":deny["id"]});
    for (name, params) in [
        ("one_row", row.clone()),
        (
            "on_this_computer",
            json!({"scope":"this_computer","targets":[row]}),
        ),
        (
            "on_all_computers",
            json!({"scope":"all_computers","targets":[row]}),
        ),
    ] {
        let case = scene.call(REVOKE, params).await;
        assert!(
            case["reply"].to_string().contains("lift_required"),
            "{name}"
        );
        cases.insert(format!("remove_a_shared_denial_{name}"), case);
    }

    let unsigned = scene.denied(&Refusal::new(3, &["news@example.com"]));
    let id = unsigned["id"].as_str().unwrap();
    scene.modules.records.lock().unwrap().remove(id);
    let case = scene.prepare("lift", &[unsigned]).await;
    assert_eq!(case["reply"]["code"], "record_not_ready");
    cases.insert("prepare_a_lift_before_the_denial_is_signed".into(), case);

    let mut wrong_clock = Refusal::new(4, &["news@example.com"]);
    wrong_clock.issued_at_ms = NOW + 2 * 60 * 60 * 1000;
    let case = scene.prepare("lift", &[scene.denied(&wrong_clock)]).await;
    assert_eq!(case["reply"]["code"], "dated_ahead");
    assert_eq!(case["reply"]["from_ms"], wrong_clock.issued_at_ms);
    cases.insert("prepare_a_lift_of_a_denial_dated_ahead".into(), case);

    let phone = Device::p256(7);
    let prepared = scene.prepare("lift", &[deny]).await;
    let record =
        Record::decode(&decode(&prepared["reply"]["records"][0]["record_b64url"])).unwrap();
    let signature = phone.sign(&signing_input(&record, &phone.signer()));
    let container = encode_container(&record, &phone.signer(), &signature, None).unwrap();
    let publish = |container: Vec<u8>| json!({"containers_b64url":[encode(&container)]});
    let mut with_list: Value = serde_json::from_slice(&container).unwrap();
    let mut digests = vec![record.canonical_digest().unwrap(), "f".repeat(64)];
    digests.sort();
    with_list["digests"] = json!(digests);
    let case = scene
        .call(PUBLISH, publish(serde_json::to_vec(&with_list).unwrap()))
        .await;
    assert_eq!(case["error"]["code"], "elicitation_invalid_request");
    cases.insert("publish_a_lift_with_a_signature_list".into(), case);
    let first = scene.call(PUBLISH, publish(container)).await;
    assert_eq!(first["reply"]["records"][0]["state"], "queued");
    let Record::DenyLift(mut changed) = record else {
        panic!("a lift was prepared")
    };
    changed.lifts[0].deny_digest = "0".repeat(64);
    let changed = Record::DenyLift(changed);
    let signature = phone.sign(&signing_input(&changed, &phone.signer()));
    let container = encode_container(&changed, &phone.signer(), &signature, None).unwrap();
    let case = scene.call(PUBLISH, publish(container)).await;
    assert_eq!(case["error"]["code"], "elicitation_request_conflict");
    cases.insert("publish_another_lift_under_the_same_id".into(), case);
    json!(cases)
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let values = BTreeMap::from([
        ("list.json".to_owned(), list().await),
        ("confirm.json".to_owned(), confirm().await),
        ("lift.json".to_owned(), lift().await),
        ("refusals.json".to_owned(), refusals().await),
    ]);
    list_signature::files(CORPUS, values)
}
