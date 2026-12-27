//! The history of answers as apps read it. Every entry comes from a card or a
//! permission request that was filed and answered through the real handler, over
//! three days of an injected clock. Each file is one scenario on one scratch
//! store; the steps record what an app sends and gets.

use std::{
    collections::BTreeMap,
    fs,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_grant::{
    Action, Decision, Effect, GrantInput, GrantPayload, Holder, RowInput, SecretDestination,
    SecretKind, Subject, SubjectKind,
};
use ck_cingulate::{
    PermissionsCallError, PermissionsCatalog, PermissionsRuntime, ResolvedAgent, Resolver,
    ScopeLife, Stamp,
};
use cortexkit_fleet_records::{Computers, Grant, Record};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal},
    RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    peer::RouteBindPeer,
    scope::{
        FederatedAttributes, FederatedPeerClass, ParentState, RemoteClaim, ScopeAttributes,
        ScopeKind, ScopeParent, ScopeStamp,
    },
    BindIdentity, Principal, RouteTarget,
};

use crate::support::{self, answer_routes, worker, Fixture};

#[path = "permissions.rs"]
mod permissions;
use permissions::{Provider, RoutedPermissions, Runtime};
#[path = "answer_history/given.rs"]
mod given;
#[allow(dead_code)]
#[path = "answer_history/words.rs"]
pub mod words_vectors;

pub const CORPUS: &str = "answer-history-v1";

/// 2027-01-13, 08:00 UTC.
const DAY_1: i64 = 1_799_827_200_000;
const DAY: i64 = 86_400_000;
const HOUR: i64 = 3_600_000;

const STUDIO: &str = "10000000000000000000000000000000";
const LAPTOP: &str = "20000000000000000000000000000000";
const LAPTOP_FINGERPRINT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
/// A phone that is unpaired on the way.
const OLD_PHONE: &str = "44444444444444444444444444444444";

/// The names that Fonsos and Projects gives out. Birch is deleted on the way.
#[derive(Default)]
struct FonsoNames {
    birch_is_gone: AtomicBool,
}

#[async_trait]
impl Resolver for FonsoNames {
    async fn resolve(&self, agent: &str) -> Result<Option<ResolvedAgent>, String> {
        let gone = agent == "agent-birch" && self.birch_is_gone.load(Ordering::SeqCst);
        let name = match agent {
            "agent-cedar" => "Cedar",
            "agent-marble" => "Marble",
            "agent-birch" => "Birch",
            _ => return Ok(None),
        };
        Ok(Some(ResolvedAgent {
            name: (!gone).then(|| name.into()),
            retired: gone,
        }))
    }
}

/// The other modules: some keep permissions, some know names.
struct Modules {
    keepers: Runtime,
    old_phone_is_gone: AtomicBool,
}

impl Modules {
    fn new() -> Self {
        let mut mail = Provider::new(
            "plexus",
            json!([
                {"id":"mail","holder":{"kind":"agent","agent_id":"agent-cedar"},"agent_id":"agent-cedar",
                 "subject_label":"Garden mail","scope":"connection",
                 "scope_label":"Send email from this account","granted_at_ms":DAY_1},
                {"id":"deny","effect":"deny","holder":{"kind":"federated","label":"Laptop · Marble"},
                 "subject_label":"Garden mail","scope":"connection",
                 "scope_label":"Sending email to example.test","granted_at_ms":DAY_1},
                {"id":"unnamed","holder":{"kind":"operator"},"words":{}},
            ]),
        )
        .durable();
        mail.display_name = Some("Service Connections".into());
        let mut vault = Provider::new(
            "claustrum",
            json!([
                {"id":"weather","holder":{"kind":"agent","agent_id":"agent-cedar"},"agent_id":"agent-cedar",
                 "subject_label":"weather-key","scope":"secret",
                 "scope_label":"use weather-key on api.weather.example/v1","granted_at_ms":DAY_1,
                 "fleet":{"grant_id":"31".repeat(16),"record_digest":"32".repeat(32),
                    "row_key":"agent:agent-cedar|secret:weather-key|*","computers":[STUDIO,LAPTOP]}},
            ]),
        )
        .durable();
        vault.capabilities.push("grant-revoke-fleet/v1".into());
        vault.display_name = Some("Credential Vault".into());
        Self {
            keepers: Runtime::new(vec![mail, vault]),
            old_phone_is_gone: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl PermissionsRuntime for Modules {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        self.keepers.catalog().await
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        match (module, method) {
            (_, "permissions.list" | "permissions.revoke") => {
                self.keepers.call(module, method, params).await
            }
            ("callosum", "callosum.computers_read") => Ok(json!({
                "self": {"machine_id":STUDIO,"fingerprint":"a".repeat(32),"name":"Studio"},
                "computers": [{"machine_id":LAPTOP,"fingerprint":LAPTOP_FINGERPRINT,"name":"Laptop"}],
            })),
            ("callosum", "callosum.device_names") => {
                let mut names = json!({
                    answer_routes::DEVICE: {"name":"Zoe's phone","class":"phone"},
                });
                if !self.old_phone_is_gone.load(Ordering::SeqCst) {
                    names[OLD_PHONE] = json!({"name":"Zoe's old phone","class":"phone"});
                }
                Ok(json!({ "names": names }))
            }
            ("prefrontal", "worker.describe") => Ok(json!({"title":"Water the beds"})),
            _ => Err(PermissionsCallError::Refused("unknown_method".into())),
        }
    }
}

fn bind(harness: &str, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(1, 1),
        RouteTarget::ManagementSurface {
            module_id: ck_cingulate::MODULE_ID.into(),
        },
        BindIdentity::new(harness, "sample-session"),
    )
    .with_principal(principal)
}

/// A module that files for a session of one Fonso.
fn for_fonso(module: &str, agent: Option<&str>) -> Stamp {
    let scope = ScopeStamp::new(
        worker::principal("prefrontal"),
        format!("sc_{}", agent.unwrap_or("quick")),
        7,
        ScopeKind::Head,
    )
    .with_attributes(ScopeAttributes::new().with_agent_id(agent.map(str::to_owned)))
    .with_owner_authorized(true);
    Stamp::from_bind(&bind(module, worker::principal(module)).with_scope(scope))
}

/// The same for a worker that Cedar started.
fn for_cedars_worker(module: &str) -> Stamp {
    let core = worker::principal("prefrontal");
    let scope = ScopeStamp::new(core.clone(), "sc_worker", 3, ScopeKind::Worker)
        .with_parent(Some(ScopeParent::new(core, "sc_agent-cedar", 7)))
        .with_attributes(ScopeAttributes::new().with_on_behalf_of_agent(Some("agent-cedar".into())))
        .with_owner_authorized(true);
    Stamp::from_bind(&bind(module, worker::principal(module)).with_scope(scope))
}

/// A call that Marble made on the paired computer "Laptop".
fn from_laptop() -> Stamp {
    let facts = FederatedAttributes::new(
        FederatedPeerClass::Computer,
        LAPTOP_FINGERPRINT.into(),
        "pairing-laptop".into(),
        "Laptop".into(),
    )
    .with_remote_claim(Some(RemoteClaim::agent("Marble")));
    let scope = ScopeStamp::new(
        worker::principal("callosum"),
        "claim-laptop",
        1,
        ScopeKind::Federated,
    )
    .with_attributes(ScopeAttributes::new().with_federated(Some(facts)))
    .with_parent_state(Some(ParentState::Linked));
    let harness = format!("fed-computer:{LAPTOP_FINGERPRINT}");
    Stamp::from_bind(&bind(&harness, worker::principal("plexus")).with_scope(scope))
}

fn old_phone() -> Stamp {
    let facts = FederatedAttributes::new(
        FederatedPeerClass::Phone,
        OLD_PHONE.into(),
        "pairing-old-phone".into(),
        "Zoe's old phone".into(),
    );
    let callosum = worker::principal("callosum");
    let scope = ScopeStamp::new(callosum.clone(), "old-phone", 1, ScopeKind::Federated)
        .with_attributes(ScopeAttributes::new().with_federated(Some(facts)))
        .with_parent_state(Some(ParentState::Linked));
    let bind = bind(&format!("fed-phone:{OLD_PHONE}"), callosum)
        .with_scope(scope)
        .with_peer(RouteBindPeer::new().with_peer_build(Some("production".into())));
    Stamp::from_bind(&bind)
}

fn route(name: &str) -> Stamp {
    match name {
        "phone" => Stamp::from_bind(&answer_routes::phone_bind()),
        "old_phone" => old_phone(),
        "computer" => Stamp::from_bind(&answer_routes::local_bind()),
        "simulator" => Stamp::from_bind(&bind(
            "fed-sim:33333333333333333333333333333333",
            worker::principal("callosum"),
        )),
        "module" => for_fonso("aft", Some("agent-cedar")),
        "orchard" => Stamp::from_bind(&bind("orchard-tools", worker::principal("orchard-tools"))),
        "orchestrator" => Stamp::from_bind(&bind("core", worker::principal("prefrontal"))),
        "catalog" => Stamp::from_bind(&bind("catalog", worker::principal("entorhinal"))),
        "local_program" => Stamp::from_bind(&bind("terminal", Principal::Direct)),
        other => panic!("no route {other}"),
    }
}

struct Scene {
    f: Fixture,
    names: Arc<FonsoNames>,
    modules: Arc<Modules>,
    steps: Vec<Value>,
}

impl Scene {
    async fn start() -> Self {
        let names = Arc::new(FonsoNames::default());
        let rows = cingulate_store::CHANGE_LOG_ROWS;
        let f = Fixture::open_with_resolver(None, rows, names.clone()).await;
        support::set_card_check(&f.handler, "tap").await;
        let modules = Arc::new(Modules::new());
        f.handler.set_permissions_runtime(modules.clone());
        f.handler
            .set_access_runtime(worker::Runtime::new(Ok(ScopeLife::Live(
                cingulate_store::ScopeIdentity {
                    scope_ref: "sc_agent-cedar".into(),
                    scope_epoch: 7,
                    agent_id: Some("agent-cedar".into()),
                },
            ))));
        f.clock.set(DAY_1);
        Self {
            f,
            names,
            modules,
            steps: Vec::new(),
        }
    }

    /// File something and move the clock to the moment of its answer.
    async fn file(&self, day: i64, hour: i64, requester: &Stamp, filing: Value) -> String {
        let at = DAY_1 + (day - 1) * DAY + hour * HOUR;
        self.f.clock.set(at - 5_000);
        let filed = self.f.ok(requester, "consent.request", filing).await;
        self.f.clock.set(at);
        filed["elicitation_id"].as_str().unwrap().to_owned()
    }

    async fn answer(&self, on: &str, id: &str, choice: &str, more: Value) {
        let mut params = json!({"elicitationId":id,"choiceId":choice});
        params
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let reply = self.f.ok(&route(on), "consent.answer", params).await;
        assert_eq!(reply["ok"], true, "{reply}");
    }

    async fn cedar_answers(&self, id: &str, answer: &str) {
        let reply = self
            .f
            .ok(
                &route("orchestrator"),
                "consent.answer",
                json!({"elicitation_id":id,"answer":answer,"note":"Only in the garden folder.",
                    "answered_by":{"agent_id":"agent-cedar","scope_ref":"sc_agent-cedar","scope_epoch":7}}),
            )
            .await;
        assert_eq!(reply["ok"], true, "{reply}");
    }

    /// Record a page of the history.
    async fn read(&mut self, story: &str, on: &str, params: Value) -> Value {
        self.call(story, on, "consent.history", params).await
    }

    async fn call(&mut self, story: &str, on: &str, method: &str, params: Value) -> Value {
        let reply = match self.f.call(&route(on), method, params.clone()).await {
            Ok(result) => json!({ "result": result }),
            Err(error) => error,
        };
        self.record(story, on, method, params, &reply);
        reply
    }

    fn record(&mut self, story: &str, on: &str, method: &str, params: Value, reply: &Value) {
        self.steps.push(json!({
            "story": story,
            "route": on,
            "clockMs": ck_cingulate::Clock::now_ms(&*self.f.clock),
            "request": {"method":method,"params":params},
            "reply": reply,
        }));
    }

    /// Record a removal on the Permissions page of the phone, which the person
    /// confirms or declines there.
    async fn remove(&mut self, story: &str, params: Value, confirmed: bool) {
        let answer = if confirmed {
            OperatorAnswer::Confirmed
        } else {
            OperatorAnswer::Refused {
                refusal: OperatorRefusal::Declined,
                reason: "declined".into(),
            }
        };
        let served = RoutedPermissions(self.f.handler.clone());
        let mut daemon = ModuleHarness::start(|_| served, [answer]).await;
        let phone = daemon.bind_route(answer_routes::phone_bind()).await;
        let reply = permissions::request_revoke(&mut daemon, phone, params.clone()).await;
        daemon.shutdown().await;
        assert_eq!(daemon.confirm_requests().count(), 1);
        let reply = json!({"result":reply.unwrap()});
        self.record(story, "phone", "permissions.revoke", params, &reply);
    }

    fn finish(self, case: &str) -> Value {
        let db = self.f.sql();
        let mut query = db
            .prepare("SELECT elicitation_id, entry_json FROM answer_history")
            .unwrap();
        let rows = query
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .unwrap();
        let mut stored = BTreeMap::new();
        for row in rows {
            let (id, entry) = row.unwrap();
            let entry = serde_json::from_str(&entry).unwrap();
            completeness::assert_complete(&entry, 0);
            stored.insert(id, entry);
        }
        for entry in self
            .steps
            .iter()
            .filter_map(|step| step["reply"]["result"]["entries"].as_array())
            .flatten()
        {
            if entry.get("words").is_some() {
                completeness::words_english::assert_entry(entry, words_vectors::filed_english);
            } else {
                let saved = stored.get(entry["id"].as_str().unwrap());
                let kind = entry["kind"].as_str().unwrap();
                let reason = match (kind, saved) {
                    ("permission_removed" | "denial_lifted", _) => {
                        "removed permission or lifted rule"
                    }
                    (_, Some(saved)) if saved["shortened"] == true => "shortened entry",
                    (_, _) if entry.to_string().contains("Unknown computer ‹") => {
                        "unknown computer"
                    }
                    ("macos_permission", _) => "macOS card, no longer answered here",
                    ("tool_permission", Some(saved)) if saved["said"]["card"].is_null() => {
                        "missing filed reason"
                    }
                    ("consent" | "package" | "flow_install" | "flow_decision", Some(saved))
                        if saved["said"]["card"].is_null() =>
                    {
                        "filer did not send words"
                    }
                    _ => panic!("no reason to leave entry in English: {entry:#}"),
                };
                assert!(entry.get("words").is_none(), "{reason} {entry:#}");
            }
        }
        json!({"case":case,"steps":self.steps})
    }
}

#[path = "../../../cingulate-store/src/history/tests/completeness.rs"]
pub(crate) mod completeness;

fn browser(title: &str, prompt: &str, site: &str) -> Value {
    json!({
        "kind": "consent", "title": title, "prompt": prompt,
        "options": [
            {"id":"allow_once","label":"Allow once","effect":"grant"},
            {"id":"deny","label":"Don't allow","effect":"decline"}
        ],
        "default": "deny", "urgency": "normal", "on_expiry": "deny",
        "material_damage": false, "late_execution": "execute",
        "target": {"kind":"browser","label":"Browser"},
        "facts": [{"label":"Site","value":site}], "scope": {"site":site},
        "expires_in_ms": 60_000
    })
}

fn permission(call_key: &str, operation: &str, path: &str, command: Option<&str>) -> Value {
    let mut filing = json!({
        "kind": "tool_permission", "call_key": call_key,
        "tool": if command.is_some() { "bash" } else { operation },
        "operation": operation, "paths": [path], "reason": "Prepares the spring plan.",
        "args_hash": format!("hash-{call_key}"), "pattern": path,
    });
    if let Some(command) = command {
        filing["command"] = json!(command);
    }
    filing
}

/// A request that the worker's own Fonso may answer.
fn of_worker(call_key: &str, operation: &str, path: &str) -> Value {
    let mut filing = permission(call_key, operation, path, None);
    filing["head_policy"] = json!("allow");
    filing
}

/// Two secrets for one step of work, of which the person allows only the first.
fn two_secrets(now: i64) -> (Value, Value) {
    let statement = |request_id: &str, name: &str, host: &str| {
        let statement = json!({
            "v": "ck-secret-use-statement/v1", "request_id": request_id,
            "agent_id": "agent-cedar", "coverage": "scope",
            "durations": ["once","hour","session","permanent"],
            "member_id": format!("fed-computer:{}", "a".repeat(32)),
            "request_expires_at_ms": now + 600_000,
            "scope": {"epoch":7,"kind":"head","owner":"reserved:prefrontal-core","ref":"sc_agent-cedar"},
            "secret": {"incarnation":"00000000000000000000000000000149","kind":"agent_api_key","name":name},
            "use": {"host":host,"location":"authorization_bearer","path_prefix":"/v1"},
        });
        serde_jcs::to_vec(&statement).unwrap()
    };
    let (first, second) = ("01HF7YAT000000000000000001", "01HF7YAT000000000000000002");
    let weather = statement(first, "weather-key", "api.weather.example");
    let shop = statement(second, "seed-shop-key", "api.seeds.example");
    let item = |id: &str, bytes: &[u8]| json!({"request_id":id,"statement_b64url":URL_SAFE_NO_PAD.encode(bytes)});
    let filing = json!({"kind":"secret_use","secret_use":{"items":[item(first,&weather),item(second,&shop)]}});
    let envelope = json!({
        "v": "ck-secret-use-envelope/v1", "decision": "allow", "duration": "session",
        "items": [{"request_id":first,"statement_sha256":format!("{:x}",Sha256::digest(&weather))}],
        "grant_expires_at_ms": now + DAY, "issued_at_ms": now,
        "device_fingerprint": answer_routes::DEVICE,
    });
    let envelope = URL_SAFE_NO_PAD.encode(serde_jcs::to_vec(&envelope).unwrap());
    let answer = json!({"clientFeatures":["secret-use-approval"],"envelope_b64url":envelope});
    (filing, answer)
}

/// A lasting permission for these Fonsos to use a secret on both computers.
fn lasting_permission(fonsos: &[&str], now: i64) -> Value {
    let row = |fonso: &&str| RowInput {
        holder: Holder::Agent {
            agent_id: (*fonso).into(),
            workers: Some(false),
        },
        subject: Subject {
            kind: SubjectKind::Secret,
            id: "weather-key".into(),
            destination: Some(SecretDestination {
                kind: SecretKind::AgentApiKey,
                r#use: json!({"host":"api.weather.example","path_prefix":"/v1","location":"authorization_bearer"}),
                machine_id: None,
            }),
        },
        actions: vec![Action {
            id: "use".into(),
            effect: Effect::Send,
            label: "Use this secret".into(),
            definition_digest: "68830269f3dbeae0fb95c89a3522b703a9dde4cfd673c99db667954f3e4f8bbe"
                .into(),
        }],
        methods: None,
        groups: vec![],
        resource: None,
    };
    let input = GrantInput {
        grant_id: "31".repeat(16),
        issuer: "claustrum".into(),
        decision: Decision::Use,
        rows: fonsos.iter().map(row).collect(),
        computers: vec![STUDIO.into(), LAPTOP.into()],
        expires_at_ms: None,
        replaces: vec![],
    };
    let payload = GrantPayload::encode(input, now).unwrap();
    let record = Grant {
        id: payload.grant_id().into(),
        fleet_id: "12".repeat(16),
        issuer: "claustrum".into(),
        computers: Computers::Listed(payload.computers().to_vec()),
        payload_digest: payload.payload_digest(),
        issued_at_ms: now as u64,
        deliver_until_ms: (now + 600_000) as u64,
    };
    json!({"kind":"grant","grant":{
        "record_b64url":URL_SAFE_NO_PAD.encode(Record::Grant(record).canonical_bytes().unwrap()),
        "payload_b64url":URL_SAFE_NO_PAD.encode(payload.canonical_bytes()),
    }})
}

/// Three days of answers.
async fn answers(scene: &Scene) {
    let cedar = |module| for_fonso(module, Some("agent-cedar"));

    let mut orders = browser(
        "Open your seed orders?",
        "Let Cedar open your orders in the browser?",
        "seeds.example",
    );
    orders["require_presence"] = json!(true);
    let id = scene.file(1, 1, &cedar("cerebellum"), orders).await;
    let verified = json!({"userPresence":"verified"});
    scene.answer("phone", &id, "allow_once", verified).await;

    let filing = of_worker("worker-read", "read", "/Users/zoe/garden/beds.csv");
    let id = scene.file(1, 2, &for_cedars_worker("aft"), filing).await;
    scene.cedar_answers(&id, "allow_once").await;

    let outside = json!({"kind":"sandbox_escape","sandbox_escape":{
        "call_key":"water","command":"water-beds --bed 4","cwd":"/Users/zoe/garden",
        "shell":"/bin/zsh","escapes_level":"standard","background":false,
        "reason":"The pump is reached only from outside the sandbox.","expires_in_ms":300_000}});
    let id = scene.file(1, 3, &for_cedars_worker("aft"), outside).await;
    let features = json!({"clientFeatures":["sandbox-escape-approval"]});
    scene.answer("phone", &id, "run_once", features).await;

    let birch = for_fonso("cerebellum", Some("agent-birch"));
    let filing = browser(
        "Open the garden forum?",
        "Let Birch write in the garden forum?",
        "forum.example",
    );
    let id = scene.file(1, 4, &birch, filing).await;
    scene.answer("computer", &id, "deny", json!({})).await;
    scene.names.birch_is_gone.store(true, Ordering::SeqCst);

    let email: Value = serde_json::from_slice(
        &fs::read(support::corpus("gmail-send-card-served-v2").join("filing.json")).unwrap(),
    )
    .unwrap();
    let id = scene
        .file(2, 1, &cedar("plexus"), email["params"].clone())
        .await;
    let features = json!(["transient-preview", "transient-preview-once"]);
    let open = json!({"elicitationId":id,"clientFeatures":features});
    let open = scene
        .f
        .ok(&route("phone"), "consent.preview_open", open)
        .await;
    assert!(open["text"].as_str().unwrap().contains("zoe@example.com"));
    let sent = json!({"clientFeatures":features,"previewChallenge":open["challenge"]});
    scene.answer("phone", &id, "approve", sent).await;

    let filing = of_worker("worker-write", "write", "/Users/zoe/taxes");
    let id = scene.file(2, 2, &for_cedars_worker("aft"), filing).await;
    scene.cedar_answers(&id, "deny").await;

    let (secrets, allowed) = two_secrets(DAY_1 + DAY + 3 * HOUR);
    let id = scene.file(2, 3, &cedar("aft"), secrets).await;
    scene.answer("phone", &id, "allow", allowed).await;

    let mut board = browser(
        "Change the planting board",
        "move the card \"Tomatoes\" to \"Done\"",
        "board.example",
    );
    board["target"] = json!({"kind":"service","label":"Planting board"});
    let id = scene.file(2, 4, &from_laptop(), board).await;
    scene.answer("computer", &id, "allow_once", json!({})).await;

    let marble = for_fonso("aft", Some("agent-marble"));
    let filing = permission("marble-write", "write", "/Users/zoe/garden/plan.md", None);
    let id = scene.file(3, 1, &marble, filing).await;
    scene
        .answer("computer", &id, "allow_scope", json!({}))
        .await;

    let command = Some("rm -r old-plans");
    let filing = permission("quick", "exec", "/Users/zoe/garden", command);
    let id = scene.file(3, 2, &for_fonso("aft", None), filing).await;
    scene.answer("phone", &id, "deny", json!({})).await;

    let now = DAY_1 + 2 * DAY + 3 * HOUR;
    let vault = Stamp::from_bind(&bind("vault", worker::principal("claustrum")));
    let id = scene
        .file(
            3,
            3,
            &vault,
            lasting_permission(&["agent-cedar"], now - 5_000),
        )
        .await;
    let features = json!({"clientFeatures":["grant-card","grant-card-secrets"]});
    scene.answer("phone", &id, "decline", features).await;

    scene.f.clock.set(DAY_1 + 2 * DAY + 8 * HOUR);
}

async fn pages() -> Value {
    let mut scene = Scene::start().await;
    answers(&scene).await;
    let mut params = json!({"answered_by":"person","limit":4});
    for story in ["first page", "next page", "last page"] {
        let page = scene.read(story, "phone", params.clone()).await;
        params["before"] = page["result"]["next_before"].clone();
    }
    let fonso = json!({"answered_by":"fonso"});
    scene.read("answered by a Fonso", "phone", fonso).await;
    let marble = json!({"agent_id":"agent-marble"});
    scene.read("one agent", "computer", marble).await;
    scene.finish("pages")
}

/// One entry for each member that the three days above don't show.
async fn members() -> Value {
    let mut scene = Scene::start().await;
    let cedar = |module| for_fonso(module, Some("agent-cedar"));

    let filing = browser(
        "Open the weather page?",
        "Let Cedar open the weather page in the browser?",
        "weather.example",
    );
    let id = scene.file(1, 1, &cedar("cerebellum"), filing).await;
    scene
        .answer("old_phone", &id, "allow_once", json!({}))
        .await;
    // Reading the page keeps the name, and only then is the phone unpaired.
    scene
        .f
        .ok(&route("phone"), "consent.history", json!({}))
        .await;
    let gone = &scene.modules.old_phone_is_gone;
    gone.store(true, Ordering::SeqCst);

    let mut plan = browser(
        "Publish the garden plan?",
        "Let Cedar publish the plan for all beds?",
        "garden.example",
    );
    plan["facts"] = (1..=12)
        .map(|bed| {
            let rows = "Tomatoes, basil and marigolds, watered in the evening. ".repeat(20);
            json!({"label":format!("Bed {bed}"),"value":rows.trim_end()})
        })
        .collect();
    let id = scene.file(1, 2, &cedar("cerebellum"), plan).await;
    scene.answer("computer", &id, "allow_once", json!({})).await;

    let mut planner = browser(
        "Install Garden Planner",
        "Let Garden Planner use these calendars and chats?",
        "",
    );
    planner["target"] = json!({"kind":"pack","label":"Garden Planner"});
    planner["facts"] = json!([]);
    planner["scope"] = json!({"pack":"garden-planner"});
    planner["options"] = json!([
        {"id":"install","label":"Install","effect":"grant"},
        {"id":"deny","label":"Don't install","effect":"decline"},
    ]);
    planner["picks_digest"] = json!("garden-planner v1");
    planner["card_picks"] = json!({"sections":[
        {"key":"calendars","kind":"calendar","label":"Calendars","item_noun":"calendar",
         "min":1,"max":2,"provider_module":"calendar-kit","reads":"events.read",
         "options":[{"id":"beds","label":"Garden beds"},{"id":"family","label":"Family"}]},
        {"key":"chats","kind":"chat","label":"Chats","min":0,"max":1,
         "options":[{"id":"club","label":"Garden Club"}]},
    ]});
    let id = scene.file(1, 3, &cedar("plexus"), planner).await;
    let picks = json!({"clientFeatures":["option-group"],"picksDigest":"garden-planner v1",
        "selections":{"calendars":["beds"],"chats":["club"]}});
    scene.answer("phone", &id, "install", picks).await;

    let mut mail = browser(
        "Send an email",
        "Cedar wants to send the seed list to the garden club.",
        "",
    );
    mail["target"] = json!({"kind":"app","label":"Mail","id":"@example/plugin-mail"});
    mail["facts"] = json!([{"label":"Subject","value":"Seed list"}]);
    mail["scope"] = json!({"operation":"mail.send"});
    let id = scene.file(1, 4, &cedar("plexus"), mail).await;
    scene.answer("phone", &id, "allow_once", json!({})).await;

    let vault = Stamp::from_bind(&bind("vault", worker::principal("claustrum")));
    let both = ["agent-cedar", "agent-marble"];
    let filing = lasting_permission(&both, DAY_1 + 5 * HOUR - 5_000);
    let id = scene.file(1, 5, &vault, filing).await;
    let features = json!({"clientFeatures":["grant-card","grant-card-secrets"]});
    scene.answer("phone", &id, "decline", features).await;

    scene.f.clock.set(DAY_1 + 6 * HOUR);
    scene.read("rarer members", "phone", json!({})).await;
    let marble = json!({"agent_id":"agent-marble","answered_by":"person"});
    scene
        .read("found by a Fonso it was for", "phone", marble)
        .await;
    scene.finish("members")
}

async fn empty() -> Value {
    let mut scene = Scene::start().await;
    scene.read("nothing answered yet", "phone", json!({})).await;
    scene.finish("empty")
}

async fn refusals() -> Value {
    let mut scene = Scene::start().await;
    for params in [
        json!({"limit":0}),
        json!({"limit":101}),
        json!({"limit":"50"}),
        json!({"before":"el_1"}),
        json!({"answered_by":"agent"}),
        json!({"agent_id":""}),
    ] {
        scene.read("a wrong parameter", "phone", params).await;
    }
    for on in ["simulator", "module", "orchestrator", "local_program"] {
        scene.read("not an app of the person", on, json!({})).await;
    }
    scene.finish("refusals")
}

async fn removed() -> Value {
    let mut scene = Scene::start().await;
    let on = |scope: &str, target: Value| json!({"scope":scope,"targets":[target]});
    scene.f.clock.set(DAY_1 + HOUR);
    let mail = on("this_computer", json!({"module":"plexus","id":"mail"}));
    scene
        .remove("a declined question", mail.clone(), false)
        .await;
    scene.remove("removed on this computer", mail, true).await;
    scene.f.clock.set(DAY_1 + 2 * HOUR);
    let weather = json!({"module":"claustrum","id":"weather","grant_id":"31".repeat(16)});
    let everywhere = on("all_computers", weather);
    scene
        .remove("removed on all computers", everywhere, true)
        .await;
    scene.f.clock.set(DAY_1 + 3 * HOUR);
    let deny = on("this_computer", json!({"module":"plexus","id":"deny"}));
    scene.remove("a removed \"Don't allow\"", deny, true).await;
    scene.read("the removals", "phone", json!({})).await;
    scene.finish("removed")
}

async fn deleted() -> Value {
    let mut scene = Scene::start().await;
    answers(&scene).await;
    let method = "consent.history_delete";
    scene
        .call("a declined check", "phone", method, json!({}))
        .await;
    let verified = json!({"userPresence":"verified"});
    scene.call("deleted", "phone", method, verified).await;
    scene
        .read("the list after deleting", "phone", json!({}))
        .await;
    scene.finish("deleted")
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let root = support::corpus(CORPUS);
    let mut files = BTreeMap::new();
    for (name, story) in [
        ("pages.json", pages().await),
        ("members.json", members().await),
        ("empty.json", empty().await),
        ("refusals.json", refusals().await),
        ("removed.json", removed().await),
        ("deleted.json", deleted().await),
        ("given.json", given::case().await),
    ] {
        let mut bytes = serde_json::to_vec_pretty(&story).unwrap();
        bytes.push(b'\n');
        files.insert(name.to_owned(), bytes);
    }
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}
