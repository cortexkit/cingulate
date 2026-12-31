use async_trait::async_trait;
use cingulate_store::ScopeIdentity;
use ck_cingulate::{
    AccessRuntime, Handler, NoticeResult, Options, ResolvedAgent, Resolver, ScopeLife, Stamp,
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    scope::{ScopeAttributes, ScopeKind, ScopeParent, ScopeStamp},
    BindIdentity, Principal, RouteTarget,
};
use tokio::sync::watch;

#[path = "access/prefrontal.rs"]
mod prefrontal;

#[path = "support/scratch.rs"]
mod scratch;
use scratch::{Scratch, TestClock, WaitHook};

struct Runtime {
    life: Mutex<ScopeLife>,
    head_probes: Mutex<usize>,
    head_delay: Mutex<Duration>,
    asker_life: Mutex<Result<ScopeLife, String>>,
    ended_askers: Mutex<Vec<String>>,
    asker_delay: Mutex<Duration>,
    asker_probes: Mutex<Vec<ScopeIdentity>>,
    replies: Mutex<Vec<NoticeResult>>,
    /// While set, a notice gets no answer at all.
    silent: Mutex<bool>,
    notices: Mutex<Vec<Value>>,
    macos: bool,
}
#[async_trait]
impl AccessRuntime for Runtime {
    async fn describe(&self, _: &ScopeIdentity) -> Result<ScopeLife, String> {
        *self.head_probes.lock().unwrap() += 1;
        let delay = *self.head_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        Ok(self.life.lock().unwrap().clone())
    }
    async fn describe_asker(&self, scope: &ScopeIdentity) -> Result<ScopeLife, String> {
        self.asker_probes.lock().unwrap().push(scope.clone());
        let delay = *self.asker_delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        if self.ended_askers.lock().unwrap().contains(&scope.scope_ref) {
            return Ok(ScopeLife::Gone);
        }
        self.asker_life.lock().unwrap().clone()
    }
    async fn notice(&self, body: Value) -> NoticeResult {
        self.notices.lock().unwrap().push(body);
        if *self.silent.lock().unwrap() {
            std::future::pending::<()>().await;
        }
        let mut replies = self.replies.lock().unwrap();
        if replies.is_empty() {
            NoticeResult::Delivered
        } else {
            replies.remove(0)
        }
    }
    fn is_macos(&self) -> bool {
        self.macos
    }
}
fn principal(id: &str) -> Principal {
    Principal::Reserved {
        module_id: id.into(),
    }
}
fn head() -> ScopeIdentity {
    ScopeIdentity {
        scope_ref: "head-session".into(),
        scope_epoch: 7,
        agent_id: Some("agent-head".into()),
    }
}
fn stamp(module: &str, kind: ScopeKind) -> Stamp {
    let mut scope = ScopeStamp::new(
        principal("prefrontal"),
        format!("{kind:?}-session"),
        3,
        kind,
    )
    .with_parent(
        (kind == ScopeKind::Worker)
            .then(|| ScopeParent::new(principal("prefrontal"), "head-session", 7)),
    )
    .with_attributes(if kind == ScopeKind::Worker {
        ScopeAttributes::new()
    } else {
        ScopeAttributes::new().with_agent_id(Some("agent-head".into()))
    })
    .with_owner_authorized(true);
    scope.parent_state =
        (kind == ScopeKind::Worker).then_some(subc_protocol::scope::ParentState::Linked);
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("test-harness", "untrusted-session"),
        )
        .with_principal(principal(module))
        .with_scope(scope),
    )
}
fn phone() -> Stamp {
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(2, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("fed-phone:test", "phone"),
        )
        .with_principal(principal("callosum")),
    )
}
fn local_requester() -> Stamp {
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(3, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("alfonso-desktop", "desktop"),
        )
        .with_principal(Principal::Direct),
    )
}
fn core() -> Stamp {
    Stamp::from_principal(Some(&principal("prefrontal")))
}
fn request(policy: Option<&str>) -> Value {
    let mut value = json!({"kind":"tool_permission","call_key":"call-1","tool":"bash","operation":"exec","paths":["/tmp/work"],"command":"pwd","reason":"Inspect the folder","args_hash":"hash-1","schema_pin":"schema-1","pattern":"/tmp/work/**"});
    if let Some(policy) = policy {
        value["head_policy"] = json!(policy);
    }
    value
}

fn read_request(policy: Option<&str>) -> Value {
    let mut value = request(policy);
    value["operation"] = json!("read");
    value.as_object_mut().unwrap().remove("command");
    value
}

fn consent_card() -> Value {
    serde_json::from_str(include_str!(
        "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
    ))
    .unwrap()
}
struct Fixture {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    handler: Handler,
    runtime: Arc<Runtime>,
    clock: Arc<TestClock>,
    hook: Arc<WaitHook>,
}

#[tokio::test]
async fn person_consent_filing_enqueues_exact_notice_without_requester_text() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("cerebellum", ScopeKind::Head), consent_card())
        .await;
    f.deliver().await;
    let expected = format!(
        r#"{{"elicitation_id":"{id}","purpose":"escalated","asker":{{"scope_epoch":3,"scope_ref":"Head-session"}},"fields":{{"card_kind":"consent","subject":"agent-head","expires_at_ms":61000,"phone_only":false}}}}"#
    );
    let db = rusqlite::Connection::open(&f.path).unwrap();
    let bodies: Vec<String> = db
        .prepare("SELECT body_json FROM queued_notices WHERE elicitation_id=?1 ORDER BY rowid")
        .unwrap()
        .query_map([&id], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(bodies, vec![expected.clone()]);
    assert_eq!(
        *f.runtime.notices.lock().unwrap(),
        vec![serde_json::from_str::<Value>(&expected).unwrap()]
    );
}

// A card filed outside any session scope (core's own install cards, a local
// app) has no asker to name, but the person must still be told about it.
#[tokio::test]
async fn unscoped_person_card_notices_core_without_an_asker() {
    let f = Fixture::new(true).await;
    let id = f.ask(&local_requester(), consent_card()).await;
    assert!(id.starts_with("el_"));
    f.deliver().await;
    let rows = f.card_notices(&id);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "escalated");
    assert_eq!(
        rows[0].2,
        format!(
            r#"{{"elicitation_id":"{id}","purpose":"escalated","fields":{{"card_kind":"consent","subject":"an unverified local process","expires_at_ms":61000,"phone_only":false}}}}"#
        )
    );
    f.ok(
        &phone(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"deny"}),
    )
    .await;
    f.deliver().await;
    let rows = f.card_notices(&id);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].0, "settled");
    assert_eq!(
        rows[1].2,
        format!(
            r#"{{"elicitation_id":"{id}","purpose":"settled","fields":{{"outcome":"answered"}}}}"#
        )
    );
}

#[tokio::test]
async fn person_card_with_unconfirmed_parent_is_attributed_only_to_asker() {
    let f = Fixture::new(true).await;
    let mut owner = stamp("cerebellum", ScopeKind::Worker);
    owner.scope.as_mut().unwrap().parent_state = None;
    let id = f.ask(&owner, consent_card()).await;
    let notice: Value = serde_json::from_str(&f.card_notices(&id)[0].2).unwrap();
    assert_eq!(
        notice["asker"],
        json!({"scope_ref":"Worker-session","scope_epoch":3})
    );
    assert!(notice.get("head").is_none());
}
impl Fixture {
    fn card_notices(&self, id: &str) -> Vec<(String, String, String)> {
        rusqlite::Connection::open(&self.path)
            .unwrap()
            .prepare(
                "SELECT purpose,status,queued.body_json FROM access_notices \
                 JOIN queued_notices AS queued USING(elicitation_id,purpose) \
                 WHERE elicitation_id=?1 ORDER BY access_notices.rowid",
            )
            .unwrap()
            .query_map([id], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }
    fn notice_purposes(&self, id: &str) -> Vec<String> {
        self.card_notices(id)
            .into_iter()
            .map(|(purpose, _, _)| purpose)
            .collect()
    }
    async fn new(macos: bool) -> Self {
        Self::with_options(macos, Options::default()).await
    }
    async fn with_options(macos: bool, options: Options) -> Self {
        let runtime = Arc::new(Runtime {
            life: Mutex::new(ScopeLife::Live(head())),
            head_probes: Mutex::new(0),
            head_delay: Mutex::default(),
            asker_life: Mutex::new(Ok(ScopeLife::Live(head()))),
            ended_askers: Mutex::default(),
            asker_delay: Mutex::new(Duration::ZERO),
            asker_probes: Mutex::new(vec![]),
            replies: Mutex::new(vec![]),
            silent: Mutex::new(false),
            notices: Mutex::new(vec![]),
            macos,
        });
        let Scratch {
            handler,
            path,
            dir,
            clock,
            hook,
        } = scratch::open(runtime.clone(), Options { ..options }).await;
        // The store empties a finished notice, so the tests that look at its
        // exact text read a copy that is made when it is queued.
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(
                "CREATE TABLE queued_notices(elicitation_id TEXT, purpose TEXT, body_json TEXT);
                 CREATE TRIGGER keep_queued_notices AFTER INSERT ON access_notices BEGIN
                     INSERT INTO queued_notices VALUES (NEW.elicitation_id, NEW.purpose, NEW.body_json);
                 END;",
            )
            .unwrap();
        Self {
            _dir: dir,
            path,
            handler,
            runtime,
            clock,
            hook,
        }
    }
    async fn ask(&self, stamp: &Stamp, params: Value) -> String {
        self.ok(stamp, "consent.request", params).await["elicitation_id"]
            .as_str()
            .unwrap()
            .into()
    }
    async fn call(&self, stamp: &Stamp, method: &str, params: Value) -> Result<Value, String> {
        match self
            .handler
            .handle_stamped(
                stamp,
                &serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
            )
            .await
        {
            HandlerOutcome::Response(raw) => {
                Ok(serde_json::from_slice::<Value>(&raw).unwrap()["result"].clone())
            }
            HandlerOutcome::Error { code, .. } => Err(code),
            _ => panic!("unary response required"),
        }
    }
    async fn ok(&self, stamp: &Stamp, method: &str, params: Value) -> Value {
        self.call(stamp, method, params).await.unwrap()
    }
    async fn get(&self, id: &str) -> Value {
        self.ok(
            &stamp("aft", ScopeKind::Worker),
            "consent.get",
            json!({"elicitation_id":id}),
        )
        .await
    }
    async fn relay(&self, id: &str, answer: &str) -> Value {
        self.ok(
            &core(),
            "consent.answer",
            json!({"elicitation_id":id,"answer":answer,"answered_by":head()}),
        )
        .await
    }
    async fn deliver(&self) {
        // Give a previously spawned notice task a chance to run before
        // the test asks the same serialized delivery path to flush its outbox.
        tokio::task::yield_now().await;
        self.handler.deliver_access_notices().await.unwrap();
        tokio::task::yield_now().await;
        self.handler.deliver_access_notices().await.unwrap();
    }
    fn audit(&self, id: &str) -> Value {
        let db = rusqlite::Connection::open(&self.path).unwrap();
        let raw: String = db
            .query_row(
                "SELECT record_json FROM access_asks WHERE elicitation_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        serde_json::from_str(&raw).unwrap()
    }
    fn set_scope_owner(&self, id: &str, owner: Option<&str>) {
        let mut record = self.audit(id);
        if let Some(owner) = owner {
            record["identity"]["scope_owner"] = json!(owner);
        } else {
            record["identity"]
                .as_object_mut()
                .unwrap()
                .remove("scope_owner");
        }
        rusqlite::Connection::open(&self.path)
            .unwrap()
            .execute(
                "UPDATE access_asks SET record_json=?2 WHERE elicitation_id=?1",
                rusqlite::params![id, serde_json::to_string(&record).unwrap()],
            )
            .unwrap();
    }
}

#[tokio::test]
async fn person_card_answer_and_withdraw_pin_exact_retraction_bytes() {
    let f = Fixture::new(true).await;
    *f.runtime.replies.lock().unwrap() = vec![NoticeResult::Transport("offline".into()); 8];
    let owner = stamp("cerebellum", ScopeKind::Worker);
    let id = f.ask(&owner, consent_card()).await;
    f.deliver().await;
    f.ok(
        &phone(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"deny"}),
    )
    .await;
    f.deliver().await;
    let rows = f.card_notices(&id);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].1, "superseded");
    assert_eq!(rows[1].0, "settled");
    assert_eq!(
        rows[1].2,
        format!(
            r#"{{"elicitation_id":"{id}","purpose":"settled","asker":{{"scope_epoch":3,"scope_ref":"Worker-session"}},"head":{{"scope_epoch":7,"scope_ref":"head-session"}},"fields":{{"outcome":"answered"}}}}"#
        )
    );
    let card = f
        .ok(&phone(), "consent.get", json!({"elicitationId":id}))
        .await;
    assert!(card.get("head").is_none());
    assert!(card.get("asker").is_none());

    let id = f.ask(&owner, consent_card()).await;
    f.deliver().await;
    f.ok(&owner, "consent.withdraw", json!({"elicitation_id":id}))
        .await;
    f.deliver().await;
    let rows = f.card_notices(&id);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].1, "superseded");
    assert_eq!(rows[1].0, "withdrawn");
    assert_eq!(
        rows[1].2,
        format!(
            r#"{{"elicitation_id":"{id}","purpose":"withdrawn","asker":{{"scope_epoch":3,"scope_ref":"Worker-session"}},"head":{{"scope_epoch":7,"scope_ref":"head-session"}}}}"#
        )
    );
    // Core didn't answer the first notice, so the others weren't tried yet.
    assert_eq!(f.runtime.notices.lock().unwrap().len(), 1);
    f.clock.0.send_replace(1250);
    f.runtime.replies.lock().unwrap().clear();
    f.deliver().await;
    assert!(f
        .runtime
        .notices
        .lock()
        .unwrap()
        .iter()
        .any(|n| n["purpose"] == "withdrawn"));
}

#[tokio::test]
async fn person_card_expiry_settles_and_supersedes_undelivered_escalation() {
    let f = Fixture::new(true).await;
    *f.runtime.replies.lock().unwrap() = vec![NoticeResult::Transport("offline".into()); 8];
    let id = f
        .ask(&stamp("cerebellum", ScopeKind::Head), consent_card())
        .await;
    f.deliver().await;
    assert_eq!(f.card_notices(&id)[0].1, "pending");
    f.clock.0.send_replace(61001);
    f.ok(&phone(), "consent.list_pending", json!({})).await;
    f.deliver().await;
    let rows = f.card_notices(&id);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].1, "superseded");
    assert_eq!(
        rows[1].2,
        format!(
            r#"{{"elicitation_id":"{id}","purpose":"settled","asker":{{"scope_epoch":3,"scope_ref":"Head-session"}},"fields":{{"outcome":"expired"}}}}"#
        )
    );
}

#[tokio::test]
async fn person_secret_use_filing_enqueues_only_safe_fields() {
    let f = Fixture::new(true).await;
    let mut owner = stamp("cerebellum", ScopeKind::Head);
    owner.scope.as_mut().unwrap().attributes.agent_id = Some("agent-A".into());
    owner.carried_agent_id = "agent-A".into();
    let vector: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/secret-use-approval-v2/filer-request.json"
    ))
    .unwrap();
    let id = f.ask(&owner, vector["params"].clone()).await;
    f.deliver().await;
    let expected = format!(
        r#"{{"elicitation_id":"{id}","purpose":"escalated","asker":{{"scope_epoch":3,"scope_ref":"Head-session"}},"fields":{{"card_kind":"secret_use","subject":"agent-A","expires_at_ms":1700000600000,"phone_only":true}}}}"#
    );
    assert_eq!(f.card_notices(&id)[0].2, expected);
    assert_eq!(
        *f.runtime.notices.lock().unwrap(),
        vec![serde_json::from_str::<Value>(&expected).unwrap()]
    );
}

#[tokio::test]
async fn person_flow_install_with_secrets_enqueues_only_safe_fields() {
    let f = Fixture::new(true).await;
    let vector: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/flow-install-secrets-v2/filing.json"
    ))
    .unwrap();
    let id = f
        .ask(
            &stamp("prefrontal", ScopeKind::Head),
            vector["params"].clone(),
        )
        .await;
    f.deliver().await;
    assert_eq!(
        f.card_notices(&id)[0].2,
        format!(
            r#"{{"elicitation_id":"{id}","purpose":"escalated","asker":{{"scope_epoch":3,"scope_ref":"Head-session"}},"fields":{{"card_kind":"flow_install","subject":"agent-head","expires_at_ms":1700000600000,"phone_only":true}}}}"#
        )
    );
}

#[tokio::test]
async fn person_package_and_basal_decision_are_consent_notices() {
    let f = Fixture::new(true).await;
    let mut decision = consent_card();
    decision["kind"] = json!("flow_decision");
    decision["flow_decision"] = json!({"private":"do not send"});
    decision["options"][0]["effect"] = json!("choose");
    let id = f.ask(&stamp("basal", ScopeKind::Head), decision).await;
    let notice: Value = serde_json::from_str(&f.card_notices(&id)[0].2).unwrap();
    assert_eq!(
        notice["fields"],
        json!({"card_kind":"consent","subject":"Automations","expires_at_ms":61000,"phone_only":false})
    );

    let mut package = consent_card();
    package["kind"] = json!("package");
    package["package"] = json!({"package":"example","version":1,"code_hash":"a".repeat(64),"script":"private script","manifest_json":"{}"});
    let id = f.ask(&stamp("prefrontal", ScopeKind::Head), package).await;
    let notice: Value = serde_json::from_str(&f.card_notices(&id)[0].2).unwrap();
    assert_eq!(
        notice["fields"],
        json!({"card_kind":"consent","subject":"agent-head","expires_at_ms":61000,"phone_only":false})
    );
}

#[tokio::test]
async fn only_aft_can_raise_permission_kinds() {
    let f = Fixture::new(true).await;
    for module in ["prefrontal", "basal", "callosum", "plexus", "unrecognized"] {
        assert_eq!(
            f.call(
                &stamp(module, ScopeKind::Head),
                "consent.request",
                request(None)
            )
            .await
            .unwrap_err(),
            "elicitation_requester_refused"
        );
    }
    assert_eq!(
        f.call(
            &stamp("aft", ScopeKind::Head),
            "consent.request",
            json!({"kind":"consent"})
        )
        .await
        .unwrap_err(),
        "elicitation_invalid_request"
    );
    let id = f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
    assert_eq!(f.get(&id).await["state"], "pending:user");
}
#[tokio::test]
async fn routes_by_stamped_kind_and_parent_not_agent_id() {
    let f = Fixture::new(true).await;
    for (kind, policy, state) in [
        (ScopeKind::Worker, Some("allow"), "pending:head"),
        (ScopeKind::Head, None, "pending:user"),
        (ScopeKind::Ephemeral, None, "pending:user"),
    ] {
        let mut req = request(policy);
        req["call_key"] = json!(format!("{kind:?}"));
        let id = f.ask(&stamp("aft", kind), req).await;
        assert_eq!(f.get(&id).await["state"], state);
        assert_eq!(
            f.audit(&id)["identity"]["scope_kind"],
            format!("{kind:?}").to_lowercase()
        );
    }
}

#[tokio::test]
async fn permission_title_uses_the_stamped_scope_kind() {
    for (kind, title) in [
        (ScopeKind::Worker, "Worker permission"),
        (ScopeKind::Head, "Fonso permission"),
        (ScopeKind::Ephemeral, "Fonso permission"),
    ] {
        let f = Fixture::new(true).await;
        let worker = kind == ScopeKind::Worker;
        let id = f
            .ask(&stamp("aft", kind), read_request(worker.then_some("allow")))
            .await;
        if worker {
            assert_eq!(f.relay(&id, "escalate").await["ok"], true);
        }
        let card = f
            .ok(&phone(), "consent.get", json!({"elicitationId":id}))
            .await;
        assert_eq!(card["title"], title, "{kind:?}");
    }
}

struct PermissionNames;

#[async_trait]
impl Resolver for PermissionNames {
    async fn project_name(&self, project_id: &str) -> Option<String> {
        (project_id == "pj-garden").then(|| "Garden".into())
    }

    async fn resolve(&self, agent_id: &str) -> Result<Option<ResolvedAgent>, String> {
        let name = match agent_id {
            "agent-head" => "Lead",
            "agent-worker" => "Scout",
            _ => return Ok(None),
        };
        Ok(Some(ResolvedAgent {
            name: Some(name.into()),
            retired: false,
        }))
    }
}

#[tokio::test]
async fn a_card_without_a_fonso_never_shows_the_callers_id_as_a_name() {
    let sandbox = json!({"kind":"sandbox_escape", "sandbox_escape":{
        "call_key":"build", "command":"make", "cwd":"/example", "shell":"/bin/sh",
        "escapes_level":"standard", "background":false, "reason":"Build it",
        "expires_in_ms":600_000
    }});
    let mut decision = consent_card();
    decision["kind"] = json!("flow_decision");
    decision["flow_decision"] = json!({"decision":"example"});
    decision["options"][0]["effect"] = json!("choose");
    for (module, fonso, request, project, card_label, notice_label) in [
        (
            "aft",
            false,
            &sandbox,
            true,
            "Quick session in project Garden",
            None,
        ),
        ("aft", false, &sandbox, false, "Quick session", None),
        // This module's cards never name an agent, even when its session has one.
        (
            "astrocyte",
            true,
            &consent_card(),
            true,
            "Spending Tracker in project Garden",
            None,
        ),
        (
            "basal",
            true,
            &decision,
            true,
            "operator decision in project Garden",
            Some("Automations in project Garden"),
        ),
    ] {
        let f = Fixture::with_options(
            true,
            Options {
                resolver: Arc::new(PermissionNames),
                ..Options::default()
            },
        )
        .await;
        let mut filer = stamp(module, ScopeKind::Head);
        let scope = filer.scope.as_mut().unwrap();
        if !fonso {
            scope.attributes.agent_id = None;
            filer.carried_agent_id.clear();
        }
        scope.project_id = project.then(|| "pj-garden".into());
        let id = f.ask(&filer, request.clone()).await;
        let card = f
            .ok(
                &phone(),
                "consent.get",
                json!({"elicitationId":id, "clientFeatures":["sandbox-escape-approval"]}),
            )
            .await;
        assert_eq!(card["subject"]["label"], card_label);
        let notice: Value = serde_json::from_str(&f.card_notices(&id)[0].2).unwrap();
        assert_eq!(
            notice["fields"]["subject"],
            notice_label.unwrap_or(card_label)
        );
    }
}

#[tokio::test]
async fn a_permission_card_names_the_project_of_the_asking_session() {
    for (kind, agent, project, expected) in [
        (
            ScopeKind::Head,
            Some("agent-head"),
            "pj-garden",
            "Lead in project Garden",
        ),
        (
            ScopeKind::Worker,
            None,
            "pj-garden",
            "Lead in project Garden",
        ),
        (
            ScopeKind::Head,
            None,
            "pj-garden",
            "Quick session in project Garden",
        ),
        // Without a name the card shows the project's id, as other cards do.
        (
            ScopeKind::Head,
            Some("agent-head"),
            "pj-unknown",
            "Lead in project pj-unknown",
        ),
    ] {
        let f = Fixture::with_options(
            true,
            Options {
                resolver: Arc::new(PermissionNames),
                ..Options::default()
            },
        )
        .await;
        let mut asker = stamp("aft", kind);
        let scope = asker.scope.as_mut().unwrap();
        scope.attributes.agent_id = agent.map(str::to_owned);
        scope.project_id = Some(project.into());
        let worker = kind == ScopeKind::Worker;
        let id = f.ask(&asker, request(worker.then_some("allow"))).await;
        if worker {
            assert_eq!(f.relay(&id, "escalate").await["ok"], true);
        }
        let card = f
            .ok(&phone(), "consent.get", json!({"elicitationId":id}))
            .await;
        assert_eq!(card["subject"]["label"], expected);
        assert_eq!(
            card["facts"][0],
            json!({"label":"Folder", "value":"/tmp/work"})
        );
        let list = f.ok(&phone(), "consent.list_pending", json!({})).await;
        assert_eq!(list["records"][0]["subject"]["label"], expected);
        // The filer's own read stays as it was.
        assert!(f.get(&id).await.get("subject").is_none());
    }
}

#[derive(Default)]
struct DeviceNames(Mutex<Vec<String>>);

#[async_trait]
impl ck_cingulate::PermissionsRuntime for DeviceNames {
    async fn catalog(&self) -> Result<ck_cingulate::PermissionsCatalog, String> {
        unreachable!()
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, ck_cingulate::PermissionsCallError> {
        assert_eq!((module, method), ("callosum", "callosum.device_names"));
        let id = params["fingerprints"][0].as_str().unwrap();
        self.0.lock().unwrap().push(id.to_owned());
        Ok(json!({"names":{(id):{"name":"Phone","class":"phone"}}}))
    }
}

fn named_phone(byte: &str) -> Stamp {
    Stamp {
        harness: format!("fed-phone:{}", byte.repeat(16)),
        production_peer_build: true,
        ..phone()
    }
}

async fn delete_on_other_phone(f: &Fixture) {
    let reply = f
        .ok(
            &named_phone("22"),
            "consent.history_delete",
            json!({"userPresence":"verified"}),
        )
        .await;
    assert_eq!(reply["deleted"], 1);
}

async fn kept_device_names(f: &Fixture) -> Vec<String> {
    // With the clock paused the timer fires only once the name tasks are idle.
    tokio::time::sleep(Duration::from_millis(1)).await;
    let db = rusqlite::Connection::open(&f.path).unwrap();
    let mut query = db
        .prepare("SELECT fingerprint FROM device_names ORDER BY fingerprint")
        .unwrap();
    query
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn deleting_history_while_an_answer_waits_for_an_agent_name_forgets_its_device() {
    #[derive(Default)]
    struct Paused {
        started: tokio::sync::Notify,
        resume: tokio::sync::Notify,
    }
    #[async_trait]
    impl Resolver for Paused {
        async fn resolve(&self, _: &str) -> Result<Option<ResolvedAgent>, String> {
            self.started.notify_one();
            self.resume.notified().await;
            Ok(None)
        }
    }
    let resolver = Arc::new(Paused::default());
    let f = Fixture::with_options(
        true,
        Options {
            resolver: resolver.clone(),
            ..Options::default()
        },
    )
    .await;
    f.handler
        .set_permissions_runtime(Arc::new(DeviceNames::default()));
    let id = f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
    let device = named_phone("11");
    let answer = json!({"elicitationId":id,"choiceId":"deny"});
    let (reply, ()) = tokio::join!(f.ok(&device, "consent.answer", answer), async {
        tokio::time::timeout(Duration::from_secs(1), resolver.started.notified())
            .await
            .unwrap();
        delete_on_other_phone(&f).await;
        resolver.resume.notify_one();
    });
    assert_eq!(reply["ok"], true);
    assert_eq!(kept_device_names(&f).await, ["22".repeat(16)]);
}

#[tokio::test(start_paused = true)]
async fn a_repeat_answer_after_history_deletion_does_not_look_up_the_device_again() {
    let f = Fixture::new(true).await;
    let names = Arc::new(DeviceNames::default());
    f.handler.set_permissions_runtime(names.clone());
    let id = f.ask(&local_requester(), consent_card()).await;
    let device = named_phone("11");
    let answer = json!({"elicitationId":id,"choiceId":"deny"});
    let reply = f.ok(&device, "consent.answer", answer.clone()).await;
    assert_eq!(reply["alreadyAnswered"], false);
    assert_eq!(kept_device_names(&f).await, ["11".repeat(16)]);
    delete_on_other_phone(&f).await;
    let repeat = f.ok(&device, "consent.answer", answer).await;
    assert_eq!(repeat["alreadyAnswered"], true);
    assert_eq!(kept_device_names(&f).await, ["22".repeat(16)]);
    assert_eq!(*names.0.lock().unwrap(), ["11".repeat(16), "22".repeat(16)]);
}

/// The module that knows the names, which may still be starting.
struct LateNames(std::sync::atomic::AtomicBool);

#[async_trait]
impl Resolver for LateNames {
    async fn resolve(&self, agent_id: &str) -> Result<Option<ResolvedAgent>, String> {
        if self.0.load(std::sync::atomic::Ordering::Relaxed) {
            PermissionNames.resolve(agent_id).await
        } else {
            Err("starting".into())
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_late_name_does_not_follow_a_shared_folder_card_to_its_next_asker() {
    #[derive(Default)]
    struct DelayedNames(Mutex<Vec<String>>);
    #[async_trait]
    impl Resolver for DelayedNames {
        async fn resolve(&self, id: &str) -> Result<Option<ResolvedAgent>, String> {
            self.0.lock().unwrap().push(id.to_owned());
            tokio::time::sleep(Duration::from_millis(100)).await;
            // Both agents have the same display name. It must still be a change
            // when the second agent's name first becomes available.
            PermissionNames.resolve("agent-head").await
        }
    }
    let names = Arc::new(DelayedNames::default());
    let f = Fixture::with_options(
        true,
        Options {
            resolver: names.clone(),
            ..Options::default()
        },
    )
    .await;
    let mut session = stamp("aft", ScopeKind::Head);
    let card = json!({"kind":"macos_permission","folder":"/shared","program":"Terminal","steps":"Open Settings"});
    let id = f.ask(&session, card.clone()).await;
    let scope = session.scope.as_mut().unwrap();
    scope.scope_ref = "next-session".into();
    scope.attributes.agent_id = Some("agent-next".into());
    let app = phone();
    let (page, ()) = tokio::join!(biased; f.ok(&app, "consent.list_pending", json!({})), async {
        assert_eq!(*names.0.lock().unwrap(), ["agent-head"]);
        assert_eq!(f.ask(&session, card).await, id);
    });
    let subject = &page["records"][0]["subject"];
    assert_eq!(subject["agentId"], "agent-next");
    assert_eq!(subject["label"], "agent-next");
    let next = f
        .ok(
            &app,
            "consent.list_pending",
            json!({"if_revision":page["revision"]}),
        )
        .await;
    assert_eq!(next["records"][0]["subject"]["label"], "Lead");
    assert_eq!(*names.0.lock().unwrap(), ["agent-head", "agent-next"]);
}

#[tokio::test]
async fn an_open_watch_lets_its_app_read_the_list_again_once_a_missing_name_is_known() {
    let names = Arc::new(LateNames(false.into()));
    let f = Fixture::with_options(
        true,
        Options {
            resolver: names.clone(),
            ..Options::default()
        },
    )
    .await;
    f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
    let label = || async {
        let list = f.ok(&phone(), "consent.list_pending", json!({})).await;
        list["records"][0]["subject"]["label"].clone()
    };
    let (items, mut received) = tokio::sync::mpsc::unbounded_channel();
    let sink = Arc::new(WatchItems {
        items,
        unsubscribed: watch::channel(false).0,
    });
    let watch = tokio::spawn({
        let (handler, sink) = (f.handler.clone(), sink.clone());
        async move {
            let body = br#"{"method":"consent.watch_pending","params":{}}"#;
            handler
                .handle_watch_stamped(&phone(), body, sink.as_ref())
                .await
        }
    });
    assert_eq!(next_item(&mut received).await, json!({"type":"reread"}));
    assert_eq!(label().await, "agent-head");

    f.clock.0.send_modify(|now| *now += 5_000);
    f.handler.timer_tick().await.unwrap();
    names.0.store(true, std::sync::atomic::Ordering::Relaxed);
    f.clock.0.send_modify(|now| *now += 9_999);
    f.handler.timer_tick().await.unwrap();
    tokio::task::yield_now().await;
    assert!(received.try_recv().is_err(), "it isn't time to ask again");

    f.clock.0.send_modify(|now| *now += 1);
    f.handler.timer_tick().await.unwrap();
    assert_eq!(next_item(&mut received).await, json!({"type":"reread"}));
    assert_eq!(watch.await.unwrap(), HandlerOutcome::Streamed);
    assert_eq!(label().await, "Lead");

    // The service that knows the names is replaced by an update meanwhile.
    names.0.store(false, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(label().await, "Lead");
}

#[tokio::test]
async fn an_agent_without_a_name_is_looked_up_twelve_times_and_no_more() {
    #[derive(Default)]
    struct Nameless(std::sync::atomic::AtomicUsize);
    #[async_trait]
    impl Resolver for Nameless {
        async fn resolve(&self, _: &str) -> Result<Option<ResolvedAgent>, String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(None)
        }
    }
    let names = Arc::new(Nameless::default());
    let f = Fixture::with_options(
        true,
        Options {
            resolver: names.clone(),
            ..Options::default()
        },
    )
    .await;
    f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
    f.ok(&phone(), "consent.list_pending", json!({})).await;
    let asked = || names.0.load(std::sync::atomic::Ordering::Relaxed);
    let before = asked();
    for _ in 0..40 {
        f.clock.0.send_modify(|now| *now += 60_000);
        f.handler.timer_tick().await.unwrap();
    }
    assert_eq!(asked() - before, 12);
    // Reading the card again asks once for the list and doesn't start over.
    f.ok(&phone(), "consent.list_pending", json!({})).await;
    f.clock.0.send_modify(|now| *now += 60_000);
    f.handler.timer_tick().await.unwrap();
    assert_eq!(asked() - before, 13);
}

#[tokio::test]
async fn a_name_that_was_missing_changes_the_list_revision() {
    let names = Arc::new(LateNames(false.into()));
    let f = Fixture::with_options(
        true,
        Options {
            resolver: names.clone(),
            ..Options::default()
        },
    )
    .await;
    f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
    let poll = |revision: Value| {
        let f = &f;
        async move {
            f.ok(
                &phone(),
                "consent.list_pending",
                json!({"if_revision":revision}),
            )
            .await
        }
    };
    let unnamed = poll(Value::Null).await;
    assert_eq!(unnamed["records"][0]["subject"]["label"], "agent-head");
    assert_eq!(poll(unnamed["revision"].clone()).await["unchanged"], true);

    names.0.store(true, std::sync::atomic::Ordering::Relaxed);
    let named = poll(unnamed["revision"].clone()).await;
    assert_eq!(named["records"][0]["subject"]["label"], "Lead");
    assert_eq!(named["records"][0]["prompt"], "Lead wants to run: pwd");
    assert_eq!(poll(named["revision"].clone()).await["unchanged"], true);
}

/// Knows the lead's name, and hangs for everyone else.
#[derive(Default)]
struct StalledNames(Mutex<Vec<String>>);

#[async_trait]
impl Resolver for StalledNames {
    async fn resolve(&self, agent_id: &str) -> Result<Option<ResolvedAgent>, String> {
        self.0.lock().unwrap().push(agent_id.to_owned());
        if agent_id == "agent-head" {
            return PermissionNames.resolve(agent_id).await;
        }
        std::future::pending().await
    }
}

#[tokio::test(start_paused = true)]
async fn grant_vault_and_permission_names_share_one_wait_on_the_pending_list() {
    #[derive(Default)]
    struct StalledComputers(Mutex<Vec<Value>>);
    #[async_trait]
    impl ck_cingulate::PermissionsRuntime for StalledComputers {
        async fn catalog(&self) -> Result<ck_cingulate::PermissionsCatalog, String> {
            unreachable!()
        }
        async fn call(
            &self,
            module: &str,
            method: &str,
            params: Value,
        ) -> Result<Value, ck_cingulate::PermissionsCallError> {
            assert_eq!((module, method), ("callosum", "callosum.computers_read"));
            self.0.lock().unwrap().push(params);
            std::future::pending().await
        }
    }
    let resolver = Arc::new(StalledNames::default());
    let f = Fixture::with_options(
        true,
        Options {
            resolver: resolver.clone(),
            ..Options::default()
        },
    )
    .await;
    f.clock.0.send_replace(1_800_000_000_000);
    let grant: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/grant-card-v1/cases.json"
    ))
    .unwrap();
    let passkey: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/vault-recovery-passkey-served-v1/recovery-passkey-filing-request.json"
    )).unwrap();
    f.ask(
        &Stamp::from_principal(Some(&principal("plexus"))),
        grant["approvals"]["p256"]["file"]["params"].clone(),
    )
    .await;
    f.ask(
        &Stamp::from_principal(Some(&principal("claustrum"))),
        passkey["params"].clone(),
    )
    .await;
    let mut asker = stamp("aft", ScopeKind::Head);
    asker.scope.as_mut().unwrap().attributes.agent_id = Some("agent-late".into());
    f.ask(&asker, request(None)).await;

    let computers = Arc::new(StalledComputers::default());
    f.handler.set_permissions_runtime(computers.clone());
    resolver.0.lock().unwrap().clear();
    let mut app = phone();
    app.harness = "fed-phone:0123456789abcdef0123456789abcdef".into();
    app.production_peer_build = true;
    let started = tokio::time::Instant::now();
    let list = f
        .ok(
            &app,
            "consent.list_pending",
            json!({
                "clientFeatures":["grant-card", "vault-recovery-passkey"]
            }),
        )
        .await;
    assert_eq!(started.elapsed(), Duration::from_millis(500));
    assert_eq!(list["records"].as_array().unwrap().len(), 3);
    assert!(resolver
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|id| id == "agent-late"));
    let reads = computers.0.lock().unwrap();
    assert!(reads.iter().any(|params| params["machine_ids"].is_array()));
    assert!(reads.iter().any(|params| params == &json!({})));
}

#[tokio::test(start_paused = true)]
async fn the_list_waits_once_for_all_names_of_open_requests() {
    let resolver = Arc::new(StalledNames::default());
    let f = Fixture::with_options(
        true,
        Options {
            resolver: resolver.clone(),
            ..Options::default()
        },
    )
    .await;
    for n in 0..6 {
        let mut asker = stamp("aft", ScopeKind::Head);
        if n > 0 {
            asker.scope.as_mut().unwrap().attributes.agent_id = Some(format!("agent-other-{n}"));
        }
        for call in 0..2 {
            let mut body = request(None);
            body["call_key"] = json!(format!("{n}-{call}"));
            f.ask(&asker, body).await;
        }
    }
    resolver.0.lock().unwrap().clear();
    let started = tokio::time::Instant::now();
    let list = f.ok(&phone(), "consent.list_pending", json!({})).await;
    assert_eq!(started.elapsed(), Duration::from_millis(500));
    assert_eq!(list["records"].as_array().unwrap().len(), 12);
    let named = list["records"].as_array().unwrap().iter();
    let named = named.filter(|card| card["subject"]["label"] == "Lead");
    assert_eq!(named.count(), 2, "names that arrived are shown");
    let mut asked = resolver.0.lock().unwrap().clone();
    asked.dedup();
    assert_eq!(asked, ["agent-head", "agent-other-1"], "once per agent");
}

async fn assert_permission_headline(kind: ScopeKind, agent_id: Option<&str>, headline: &str) {
    let f = Fixture::with_options(
        true,
        Options {
            resolver: Arc::new(PermissionNames),
            ..Options::default()
        },
    )
    .await;
    let worker = kind == ScopeKind::Worker;
    let mut asker = stamp("aft", kind);
    asker.scope.as_mut().unwrap().attributes.agent_id = agent_id.map(str::to_owned);
    let id = f.ask(&asker, read_request(worker.then_some("allow"))).await;
    if worker {
        assert_eq!(f.relay(&id, "escalate").await["ok"], true);
    }
    let card = f
        .ok(&phone(), "consent.get", json!({"elicitationId":id}))
        .await;
    let list = f.ok(&phone(), "consent.list_pending", json!({})).await;
    let answer = f
        .ok(
            &phone(),
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"deny"}),
        )
        .await;
    assert_eq!(card["prompt"], headline);
    assert_eq!(list["records"][0]["prompt"], headline);
    assert_eq!(answer["elicitation"]["prompt"], headline);
}

#[tokio::test]
async fn permission_headline_names_the_asking_worker_not_the_head() {
    assert_permission_headline(
        ScopeKind::Worker,
        Some("agent-worker"),
        "Scout wants to read work",
    )
    .await;
}

#[tokio::test]
async fn permission_headline_is_neutral_when_asker_name_is_unresolved() {
    assert_permission_headline(
        ScopeKind::Head,
        Some("agent-unknown"),
        "A Fonso wants to read work",
    )
    .await;
}

#[tokio::test]
async fn permission_headline_names_the_lead_when_the_worker_is_unnamed() {
    assert_permission_headline(
        ScopeKind::Worker,
        None,
        "One of Lead's workers wants to read work",
    )
    .await;
}

#[tokio::test]
async fn orphaned_worker_and_foreign_scope_are_refused() {
    let f = Fixture::new(true).await;
    let mut worker = stamp("aft", ScopeKind::Worker);
    worker.scope.as_mut().unwrap().parent = None;
    assert_eq!(
        f.call(&worker, "consent.request", request(Some("allow")))
            .await
            .unwrap_err(),
        "access_no_head"
    );
    worker.scope.as_mut().unwrap().owner = principal("other-owner");
    assert_eq!(
        f.call(&worker, "consent.request", request(Some("allow")))
            .await
            .unwrap_err(),
        "access_not_alfonso"
    );
    let unscoped = Stamp::from_principal(Some(&principal("aft")));
    assert_eq!(
        f.call(&unscoped, "consent.request", request(None))
            .await
            .unwrap_err(),
        "access_not_alfonso"
    );
    *f.runtime.life.lock().unwrap() = ScopeLife::Gone;
    assert_eq!(
        f.call(
            &stamp("aft", ScopeKind::Worker),
            "consent.request",
            request(Some("allow"))
        )
        .await
        .unwrap_err(),
        "access_no_head"
    );
}
#[tokio::test]
async fn body_parent_cannot_replace_stamped_parent() {
    let f = Fixture::new(true).await;
    let mut req = request(Some("allow"));
    req["parent"] = json!({"scope_ref":"attacker","scope_epoch":9});
    assert_eq!(
        f.call(&stamp("aft", ScopeKind::Worker), "consent.request", req)
            .await
            .unwrap_err(),
        "elicitation_invalid_request"
    );
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    assert_eq!(f.audit(&id)["identity"]["head"], json!(head()));
}
#[tokio::test]
async fn request_fields_and_limits_are_closed() {
    let f = Fixture::new(true).await;
    for (key, value) in [
        ("tool", json!("x".repeat(65))),
        ("paths", json!(vec!["/p"; 17])),
        ("paths", json!(["relative"])),
        ("command", json!("x".repeat(601))),
        ("reason", json!("x".repeat(161))),
        ("reason", json!("two\nlines")),
        ("operation", json!("grant")),
        ("args_hash", json!("")),
        ("head_policy", json!("maybe")),
        ("principal", json!("reserved:aft")),
        ("expires_at_ms", json!(9999)),
    ] {
        let mut req = request(Some("allow"));
        req[key] = value;
        assert_eq!(
            f.call(&stamp("aft", ScopeKind::Worker), "consent.request", req)
                .await
                .unwrap_err(),
            "elicitation_invalid_request",
            "{key}"
        );
    }
    let mut req = request(None);
    req["operation"] = json!("read");
    assert!(f
        .call(&stamp("aft", ScopeKind::Head), "consent.request", req)
        .await
        .is_err());
    let mut req = request(Some("not_held"));
    req["paths"] = json!(vec!["/p"; 16]);
    req["reason"] = json!("é".repeat(160));
    req["command"] = json!("é".repeat(600));
    f.ask(&stamp("aft", ScopeKind::Worker), req).await;
}
#[tokio::test]
async fn head_allow_requires_held_permission() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("not_held")))
        .await;
    for answer in ["allow_once", "allow_scope"] {
        let reply = f.relay(&id, answer).await;
        assert_eq!(reply["code"], "access_head_not_held");
        assert_eq!(f.get(&id).await["state"], "pending:head");
    }
    assert_eq!(
        f.get(&id).await["options"],
        json!([{"id":"deny","label":"deny","effect":"decline"},{"id":"escalate","label":"escalate","effect":"escalate"}])
    );
    assert_eq!(f.relay(&id, "deny").await["ok"], true);
    assert_eq!(f.get(&id).await["code"], "access_declined");
}
#[tokio::test]
async fn permission_presence_requires_the_person_after_head_escalation() {
    let f = Fixture::new(false).await;
    let aft = stamp("aft", ScopeKind::Worker);
    let mut body = read_request(Some("allow"));
    body["require_presence"] = json!(true);
    let id = f.ask(&aft, body).await;
    let pending = f.get(&id).await;
    assert_eq!(pending["require_presence"], true);
    assert_eq!(pending["options"][0]["id"], "deny");
    assert_eq!(pending["options"].as_array().unwrap().len(), 2);
    for choice in ["allow_once", "allow_scope"] {
        let reply = f.relay(&id, choice).await;
        assert_eq!(reply["code"], "elicitation_presence_required");
        assert_eq!(reply["elicitation"]["state"], "pending:head");
        assert!(reply["elicitation"].get("presence").is_none());
    }
    assert_eq!(f.relay(&id, "escalate").await["ok"], true);

    let mut phone = phone();
    phone.harness = "fed-phone:0123456789abcdef0123456789abcdef".into();
    let mut answer = json!({"elicitationId":id,"choiceId":"allow_scope","userPresence":"verified"});
    let reply = f.ok(&phone, "consent.answer", answer.clone()).await;
    assert_eq!(reply["code"], "elicitation_presence_required");
    assert_eq!(reply["elicitation"]["requirePresence"], true);
    assert_eq!(reply["elicitation"]["state"], "pending");

    phone.production_peer_build = true;
    let mark = answer
        .as_object_mut()
        .unwrap()
        .remove("userPresence")
        .unwrap();
    let reply = f.ok(&phone, "consent.answer", answer.clone()).await;
    assert_eq!(reply["code"], "elicitation_presence_required");
    answer["userPresence"] = mark;
    assert_eq!(f.ok(&phone, "consent.answer", answer).await["ok"], true);
    let approved = f.get(&id).await;
    assert_eq!(approved["outcome"], "allow_scope");
    assert_eq!(approved["presence"], "verified");
}

#[tokio::test]
async fn head_allow_and_scope_grant_are_for_the_asking_worker() {
    let f = Fixture::new(true).await;
    for answer in ["allow_once", "allow_scope"] {
        let mut req = request(Some("allow"));
        req["call_key"] = json!(answer);
        let id = f.ask(&stamp("aft", ScopeKind::Worker), req).await;
        assert_eq!(f.relay(&id, answer).await["ok"], true);
        let record = f.get(&id).await;
        assert_eq!(record["outcome"], answer);
        assert_eq!(record["asker"]["scope_ref"], "Worker-session");
    }
}

#[tokio::test]
async fn worker_command_scope_answer_is_once_in_history_and_names_the_lead() {
    let f = Fixture::with_options(
        false,
        Options {
            resolver: Arc::new(PermissionNames),
            ..Options::default()
        },
    )
    .await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    assert_eq!(f.relay(&id, "allow_scope").await["ok"], true);
    let history = f.ok(&phone(), "consent.history", json!({})).await;
    let entry = &history["entries"][0];
    assert_eq!(entry["id"], id);
    assert_eq!(entry["prompt"], "One of Lead's workers wants to run: pwd");
    assert_eq!(
        entry["choice"],
        json!({
            "id":"allow_scope", "label":"Allow once", "effect":"grant", "answer":"Allowed once"
        })
    );
}
#[tokio::test]
async fn phone_cannot_answer_or_fetch_head_leg() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    let reply = f
        .ok(
            &phone(),
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once"}),
        )
        .await;
    assert_eq!(reply["code"], "access_wrong_leg");
    assert_eq!(f.get(&id).await["state"], "pending:head");
    assert_eq!(
        f.call(&phone(), "consent.get", json!({"elicitationId":id}))
            .await
            .unwrap_err(),
        "elicitation_not_found"
    );
    assert_eq!(
        f.ok(&phone(), "consent.list_pending", json!({})).await["records"],
        json!([])
    );
}

#[tokio::test]
async fn plain_local_permission_requester_forms_keep_owner_checks() {
    let f = Fixture::new(true).await;
    let local = local_requester();
    let id = f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
    for method in [
        "consent.get",
        "consent.await",
        "consent.withdraw",
        "consent.detach",
    ] {
        let params = json!({"elicitation_id":id,"timeout_ms":0});
        assert_eq!(
            f.call(&local, method, params).await.unwrap_err(),
            "elicitation_not_owner",
            "{method}"
        );
        if method != "consent.get" {
            assert_eq!(
                f.call(&local, method, json!({"elicitationId":id,"timeout_ms":0}))
                    .await
                    .unwrap_err(),
                "elicitation_not_owner",
                "{method}"
            );
        }
    }
    assert_eq!(f.audit(&id)["state"], "pending:user");
}
#[tokio::test]
async fn wrong_head_or_epoch_or_agent_leaves_ask_pending() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    for (key, value) in [
        ("scope_ref", json!("other-head")),
        ("scope_epoch", json!(8)),
        ("agent_id", json!("other-agent")),
    ] {
        let mut by = json!(head());
        by[key] = value;
        let reply = f
            .ok(
                &core(),
                "consent.answer",
                json!({"elicitation_id":id,"answer":"deny","answered_by":by}),
            )
            .await;
        assert_eq!(reply["code"], "access_wrong_head");
    }
    assert_eq!(f.get(&id).await["state"], "pending:head");
    assert_eq!(f.audit(&id)["attempts"].as_array().unwrap().len(), 3);
}
#[tokio::test]
async fn escalation_carries_note_and_phone_rule_is_unchanged() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(
            &stamp("aft", ScopeKind::Worker),
            read_request(Some("not_held")),
        )
        .await;
    assert_eq!(f.ok(&core(),"consent.answer",json!({"elicitation_id":id,"answer":"escalate","note":"Please decide","answered_by":head()})).await["ok"],true);
    let records = f.ok(&phone(), "consent.list_pending", json!({})).await;
    assert_eq!(records["records"][0]["escalationNote"], "Please decide");
    assert!(records["records"][0].get("expiresAtMs").is_none());
    assert_eq!(f.relay(&id, "allow_once").await["code"], "access_wrong_leg");
    let mut bad_phone = phone();
    bad_phone.operator_surface = false;
    assert_eq!(
        f.call(
            &bad_phone,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_scope"})
        )
        .await
        .unwrap_err(),
        "elicitation_operator_required"
    );
    assert_eq!(
        f.ok(
            &phone(),
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_scope"})
        )
        .await["ok"],
        true
    );
    assert_eq!(f.get(&id).await["asker"]["scope_ref"], "Worker-session");
}
/// Nothing on a permission ask is signed, so a device's signature over a list
/// is refused there instead of being ignored.
#[tokio::test]
async fn a_permission_ask_refuses_a_signed_list() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("not_held")))
        .await;
    assert_eq!(f.relay(&id, "escalate").await["ok"], true);
    let answer = json!({
        "elicitationId":id,"choiceId":"allow_once",
        "grantListSignature":{"signer":"56".repeat(32),"digests":["01".repeat(32), "02".repeat(32)],
            "signature_b64url":"MAYCAQECAQE"},
    });
    let refused = f.call(&phone(), "consent.answer", answer).await;
    assert_eq!(refused.unwrap_err(), "elicitation_invalid_answer");
    assert_eq!(f.audit(&id)["state"], "pending:user");
}
#[tokio::test]
async fn escalated_phone_answers_keep_choices_and_remain_readable() {
    let options = json!([
        {"id":"allow_once","label":"Allow once","effect":"grant"},
        {"id":"allow_scope","label":"Until this worker ends, allow reading everything in /tmp/work","effect":"grant"},
        {"id":"deny","label":"Don't allow","effect":"decline"}
    ]);
    for choice in ["allow_once", "allow_scope", "deny"] {
        let f = Fixture::new(true).await;
        let id = f
            .ask(
                &stamp("aft", ScopeKind::Worker),
                read_request(Some("allow")),
            )
            .await;
        assert_eq!(f.relay(&id, "escalate").await["ok"], true);
        let pending = f
            .ok(&phone(), "consent.get", json!({"elicitationId":id}))
            .await;
        assert_eq!(pending["state"], "pending");
        assert_eq!(pending["options"], options);
        let answer = f
            .ok(
                &phone(),
                "consent.answer",
                json!({"elicitationId":id,"choiceId":choice}),
            )
            .await;
        assert_eq!(answer["ok"], true);
        let card = &answer["elicitation"];
        assert_eq!(card["state"], "answered");
        assert_eq!(card["answeredChoiceId"], choice);
        assert_eq!(card["answeredAtMs"], 1000);
        assert_eq!(card["options"], options);
        assert_eq!(card["subject"], pending["subject"]);
        assert_eq!(card["requesterName"], pending["requesterName"]);
        assert_eq!(
            f.ok(&phone(), "consent.get", json!({"elicitationId":id}))
                .await,
            *card
        );
        assert_eq!(
            f.ok(&phone(), "consent.list_pending", json!({})).await["records"],
            json!([])
        );
        let audit = f.audit(&id);
        let loser = f
            .ok(
                &phone(),
                "consent.answer",
                json!({"elicitationId":id,"choiceId":"allow_once"}),
            )
            .await;
        assert_eq!(loser["ok"], false);
        assert_eq!(loser["code"], "conflict");
        assert_eq!(loser["elicitation"], *card);
        assert_eq!(f.audit(&id)["state"], "settled");
        assert_eq!(f.audit(&id)["outcome"], audit["outcome"]);
        let requester = f.get(&id).await;
        assert_eq!(requester["state"], "settled");
        assert_eq!(requester["options"], json!([]));
        assert!(requester.get("answered_choice_id").is_none());
    }
}

#[tokio::test]
async fn escalated_phone_non_user_endings_are_readable_without_a_choice() {
    for ending in ["worker-withdraw", "core-withdraw", "head-deny"] {
        let f = Fixture::new(true).await;
        let worker = stamp("aft", ScopeKind::Worker);
        let id = f.ask(&worker, request(Some("allow"))).await;
        assert_eq!(f.relay(&id, "escalate").await["ok"], true);
        let pending = f
            .ok(&phone(), "consent.get", json!({"elicitationId":id}))
            .await;
        if ending == "head-deny" {
            assert_eq!(f.relay(&id, "deny").await["ok"], true);
        } else {
            let owner = if ending == "core-withdraw" {
                core()
            } else {
                worker
            };
            f.ok(&owner, "consent.withdraw", json!({"elicitation_id":id}))
                .await;
        }
        let audit = f.audit(&id);
        let card = f
            .ok(&phone(), "consent.get", json!({"elicitationId":id}))
            .await;
        assert_eq!(card["state"], "withdrawn", "{ending}");
        assert_eq!(card["options"], pending["options"]);
        assert_eq!(card["options"].as_array().unwrap().len(), 2);
        assert!(card.get("answeredChoiceId").is_none());
        assert_eq!(card["subject"], pending["subject"]);
        assert_eq!(card["requesterName"], pending["requesterName"]);
        assert_eq!(f.audit(&id), audit, "phone get must be read-only");
        assert_eq!(
            f.ok(&phone(), "consent.list_pending", json!({})).await["records"],
            json!([])
        );
    }
}

#[tokio::test]
async fn a_permission_ask_refuses_a_withdrawal_reason_that_is_not_for_it() {
    let f = Fixture::new(true).await;
    let worker = stamp("aft", ScopeKind::Worker);
    let id = f.ask(&worker, request(Some("allow"))).await;
    for reason in [json!("access_added"), json!("Person_stopped"), json!(null)] {
        let reply = f
            .call(
                &worker,
                "consent.withdraw",
                json!({"elicitation_id":id,"reason":reason}),
            )
            .await;
        assert_eq!(
            reply.unwrap_err(),
            "elicitation_invalid_request",
            "{reason}"
        );
    }
    let record = f
        .ok(&worker, "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(record["state"], "pending:head");
}

#[tokio::test]
async fn a_permission_ask_says_that_the_person_stopped_it() {
    let f = Fixture::new(true).await;
    let head = stamp("aft", ScopeKind::Head);
    let stopped = |id: &str| json!({"elicitation_id":id,"reason":"person_stopped"});
    let id = f.ask(&head, request(None)).await;
    let closed = f.ok(&head, "consent.withdraw", stopped(&id)).await;
    assert_eq!(closed["state"], "refused:access_withdrawn");
    assert_eq!(closed["withdrawn_reason"], "person_stopped");
    let card = f
        .ok(&phone(), "consent.get", json!({"elicitationId":id}))
        .await;
    assert_eq!(card["state"], "withdrawn");
    assert_eq!(card["withdrawnReason"], "person_stopped");
    // A repeat without the reason doesn't take it back.
    let again = f
        .ok(&head, "consent.withdraw", json!({"elicitation_id":id}))
        .await;
    assert_eq!(again, closed);

    let mut other = request(None);
    other["call_key"] = json!("answered-before-the-stop");
    let id = f.ask(&head, other).await;
    let choice = json!({"elicitationId":id,"choiceId":"deny"});
    assert_eq!(f.ok(&phone(), "consent.answer", choice).await["ok"], true);
    let answered = f
        .ok(&head, "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(answered["state"], "settled");
    let after = f.ok(&head, "consent.withdraw", stopped(&id)).await;
    assert_eq!(after["outcome"], "deny");
    assert!(after.get("withdrawn_reason").is_none());
}

#[tokio::test]
async fn informational_phone_card_stays_readable_after_withdrawal() {
    let f = Fixture::new(true).await;
    let worker = stamp("aft", ScopeKind::Worker);
    let id = f
        .ask(&worker, json!({"kind":"macos_permission","folder":"/protected","program":"Terminal","steps":"Open System Settings"}))
        .await;
    f.ok(&worker, "consent.withdraw", json!({"elicitation_id":id}))
        .await;
    let card = f
        .ok(&phone(), "consent.get", json!({"elicitationId":id}))
        .await;
    assert_eq!(card["state"], "withdrawn");
    assert_eq!(card["options"], json!([]));
    assert!(card.get("answeredChoiceId").is_none());
    assert!(card.get("expiresAtMs").is_none());
}
#[tokio::test]
async fn a_card_that_only_informs_takes_no_answer() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), json!({"kind":"macos_permission","folder":"/protected","program":"Terminal","steps":"Open System Settings"}))
        .await;
    let before = f.get(&id).await;
    for answer in ["allow_once", "allow_scope", "deny"] {
        let by_person = json!({"elicitationId":id,"choiceId":answer});
        for reply in [
            f.ok(&phone(), "consent.answer", by_person).await,
            f.relay(&id, answer).await,
        ] {
            assert_eq!(reply["ok"], false, "{answer}: {reply}");
            assert_eq!(reply["code"], "elicitation_invalid_choice", "{answer}");
        }
    }
    assert_eq!(f.get(&id).await, before);
}

#[tokio::test]
async fn escalated_head_deny_settles_wakes_worker_and_removes_phone_card() {
    for policy in ["allow", "not_held"] {
        let f = Fixture::with_options(
            true,
            Options {
                uptime_clock: Some(Arc::new(|| Duration::from_millis(142))),
                ..Options::default()
            },
        )
        .await;
        let asker = stamp("aft", ScopeKind::Worker);
        let id = f.ask(&asker, request(Some(policy))).await;
        assert_eq!(f.relay(&id, "escalate").await["ok"], true);
        assert_eq!(
            f.ok(&phone(), "consent.list_pending", json!({})).await["records"][0]["elicitationId"],
            id
        );
        let mut registered = f.hook.0.subscribe();
        registered.borrow_and_update();
        let h = f.handler.clone();
        let wait_id = id.clone();
        let waiting = tokio::spawn(async move {
            h.handle_stamped(
                &asker,
                &serde_json::to_vec(&json!({
                    "method":"consent.await",
                    "params":{"elicitation_id":wait_id,"timeout_ms":5000}
                }))
                .unwrap(),
            )
            .await
        });
        registered.changed().await.unwrap();
        let note = (policy == "allow").then_some("Solved another way");
        let reply = f
            .ok(
                &core(),
                "consent.answer",
                json!({
                    "elicitation_id":id,"answer":"deny","note":note,"answered_by":head()
                }),
            )
            .await;
        assert_eq!(reply["ok"], true);
        let record = &reply["elicitation"];
        assert_eq!(record["state"], "settled");
        assert_eq!(record["outcome"], "deny");
        assert_eq!(record["code"], "access_declined");
        assert_eq!(record["answered_by"], "head");
        assert_eq!(record["note"], json!(note));
        let HandlerOutcome::Response(bytes) =
            tokio::time::timeout(std::time::Duration::from_secs(2), waiting)
                .await
                .unwrap()
                .unwrap()
        else {
            panic!("await response required")
        };
        assert!(record.get("answered_uptime_ms").is_none());
        let mut requester_record = record.clone();
        requester_record["answered_uptime_ms"] = json!(142);
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["result"],
            requester_record
        );
        assert_eq!(f.get(&id).await, requester_record);
        assert_eq!(
            f.ok(&phone(), "consent.list_pending", json!({})).await["records"],
            json!([])
        );
        assert_eq!(
            f.ok(&phone(), "consent.get", json!({"elicitationId":id}))
                .await["state"],
            "withdrawn"
        );
        f.deliver().await;
        let notices = f.runtime.notices.lock().unwrap();
        let settled: Vec<_> = notices
            .iter()
            .filter(|notice| notice["purpose"] == "settled")
            .collect();
        assert_eq!(settled.len(), 1);
        assert_eq!(
            settled[0]["asker"],
            json!({"scope_ref":"Worker-session","scope_epoch":3})
        );
        assert_eq!(settled[0]["fields"]["outcome"], "deny");
        let audit = f.audit(&id);
        assert_eq!(audit["attempts"].as_array().unwrap().len(), 2);
        for (attempt, answer) in audit["attempts"]
            .as_array()
            .unwrap()
            .iter()
            .zip(["escalate", "deny"])
        {
            assert_eq!(attempt["surface"], "head");
            assert_eq!(attempt["principal"], "reserved:prefrontal");
            assert_eq!(attempt["answered_by"], json!(head()));
            assert_eq!(attempt["answer"], answer);
            assert_eq!(attempt["result"], "accepted");
        }
    }
}

#[tokio::test]
async fn escalated_head_cannot_allow_or_escalate_again() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    assert_eq!(f.relay(&id, "escalate").await["ok"], true);
    for answer in ["allow_once", "allow_scope", "escalate"] {
        let reply = f.relay(&id, answer).await;
        assert_eq!(reply["ok"], false, "head answer {answer}");
        assert_eq!(reply["code"], "access_wrong_leg");
        assert_eq!(reply["elicitation"]["state"], "pending:user");
    }
    assert_eq!(f.audit(&id)["attempts"].as_array().unwrap().len(), 4);
}

#[tokio::test]
async fn escalated_head_deny_requires_exact_recorded_escalator_and_valid_note() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    assert_eq!(f.relay(&id, "escalate").await["ok"], true);
    for (key, value) in [
        ("scope_ref", json!("other-head")),
        ("scope_epoch", json!(8)),
        ("agent_id", json!("other-agent")),
    ] {
        let mut by = json!(head());
        by[key] = value;
        let reply = f
            .ok(
                &core(),
                "consent.answer",
                json!({
                    "elicitation_id":id,"answer":"deny","answered_by":by
                }),
            )
            .await;
        assert_eq!(reply["code"], "access_wrong_head");
        assert_eq!(reply["elicitation"]["state"], "pending:user");
    }
    for note in ["x".repeat(161), "two\nlines".into()] {
        assert_eq!(
            f.call(
                &core(),
                "consent.answer",
                json!({
                    "elicitation_id":id,"answer":"deny","answered_by":head(),"note":note
                })
            )
            .await
            .unwrap_err(),
            "elicitation_invalid_request"
        );
    }
    assert_eq!(f.get(&id).await["state"], "pending:user");
    let note = "x".repeat(160);
    let reply = f
        .ok(
            &core(),
            "consent.answer",
            json!({
                "elicitation_id":id,"answer":"deny","answered_by":head(),"note":note
            }),
        )
        .await;
    assert_eq!(reply["ok"], true);
    assert_eq!(reply["elicitation"]["note"], note);
}

#[tokio::test]
async fn user_leg_without_recorded_escalator_refuses_head_deny() {
    let f = Fixture::new(true).await;
    let own = f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
    assert_eq!(f.relay(&own, "deny").await["code"], "access_wrong_leg");
    let mut req = request(Some("allow"));
    req["call_key"] = json!("legacy-escalation");
    let id = f.ask(&stamp("aft", ScopeKind::Worker), req).await;
    assert_eq!(f.relay(&id, "escalate").await["ok"], true);
    let mut legacy = f.audit(&id);
    for attempts in [
        json!([]),
        json!([{
            "surface":"head","principal":"reserved:prefrontal","at_ms":1000,
            "answer":"escalate","note":null,"answered_by":null,"result":"accepted"
        }]),
        json!([{
            "surface":"head","principal":"reserved:prefrontal","at_ms":1000,
            "answer":"escalate","note":null,"answered_by":head(),"result":"access_wrong_head"
        }]),
    ] {
        legacy["attempts"] = attempts;
        rusqlite::Connection::open(&f.path)
            .unwrap()
            .execute(
                "UPDATE access_asks SET record_json=?2 WHERE elicitation_id=?1",
                rusqlite::params![id, serde_json::to_string(&legacy).unwrap()],
            )
            .unwrap();
        assert_eq!(f.relay(&id, "deny").await["code"], "access_wrong_leg");
        assert_eq!(f.get(&id).await["state"], "pending:user");
    }
}

#[tokio::test]
async fn escalated_user_and_head_settlement_first_wins_in_both_orders() {
    for head_first in [true, false] {
        let f = Fixture::new(true).await;
        let id = f
            .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
            .await;
        assert_eq!(f.relay(&id, "escalate").await["ok"], true);
        let operator = phone();
        let user_answer = || {
            f.ok(
                &operator,
                "consent.answer",
                json!({
                    "elicitationId":id,"choiceId":"allow_once","note":"User decision"
                }),
            )
        };
        let (winner, outcome, by, note) = if head_first {
            (f.relay(&id, "deny").await, "deny", "head", Value::Null)
        } else {
            (
                user_answer().await,
                "allow_once",
                "user",
                json!("User decision"),
            )
        };
        let committed = f.get(&id).await;
        let loser = if head_first {
            user_answer().await
        } else {
            f.relay(&id, "deny").await
        };
        assert_eq!(winner["ok"], true);
        assert_eq!(loser["ok"], false);
        assert_eq!(loser["code"], "conflict");
        assert_eq!(
            loser["elicitation"]["outcome"],
            winner["elicitation"]["outcome"]
        );
        let record = f.get(&id).await;
        assert_eq!(record, committed);
        assert_eq!(record["outcome"], outcome);
        assert_eq!(record["answered_by"], by);
        assert_eq!(record["note"], note);
        let audit = f.audit(&id);
        assert_eq!(audit["attempts"].as_array().unwrap().len(), 3);
        assert_eq!(audit["attempts"][1]["result"], "accepted");
        assert_eq!(audit["attempts"][2]["result"], "conflict");
        let db = rusqlite::Connection::open(&f.path).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM access_notices WHERE elicitation_id=?1 AND purpose='settled'",
                [id],
                |r| r.get::<_, i64>(0),
            )
            .unwrap(),
            1
        );
    }
}

#[tokio::test]
async fn concurrent_escalated_user_answer_and_head_deny_settle_once() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    assert_eq!(f.relay(&id, "escalate").await["ok"], true);
    let operator = phone();
    let (head, user) = tokio::join!(
        f.relay(&id, "deny"),
        f.ok(
            &operator,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once"})
        )
    );
    assert_ne!(head["ok"], user["ok"]);
    let (winner, loser) = if head["ok"] == true {
        (&head, &user)
    } else {
        (&user, &head)
    };
    assert_eq!(loser["code"], "conflict");
    assert_eq!(
        loser["elicitation"]["outcome"],
        winner["elicitation"]["outcome"]
    );
    assert_eq!(
        f.get(&id).await["outcome"],
        winner["elicitation"]["outcome"]
    );
    let audit = f.audit(&id);
    assert_eq!(audit["attempts"].as_array().unwrap().len(), 3);
    assert_eq!(audit["attempts"][1]["result"], "accepted");
    assert_eq!(audit["attempts"][2]["result"], "conflict");
    let db = rusqlite::Connection::open(&f.path).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM access_notices WHERE elicitation_id=?1 AND purpose='settled'",
            [id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap(),
        1
    );
}

#[tokio::test]
async fn first_answer_wins_and_losing_attempts_are_audited() {
    let f = Fixture::new(true).await;
    let id = f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
    assert_eq!(
        f.ok(
            &phone(),
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"deny","note":"No"})
        )
        .await["ok"],
        true
    );
    for choice in ["allow_once", "deny"] {
        let reply = f
            .ok(
                &phone(),
                "consent.answer",
                json!({"elicitationId":id,"choiceId":choice}),
            )
            .await;
        assert_eq!(reply["code"], "conflict");
        assert_eq!(reply["elicitation"]["outcome"], "deny");
    }
    let record = f.audit(&id);
    assert_eq!(record["attempts"].as_array().unwrap().len(), 3);
    assert_eq!(record["note"], "No");
    assert_eq!(record["settled_at_ms"], 1000);
    assert_eq!(record["surfaces"][0]["surface"], "user");
}
#[tokio::test]
async fn raiser_can_withdraw_from_another_session() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    assert_eq!(
        f.call(
            &stamp("basal", ScopeKind::Head),
            "consent.withdraw",
            json!({"elicitation_id":id})
        )
        .await
        .unwrap_err(),
        "elicitation_not_owner"
    );
    assert_eq!(f.get(&id).await["state"], "pending:head");
    let another_aft_session = stamp("aft", ScopeKind::Head);
    assert_eq!(
        f.ok(
            &another_aft_session,
            "consent.withdraw",
            json!({"elicitationId":id})
        )
        .await["outcome"],
        "access_withdrawn"
    );
    assert_eq!(f.audit(&id)["withdrawn_by"], "reserved:aft");
    assert_eq!(f.relay(&id, "allow_once").await["code"], "conflict");
    let settled = f.audit(&id);
    assert_eq!(
        f.ok(
            &another_aft_session,
            "consent.withdraw",
            json!({"elicitation_id":id})
        )
        .await["outcome"],
        "access_withdrawn"
    );
    assert_eq!(f.audit(&id), settled);
}
#[tokio::test]
async fn core_withdraw_records_principal_and_notice() {
    for (kind, policy) in [(ScopeKind::Worker, Some("allow")), (ScopeKind::Head, None)] {
        let f = Fixture::new(true).await;
        let id = f.ask(&stamp("aft", kind), request(policy)).await;
        let pending = f.audit(&id);
        assert_eq!(pending["identity"]["scope_owner"], "reserved:prefrontal");
        for method in ["consent.get", "consent.await", "consent.detach"] {
            assert_eq!(
                f.call(&core(), method, json!({"elicitation_id":id,"timeout_ms":0}))
                    .await
                    .unwrap_err(),
                "elicitation_not_owner"
            );
        }
        let reply = f
            .ok(&core(), "consent.withdraw", json!({"elicitation_id":id}))
            .await;
        assert_eq!(reply["state"], "refused:access_withdrawn");
        assert_eq!(reply["outcome"], "access_withdrawn");
        let settled = f.audit(&id);
        assert_eq!(settled["withdrawn_by"], "reserved:prefrontal");
        assert_eq!(settled["answered_by"], Value::Null);
        assert_eq!(settled["identity"], pending["identity"]);
        assert_eq!(settled["settled_at_ms"], 1000);
        f.deliver().await;
        let db = rusqlite::Connection::open(&f.path).unwrap();
        let body: String = db
            .query_row(
                "SELECT body_json FROM queued_notices WHERE elicitation_id=?1 AND purpose='withdrawn'",
                [&id],
                |r| r.get(0),
            )
            .unwrap();
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["purpose"], "withdrawn");
        assert_eq!(body["elicitation_id"], id);
        assert_eq!(body["fields"], json!({}));
        assert_eq!(
            body["asker"],
            json!({
                "scope_ref":pending["identity"]["asker"]["scope_ref"],
                "scope_epoch":pending["identity"]["asker"]["scope_epoch"]
            })
        );
        assert_eq!(
            f.ok(&core(), "consent.withdraw", json!({"elicitation_id":id}))
                .await,
            reply
        );
        assert_eq!(f.audit(&id), settled);
        let count: i64 = db.query_row(
            "SELECT count(*) FROM access_notices WHERE elicitation_id=?1 AND purpose='withdrawn'",
            [&id], |r| r.get(0)
        ).unwrap();
        assert_eq!(count, 1);
    }
}
#[tokio::test]
async fn core_withdraw_respects_recorded_owner() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    // Creation admits only Core-owned scopes; model a stored foreign-owned ask.
    f.set_scope_owner(&id, Some("reserved:basal"));
    let before = f.audit(&id);
    assert_eq!(
        f.call(
            &core(),
            "consent.withdraw",
            json!({
                "elicitation_id":id,
                "scope_owner":"reserved:prefrontal",
                "asker":{"owner":"reserved:prefrontal"}
            })
        )
        .await
        .unwrap_err(),
        "elicitation_not_owner"
    );
    assert_eq!(f.audit(&id), before);
    assert_eq!(f.get(&id).await["state"], "pending:head");
}
#[tokio::test]
async fn missing_stored_scope_owner_does_not_authorize_core() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    f.set_scope_owner(&id, None);
    let before = f.audit(&id);
    assert_eq!(
        f.call(&core(), "consent.withdraw", json!({"elicitation_id":id}))
            .await
            .unwrap_err(),
        "elicitation_not_owner"
    );
    assert_eq!(f.audit(&id), before);
    f.ok(
        &stamp("aft", ScopeKind::Head),
        "consent.withdraw",
        json!({"elicitation_id":id}),
    )
    .await;
    assert_eq!(f.audit(&id)["withdrawn_by"], "reserved:aft");
}
#[tokio::test]
async fn core_cannot_withdraw_macos_or_generic_consent() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(
            &stamp("aft", ScopeKind::Head),
            json!({
                "kind":"macos_permission","folder":"/protected","program":"Terminal",
                "steps":"Open System Settings"
            }),
        )
        .await;
    let before = f.audit(&id);
    assert_eq!(
        f.call(&core(), "consent.withdraw", json!({"elicitation_id":id}))
            .await
            .unwrap_err(),
        "elicitation_not_owner"
    );
    assert_eq!(f.audit(&id), before);
    let id = f.ask(&stamp("cerebellum", ScopeKind::Head), json!({
            "kind":"consent","title":"Approve operation","prompt":"Proceed?",
            "options":[{"id":"allow","label":"Allow","effect":"grant"},{"id":"deny","label":"Deny","effect":"decline"}],
            "default":"deny","urgency":"normal","on_expiry":"deny",
            "material_damage":false,"late_execution":"notify_only",
            "target":{"kind":"operation","label":"operation"},
            "expires_in_ms":60000,"args_digest":"hash-generic"
    })).await;
    assert_eq!(
        f.call(&core(), "consent.withdraw", json!({"elicitation_id":id}))
            .await
            .unwrap_err(),
        "elicitation_not_owner"
    );
    assert_eq!(
        f.ok(
            &stamp("cerebellum", ScopeKind::Head),
            "consent.get",
            json!({"elicitation_id":id})
        )
        .await["state"],
        "pending"
    );
}
#[tokio::test]
async fn withdraw_of_answered_ask_returns_record_unchanged() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    f.relay(&id, "deny").await;
    let before = f.audit(&id);
    let reply = f.get(&id).await;
    assert!(reply["answered_uptime_ms"].is_u64(), "{reply}");
    for caller in [core(), stamp("aft", ScopeKind::Head)] {
        assert_eq!(
            f.ok(&caller, "consent.withdraw", json!({"elicitation_id":id}))
                .await,
            reply
        );
        assert_eq!(f.audit(&id), before);
    }
    assert_eq!(before.get("withdrawn_by"), None);
}
#[tokio::test]
async fn idempotent_call_key_survives_settlement_and_restart() {
    let mut f = Fixture::new(true).await;
    let worker = stamp("aft", ScopeKind::Worker);
    let id = f.ask(&worker, request(Some("allow"))).await;
    f.relay(&id, "deny").await;
    *f.runtime.life.lock().unwrap() = ScopeLife::Gone;
    let mut req = request(Some("not_held"));
    req["args_hash"] = json!("changed");
    assert_eq!(f.ask(&worker, req).await, id);
    f.deliver().await;
    let reopened = Handler::new(Options {
        sweep_timer: false,
        data_home: f._dir.path().to_str().unwrap().into(),
        ..Default::default()
    });
    reopened.set_access_runtime(f.runtime.clone());
    let old = std::mem::replace(&mut f.handler, reopened);
    drop(old);
    f.handler.hello_ack(&scratch::ack(&f.path)).await;
    assert_eq!(f.ask(&worker, request(Some("allow"))).await, id);
    assert_eq!(f.get(&id).await["outcome"], "deny");
    assert_eq!(f.audit(&id)["attempts"].as_array().unwrap().len(), 1);
}
#[tokio::test]
async fn no_clock_advance_expires_either_leg() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    f.clock.0.send_replace(1_000_000_000);
    f.handler.timer_tick().await.unwrap();
    assert_eq!(f.get(&id).await["state"], "pending:head");
    f.relay(&id, "escalate").await;
    f.clock.0.send_replace(2_000_000_000);
    f.handler.timer_tick().await.unwrap();
    let record = f.get(&id).await;
    assert_eq!(record["state"], "pending:user");
    assert!(record.get("expires_at_ms").is_none());
}
#[tokio::test]
async fn head_scope_ending_refuses_but_unknown_liveness_waits() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    *f.runtime.life.lock().unwrap() = ScopeLife::Unknown;
    f.handler.timer_tick().await.unwrap();
    assert_eq!(f.get(&id).await["state"], "pending:head");
    *f.runtime.life.lock().unwrap() = ScopeLife::Gone;
    // The session is asked about again after 15 seconds.
    f.clock.0.send_replace(15_999);
    f.handler.timer_tick().await.unwrap();
    assert_eq!(f.get(&id).await["state"], "pending:head");
    f.clock.0.send_replace(16_000);
    f.handler.timer_tick().await.unwrap();
    assert_eq!(f.get(&id).await["outcome"], "access_head_gone");
}

async fn assert_access_asker_gone(kind: ScopeKind, escalate: bool) {
    let f = Fixture::new(true).await;
    let id = f
        .ask(
            &stamp("aft", kind),
            request((kind == ScopeKind::Worker).then_some("allow")),
        )
        .await;
    if escalate {
        f.relay(&id, "escalate").await;
    }
    let pending = f.audit(&id);
    f.deliver().await;
    *f.runtime.asker_life.lock().unwrap() = Ok(ScopeLife::Gone);
    f.handler.timer_tick().await.unwrap();
    f.deliver().await;
    let settled = f.audit(&id);
    assert_eq!(settled["state"], "refused:access_asker_gone");
    assert_eq!(settled["outcome"], "access_asker_gone");
    assert_eq!(settled["settled_at_ms"], 1000);
    assert_eq!(settled["withdrawn_by"], Value::Null);
    assert_eq!(settled["identity"], pending["identity"]);
    {
        let probes = f.runtime.asker_probes.lock().unwrap();
        assert_eq!(probes.len(), 1);
        assert_eq!(json!(probes[0]), pending["identity"]["asker"]);
    }
    let db = rusqlite::Connection::open(&f.path).unwrap();
    let body: String = db
        .query_row(
            "SELECT body_json FROM queued_notices WHERE elicitation_id=?1 AND purpose='settled'",
            [&id],
            |row| row.get(0),
        )
        .unwrap();
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["purpose"], "settled");
    assert_eq!(body["fields"]["outcome"], "access_asker_gone");
    assert_eq!(
        body["asker"]["scope_ref"],
        pending["identity"]["asker"]["scope_ref"]
    );
    if kind == ScopeKind::Worker {
        assert_eq!(body["head"]["scope_ref"], "head-session");
    }
    let pending = f.ok(&phone(), "consent.list_pending", json!({})).await;
    assert!(pending["records"]
        .as_array()
        .unwrap()
        .iter()
        .all(|card| card["elicitationId"] != id));
    f.handler.timer_tick().await.unwrap();
    assert_eq!(f.audit(&id), settled);
    let count: i64 = db
        .query_row(
            "SELECT count(*) FROM access_notices WHERE elicitation_id=?1 AND purpose='settled'",
            [&id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn access_asker_gone_settles_pending_user_and_retracts_surface() {
    assert_access_asker_gone(ScopeKind::Head, false).await;
    assert_access_asker_gone(ScopeKind::Worker, true).await;
}

#[tokio::test]
async fn access_asker_gone_settles_pending_head_and_notifies_head() {
    assert_access_asker_gone(ScopeKind::Worker, false).await;
}

#[tokio::test]
async fn access_asker_gone_retracts_informational_macos_card() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(
            &stamp("aft", ScopeKind::Worker),
            json!({
                "kind":"macos_permission", "folder":"/protected", "program":"Terminal",
                "steps":"Open System Settings"
            }),
        )
        .await;
    *f.runtime.asker_life.lock().unwrap() = Ok(ScopeLife::Gone);
    f.handler.timer_tick().await.unwrap();
    assert_eq!(f.get(&id).await["outcome"], "access_asker_gone");
    let pending = f.ok(&phone(), "consent.list_pending", json!({})).await;
    assert!(pending["records"]
        .as_array()
        .unwrap()
        .iter()
        .all(|card| card["elicitationId"] != id));
    assert!(f.card_notices(&id).is_empty());
}

#[tokio::test]
async fn shared_macos_card_stays_until_the_session_that_asked_last_ends() {
    let f = Fixture::new(true).await;
    let mut ids = Vec::new();
    for session in ["first-session", "second-session"] {
        let mut stamp = stamp("aft", ScopeKind::Head);
        stamp.scope.as_mut().unwrap().scope_ref = session.into();
        let ask = json!({
            "kind":"macos_permission", "folder":"/protected", "program":"Terminal",
            "steps":"Open System Settings"
        });
        ids.push(f.ask(&stamp, ask).await);
    }
    assert_eq!(ids[0], ids[1]);
    let id = &ids[0];
    f.runtime
        .ended_askers
        .lock()
        .unwrap()
        .push("first-session".into());
    f.handler.timer_tick().await.unwrap();
    let card = f.get(id).await;
    assert_eq!(card["state"], "pending:user");
    assert_eq!(card["asker"]["scope_ref"], "second-session");

    f.runtime
        .ended_askers
        .lock()
        .unwrap()
        .push("second-session".into());
    // The card's session is asked about every 15 seconds.
    f.clock.0.send_replace(20_000);
    f.handler.timer_tick().await.unwrap();
    assert_eq!(f.get(id).await["outcome"], "access_asker_gone");
}

#[tokio::test]
async fn a_new_asker_of_a_folder_card_gets_its_own_liveness_check() {
    let f = Fixture::new(true).await;
    let mut session = stamp("aft", ScopeKind::Head);
    let card = json!({"kind":"macos_permission","folder":"/shared","program":"Terminal","steps":"Open Settings"});
    let id = f.ask(&session, card.clone()).await;
    f.handler.timer_tick().await.unwrap();
    session.scope.as_mut().unwrap().scope_epoch += 1;
    assert_eq!(f.ask(&session, card).await, id);
    *f.runtime.asker_life.lock().unwrap() = Ok(ScopeLife::Gone);
    f.handler.timer_tick().await.unwrap();
    f.handler.timer_tick().await.unwrap();
    assert_eq!(f.get(&id).await["outcome"], "access_asker_gone");
}

#[tokio::test(start_paused = true)]
async fn a_late_reply_about_an_ended_session_cannot_close_the_next_sessions_folder_card() {
    let f = Fixture::new(true).await;
    let mut session = stamp("aft", ScopeKind::Head);
    let card = json!({"kind":"macos_permission","folder":"/shared","program":"Terminal","steps":"Open Settings"});
    let id = f.ask(&session, card.clone()).await;
    f.runtime
        .ended_askers
        .lock()
        .unwrap()
        .push(session.scope.as_ref().unwrap().scope_ref.clone());
    *f.runtime.asker_delay.lock().unwrap() = Duration::from_millis(100);
    session.scope.as_mut().unwrap().scope_ref = "next-session".into();
    let (tick, next) = tokio::join!(biased; f.handler.timer_tick(), async {
        assert_eq!(f.runtime.asker_probes.lock().unwrap().len(), 1);
        f.ask(&session, card).await
    });
    tick.unwrap();
    assert_eq!(next, id);
    assert_eq!(f.get(&id).await["state"], "pending:user");
}

#[tokio::test]
async fn open_requests_ask_about_their_sessions_at_once_and_then_every_15_seconds() {
    let f = Fixture::new(true).await;
    let id = f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
    let mut worker = request(Some("allow"));
    worker["call_key"] = json!("worker");
    let worker = f.ask(&stamp("aft", ScopeKind::Worker), worker).await;
    let probes = || {
        (
            f.runtime.asker_probes.lock().unwrap().len(),
            *f.runtime.head_probes.lock().unwrap(),
        )
    };
    let (_, filing) = probes();
    f.handler.timer_tick().await.unwrap();
    assert_eq!(probes(), (2, filing + 1), "with the first tick");
    // A minute in which nothing changes, one tick a second.
    for second in 1..=60 {
        f.clock.0.send_replace(1000 + second * 1000);
        f.handler.timer_tick().await.unwrap();
    }
    let (askers, heads) = probes();
    assert!((8..=10).contains(&askers), "{askers} for two requests");
    assert_eq!(heads - filing, 5);
    assert_eq!(f.get(&id).await["state"], "pending:user");
    assert_eq!(f.get(&worker).await["state"], "pending:head");
    assert_eq!(f.notice_purposes(&id), ["user_ask"]);
    assert_eq!(f.notice_purposes(&worker), ["head_ask"]);
}

#[tokio::test]
async fn the_check_for_ended_sessions_reaches_the_requests_beyond_its_first_page() {
    let f = Fixture::new(true).await;
    for call in 0..17 {
        let mut asked = request(Some("allow"));
        asked["call_key"] = json!(format!("call-{call}"));
        f.ask(&stamp("aft", ScopeKind::Worker), asked).await;
    }
    let filing = *f.runtime.head_probes.lock().unwrap();
    // One pass takes 16 requests, and the next one goes on after them.
    for asked in [16, 17] {
        f.handler.timer_tick().await.unwrap();
        assert_eq!(*f.runtime.head_probes.lock().unwrap() - filing, asked);
    }
}

#[tokio::test]
async fn access_asker_uncertain_keeps_pending_with_bounded_backoff() {
    for life in [Ok(ScopeLife::Unknown), Err("daemon unavailable".into())] {
        let f = Fixture::new(true).await;
        let id = f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
        *f.runtime.asker_life.lock().unwrap() = life;
        f.handler.timer_tick().await.unwrap();
        assert_eq!(f.runtime.asker_probes.lock().unwrap().len(), 1);
        let mut now = 1000;
        for (attempt, delay) in [250, 500, 1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000]
            .into_iter()
            .enumerate()
        {
            f.clock.0.send_replace(now + delay - 1);
            for _ in 0..2 {
                f.handler.timer_tick().await.unwrap();
            }
            assert_eq!(f.runtime.asker_probes.lock().unwrap().len(), attempt + 1);
            now += delay;
            f.clock.0.send_replace(now);
            // A second pass at the same time must still respect the backoff.
            for _ in 0..2 {
                f.handler.timer_tick().await.unwrap();
            }
            assert_eq!(f.runtime.asker_probes.lock().unwrap().len(), attempt + 2);
            assert_eq!(f.get(&id).await["state"], "pending:user");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn slow_heads_do_not_keep_the_last_worker_waiting_forever() {
    let f = Fixture::new(true).await;
    let mut ids = Vec::new();
    for n in 0..5 {
        let mut params = request(Some("allow"));
        params["call_key"] = json!(format!("worker-{n}"));
        ids.push(f.ask(&stamp("aft", ScopeKind::Worker), params).await);
    }
    ids.sort();
    *f.runtime.head_delay.lock().unwrap() = Duration::from_secs(2);
    f.handler.timer_tick().await.unwrap();
    // Let the first four checks age out before the next pass.
    f.clock.0.send_replace(20_000);
    *f.runtime.head_delay.lock().unwrap() = Duration::ZERO;
    *f.runtime.life.lock().unwrap() = ScopeLife::Gone;
    f.handler.timer_tick().await.unwrap();
    assert_eq!(f.get(&ids[4]).await["outcome"], "access_head_gone");
    assert_eq!(f.get(&ids[0]).await["state"], "pending:head");
}

#[tokio::test(start_paused = true)]
async fn access_asker_timeouts_bound_each_probe_and_pass_and_back_off() {
    let f = Fixture::new(true).await;
    let mut ids = Vec::new();
    for n in 0..10 {
        let mut params = request(None);
        params["call_key"] = json!(format!("slow-{n}"));
        ids.push(f.ask(&stamp("aft", ScopeKind::Head), params).await);
    }
    *f.runtime.asker_delay.lock().unwrap() = Duration::from_secs(3600);
    let start = tokio::time::Instant::now();
    f.handler.timer_tick().await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    assert_eq!(f.runtime.asker_probes.lock().unwrap().len(), 4);
    f.handler.timer_tick().await.unwrap();
    assert_eq!(f.runtime.asker_probes.lock().unwrap().len(), 4);
    for (now, count) in [(1250, 8), (1750, 10)] {
        f.clock.0.send_replace(now);
        f.handler.timer_tick().await.unwrap();
        assert_eq!(f.runtime.asker_probes.lock().unwrap().len(), count);
    }
    for id in ids {
        assert_eq!(f.get(&id).await["state"], "pending:user");
    }
}

// Time spent on SQLite writes must not consume the pass budget in this test.
#[tokio::test(start_paused = true)]
async fn access_asker_batch_progress_preserves_other_maintenance_and_unscoped_cards() {
    let f = Fixture::new(true).await;
    let unscoped = f.ask(&local_requester(), consent_card()).await;
    let head_id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    let mut ids = Vec::new();
    for n in 0..38 {
        let mut params = request(None);
        params["call_key"] = json!(format!("batch-{n}"));
        ids.push(f.ask(&stamp("aft", ScopeKind::Head), params).await);
    }
    let mut other_leg = f.audit(&ids[0]);
    other_leg["state"] = json!("pending:future");
    rusqlite::Connection::open(&f.path)
        .unwrap()
        .execute(
            "UPDATE access_asks SET state='pending:future',record_json=?2 WHERE elicitation_id=?1",
            rusqlite::params![ids[0], serde_json::to_string(&other_leg).unwrap()],
        )
        .unwrap();
    *f.runtime.life.lock().unwrap() = ScopeLife::Gone;
    *f.runtime.asker_life.lock().unwrap() = Ok(ScopeLife::Gone);
    for (pass, count) in [(1, 16), (2, 32), (3, 38)] {
        f.handler.timer_tick().await.unwrap();
        // The tick starts the delivery but doesn't wait for it.
        f.deliver().await;
        assert_eq!(
            f.runtime.asker_probes.lock().unwrap().len(),
            count,
            "pass {pass}"
        );
        assert_eq!(f.get(&head_id).await["outcome"], "access_head_gone");
        assert_eq!(
            f.ok(
                &local_requester(),
                "consent.get",
                json!({"elicitation_id":unscoped})
            )
            .await["state"],
            "pending"
        );
        let settled: i64 = rusqlite::Connection::open(&f.path).unwrap().query_row(
            "SELECT count(*) FROM access_notices WHERE purpose='settled' AND status='delivered'",
            [], |row| row.get(0),
        ).unwrap();
        assert_eq!(settled, count as i64 + 1);
    }
    for id in ids {
        assert_eq!(f.get(&id).await["outcome"], "access_asker_gone");
    }
}
#[tokio::test]
async fn no_answer_round_trips_on_both_permission_kinds() {
    let f = Fixture::new(true).await;
    let asker = stamp("aft", ScopeKind::Head);
    for mut body in [
        request(None),
        json!({"kind":"macos_permission","folder":"/protected","program":"Terminal","steps":"Open System Settings"}),
    ] {
        let text = "The task will stay paused.";
        body["no_answer"] = json!(text);
        let id = f.ask(&asker, body.clone()).await;
        let owned = f.get(&id).await;
        assert_eq!(owned["no_answer"], text);
        assert!(owned.get("noAnswer").is_none());
        if body["kind"] == "tool_permission" {
            let awaited = f
                .ok(
                    &asker,
                    "consent.await",
                    json!({"elicitation_id":id,"timeout_ms":0}),
                )
                .await;
            assert_eq!(awaited, owned);
        }
        let operator = f
            .ok(&phone(), "consent.get", json!({"elicitationId":id}))
            .await;
        assert_eq!(operator["noAnswer"], text);
        assert!(operator.get("no_answer").is_none());
        let list = f.ok(&phone(), "consent.list_pending", json!({})).await;
        assert!(list["records"].as_array().unwrap().contains(&operator));

        body["no_answer"] = Value::Null;
        let outcome = f
            .handler
            .handle_stamped(
                &asker,
                &serde_json::to_vec(&json!({"method":"consent.request","params":body})).unwrap(),
            )
            .await;
        let HandlerOutcome::Error { code, message } = outcome else {
            panic!("expected invalid no_answer: {outcome:?}");
        };
        assert_eq!(code, "elicitation_invalid_request");
        assert!(message.contains("no_answer"));
    }
}

#[tokio::test]
async fn applies_to_round_trips_on_both_permission_kinds() {
    let f = Fixture::new(true).await;
    let asker = stamp("aft", ScopeKind::Head);
    for mut body in [
        request(None),
        json!({"kind":"macos_permission","folder":"/protected","program":"Terminal","steps":"Open System Settings"}),
    ] {
        body["applies_to"] = json!("every_computer");
        let id = f.ask(&asker, body.clone()).await;
        assert_eq!(f.get(&id).await["applies_to"], "every_computer");
        let operator = f
            .ok(&phone(), "consent.get", json!({"elicitationId":id}))
            .await;
        assert_eq!(operator["appliesTo"], "every_computer");
        assert!(operator.get("applies_to").is_none());

        body["applies_to"] = Value::Null;
        let outcome = f
            .handler
            .handle_stamped(
                &asker,
                &serde_json::to_vec(&json!({"method":"consent.request","params":body})).unwrap(),
            )
            .await;
        let HandlerOutcome::Error { code, message } = outcome else {
            panic!("expected invalid applies_to: {outcome:?}");
        };
        assert_eq!(code, "elicitation_invalid_request");
        assert!(message.contains("applies_to"));
    }
}

#[tokio::test]
async fn macos_cards_are_informational_and_deduplicate_open_folder_program() {
    let f = Fixture::new(true).await;
    let asker = stamp("aft", ScopeKind::Head);
    let req = json!({"kind":"macos_permission","folder":"/protected","program":"Terminal","steps":"Open System Settings"});
    let id = f.ask(&asker, req.clone()).await;
    assert_eq!(f.ask(&asker, req.clone()).await, id);
    let card = f
        .ok(&phone(), "consent.get", json!({"elicitationId":id}))
        .await;
    assert_eq!(card["options"], json!([]));
    assert!(card.get("default").is_none());
    assert_eq!(
        f.ok(
            &phone(),
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once"})
        )
        .await["ok"],
        false
    );
    assert_eq!(
        f.call(
            &asker,
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":0})
        )
        .await
        .unwrap_err(),
        "access_informational"
    );
    f.ok(&asker, "consent.withdraw", json!({"elicitation_id":id}))
        .await;
    assert_ne!(f.ask(&asker, req.clone()).await, id);
    let other = Fixture::new(false).await;
    assert_eq!(
        other
            .call(&asker, "consent.request", req)
            .await
            .unwrap_err(),
        "access_macos_only"
    );
}

#[tokio::test]
async fn await_is_read_only_reawaitable_and_wakes_on_settlement() {
    let f = Fixture::new(true).await;
    let asker = stamp("aft", ScopeKind::Head);
    let id = f.ask(&asker, request(None)).await;
    let before = f.audit(&id);
    for _ in 0..2 {
        assert_eq!(
            f.ok(
                &asker,
                "consent.await",
                json!({"elicitationId":id,"timeout_ms":0})
            )
            .await["state"],
            "pending:user"
        );
    }
    assert_eq!(f.audit(&id), before);
    let mut registered = f.hook.0.subscribe();
    registered.borrow_and_update();
    let h = f.handler.clone();
    let wait_id = id.clone();
    let wait_asker = asker.clone();
    let waiting = tokio::spawn(async move {
        h.handle_stamped(&wait_asker,&serde_json::to_vec(&json!({"method":"consent.await","params":{"elicitation_id":wait_id,"timeout_ms":5000}})).unwrap()).await
    });
    registered.changed().await.unwrap();
    f.ok(
        &phone(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"allow_once"}),
    )
    .await;
    let reply = tokio::time::timeout(std::time::Duration::from_secs(2), waiting)
        .await
        .unwrap()
        .unwrap();
    let HandlerOutcome::Response(bytes) = reply else {
        panic!("await response required")
    };
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["result"]["outcome"],
        "allow_once"
    );
    assert_eq!(
        f.ok(
            &asker,
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":5000})
        )
        .await["outcome"],
        "allow_once"
    );
}
#[tokio::test]
async fn await_bound_returns_pending_without_mutation() {
    let f = Fixture::new(true).await;
    let asker = stamp("aft", ScopeKind::Head);
    let id = f.ask(&asker, request(None)).await;
    let before = f.audit(&id);
    let mut registered = f.hook.0.subscribe();
    let h = f.handler.clone();
    let wait_id = id.clone();
    let waiting = tokio::spawn(async move {
        h.handle_stamped(&asker,&serde_json::to_vec(&json!({"method":"consent.await","params":{"elicitation_id":wait_id,"timeout_ms":10}})).unwrap()).await
    });
    registered.changed().await.unwrap();
    f.clock.0.send_replace(1010);
    let HandlerOutcome::Response(bytes) =
        tokio::time::timeout(std::time::Duration::from_secs(2), waiting)
            .await
            .unwrap()
            .unwrap()
    else {
        panic!("await response required")
    };
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["result"]["state"],
        "pending:user"
    );
    assert_eq!(f.audit(&id), before);
}
#[tokio::test]
async fn notice_wire_is_structured_and_deduplicated() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("not_held")))
        .await;
    f.deliver().await;
    let notices = f.runtime.notices.lock().unwrap().clone();
    assert_eq!(notices.len(), 1);
    assert_eq!(
        notices[0],
        json!({"elicitation_id":id,"purpose":"head_ask","asker":{"scope_ref":"Worker-session","scope_epoch":3},"head":{"scope_ref":"head-session","scope_epoch":7},"fields":{"tool":"bash","operation":"exec","paths":["/tmp/work"],"command":"pwd","reason":"Inspect the folder","head_policy":"not_held","answers":["deny","escalate"]}})
    );
    f.deliver().await;
    assert_eq!(f.runtime.notices.lock().unwrap().len(), 1);
    f.relay(&id, "escalate").await;
    f.deliver().await;
    assert_eq!(f.runtime.notices.lock().unwrap()[1]["purpose"], "escalated");
    f.ok(
        &phone(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"deny","note":"No"}),
    )
    .await;
    f.deliver().await;
    let notices = f.runtime.notices.lock().unwrap();
    assert_eq!(
        notices[2]["fields"],
        json!({"outcome":"deny","answered_by":"user","note":"No"})
    );
}
#[tokio::test]
async fn user_ask_and_withdrawn_notices_use_stamped_targets() {
    let f = Fixture::new(true).await;
    let id = f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
    f.deliver().await;
    assert_eq!(f.runtime.notices.lock().unwrap()[0]["purpose"], "user_ask");
    assert!(f.runtime.notices.lock().unwrap()[0].get("head").is_none());
    f.ok(
        &stamp("aft", ScopeKind::Head),
        "consent.withdraw",
        json!({"elicitation_id":id}),
    )
    .await;
    f.deliver().await;
    assert_eq!(f.runtime.notices.lock().unwrap()[1]["purpose"], "withdrawn");
    assert_eq!(f.runtime.notices.lock().unwrap()[1]["fields"], json!({}));
}
#[tokio::test]
async fn notice_missing_head_refuses_without_retry() {
    for refusal in ["unknown_session", "session_not_live"] {
        let f = Fixture::new(true).await;
        f.runtime
            .replies
            .lock()
            .unwrap()
            .push(NoticeResult::Refused(refusal.into()));
        let id = f
            .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
            .await;
        f.deliver().await;
        assert_eq!(f.get(&id).await["outcome"], "access_head_gone");
        f.deliver().await;
        let notices = f.runtime.notices.lock().unwrap();
        assert_eq!(
            notices
                .iter()
                .filter(|n| n["purpose"] == "head_ask")
                .count(),
            1
        );
        assert!(notices.iter().any(|n| n["purpose"] == "settled"));
    }
}
#[tokio::test]
async fn notice_missing_settled_session_records_unclaimed() {
    for refusal in ["unknown_session", "session_not_live"] {
        let f = Fixture::new(true).await;
        let id = f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
        f.deliver().await;
        f.runtime
            .replies
            .lock()
            .unwrap()
            .push(NoticeResult::Refused(refusal.into()));
        f.ok(
            &phone(),
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once"}),
        )
        .await;
        f.deliver().await;
        assert_eq!(f.audit(&id)["unclaimed"], true);
        f.deliver().await;
        assert_eq!(f.runtime.notices.lock().unwrap().len(), 2);
        assert_eq!(f.get(&id).await["outcome"], "allow_once");
    }
}
#[tokio::test]
async fn notice_defects_do_not_retry_or_change_ask() {
    for refusal in ["unauthorized_caller", "invalid_params"] {
        let f = Fixture::new(true).await;
        f.runtime
            .replies
            .lock()
            .unwrap()
            .push(NoticeResult::Refused(refusal.into()));
        let id = f
            .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
            .await;
        f.deliver().await;
        f.clock.0.send_replace(100_000);
        f.deliver().await;
        assert_eq!(f.get(&id).await["state"], "pending:head");
        assert_eq!(f.runtime.notices.lock().unwrap().len(), 1);
        let db = rusqlite::Connection::open(&f.path).unwrap();
        assert_eq!(
            db.query_row(
                "SELECT last_error FROM access_notices WHERE elicitation_id=?1",
                [&id],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
            refusal
        );
    }
}
#[tokio::test]
async fn notice_transport_retries_with_backoff_without_blocking_state() {
    let f = Fixture::new(true).await;
    f.runtime
        .replies
        .lock()
        .unwrap()
        .push(NoticeResult::Transport("core unavailable".into()));
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    f.deliver().await;
    assert_eq!(f.get(&id).await["state"], "pending:head");
    f.clock.0.send_replace(1249);
    f.deliver().await;
    assert_eq!(f.runtime.notices.lock().unwrap().len(), 1);
    f.clock.0.send_replace(1250);
    f.deliver().await;
    assert_eq!(f.runtime.notices.lock().unwrap().len(), 2);
    f.deliver().await;
    assert_eq!(f.runtime.notices.lock().unwrap().len(), 2);
    assert_eq!(f.relay(&id, "allow_once").await["ok"], true);
}
#[tokio::test(start_paused = true)]
async fn a_bounded_wait_ends_in_time_when_the_clock_is_set_back() {
    let f = Fixture::new(true).await;
    let aft = stamp("aft", ScopeKind::Head);
    let request_id = f.ask(&aft, request(None)).await;
    let card = f.ask(&local_requester(), consent_card()).await;
    for (caller, id) in [(aft, request_id), (local_requester(), card)] {
        let started = tokio::time::Instant::now();
        let clock = f.clock.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            clock.0.send_modify(|now| *now -= 100);
        });
        let record = f
            .ok(
                &caller,
                "consent.await",
                json!({"elicitation_id":id,"timeout_ms":20_000}),
            )
            .await;
        assert!(record["state"].as_str().unwrap().starts_with("pending"));
        assert_eq!(started.elapsed(), Duration::from_secs(20));
    }
}
#[tokio::test]
async fn an_outage_noted_by_a_clock_that_was_ahead_ends_when_it_is_corrected() {
    let f = Fixture::new(true).await;
    f.clock.0.send_replace(100_000_000);
    f.runtime
        .replies
        .lock()
        .unwrap()
        .push(NoticeResult::Transport("starting".into()));
    f.ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    f.deliver().await;
    assert_eq!(f.runtime.notices.lock().unwrap().len(), 1);
    f.clock.0.send_replace(100_000_000 - 3 * 60 * 60 * 1000);
    f.handler.timer_tick().await.unwrap();
    f.deliver().await;
    assert_eq!(f.runtime.notices.lock().unwrap().len(), 2);
}
#[tokio::test]
async fn an_unanswered_notice_makes_all_notices_wait_together() {
    let f = Fixture::new(true).await;
    *f.runtime.replies.lock().unwrap() = vec![NoticeResult::Transport("not installed".into()); 3];
    let mut ids = Vec::new();
    for n in 0..20 {
        let mut params = request(Some("allow"));
        params["call_key"] = json!(format!("outage-{n}"));
        ids.push(f.ask(&stamp("aft", ScopeKind::Worker), params).await);
    }
    f.deliver().await;
    let calls = || f.runtime.notices.lock().unwrap().len();
    assert_eq!(calls(), 1, "nobody answered, so the other 19 aren't tried");
    // The waiting time grows once for all of them.
    for (now, expected) in [(1249, 1), (1250, 2), (1749, 2), (1750, 3), (2749, 3)] {
        f.clock.0.send_replace(now);
        f.deliver().await;
        assert_eq!(calls(), expected, "at {now}");
    }
    f.clock.0.send_replace(2750);
    f.deliver().await;
    let notices = f.runtime.notices.lock().unwrap();
    let delivered: Vec<_> = notices[3..]
        .iter()
        .map(|notice| notice["elicitation_id"].as_str().unwrap())
        .collect();
    assert_eq!(delivered, ids, "all of them, in their order, at once");
}
#[tokio::test]
async fn a_notice_core_cannot_handle_does_not_hold_up_the_others() {
    let f = Fixture::new(true).await;
    *f.runtime.replies.lock().unwrap() = vec![NoticeResult::Failed("store_busy".into()); 2];
    let mut ids = Vec::new();
    for n in 0..3 {
        let mut params = request(Some("allow"));
        params["call_key"] = json!(format!("bad-{n}"));
        ids.push(f.ask(&stamp("aft", ScopeKind::Worker), params).await);
        if n == 0 {
            f.deliver().await;
        }
    }
    let status = |id: &str| f.card_notices(id)[0].1.clone();
    f.deliver().await;
    assert_eq!(status(&ids[0]), "pending");
    // The second one failed too, and the third was still delivered.
    assert_eq!(status(&ids[1]), "pending");
    assert_eq!(status(&ids[2]), "delivered");
    f.clock.0.send_replace(1249);
    f.deliver().await;
    assert_eq!(f.runtime.notices.lock().unwrap().len(), 3);
    f.clock.0.send_replace(1250);
    f.deliver().await;
    assert_eq!(status(&ids[0]), "delivered");
    assert_eq!(status(&ids[1]), "delivered");
}
#[tokio::test]
async fn a_silent_core_does_not_stop_the_maintenance_tick() {
    let f = Fixture::new(true).await;
    *f.runtime.silent.lock().unwrap() = true;
    let id = f.ask(&local_requester(), consent_card()).await;
    let tick = || async {
        tokio::time::timeout(Duration::from_secs(5), f.handler.timer_tick())
            .await
            .expect("the tick must not wait for core")
            .unwrap();
        tokio::task::yield_now().await;
    };
    tick().await;
    assert_eq!(f.runtime.notices.lock().unwrap().len(), 1);
    f.clock.0.send_replace(61_000);
    tick().await;
    tick().await;
    let state: String = rusqlite::Connection::open(&f.path)
        .unwrap()
        .query_row(
            "SELECT state FROM elicitation_records WHERE elicitation_id=?1",
            [&id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(state, "expired");
    assert_eq!(
        f.runtime.notices.lock().unwrap().len(),
        1,
        "never a second pass beside the first"
    );
}
#[tokio::test]
async fn a_closing_notice_is_given_up_after_a_day_and_an_open_request_never() {
    let f = Fixture::new(true).await;
    *f.runtime.replies.lock().unwrap() = vec![NoticeResult::Transport("offline".into()); 50];
    let card = f.ask(&local_requester(), consent_card()).await;
    let open = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    f.ok(
        &phone(),
        "consent.answer",
        json!({"elicitationId":card,"choiceId":"deny"}),
    )
    .await;
    let status = |id: &str| f.card_notices(id).last().unwrap().1.clone();
    let day = 86_400_000;
    for (now, expected) in [(1000 + day - 1, "pending"), (1000 + day, "undelivered")] {
        f.clock.0.send_replace(now);
        f.handler.timer_tick().await.unwrap();
        assert_eq!(status(&card), expected, "at {now}");
        assert_eq!(status(&open), "pending");
    }
    f.clock.0.send_replace(100 * day);
    f.runtime.replies.lock().unwrap().clear();
    f.deliver().await;
    assert_eq!(status(&open), "delivered");
}
#[tokio::test]
async fn notice_other_missing_sessions_do_not_retry_or_settle() {
    for purpose in ["user_ask", "escalated", "withdrawn"] {
        let f = Fixture::new(true).await;
        let worker = purpose == "escalated";
        if purpose == "user_ask" {
            f.runtime
                .replies
                .lock()
                .unwrap()
                .push(NoticeResult::Refused("unknown_session".into()));
        }
        let id = f
            .ask(
                &stamp(
                    "aft",
                    if worker {
                        ScopeKind::Worker
                    } else {
                        ScopeKind::Head
                    },
                ),
                request(if worker { Some("allow") } else { None }),
            )
            .await;
        f.deliver().await;
        if purpose != "user_ask" {
            f.runtime
                .replies
                .lock()
                .unwrap()
                .push(NoticeResult::Refused("session_not_live".into()));
            if worker {
                f.relay(&id, "escalate").await;
            } else {
                f.ok(
                    &stamp("aft", ScopeKind::Head),
                    "consent.withdraw",
                    json!({"elicitation_id":id}),
                )
                .await;
            }
            f.deliver().await;
        }
        let count = f.runtime.notices.lock().unwrap().len();
        f.clock.0.send_replace(100_000);
        f.deliver().await;
        assert_eq!(f.runtime.notices.lock().unwrap().len(), count);
        assert_eq!(f.audit(&id)["unclaimed"], false);
        assert_eq!(
            f.get(&id).await["state"],
            if purpose == "withdrawn" {
                "refused:access_withdrawn"
            } else {
                "pending:user"
            }
        );
    }
}

#[tokio::test]
async fn unauthorized_access_answers_never_write_audit() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    let unauthorized = Stamp::from_principal(Some(&Principal::Direct));
    let before = f.audit(&id);
    for params in [
        json!({"elicitation_id":id,"answer":"deny","raw":"private body"}),
        json!({"elicitation_id":id,"answer":"deny"}),
    ] {
        let result = f.call(&unauthorized, "consent.answer", params).await;
        assert_eq!(
            f.audit(&id),
            before,
            "unauthorized answer must not touch audit"
        );
        assert_eq!(result.unwrap_err(), "elicitation_operator_required");
    }
}

#[tokio::test]
async fn malformed_attempts_and_audit_survive_retention_sweep() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    for params in [
        json!({"elicitation_id":id,"answer":"deny","answered_by":{"scope_ref":"head-session","scope_epoch":7}}),
        json!({"elicitation_id":id,"answer":"deny","note":"two\nlines","answered_by":head()}),
    ] {
        assert_eq!(
            f.call(&core(), "consent.answer", params).await.unwrap_err(),
            "elicitation_invalid_request"
        );
    }
    f.relay(&id, "deny").await;
    f.clock.0.send_replace(1_000_000_000);
    f.handler.timer_tick().await.unwrap();
    let audit = f.audit(&id);
    assert_eq!(audit["attempts"].as_array().unwrap().len(), 3);
    assert_eq!(
        audit["attempts"][0]["result"],
        "elicitation_invalid_request"
    );
    assert!(audit["attempts"][0].get("malformed_params").is_none());
    assert!(audit["attempts"][0]["params_bytes"].as_u64().unwrap() > 0);
    assert_eq!(audit["identity"]["harness"], "test-harness");
    assert_eq!(audit["outcome"], "deny");
}

#[tokio::test]
async fn access_audit_is_bounded_and_preserves_escalating_head() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    f.relay(&id, "escalate").await;
    for _ in 0..40 {
        let _ = f
            .call(
                &phone(),
                "consent.answer",
                json!({"elicitationId":id,"choiceId":"private-invalid-choice"}),
            )
            .await;
    }
    let audit = f.audit(&id);
    assert_eq!(audit["attempts"].as_array().unwrap().len(), 32);
    assert_eq!(audit["attempts_dropped"], 9);
    assert!(!audit.to_string().contains("private-invalid-choice"));
    assert_eq!(f.relay(&id, "deny").await["ok"], true);
    assert_eq!(f.audit(&id)["attempts"].as_array().unwrap().len(), 32);
    assert_eq!(f.audit(&id)["attempts_dropped"], 10);
}
#[tokio::test]
async fn concurrent_answers_compare_and_set_one_settlement() {
    let f = Fixture::new(true).await;
    let id = f.ask(&stamp("aft", ScopeKind::Head), request(None)).await;
    let operator = phone();
    let (first, second) = tokio::join!(
        f.ok(
            &operator,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once"})
        ),
        f.ok(
            &operator,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"deny"})
        )
    );
    assert_ne!(first["ok"], second["ok"]);
    assert_eq!(f.audit(&id)["attempts"].as_array().unwrap().len(), 2);
    let db = rusqlite::Connection::open(&f.path).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM access_notices WHERE elicitation_id=?1 AND purpose='settled'",
            [id],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
}

#[tokio::test]
async fn head_leg_stays_hidden_and_settled_user_leg_remains_readable() {
    let f = Fixture::new(true).await;
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    assert_eq!(f.notice_purposes(&id), ["head_ask"]);
    assert_eq!(
        f.call(&phone(), "consent.get", json!({"elicitationId":id}))
            .await
            .unwrap_err(),
        "elicitation_not_found"
    );
    f.relay(&id, "deny").await;
    assert_eq!(f.notice_purposes(&id), ["head_ask", "settled"]);
    assert_eq!(
        f.call(&phone(), "consent.get", json!({"elicitationId":id}))
            .await
            .unwrap_err(),
        "elicitation_not_found"
    );
    let mut req = request(Some("allow"));
    req["call_key"] = json!("escalated-call");
    let id = f.ask(&stamp("aft", ScopeKind::Worker), req).await;
    f.relay(&id, "escalate").await;
    assert_eq!(f.notice_purposes(&id), ["head_ask", "escalated"]);
    f.ok(
        &phone(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"deny"}),
    )
    .await;
    assert_eq!(f.notice_purposes(&id), ["head_ask", "escalated", "settled"]);
    assert_eq!(
        f.ok(&phone(), "consent.get", json!({"elicitationId":id}))
            .await["state"],
        "answered"
    );
}

#[tokio::test]
async fn permission_phone_pages_and_request_bodies_obey_shared_byte_budgets() {
    let f = Fixture::new(true).await;
    let asker = stamp("aft", ScopeKind::Head);
    let mut oversized = request(None);
    oversized["pattern"] = json!("p".repeat(1_310_720));
    assert_eq!(
        f.call(&asker, "consent.request", oversized)
            .await
            .unwrap_err(),
        "elicitation_request_too_large"
    );
    for n in 0..4 {
        let mut req = read_request(None);
        req["call_key"] = json!(format!("large-{n}"));
        req["pattern"] = json!("p".repeat(1_000_000));
        f.ask(&asker, req).await;
    }
    let mut params = json!({});
    let mut seen = std::collections::HashSet::new();
    for page_number in 0..4 {
        let page = f.ok(&phone(), "consent.list_pending", params).await;
        // Plain-text facts repeat the pattern, so these larger phone cards fit
        // one per page without truncating the requested permission scope.
        assert_eq!(page["records"].as_array().unwrap().len(), 1);
        assert!(serde_json::to_vec(&page).unwrap().len() < 3 * 1024 * 1024);
        let card = &page["records"][0];
        assert!(card.get("expiresAtMs").is_none());
        assert!(seen.insert(card["elicitationId"].as_str().unwrap().to_owned()));
        assert_eq!(card["pattern"], "p".repeat(1_000_000));
        assert_eq!(
            card["facts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|fact| fact["label"] == "Covers")
                .unwrap()["value"],
            "p".repeat(1_000_000)
        );
        if page_number == 3 {
            assert!(page.get("continuation").is_none());
        } else {
            assert!(page["continuation"].is_object());
            assert_eq!(page["continuation"]["created_at_ms"], card["createdAtMs"]);
            assert!(page["continuation"].get("expires_at_ms").is_none());
        }
        params = json!({"continuation": page["continuation"]});
    }
    assert_eq!(seen.len(), 4);
}

/// Collects consent.watch_pending items for the permission-ask watch test.
struct WatchItems {
    items: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    unsubscribed: watch::Sender<bool>,
}
#[async_trait]
impl ck_cingulate::WatchSink for WatchItems {
    async fn emit(&self, item: Vec<u8>) -> Result<(), String> {
        self.items.send(item).map_err(|error| error.to_string())
    }
    async fn ended(&self) {
        let _ = self.unsubscribed.subscribe().wait_for(|done| *done).await;
    }
}

async fn next_item(received: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) -> Value {
    let item = tokio::time::timeout(std::time::Duration::from_secs(5), received.recv())
        .await
        .expect("watch item within 5 s")
        .unwrap();
    serde_json::from_slice(&item).unwrap()
}

#[tokio::test]
async fn permission_asks_stream_on_the_phone_watch_once_they_reach_the_user() {
    let f = Fixture::new(true).await;
    let (items, mut received) = tokio::sync::mpsc::unbounded_channel();
    let sink = Arc::new(WatchItems {
        items,
        unsubscribed: watch::channel(false).0,
    });
    let watch = tokio::spawn({
        let (handler, sink) = (f.handler.clone(), sink.clone());
        async move {
            let body = br#"{"method":"consent.watch_pending","params":{}}"#;
            handler
                .handle_watch_stamped(&phone(), body, sink.as_ref())
                .await
        }
    });
    assert_eq!(next_item(&mut received).await, json!({"type":"reread"}));
    let id = f
        .ask(&stamp("aft", ScopeKind::Worker), request(Some("allow")))
        .await;
    // On the head leg the phone cannot read the ask, so it is not shown.
    let item = next_item(&mut received).await;
    assert_eq!(item["type"], "removed");
    assert_eq!(item["elicitation_id"], json!(id));
    f.relay(&id, "escalate").await;
    let item = next_item(&mut received).await;
    assert_eq!(item["type"], "changed");
    assert_eq!(
        item["card"],
        f.ok(&phone(), "consent.get", json!({"elicitationId":id}))
            .await
    );
    assert_eq!(item["card"]["state"], "pending");
    f.ok(
        &phone(),
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"allow_once"}),
    )
    .await;
    let answered = next_item(&mut received).await;
    assert_eq!(answered["card"]["state"], "answered");
    assert_eq!(answered["card"]["answeredChoiceId"], "allow_once");
    assert_eq!(
        answered["card"],
        f.ok(&phone(), "consent.get", json!({"elicitationId":id}))
            .await
    );
    sink.unsubscribed.send_replace(true);
    assert_eq!(watch.await.unwrap(), HandlerOutcome::Streamed);
}

#[tokio::test]
async fn agent_coordination_hears_which_cards_still_wait_for_the_person() {
    let f = Fixture::new(true).await;
    let open = |ids: Vec<String>| {
        let f = &f;
        async move {
            f.ok(&core(), "consent.open_cards", json!({ "ids": ids }))
                .await["open"]
                .clone()
        }
    };
    let worker = stamp("aft", ScopeKind::Worker);
    let asked = f.ask(&worker, request(Some("allow"))).await;
    let mut card = consent_card();
    card["expires_in_ms"] = json!(60_000);
    let filed = f.ask(&stamp("plexus", ScopeKind::Head), card).await;
    let ids = || vec![filed.clone(), "el_unknown".into(), asked.clone()];
    let deadline = *f.clock.0.borrow() + 60_000;
    let waits = json!({"id":filed, "expires_at_ms":deadline});

    // The worker's question waits for its own agent, not for the person.
    assert_eq!(open(ids()).await, json!([waits]));
    assert_eq!(f.relay(&asked, "escalate").await["ok"], true);
    assert_eq!(open(ids()).await, json!([waits, {"id":asked}]));

    let mut other = consent_card();
    other["prompt"] = json!("Another question?");
    let other = f.ask(&stamp("plexus", ScopeKind::Head), other).await;
    let all = || vec![filed.clone(), asked.clone(), other.clone()];
    assert_eq!(open(all()).await.as_array().unwrap().len(), 3);
    for answered in [&asked, &other] {
        let answer = json!({"elicitationId":answered, "choiceId":"deny"});
        f.ok(&phone(), "consent.answer", answer).await;
    }
    assert_eq!(open(all()).await, json!([waits]));
    f.clock.0.send_replace(deadline);
    assert_eq!(open(ids()).await, json!([]));

    let one = json!({"ids":[filed]});
    for other in [
        stamp("aft", ScopeKind::Head),
        stamp("prefrontal", ScopeKind::Head),
        phone(),
        local_requester(),
        Stamp::from_principal(Some(&principal("plexus"))),
    ] {
        let refused = f.call(&other, "consent.open_cards", one.clone()).await;
        assert_eq!(refused.unwrap_err(), "elicitation_requester_refused");
    }
    let many: Vec<_> = (0..65).map(|id| format!("el_{id}")).collect();
    for wrong in [
        json!({}),
        json!({"ids":[]}),
        json!({"ids":["a","a"]}),
        json!({"ids":[7]}),
        json!({"ids":[""]}),
        json!({"ids":many}),
        json!({"ids":["a"], "kind":"consent"}),
    ] {
        let refused = f.call(&core(), "consent.open_cards", wrong.clone()).await;
        assert_eq!(
            refused.unwrap_err(),
            "elicitation_invalid_request",
            "{wrong}"
        );
    }
}
