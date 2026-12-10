use super::*;
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    scope::{
        FederatedAttributes, FederatedPeerClass, ParentState, ScopeAttributes, ScopeKind,
        ScopeStamp,
    },
    BindIdentity, RouteTarget,
};
use tokio::sync::mpsc;

const APP_FINGERPRINT: &str = "fedca9876543210bfedca9876543210b";

struct FixedClock;

#[async_trait]
impl Clock for FixedClock {
    fn now_ms(&self) -> i64 {
        1_700_000_000_000
    }
    async fn sleep_until(&self, _: i64) {
        std::future::pending().await
    }
}

struct AgentResolver;

#[async_trait]
impl Resolver for AgentResolver {
    async fn resolve(&self, _: &str) -> Result<Option<ResolvedAgent>, String> {
        Ok(Some(ResolvedAgent {
            name: Some("Test agent".into()),
            retired: false,
        }))
    }
}

fn requester(module: &str, agent: &str) -> Stamp {
    Stamp {
        principal: Some(format!("reserved:{module}")),
        scope: Some(
            serde_json::from_value(json!({
                "owner":{"kind":"reserved","module_id":"prefrontal-core"},
                "ref":"H","scope_epoch":7,"kind":"head",
                "attributes":{"agent_id":agent},"owner_authorized":true
            }))
            .unwrap(),
        ),
        carried_agent_id: agent.into(),
        ..Stamp::default()
    }
}

fn local_bind() -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(1, 1),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new("local-desktop", "untrusted-session"),
    )
    .with_principal(Principal::Direct)
}

fn desktop() -> Stamp {
    Stamp::from_bind(&local_bind().with_peer(
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
    ))
}

fn other_desktop_app() -> Stamp {
    Stamp::from_bind(&local_bind().with_peer(
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("other-desktop", 5))),
    ))
}

fn paired_app_bind() -> RouteBindRequest {
    let mut bind = local_bind().with_principal(Principal::Reserved {
        module_id: "callosum".into(),
    });
    bind.identity = BindIdentity::new(format!("fed-app:{APP_FINGERPRINT}"), "untrusted-session");
    bind
}

fn paired_app() -> Stamp {
    Stamp::from_bind(&paired_app_bind())
}

async fn handler() -> (Handler, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let handler = Handler::new(Options {
        sweep_timer: false,
        clock: Arc::new(FixedClock),
        resolver: Arc::new(AgentResolver),
        ..Options::default()
    });
    handler
        .hello_ack(&ModuleHelloAckBody {
            negotiated_ver: 1,
            subc_ops: vec![],
            subc_capabilities: vec![],
            storage: Some(
                serde_json::to_value(storage_descriptor(None, dir.path().to_str().unwrap()))
                    .unwrap(),
            ),
            machine_id: None,
            resume_token: None,
        })
        .await;
    (handler, dir)
}

async fn ordinary_card(handler: &Handler) -> String {
    file_card(
        handler,
        &Stamp::from_principal(Some(&Principal::Direct)),
        ordinary_request(),
    )
    .await
}

fn ordinary_request() -> Value {
    serde_json::from_str(include_str!(
        "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
    ))
    .unwrap()
}

async fn file_card(handler: &Handler, filer: &Stamp, request: Value) -> String {
    handler
        .dispatch(filer, "consent.request", request)
        .await
        .unwrap()["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned()
}

struct PendingSink(mpsc::UnboundedSender<Value>);

#[async_trait]
impl pending_watch::WatchSink for PendingSink {
    async fn emit(&self, item: Vec<u8>) -> Result<(), String> {
        self.0
            .send(serde_json::from_slice(&item).unwrap())
            .map_err(|error| error.to_string())
    }

    async fn ended(&self) {
        self.0.closed().await;
    }
}

async fn pending_cursor(handler: &Handler) -> Value {
    let page = handler
        .with_store(|store| store.changes_after(i64::MAX, 1))
        .await
        .unwrap();
    json!({"instance":page.instance,"version":page.head})
}

async fn first_pending_change(handler: &Handler, stamp: &Stamp, params: Value) -> Value {
    let body =
        serde_json::to_vec(&json!({"method":"consent.watch_pending","params":params})).unwrap();
    let (send, mut frames) = mpsc::unbounded_channel();
    let watch = async move {
        handler
            .handle_watch_stamped(stamp, &body, &PendingSink(send))
            .await
    };
    let (outcome, item) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(watch, async move { frames.recv().await })
    })
    .await
    .expect("watch must replay a change and close when unsubscribed");
    assert_eq!(outcome, HandlerOutcome::Streamed);
    item.expect("watch must emit a change")
}

#[tokio::test]
async fn paired_app_lists_watches_and_answers_an_ordinary_card() {
    assert_paired_app_can_answer(paired_app(), APP_FINGERPRINT).await;
}

#[tokio::test]
async fn federated_app_uses_the_stamped_class_and_fingerprint() {
    let fingerprint = "a".repeat(32);
    let mut bind = paired_app_bind();
    bind.identity.harness = format!("fed-computer:{APP_FINGERPRINT}");
    let scope = ScopeStamp::new(
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        "paired-app",
        1,
        ScopeKind::Federated,
    )
    .with_attributes(
        ScopeAttributes::new().with_federated(Some(FederatedAttributes::new(
            FederatedPeerClass::App,
            fingerprint.clone(),
            "pairing-invented-1".into(),
            "Example Desktop".into(),
        ))),
    )
    .with_parent_state(Some(ParentState::Linked));
    assert_paired_app_can_answer(Stamp::from_bind(&bind.with_scope(scope)), &fingerprint).await;
}

async fn assert_paired_app_can_answer(stamp: Stamp, fingerprint: &str) {
    let (handler, _dir) = handler().await;
    let cursor = pending_cursor(&handler).await;
    let id = ordinary_card(&handler).await;
    let list = handler
        .dispatch(&stamp, "consent.list_pending", json!({}))
        .await
        .expect("paired Alfonso Desktop can list pending cards");
    assert_eq!(list["records"][0]["elicitationId"], id);
    let change = first_pending_change(&handler, &stamp, json!({"cursor":cursor})).await;
    assert_eq!(change["type"], "changed");
    assert_eq!(change["card"]["elicitationId"], id);

    let answer = handler
        .dispatch(
            &stamp,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once"}),
        )
        .await
        .unwrap();
    assert_eq!(answer["ok"], true);
    assert_eq!(answer["elicitation"]["answeredDevice"], fingerprint);
    assert_eq!(answer["elicitation"]["answeredChoiceId"], "allow_once");
}

#[tokio::test]
async fn paired_app_can_see_and_decline_but_cannot_supply_required_presence() {
    let (handler, _dir) = handler().await;
    let mut request = ordinary_request();
    request["require_presence"] = json!(true);
    let id = file_card(
        &handler,
        &Stamp::from_principal(Some(&Principal::Direct)),
        request,
    )
    .await;
    let app = paired_app();
    let card = handler
        .dispatch(&app, "consent.get", json!({"elicitationId":id}))
        .await
        .unwrap();
    assert_eq!(card["requirePresence"], true);
    let refusal = handler
        .dispatch(
            &app,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once","userPresence":"verified"}),
        )
        .await
        .unwrap();
    assert_eq!(refusal["code"], "elicitation_presence_required");
    assert_eq!(refusal["elicitation"]["state"], "pending");
    let decline = handler
        .dispatch(
            &app,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"deny"}),
        )
        .await
        .unwrap();
    assert_eq!(decline["ok"], true);
    assert_eq!(decline["elicitation"]["answeredChoiceId"], "deny");
}

#[tokio::test]
async fn paired_app_cannot_report_presence() {
    let (handler, _dir) = handler().await;
    let reply = handler
        .dispatch(
            &paired_app(),
            "presence.report",
            json!({"app":"alfonso-desktop","device_kind":"phone","state":"active","ttl_ms":1000}),
        )
        .await;
    assert_eq!(reply.unwrap_err().code, "presence_device_not_allowed");
}

#[tokio::test]
async fn paired_app_can_decline_a_sandbox_escape_but_cannot_grant_it() {
    let (handler, _dir) = handler().await;
    let filer = requester("aft", "agent-A");
    let app = paired_app();
    let samples: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/sandbox-escape-v1/cases.json"
    ))
    .unwrap();
    for require_presence in [false, true] {
        let mut request = samples["file-worker"]["params"].clone();
        if require_presence {
            request["require_presence"] = json!(true);
            request["sandbox_escape"]["call_key"] = json!("presence-required");
        }
        let id = file_card(&handler, &filer, request).await;
        let features = json!(["sandbox-escape-approval"]);
        let list = handler
            .dispatch(
                &app,
                "consent.list_pending",
                json!({"clientFeatures":features}),
            )
            .await
            .unwrap();
        assert_eq!(list["records"][0]["elicitationId"], id);
        let without_feature = handler
            .dispatch(
                &app,
                "consent.answer",
                json!({"elicitationId":id,"choiceId":"decline"}),
            )
            .await;
        assert_eq!(
            without_feature.unwrap_err().code,
            "elicitation_sandbox_escape_approval_required"
        );
        let grant = handler
            .dispatch(&app, "consent.answer", json!({"elicitationId":id,"choiceId":"run_once","userPresence":"verified","clientFeatures":features}))
            .await;
        if require_presence {
            let reply = grant.unwrap();
            assert_eq!(reply["code"], "elicitation_presence_required");
            assert_eq!(reply["elicitation"]["state"], "pending");
        } else {
            assert_eq!(grant.unwrap_err().code, "peer_build_not_production");
        }
        let decline = handler
            .dispatch(
                &app,
                "consent.answer",
                json!({"elicitationId":id,"choiceId":"decline","clientFeatures":features}),
            )
            .await
            .unwrap();
        assert_eq!(decline["ok"], true);
        assert_eq!(decline["elicitation"]["answeredChoiceId"], "decline");
        assert_eq!(decline["elicitation"]["answeredDevice"], APP_FINGERPRINT);
    }
}

async fn refuses_changed_card_during_confirmation(field: &str, value: &str, replaced: bool) {
    let (handler, _dir) = handler().await;
    let owner = requester("entorhinal", "agent-A");
    let core = requester("prefrontal-core", "agent-A");
    let desktop = desktop();
    let mut request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
    ))
    .unwrap();
    request["dedup_key"] = json!("calendar-picks");
    request["require_presence"] = json!(true);
    request["requester_ref"] = json!("first-call");
    request["picks_digest"] = json!("unchanged-digest");
    request["card_picks"] = json!({"sections":[{"key":"calendars", "kind":"calendar", "label":"Calendars",
        "min":1, "max":1, "options":[{"id":"club", "label":"Book club"}]}]});
    let filed = handler
        .dispatch(&owner, "consent.request", request.clone())
        .await
        .unwrap();
    let id = &filed["elicitation_id"];

    let confirms = AtomicU64::new(0);
    let (prompt_open, opened) = tokio::sync::oneshot::channel();
    let (allow, confirmed) = tokio::sync::oneshot::channel();
    let confirm = async {
        confirms.fetch_add(1, Ordering::SeqCst);
        prompt_open.send(()).unwrap();
        confirmed.await.unwrap()
    };
    let answer = Box::pin(handler.dispatch_with_context(
        &desktop,
        "consent.answer",
        json!({"elicitationId":id, "choiceId":"allow_once", "picksDigest":"unchanged-digest",
            "selections":{"calendars":["club"]}}),
        None,
        confirm,
    ));
    request[field] = json!(value);
    let refresh = async {
        opened.await.unwrap();
        let current = handler
            .dispatch(&owner, "consent.request", request.clone())
            .await
            .unwrap();
        assert_eq!(current["elicitation_id"] != *id, replaced);
        let before = handler
            .dispatch(&core, "consent.outcomes", json!({"since":0}))
            .await
            .unwrap();
        allow.send(true).unwrap();
        (current, before)
    };
    let (reply, (current, before)) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(answer, refresh)
    })
    .await
    .expect("desktop confirmation and refresh complete");
    assert_eq!(confirms.load(Ordering::SeqCst), 1);
    let reply = reply.unwrap();
    assert_eq!(reply["ok"], false);
    assert_eq!(reply["code"], "elicitation_card_changed");
    let card = &reply["elicitation"];
    assert_eq!(card["elicitationId"], current["elicitation_id"]);
    assert_eq!(card["state"], "pending");
    assert_eq!(card["prompt"], request["prompt"]);
    assert_eq!(card["picksDigest"], "unchanged-digest");
    for key in ["selections", "presence", "answeredChoiceId"] {
        assert!(card.get(key).is_none(), "{key} must not be recorded");
    }
    let read = handler
        .dispatch(&owner, "consent.get", current)
        .await
        .unwrap();
    assert_eq!(read[field], value);
    let after = handler
        .dispatch(&core, "consent.outcomes", json!({"since":0}))
        .await
        .unwrap();
    assert_eq!(after, before, "the answer must not record a settlement");
}

#[tokio::test]
async fn desktop_confirmation_refuses_in_place_requester_ref_change() {
    refuses_changed_card_during_confirmation("requester_ref", "second-call", false).await;
}

#[tokio::test]
async fn desktop_confirmation_refuses_prompt_only_replacement() {
    refuses_changed_card_during_confirmation(
        "prompt",
        "Let Garden Planner read another calendar?",
        true,
    )
    .await;
}

#[tokio::test]
async fn desktop_permission_grant_needs_a_successful_daemon_check() {
    let (handler, _dir) = handler().await;
    let filed = handler
        .dispatch(
            &requester("aft", "agent-A"),
            "consent.request",
            json!({
                "kind":"tool_permission","call_key":"read-1","tool":"files","operation":"read",
                "paths":["/example/report"],"reason":"Read the report","args_hash":"hash",
                "pattern":"/example/report","require_presence":true
            }),
        )
        .await
        .unwrap();
    let desktop = desktop();
    let approval = json!({"elicitationId":filed["elicitation_id"],"choiceId":"allow_once"});
    for confirmed in [false, true] {
        let reply = handler
            .dispatch_with_context(
                &desktop,
                "consent.answer",
                approval.clone(),
                None,
                ready(confirmed),
            )
            .await
            .unwrap();
        assert_eq!(reply["ok"], confirmed);
        if confirmed {
            assert_eq!(reply["elicitation"]["presence"], "verified");
        } else {
            assert_eq!(reply["code"], "elicitation_presence_required");
            assert_eq!(reply["elicitation"]["state"], "pending");
        }
    }
}

#[tokio::test]
async fn desktop_stamp_accepts_ordinary_answer() {
    let (handler, _dir) = handler().await;
    let id = ordinary_card(&handler).await;
    let stamp = desktop();
    assert_eq!(stamp.operator_app.as_deref(), Some("alfonso-desktop"));
    let answer = handler
        .dispatch(
            &stamp,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once"}),
        )
        .await
        .unwrap();
    assert_eq!(answer["ok"], true);
    assert_eq!(answer["elicitation"]["answeredSurface"], "operator_app");
    assert!(answer["elicitation"].get("answeredDevice").is_none());
    let outcomes = handler
        .dispatch(
            &requester("prefrontal-core", "agent-A"),
            "consent.outcomes",
            json!({"since":0}),
        )
        .await
        .unwrap();
    assert_eq!(outcomes["records"][0]["answered_surface"], "operator_app");
    assert!(outcomes["records"][0].get("answered_device").is_none());
    let stored = handler
        .inner
        .store
        .lock()
        .await
        .as_ref()
        .unwrap()
        .get_phone(&id, FixedClock.now_ms())
        .unwrap()
        .unwrap();
    assert_eq!(stored.answered_surface.as_deref(), Some("operator_app"));
}

async fn assert_signed_card_refused(
    stamp: Stamp,
    module: &str,
    agent: &str,
    body: Value,
    grant: &str,
    code: &str,
) {
    let (handler, _dir) = handler().await;
    let cursor = pending_cursor(&handler).await;
    let id = file_card(&handler, &requester(module, agent), body).await;
    let features = json!([
        "secret-use-approval",
        "vault-access-approval",
        "vault-recovery-passkey",
        "manifest-binding-approval",
        "broker-action-approval",
        "config-plan"
    ]);
    let pending = handler
        .dispatch(
            &stamp,
            "consent.list_pending",
            json!({"clientFeatures":features}),
        )
        .await
        .unwrap();
    assert_eq!(pending["records"], json!([]));
    assert_eq!(
        handler
            .dispatch(
                &stamp,
                "consent.get",
                json!({"elicitationId":id,"clientFeatures":features})
            )
            .await
            .unwrap_err()
            .code,
        "elicitation_not_found"
    );
    for choice in [grant, "decline"] {
        let error = handler
            .dispatch(
                &stamp,
                "consent.answer",
                json!({
                    "elicitationId":id,"choiceId":choice,"clientFeatures":features
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(error.code, code, "{choice}");
    }
    let record = handler
        .inner
        .store
        .lock()
        .await
        .as_ref()
        .unwrap()
        .get_phone(&id, FixedClock.now_ms())
        .unwrap()
        .unwrap();
    assert_eq!(record.state, State::Pending);
    assert!(record.answered_surface.is_none());
    // The following visible card makes replay advance past the hidden card.
    let ordinary_id = ordinary_card(&handler).await;
    let change = first_pending_change(
        &handler,
        &stamp,
        json!({"cursor":cursor,"clientFeatures":features}),
    )
    .await;
    assert_eq!(change["type"], "changed");
    assert_eq!(change["card"]["elicitationId"], ordinary_id);
}

#[tokio::test]
async fn other_local_apps_and_paired_apps_cannot_read_or_answer_secret_use() {
    let request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/secret-use-approval-v1/filer-request.json"
    ))
    .unwrap();
    for stamp in [other_desktop_app(), paired_app()] {
        assert_signed_card_refused(
            stamp,
            "aft",
            "agent-A",
            request["params"].clone(),
            "allow",
            "elicitation_secret_use_approval_required",
        )
        .await;
    }
}

#[tokio::test]
async fn other_local_apps_and_paired_apps_cannot_read_or_answer_flow_install_secrets() {
    let request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/flow-install-secrets-v1/filing.json"
    ))
    .unwrap();
    for stamp in [other_desktop_app(), paired_app()] {
        assert_signed_card_refused(
            stamp,
            "prefrontal-core",
            "agent-A",
            request["params"].clone(),
            "install",
            "elicitation_secret_use_approval_required",
        )
        .await;
    }
}

#[tokio::test]
async fn other_local_apps_and_paired_apps_cannot_read_or_answer_manifest_binding() {
    let samples: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/manifest-binding-v1/vault-samples.json"
    ))
    .unwrap();
    for stamp in [other_desktop_app(), paired_app()] {
        assert_signed_card_refused(
            stamp,
            "plexus",
            "agent_4444444444444444",
            json!({
                "kind":"manifest_binding","manifest_binding":{
                    "statement_b64url": samples["samples"]["statement"]["statement_b64url"]
                }
            }),
            "allow",
            "elicitation_manifest_binding_approval_required",
        )
        .await;
    }
}

#[tokio::test]
async fn local_desktop_and_paired_app_config_plans_require_phone_approval() {
    let body = json!({
        "kind":"config_plan","expires_in_ms":300000,"binding":{"correlation":"fake-correlation"},"config_plan":{
            "plan_digest":"fake-plan-digest","base_revision":"42",
            "apply":{"operation":"change","rollback_to":null,"modules":[],"review":null},
            "changes":[{"module_id":"example-module","project_id":"example-project",
                "path":"settings.enabled","old":false,"new":true,"old_source":"default",
                "new_source":"project","apply":"live"}]
        }
    });
    for stamp in [desktop(), paired_app()] {
        assert_signed_card_refused(
            stamp,
            "callosum",
            "",
            body.clone(),
            "approve",
            "elicitation_config_plan_required",
        )
        .await;
    }
}

#[tokio::test]
async fn paired_app_cannot_read_or_answer_vault_access() {
    let request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/vault-access-cards-served-v1/grant-without-computer-filing-request.json"
    )).unwrap();
    assert_signed_card_refused(
        paired_app(),
        "claustrum",
        "",
        request["params"].clone(),
        "allow",
        "elicitation_vault_access_approval_required",
    )
    .await;
}

#[tokio::test]
async fn paired_app_cannot_read_or_answer_vault_recovery_passkey() {
    let request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/vault-recovery-passkey-served-v1/recovery-passkey-filing-request.json"
    )).unwrap();
    assert_signed_card_refused(
        paired_app(),
        "claustrum",
        "",
        request["params"].clone(),
        "allow",
        "elicitation_vault_recovery_passkey_required",
    )
    .await;
}

#[tokio::test]
async fn paired_app_cannot_read_or_answer_broker_action() {
    let samples: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/broker-action-v1/cases.json"
    ))
    .unwrap();
    assert_signed_card_refused(
        paired_app(),
        "aft",
        "agent-alf",
        samples["cases"]["file-one-leg"]["params"].clone(),
        "allow",
        "elicitation_broker_action_approval_required",
    )
    .await;
}

#[tokio::test]
async fn desktop_access_answer_audits_provenance_without_changing_user_leg() {
    let (handler, _dir) = handler().await;
    let request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/tool-permission-v1/user-open-request.json"
    ))
    .unwrap();
    let id = handler
        .dispatch(
            &requester("aft", "agent-A"),
            "consent.request",
            request["params"].clone(),
        )
        .await
        .unwrap()["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let answer = handler
        .dispatch(
            &desktop(),
            "consent.answer",
            json!({
                "elicitationId":id,"choiceId":"allow_once"
            }),
        )
        .await
        .unwrap();
    assert_eq!(answer["ok"], true);
    let record = handler
        .inner
        .store
        .lock()
        .await
        .as_ref()
        .unwrap()
        .access_get(&id)
        .unwrap()
        .unwrap();
    assert_eq!(record.answered_by.as_deref(), Some("user"));
    assert_eq!(record.attempts[0].surface, "user");
    assert_eq!(record.attempts[0].via.as_deref(), Some("operator_app"));
    assert!(record.attempts[0].device.is_none());
}

async fn assert_plain_local_refused() {
    let (handler, _dir) = handler().await;
    let id = ordinary_card(&handler).await;
    let stamp = Stamp::from_bind(&local_bind());
    let error = handler
        .dispatch(
            &stamp,
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once","operator_app":"alfonso-desktop"}),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "elicitation_operator_required");
    let error = handler
        .dispatch(&stamp, "consent.get", json!({"elicitationId":id}))
        .await
        .unwrap_err();
    assert_eq!(error.code, "elicitation_operator_required");
    let record = handler
        .dispatch(
            &Stamp::from_principal(Some(&Principal::Direct)),
            "consent.get",
            json!({"elicitation_id":id}),
        )
        .await
        .unwrap();
    assert_eq!(record["state"], "pending");
}

#[tokio::test]
async fn plain_local_cannot_answer_or_get_operator_projection() {
    assert_plain_local_refused().await;
}

#[tokio::test]
async fn environment_cannot_grant_local_operator() {
    const CHILD: &str = "CINGULATE_LOCAL_OPERATOR_ENV_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "operator_app_tests::environment_cannot_grant_local_operator",
            ])
            .env(CHILD, "1")
            .env("DEVELOPMENT_LOCAL_OPERATOR", "true")
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        return;
    }
    assert_eq!(std::env::var("DEVELOPMENT_LOCAL_OPERATOR").unwrap(), "true");
    assert_plain_local_refused().await;
}
