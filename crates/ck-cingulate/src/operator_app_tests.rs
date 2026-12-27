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

pub(super) struct FixedClock;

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

pub(super) fn requester(module: &str, agent: &str) -> Stamp {
    Stamp {
        principal: Some(format!("reserved:{module}")),
        scope: Some(
            serde_json::from_value(json!({
                "owner":{"kind":"reserved","module_id":"prefrontal"},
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

pub(super) async fn handler() -> (Handler, tempfile::TempDir) {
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

pub(super) fn ordinary_request() -> Value {
    serde_json::from_str(include_str!(
        "../../../test-vectors/elicitation-request-v1/valid/app-grant-once.json"
    ))
    .unwrap()
}

pub(super) async fn file_card(handler: &Handler, filer: &Stamp, request: Value) -> String {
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
    let bind = bind.with_scope(scope).with_peer(
        RouteBindPeer::new().with_peer_build(Some(subc_protocol::BUILD_CLASS_PRODUCTION.into())),
    );
    let stamp = Stamp::from_bind(&bind);
    assert!(!stamp.production_peer_build);
    assert_paired_app_can_answer(stamp, &fingerprint).await;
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
async fn paired_app_cannot_supply_required_presence_in_answer_params() {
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
async fn paired_app_can_decline_a_sandbox_escape_without_confirmation() {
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
        if require_presence {
            // The word of the app alone is no check.
            let grant = handler
                .dispatch(&app, "consent.answer", json!({"elicitationId":id,"choiceId":"run_once","userPresence":"verified","clientFeatures":features}))
                .await
                .unwrap();
            assert_eq!(grant["code"], "elicitation_presence_required");
            assert_eq!(grant["elicitation"]["state"], "pending");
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

/// Answer a card on the desktop, file it again with `changes` while the person's
/// check is open, and then pass the check. Returns the first card's id, the id
/// that the second filing got, the reply and the outcomes before and after it.
async fn refile_during_confirmation(changes: Value) -> (Value, Value, Value, [Value; 2]) {
    let (handler, _dir) = handler().await;
    let owner = requester("entorhinal", "agent-A");
    let core = requester("prefrontal", "agent-A");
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
    let file = |request: Value| handler.dispatch(&owner, "consent.request", request);
    let first = file(request.clone()).await.unwrap()["elicitation_id"].clone();
    let outcomes = || handler.dispatch(&core, "consent.outcomes", json!({"since":0}));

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
        json!({"elicitationId":first, "choiceId":"allow_once", "picksDigest":"unchanged-digest",
            "selections":{"calendars":["club"]}}),
        None,
        confirm,
    ));
    let refile = async {
        opened.await.unwrap();
        for (key, value) in changes.as_object().unwrap() {
            request[key] = value.clone();
        }
        let second = file(request).await.unwrap()["elicitation_id"].clone();
        let before = outcomes().await.unwrap();
        allow.send(true).unwrap();
        (second, before)
    };
    let (reply, (second, before)) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(answer, refile)
    })
    .await
    .expect("desktop confirmation and refresh complete");
    assert_eq!(confirms.load(Ordering::SeqCst), 1);
    let after = outcomes().await.unwrap();
    (first, second, reply.unwrap(), [before, after])
}

/// A new `requester_ref` used to void the passed check. But an agent that
/// repeats its call files the same card again, with a new reference each time:
/// one card stands for the repeated call too, and a phone's answer was accepted
/// in the same case.
#[tokio::test]
async fn desktop_confirmation_holds_when_the_same_card_is_filed_again() {
    let (first, second, reply, [_, outcomes]) = refile_during_confirmation(json!({
        "requester_ref":"second-call", "expires_in_ms":1_200_000, "no_answer":"Nothing is read."
    }))
    .await;
    assert_eq!(first, second);
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["elicitation"]["presence"], "verified");
    assert_eq!(reply["elicitation"]["noAnswer"], "Nothing is read.");
    let outcome = &outcomes["records"][0];
    assert_eq!(outcome["elicitation_id"], first);
    assert_eq!(outcome["answered_choice_id"], "allow_once");
    assert_eq!(outcome["requester_ref"], "second-call");
}

#[tokio::test]
async fn desktop_confirmation_refuses_a_card_that_changed_meanwhile() {
    let changed_picks = json!({"sections":[{"key":"calendars", "kind":"calendar",
        "label":"Calendars", "min":1, "max":1, "options":[{"id":"club", "label":"Family"}]}]});
    for (changes, replaced) in [
        (
            json!({"prompt":"Let Garden Planner read another calendar?"}),
            true,
        ),
        (json!({"card_picks":changed_picks.clone()}), true),
        (
            json!({"card_picks":changed_picks, "picks_digest":"new-digest"}),
            false,
        ),
        (json!({"require_presence":false}), false),
        (json!({"everyday":true}), false),
    ] {
        let (first, second, reply, [before, after]) =
            refile_during_confirmation(changes.clone()).await;
        assert_eq!(first != second, replaced, "{changes}");
        assert_eq!(reply["ok"], false, "{changes}");
        assert_eq!(reply["code"], "elicitation_card_changed", "{changes}");
        let card = &reply["elicitation"];
        assert_eq!(card["elicitationId"], second);
        assert_eq!(card["state"], "pending");
        for key in ["selections", "presence", "answeredChoiceId"] {
            assert!(card.get(key).is_none(), "{key} must not be recorded");
        }
        assert_eq!(after, before, "the answer must not record a settlement");
    }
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
async fn a_cancelled_check_stays_a_no_when_the_setting_changes_meanwhile() {
    let (handler, _dir) = handler().await;
    let request = json!({
        "kind":"tool_permission","call_key":"read-1","tool":"files","operation":"read",
        "paths":["/example/report"],"reason":"Read the report","args_hash":"hash",
        "pattern":"/example/report","everyday":true
    });
    let id = file_card(&handler, &requester("aft", "agent-A"), request).await;
    // Until the settings have been read, everyday cards ask for the check.
    let to_tap = async {
        let tap = handler.with_store(|store| store.set_everyday_check(false));
        tap.await.unwrap();
        false
    };
    let approval = json!({"elicitationId":id,"choiceId":"allow_once"});
    let reply = handler
        .dispatch_with_context(&desktop(), "consent.answer", approval.clone(), None, to_tap)
        .await
        .unwrap();
    assert_eq!(reply["code"], "elicitation_presence_required");
    assert_eq!(reply["elicitation"]["state"], "pending");
    let unasked = async { panic!("a tap is enough now") };
    let reply = handler
        .dispatch_with_context(&desktop(), "consent.answer", approval, None, unasked)
        .await
        .unwrap();
    assert_eq!(reply["ok"], true);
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
            &requester("prefrontal", "agent-A"),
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
        assert!(
            error.causes.is_none(),
            "a feature cannot make this route eligible"
        );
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

async fn assert_paired_app_statement(
    module: &str,
    agent: &str,
    body: Value,
    feature: &str,
    refusal_code: &str,
    mut answer: Value,
) {
    let (handler, _dir) = handler().await;
    let cursor = pending_cursor(&handler).await;
    let id = file_card(&handler, &requester(module, agent), body).await;
    let ordinary_id = ordinary_card(&handler).await;
    let stamp = paired_app();
    assert!(!stamp.production_peer_build);
    let hidden = handler
        .dispatch(&stamp, "consent.list_pending", json!({}))
        .await
        .unwrap();
    assert_eq!(hidden["records"].as_array().unwrap().len(), 1);
    assert_eq!(hidden["records"][0]["elicitationId"], ordinary_id);
    assert_eq!(
        handler
            .dispatch(&stamp, "consent.get", json!({"elicitationId":id}))
            .await
            .unwrap_err()
            .code,
        "elicitation_not_found"
    );
    answer["elicitationId"] = json!(id);
    let refusal = handler
        .dispatch(&stamp, "consent.answer", answer.clone())
        .await
        .unwrap_err();
    assert_eq!(refusal.code, refusal_code);
    assert_eq!(
        refusal
            .causes
            .as_ref()
            .map(|causes| causes[0].code.as_str()),
        Some("app_too_old")
    );
    let hidden_change = first_pending_change(&handler, &stamp, json!({"cursor":cursor})).await;
    assert_eq!(hidden_change["card"]["elicitationId"], ordinary_id);

    let features = json!([feature]);
    let visible = handler
        .dispatch(
            &stamp,
            "consent.list_pending",
            json!({"clientFeatures":features,"if_revision":hidden["revision"]}),
        )
        .await
        .unwrap();
    assert!(
        visible["records"]
            .as_array()
            .is_some_and(|cards| cards.iter().any(|card| card["elicitationId"] == id)),
        "App declaring {feature} must see the card: {visible}"
    );
    let card = handler
        .dispatch(
            &stamp,
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":features}),
        )
        .await
        .unwrap();
    assert_eq!(card["elicitationId"], id);
    let change = first_pending_change(
        &handler,
        &stamp,
        json!({"cursor":cursor,"clientFeatures":features}),
    )
    .await;
    assert_eq!(change["card"]["elicitationId"], id);
    answer["clientFeatures"] = features;
    let reply = handler
        .dispatch(&stamp, "consent.answer", answer.clone())
        .await
        .unwrap();
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["elicitation"]["answeredChoiceId"], answer["choiceId"]);
    assert_eq!(reply["elicitation"]["answeredDevice"], APP_FINGERPRINT);
}

#[tokio::test]
async fn paired_app_statement_secret_use_requires_its_feature() {
    let request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/secret-use-approval-v1/filer-request.json"
    ))
    .unwrap();
    assert_signed_card_refused(
        other_desktop_app(),
        "aft",
        "agent-A",
        request["params"].clone(),
        "allow",
        "elicitation_secret_use_approval_required",
    )
    .await;
    assert_paired_app_statement(
        "aft",
        "agent-A",
        request["params"].clone(),
        "secret-use-approval",
        "elicitation_secret_use_approval_required",
        json!({"choiceId":"decline"}),
    )
    .await;
}

#[tokio::test]
async fn paired_app_statement_flow_install_secrets_requires_its_feature() {
    let request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/flow-install-secrets-v1/filing.json"
    ))
    .unwrap();
    assert_signed_card_refused(
        other_desktop_app(),
        "prefrontal",
        "agent-A",
        request["params"].clone(),
        "install",
        "elicitation_secret_use_approval_required",
    )
    .await;
    assert_paired_app_statement(
        "prefrontal",
        "agent-A",
        request["params"].clone(),
        "secret-use-approval",
        "elicitation_secret_use_approval_required",
        json!({"choiceId":"decline"}),
    )
    .await;
}

#[tokio::test]
async fn paired_app_statement_config_plan_requires_its_feature() {
    let body = json!({
        "kind":"config_plan","expires_in_ms":300000,"binding":{"correlation":"fake-correlation"},"config_plan":{
            "plan_digest":"fake-plan-digest","base_revision":"42",
            "apply":{"operation":"change","rollback_to":null,"modules":[],"review":null},
            "changes":[{"module_id":"example-module","project_id":"example-project",
                "path":"settings.enabled","old":false,"new":true,"old_source":"default",
                "new_source":"project","apply":"live"}]
        }
    });
    assert_paired_app_statement(
        "callosum",
        "",
        body,
        "config-plan",
        "elicitation_config_plan_required",
        // The synthetic statement is base64url for {"v":"ck-config-consent/v3"}.
        json!({"choiceId":"approve", "statement":"eyJ2IjoiY2stY29uZmlnLWNvbnNlbnQvdjMifQ", "signature_b64url":"AQIDBA"}),
    )
    .await;
}

#[tokio::test]
async fn paired_app_statement_vault_access_requires_its_feature() {
    let request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/vault-access-cards-served-v1/grant-without-computer-filing-request.json"
    )).unwrap();
    assert_paired_app_statement(
        "claustrum",
        "",
        request["params"].clone(),
        "vault-access-approval",
        "elicitation_vault_access_approval_required",
        json!({"choiceId":"allow"}),
    )
    .await;
}

#[tokio::test]
async fn paired_app_statement_vault_recovery_passkey_requires_its_feature() {
    let request: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/vault-recovery-passkey-served-v1/recovery-passkey-filing-request.json"
    )).unwrap();
    assert_paired_app_statement(
        "claustrum",
        "",
        request["params"].clone(),
        "vault-recovery-passkey",
        "elicitation_vault_recovery_passkey_required",
        json!({"choiceId":"allow"}),
    )
    .await;
}

/// Settings cards alone have rounds, and an app may send the round with every
/// answer.
#[tokio::test]
async fn vault_cards_ignore_the_expected_round() {
    let sample = |text: &str| serde_json::from_str::<Value>(text).unwrap()["params"].clone();
    let secret = sample(include_str!(
        "../../../test-vectors/secret-use-approval-v1/filer-request.json"
    ));
    let access = sample(include_str!(
        "../../../test-vectors/vault-access-cards-served-v1/grant-without-computer-filing-request.json"
    ));
    let passkey = sample(include_str!(
        "../../../test-vectors/vault-recovery-passkey-served-v1/recovery-passkey-filing-request.json"
    ));
    for (filer, body, feature, answering) in [
        (
            requester("aft", "agent-A"),
            &secret,
            "secret-use-approval",
            desktop(),
        ),
        (
            requester("claustrum", ""),
            &access,
            "vault-access-approval",
            desktop(),
        ),
        (
            requester("claustrum", ""),
            &access,
            "vault-access-approval",
            paired_app(),
        ),
        (
            requester("claustrum", ""),
            &passkey,
            "vault-recovery-passkey",
            desktop(),
        ),
        (
            requester("claustrum", ""),
            &passkey,
            "vault-recovery-passkey",
            paired_app(),
        ),
    ] {
        for choice in ["decline", "allow"] {
            let (handler, _dir) = handler().await;
            let id = file_card(&handler, &filer, body.clone()).await;
            let mut answer = json!({
                "elicitationId":id, "choiceId":choice, "clientFeatures":[feature],
                "expectedRound":0
            });
            let reply = handler
                .dispatch(&answering, "consent.answer", answer.clone())
                .await
                .unwrap();
            assert_eq!(reply["ok"], true, "{feature}, {choice}: {reply}");
            assert_eq!(reply["elicitation"]["answeredChoiceId"], choice);

            answer["statement"] = json!("e30");
            let error = handler
                .dispatch(&answering, "consent.answer", answer)
                .await
                .unwrap_err();
            assert_eq!(error.code, "invalid_params", "{feature}, {choice}");
        }
    }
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
