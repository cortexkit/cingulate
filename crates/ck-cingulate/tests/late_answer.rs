//! Late answers on generic consent cards, through the handler: `consent.detach`
//! replies, the `consent_answered` notice on the shared outbox, and the
//! ordering of detach against an answer while a requester's await is in flight.

use async_trait::async_trait;
use cingulate_store::ScopeIdentity;
use ck_cingulate::{AccessRuntime, Handler, NoticeResult, Options, Stamp};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    scope::{ScopeAttributes, ScopeKind, ScopeStamp},
    BindIdentity, Principal, RouteTarget,
};

#[path = "support/scratch.rs"]
mod scratch;
use scratch::{Scratch, TestClock, WaitHook};

/// Records each notice exactly as the delivery loop hands it over.
#[derive(Default)]
struct Runtime {
    replies: Mutex<Vec<NoticeResult>>,
    sent: Mutex<Vec<String>>,
}
#[async_trait]
impl AccessRuntime for Runtime {
    async fn describe(&self, scope: &ScopeIdentity) -> Result<ck_cingulate::ScopeLife, String> {
        Ok(ck_cingulate::ScopeLife::Live(scope.clone()))
    }
    async fn notice(&self, body: Value) -> NoticeResult {
        self.notice_json(&body.to_string()).await
    }
    async fn notice_json(&self, body: &str) -> NoticeResult {
        self.sent.lock().unwrap().push(body.to_owned());
        // Script failures for late answers only, not phone lifecycle notices.
        if !body.contains(r#""purpose":"consent_answered""#) {
            return NoticeResult::Delivered;
        }
        let mut replies = self.replies.lock().unwrap();
        if replies.is_empty() {
            NoticeResult::Delivered
        } else {
            replies.remove(0)
        }
    }
    fn is_macos(&self) -> bool {
        true
    }
}

fn principal(id: &str) -> Principal {
    Principal::Reserved {
        module_id: id.into(),
    }
}

/// A route stamped with the agent session `sc_head_alf`, epoch 3.
fn stamped(module: &str, handle: u16) -> Stamp {
    in_session(module, handle, "sc_head_alf", "agent-alf")
}
fn in_session(module: &str, handle: u16, session: &str, agent: &str) -> Stamp {
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(handle, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("test-harness", "untrusted-session"),
        )
        .with_principal(principal(module))
        .with_scope(
            ScopeStamp::new(principal("prefrontal"), session, 3, ScopeKind::Head)
                .with_attributes(ScopeAttributes::new().with_agent_id(Some(agent.into())))
                .with_owner_authorized(true),
        ),
    )
}
fn cerebellum() -> Stamp {
    stamped("cerebellum", 1)
}
fn plexus() -> Stamp {
    stamped("plexus", 3)
}
fn broca() -> Stamp {
    stamped("broca", 4)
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
fn core() -> Stamp {
    Stamp::from_principal(Some(&principal("prefrontal")))
}
fn card() -> Value {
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
impl Fixture {
    async fn new() -> Self {
        let runtime = Arc::new(Runtime::default());
        let Scratch {
            handler,
            path,
            dir,
            clock,
            hook,
        } = scratch::open(runtime.clone(), Options::default()).await;
        Self {
            _dir: dir,
            path,
            handler,
            runtime,
            clock,
            hook,
        }
    }
    async fn call(&self, stamp: &Stamp, method: &str, params: Value) -> Result<Value, String> {
        call(&self.handler, stamp, method, params).await
    }
    async fn ok(&self, stamp: &Stamp, method: &str, params: Value) -> Value {
        self.call(stamp, method, params)
            .await
            .unwrap_or_else(|code| panic!("{method}: {code}"))
    }
    async fn raise(&self, body: Value) -> String {
        self.ok(&cerebellum(), "consent.request", body).await["elicitation_id"]
            .as_str()
            .unwrap()
            .into()
    }
    async fn detach(&self, id: &str) -> Value {
        self.ok(
            &cerebellum(),
            "consent.detach",
            json!({"elicitation_id":id}),
        )
        .await
    }
    async fn answer(&self, id: &str, choice: &str) -> Value {
        self.ok(
            &phone(),
            "consent.answer",
            json!({"elicitationId":id,"choiceId":choice}),
        )
        .await
    }
    async fn deliver(&self) {
        // Let a spawned delivery run first, then flush the outbox directly.
        tokio::task::yield_now().await;
        self.handler.deliver_access_notices().await.unwrap();
        tokio::task::yield_now().await;
        self.handler.deliver_access_notices().await.unwrap();
    }
    fn sent(&self) -> Vec<String> {
        self.runtime.sent.lock().unwrap().clone()
    }
    fn late_sent(&self) -> Vec<String> {
        self.sent()
            .into_iter()
            .filter(|body| body.contains(r#""purpose":"consent_answered""#))
            .collect()
    }
    fn outbox_status(&self, id: &str) -> Option<(String, i64)> {
        rusqlite::Connection::open(&self.path)
            .unwrap()
            .query_row(
                "SELECT status,attempts FROM access_notices WHERE elicitation_id=?1 AND purpose='consent_answered'",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok()
    }
}

async fn call(
    handler: &Handler,
    stamp: &Stamp,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    match handler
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

fn mentions_detached(value: &Value) -> bool {
    value.to_string().contains("detached")
}

#[tokio::test]
async fn detach_reply_alone_reports_the_mark() {
    let f = Fixture::new().await;
    let answered = f.raise(card()).await;
    let withdrawn = f.raise(card()).await;

    let reply = f.detach(&answered).await;
    assert_eq!(reply["detached"], true);
    assert_eq!(reply["state"], "pending");
    assert_eq!(reply["elicitation_id"], answered);
    // A repeat returns the current record, still marked.
    assert_eq!(f.detach(&answered).await, reply);

    for method in ["consent.get", "consent.await"] {
        let pending = f
            .ok(
                &cerebellum(),
                method,
                json!({"elicitation_id":answered,"timeout_ms":0}),
            )
            .await;
        assert_eq!(pending["state"], "pending");
        assert!(!mentions_detached(&pending), "{method}: {pending}");
    }
    let mut unmarked = reply.clone();
    unmarked.as_object_mut().unwrap().remove("detached");
    assert_eq!(
        f.ok(
            &cerebellum(),
            "consent.get",
            json!({"elicitation_id":answered})
        )
        .await,
        unmarked
    );

    f.answer(&answered, "allow_once").await;
    let settled = f.detach(&answered).await;
    assert_eq!(settled["detached"], true);
    assert_eq!(settled["state"], "answered");
    for (stamp, method, params) in [
        (
            cerebellum(),
            "consent.get",
            json!({"elicitation_id":answered}),
        ),
        (
            cerebellum(),
            "consent.await",
            json!({"elicitation_id":answered,"timeout_ms":0}),
        ),
        (cerebellum(), "consent.answers", json!({"since":0})),
        (core(), "consent.outcomes", json!({"since":0})),
        (phone(), "consent.get", json!({"elicitationId":answered})),
    ] {
        let value = f.ok(&stamp, method, params).await;
        assert!(
            value.to_string().contains(&answered),
            "{method} must show the card"
        );
        assert!(!mentions_detached(&value), "{method}: {value}");
    }

    f.detach(&withdrawn).await;
    let readback = f
        .ok(
            &cerebellum(),
            "consent.withdraw",
            json!({"elicitation_id":withdrawn}),
        )
        .await;
    assert_eq!(readback["state"], "withdrawn");
    assert!(!mentions_detached(&readback), "{readback}");
}

#[tokio::test]
async fn late_answer_reaches_the_stamped_session_once_in_pinned_key_order() {
    let f = Fixture::new().await;
    let mut body = card();
    body["requester_ref"] = json!("tool-call-42");
    let id = f.raise(body).await;
    f.detach(&id).await;
    f.deliver().await;
    assert!(
        f.late_sent().is_empty(),
        "detach alone sends no late answer"
    );
    f.clock.0.send_replace(1500);
    assert_eq!(f.answer(&id, "allow_once").await["ok"], true);
    f.deliver().await;
    assert_eq!(
        f.late_sent(),
        vec![format!(
            r#"{{"elicitation_id":"{id}","purpose":"consent_answered","asker":{{"scope_ref":"sc_head_alf","scope_epoch":3}},"fields":{{"requester":"cerebellum","asked":"Allow app access: TextEdit","outcome":"answered","choice_id":"allow_once","choice_label":"Allow once","settled_at_ms":1500}}}}"#
        )]
    );
    assert!(!f.late_sent()[0].contains("requester_ref"));
    assert!(!f.late_sent()[0].contains("tool-call-42"));
    assert_eq!(f.outbox_status(&id), Some(("delivered".into(), 1)));
    // Deduplicated: a repeat detach or a later delivery pass sends nothing more.
    f.detach(&id).await;
    f.deliver().await;
    assert_eq!(f.late_sent().len(), 1);
}

#[tokio::test]
async fn a_module_reads_the_answers_of_all_its_sessions_and_of_no_other_module() {
    let f = Fixture::new().await;
    let own = Stamp::from_principal(Some(&principal("cerebellum")));
    let other = in_session("cerebellum", 5, "sc_other", "agent-other");
    let mut ids = Vec::new();
    for stamp in [&cerebellum(), &other, &plexus()] {
        let filed = f.ok(stamp, "consent.request", card()).await;
        ids.push(filed["elicitation_id"].as_str().unwrap().to_owned());
    }
    for id in &ids {
        f.answer(id, "allow_once").await;
    }
    let read = |stamp: Stamp, params: Value| {
        let f = &f;
        async move {
            let page = f.ok(&stamp, "consent.answers", params).await;
            let records = page["records"].as_array().unwrap();
            let ids: Vec<_> = records
                .iter()
                .map(|record| record["elicitation_id"].as_str().unwrap().to_owned())
                .collect();
            (ids, page["cursor"].clone())
        }
    };
    let all = json!({"since":0,"all_scopes":true});
    let (found, cursor) = read(own.clone(), all.clone()).await;
    assert_eq!(found, ids[..2]);
    // The sessions' readers have positions of their own.
    assert_eq!(
        read(cerebellum(), json!({"since":0})).await.0,
        [ids[0].clone()]
    );
    for (id, allowed) in [(&ids[0], true), (&ids[2], false)] {
        let report = json!({"elicitation_id":id,"execution":"executed"});
        let reported = f.call(&own, "consent.report_execution", report).await;
        assert_eq!(reported.is_ok(), allowed, "only for the module's own cards");
    }
    let card = f
        .ok(&own, "consent.get", json!({"elicitation_id":ids[0]}))
        .await;
    assert_eq!(card["execution"], "executed");
    f.ok(
        &own,
        "consent.ack",
        json!({"cursor":cursor,"all_scopes":true}),
    )
    .await;
    for stamp in [cerebellum(), other] {
        assert!(read(stamp, json!({"since":0})).await.0.is_empty());
    }
    assert_eq!(read(plexus(), json!({"since":0})).await.0, ids[2..]);
    // A plain local program is no module.
    let direct = Stamp::from_principal(Some(&Principal::Direct));
    let refused = f.call(&direct, "consent.answers", all).await;
    assert_eq!(refused, Err("elicitation_requester_refused".into()));
}

#[tokio::test]
async fn a_card_that_nobody_waits_for_moves_to_the_next_run_of_the_same_fonso() {
    let f = Fixture::new().await;
    let run_in = |number: u16, project: Option<&str>| {
        let mut stamp = in_session("plexus", 10 + number, &format!("run:{number}"), "agent-alf");
        stamp.scope.as_mut().unwrap().project_id = project.map(str::to_owned);
        stamp
    };
    let run = |number| run_in(number, Some("pj-garden"));
    let question = || {
        let mut card = card();
        card["dedup_key"] = json!("the same call");
        card
    };
    let file = |stamp: Stamp, card: Value| {
        let f = &f;
        async move {
            let filed = f.ok(&stamp, "consent.request", card).await;
            filed["elicitation_id"].as_str().unwrap().to_owned()
        }
    };
    let first = file(run(1), question()).await;
    let reference = json!({"elicitation_id":first});
    // The first run still waits, so another one gets a card of its own.
    let second = file(run(2), question()).await;
    assert_ne!(second, first);
    f.ok(
        &run(2),
        "consent.withdraw",
        json!({"elicitation_id":second}),
    )
    .await;
    // The Fonso hears of the answer later, so its card stays its own.
    f.ok(&run(1), "consent.detach", reference.clone()).await;
    let second = file(run(2), question()).await;
    assert_ne!(second, first);
    f.ok(
        &run(2),
        "consent.withdraw",
        json!({"elicitation_id":second}),
    )
    .await;
    for wrong in [json!(false), json!("yes")] {
        let params = json!({"elicitation_id":first,"session_ended":wrong});
        let refused = f.call(&run(1), "consent.detach", params).await;
        assert_eq!(refused, Err("elicitation_invalid_request".into()));
    }
    let ended = json!({"elicitation_id":first,"session_ended":true});
    let detached = f.ok(&run(1), "consent.detach", ended).await;
    for private in ["session_ended", "project_id"] {
        assert!(detached.get(private).is_none(), "{private}");
    }
    let shown = f
        .ok(&phone(), "consent.get", json!({"elicitationId":first}))
        .await;
    for private in ["sessionEnded", "projectId"] {
        assert!(shown.get(private).is_none(), "{private}");
    }

    let mut others = question();
    others["prompt"] = json!("Another question?");
    let mut of_another = in_session("plexus", 20, "run:4", "agent-other");
    of_another.scope.as_mut().unwrap().project_id = Some("pj-garden".into());
    let elsewhere = [
        file(run(3), others).await,
        // The card names the project that the person allows it for.
        file(run_in(7, Some("pj-vault")), question()).await,
        file(run_in(8, None), question()).await,
        file(of_another, question()).await,
        file(
            in_session("cerebellum", 21, "run:5", "agent-alf"),
            question(),
        )
        .await,
    ];
    assert!(elsewhere.iter().all(|id| *id != first));

    f.clock.0.send_replace(1500);
    assert_eq!(file(run(6), question()).await, first);
    let gone = f.call(&run(1), "consent.get", reference.clone()).await;
    assert_eq!(gone, Err("elicitation_not_owner".into()));
    let card = f.ok(&run(6), "consent.get", reference.clone()).await;
    assert_eq!(card["state"], "pending");
    assert_eq!(card["expires_at_ms"], 1500 + 60_000);
    f.answer(&first, "allow_once").await;
    let answer = f.ok(&run(6), "consent.get", reference).await;
    assert_eq!(answer["answered_choice_id"], "allow_once");
    f.deliver().await;
    assert!(
        f.late_sent().is_empty(),
        "the run that waits has the answer"
    );
}

/// The recorded requests of a program that ends before its card is answered, and of
/// the next one that asks the same.
#[tokio::test]
async fn a_recorded_waiting_card_goes_over_with_its_text_to_the_next_program() {
    let recorded = |text| -> Value { serde_json::from_str(text).unwrap() };
    let filing = recorded(include_str!(
        "fixtures/service-waiting-cards-v1/filing.json"
    ));
    let detach = recorded(include_str!(
        "fixtures/service-waiting-cards-v1/detach.json"
    ));
    let refiling = recorded(include_str!(
        "fixtures/service-waiting-cards-v1/refiling.json"
    ));
    let f = Fixture::new().await;
    // Only a device with an id of its own can open the text.
    let phone = Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(2, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new(format!("fed-phone:{}", "1".repeat(32)), "phone"),
        )
        .with_principal(principal("callosum")),
    );
    let program = |number, sent: &Value| {
        let session = sent["session"].as_str().unwrap();
        in_session("plexus", number, session, "agent-alf")
    };
    let send = |stamp: Stamp, sent: &Value, id: Option<&str>| {
        let request = &sent["request"];
        let method = request["method"].as_str().unwrap().to_owned();
        let mut params = request["params"].clone();
        if let Some(id) = id {
            params["elicitation_id"] = json!(id);
        }
        let f = &f;
        async move { f.ok(&stamp, &method, params).await }
    };
    let start = f.clock.0.borrow().to_owned();
    let filed = send(program(11, &filing), &filing, None).await;
    let id = filed["elicitation_id"].as_str().unwrap();
    let app = json!({"elicitationId":id,"clientFeatures":["transient-preview"]});
    let opened = f.ok(&phone, "consent.preview_open", app.clone()).await;
    let text = &filing["request"]["params"]["transient_preview"]["text"];
    assert_eq!(opened["text"], *text);

    // The module says on its own route that the program is over.
    assert!(detach["session"].is_null());
    let own_route = Stamp::from_principal(Some(&principal("plexus")));
    send(own_route, &detach, Some(id)).await;
    f.clock.0.send_replace(start + 300_000);
    let next = program(12, &refiling);
    let refiled = send(next.clone(), &refiling, None).await;
    assert_eq!(refiled["elicitation_id"], id);
    let card = f.ok(&phone, "consent.get", app.clone()).await;
    assert_eq!(card["expiresAtMs"], start + 86_400_000);
    // A person who has read the text can still press.
    let mut answer = app;
    answer["choiceId"] = json!("approve");
    answer["previewChallenge"] = opened["challenge"].clone();
    let answered = f.ok(&phone, "consent.answer", answer).await;
    assert_eq!(answered["ok"], true, "{answered}");
    let own = json!({"elicitation_id":id});
    let read = f.ok(&next, "consent.get", own.clone()).await;
    assert_eq!(read["answered_choice_id"], "approve");
    let digest = &filing["request"]["params"]["args_digest"];
    assert_eq!(read["args_digest"], *digest);
    let gone = f.call(&program(11, &filing), "consent.get", own).await;
    assert_eq!(gone, Err("elicitation_not_owner".into()));
}

#[tokio::test]
async fn plexus_late_answer_notice_names_plexus_as_requester() {
    let f = Fixture::new().await;
    let id = f.ok(&plexus(), "consent.request", card()).await["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    f.ok(&plexus(), "consent.detach", json!({"elicitation_id":id}))
        .await;
    f.deliver().await;
    f.clock.0.send_replace(1500);
    assert_eq!(f.answer(&id, "allow_once").await["ok"], true);
    f.deliver().await;
    assert_eq!(
        f.late_sent(),
        vec![format!(
            r#"{{"elicitation_id":"{id}","purpose":"consent_answered","asker":{{"scope_ref":"sc_head_alf","scope_epoch":3}},"fields":{{"requester":"plexus","asked":"Allow app access: TextEdit","outcome":"answered","choice_id":"allow_once","choice_label":"Allow once","settled_at_ms":1500}}}}"#
        )]
    );
}

#[tokio::test]
async fn broca_late_answer_notice_names_broca_as_requester() {
    let f = Fixture::new().await;
    let id = f.ok(&broca(), "consent.request", card()).await["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    f.ok(&broca(), "consent.detach", json!({"elicitation_id":id}))
        .await;
    f.deliver().await;
    f.clock.0.send_replace(1500);
    assert_eq!(f.answer(&id, "allow_once").await["ok"], true);
    f.deliver().await;
    assert_eq!(
        f.late_sent(),
        vec![format!(
            r#"{{"elicitation_id":"{id}","purpose":"consent_answered","asker":{{"scope_ref":"sc_head_alf","scope_epoch":3}},"fields":{{"requester":"broca","asked":"Allow app access: TextEdit","outcome":"answered","choice_id":"allow_once","choice_label":"Allow once","settled_at_ms":1500}}}}"#
        )]
    );
}

#[tokio::test]
async fn expiry_and_withdrawal_of_detached_cards_say_what_was_asked_and_the_outcome() {
    let f = Fixture::new().await;
    let expiring = f.raise(card()).await;
    let withdrawn = f.raise(card()).await;
    f.detach(&expiring).await;
    f.detach(&withdrawn).await;
    f.ok(
        &cerebellum(),
        "consent.withdraw",
        json!({"elicitation_id":withdrawn}),
    )
    .await;
    f.clock.0.send_replace(1000 + 60_000);
    f.handler.timer_tick().await.unwrap();
    f.deliver().await;
    let mut sent: Vec<Value> = f
        .late_sent()
        .iter()
        .map(|body| serde_json::from_str(body).unwrap())
        .collect();
    sent.sort_by_key(|notice| notice["fields"]["outcome"].as_str().unwrap().to_owned());
    assert_eq!(
        sent,
        vec![
            json!({"elicitation_id":expiring,"purpose":"consent_answered","asker":{"scope_ref":"sc_head_alf","scope_epoch":3},"fields":{"requester":"cerebellum","asked":"Allow app access: TextEdit","outcome":"expired","settled_at_ms":61000}}),
            json!({"elicitation_id":withdrawn,"purpose":"consent_answered","asker":{"scope_ref":"sc_head_alf","scope_epoch":3},"fields":{"requester":"cerebellum","asked":"Allow app access: TextEdit","outcome":"withdrawn","settled_at_ms":1000}}),
        ]
    );
}

/// The notice wakes the Fonso, so after a Stop it would undo what the person did.
#[tokio::test]
async fn a_detached_card_closed_by_the_persons_stop_does_not_wake_the_fonso() {
    let f = Fixture::new().await;
    let stopped = f.raise(card()).await;
    f.detach(&stopped).await;
    let closed = f
        .ok(
            &cerebellum(),
            "consent.withdraw",
            json!({"elicitation_id":stopped,"reason":"person_stopped"}),
        )
        .await;
    assert_eq!(closed["state"], "withdrawn");
    f.handler.timer_tick().await.unwrap();
    f.deliver().await;
    assert_eq!(f.late_sent(), Vec::<String>::new());
}

#[tokio::test]
async fn never_detached_cards_send_no_late_answer_notice() {
    let f = Fixture::new().await;
    let answered = f.raise(card()).await;
    let withdrawn = f.raise(card()).await;
    let expired = f.raise(card()).await;
    let held = f.raise(card()).await;
    // The requester holds its call and receives the answer through await.
    let waiter = {
        let handler = f.handler.clone();
        let held = held.clone();
        tokio::spawn(async move {
            call(
                &handler,
                &cerebellum(),
                "consent.await",
                json!({"elicitation_id":held,"timeout_ms":30_000}),
            )
            .await
        })
    };
    f.hook.0.subscribe().wait_for(|n| *n == 1).await.unwrap();
    f.answer(&held, "allow_once").await;
    assert_eq!(waiter.await.unwrap().unwrap()["state"], "answered");
    f.answer(&answered, "deny").await;
    f.ok(
        &cerebellum(),
        "consent.withdraw",
        json!({"elicitation_id":withdrawn}),
    )
    .await;
    f.clock.0.send_replace(1000 + 60_000);
    f.handler.timer_tick().await.unwrap();
    f.deliver().await;
    assert_eq!(
        f.ok(
            &cerebellum(),
            "consent.get",
            json!({"elicitation_id":expired})
        )
        .await["state"],
        "expired"
    );
    assert_eq!(f.late_sent(), Vec::<String>::new());
    for id in [&answered, &withdrawn, &expired, &held] {
        assert_eq!(f.outbox_status(id), None);
    }
}

#[tokio::test]
async fn missing_session_records_unclaimed_without_blocking_settlement() {
    for refusal in ["unknown_session", "session_not_live"] {
        let f = Fixture::new().await;
        f.runtime
            .replies
            .lock()
            .unwrap()
            .push(NoticeResult::Refused(refusal.into()));
        let id = f.raise(card()).await;
        f.detach(&id).await;
        assert_eq!(f.answer(&id, "allow_once").await["ok"], true, "{refusal}");
        f.deliver().await;
        assert_eq!(
            f.outbox_status(&id),
            Some(("unclaimed".into(), 1)),
            "{refusal}"
        );
        f.clock.0.send_replace(1_000_000);
        f.deliver().await;
        assert_eq!(f.late_sent().len(), 1, "{refusal}: no retry");
        assert_eq!(
            f.ok(&cerebellum(), "consent.get", json!({"elicitation_id":id}))
                .await["state"],
            "answered",
            "{refusal}"
        );
    }
}

#[tokio::test]
async fn unreachable_core_retries_the_late_answer_from_the_outbox() {
    let f = Fixture::new().await;
    f.runtime
        .replies
        .lock()
        .unwrap()
        .push(NoticeResult::Transport("core unavailable".into()));
    let id = f.raise(card()).await;
    f.detach(&id).await;
    f.answer(&id, "allow_once").await;
    f.deliver().await;
    assert_eq!(f.outbox_status(&id), Some(("pending".into(), 1)));
    f.clock.0.send_replace(1000 + 250);
    f.deliver().await;
    assert_eq!(f.outbox_status(&id), Some(("delivered".into(), 2)));
    assert_eq!(f.late_sent().len(), 2);
    assert_eq!(f.late_sent()[0], f.late_sent()[1]);
}

/// While the requester's await is in flight, the operator's answer and the
/// requester's detach land in a fixed order. Whatever the await observes, the
/// store's commit order alone decides whether a late notice follows.
#[tokio::test]
async fn in_flight_await_detach_and_answer_are_classified_by_commit_order() {
    for detach_first in [false, true] {
        let f = Fixture::new().await;
        let id = f.raise(card()).await;
        let waiter = {
            let handler = f.handler.clone();
            let id = id.clone();
            tokio::spawn(async move {
                call(
                    &handler,
                    &cerebellum(),
                    "consent.await",
                    json!({"elicitation_id":id,"timeout_ms":30_000}),
                )
                .await
            })
        };
        f.hook.0.subscribe().wait_for(|n| *n == 1).await.unwrap();
        let reply = if detach_first {
            let reply = f.detach(&id).await;
            f.answer(&id, "allow_once").await;
            reply
        } else {
            f.answer(&id, "allow_once").await;
            f.detach(&id).await
        };
        assert_eq!(
            waiter.await.unwrap().unwrap()["state"],
            "answered",
            "detach_first={detach_first}"
        );
        f.deliver().await;
        if detach_first {
            assert_eq!(reply["state"], "pending");
            assert_eq!(reply["detached"], true);
            assert_eq!(f.late_sent().len(), 1);
        } else {
            assert_eq!(reply["state"], "answered");
            assert!(reply.get("detached").is_none(), "{reply}");
            assert_eq!(f.late_sent(), Vec::<String>::new());
        }
    }
}

#[tokio::test]
async fn detach_refuses_other_owners_unknown_ids_and_other_kinds() {
    let f = Fixture::new().await;
    let id = f.raise(card()).await;
    for (stamp, card) in [
        (stamped("plexus", 3), id.as_str()),
        (cerebellum(), "el_999"),
    ] {
        assert_eq!(
            f.call(&stamp, "consent.detach", json!({"elicitation_id":card}))
                .await
                .unwrap_err(),
            "elicitation_not_owner"
        );
    }
    assert_eq!(
        f.call(&phone(), "consent.detach", json!({"elicitation_id":id}))
            .await
            .unwrap_err(),
        "elicitation_requester_refused"
    );
    let aft = stamped("aft", 4);
    let ask = f
        .ok(
            &aft,
            "consent.request",
            json!({"kind":"tool_permission","call_key":"call-1","tool":"bash","operation":"read","paths":["/tmp/work"],"reason":"Read the folder","args_hash":"hash-1","pattern":"/tmp/work/**"}),
        )
        .await["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        f.call(&aft, "consent.detach", json!({"elicitation_id":ask}))
            .await
            .unwrap_err(),
        "elicitation_requester_refused"
    );
    assert_eq!(
        f.call(
            &cerebellum(),
            "consent.detach",
            json!({"elicitation_id":ask})
        )
        .await
        .unwrap_err(),
        "elicitation_not_owner"
    );
    let mut decision = card();
    decision["kind"] = json!("flow_decision");
    decision["flow_decision"] = json!({"arbitrary":"decision"});
    decision["options"] = json!([
        {"id":"proceed","label":"Proceed","effect":"choose"},
        {"id":"decline","label":"Decline","effect":"decline"},
    ]);
    decision["default"] = json!("decline");
    let basal = stamped("basal", 5);
    let flow = f.ok(&basal, "consent.request", decision).await["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        f.call(&basal, "consent.detach", json!({"elicitation_id":flow}))
            .await
            .unwrap_err(),
        "elicitation_requester_refused"
    );
    assert_eq!(
        f.ok(&cerebellum(), "consent.get", json!({"elicitation_id":id}))
            .await["state"],
        "pending"
    );
}

/// Raising the same card again (an in-place dedup refresh) means the requester
/// holds a new call for it, so the refresh clears the detach mark. Only a
/// detach after the refresh makes a later answer a late one.
#[tokio::test]
async fn dedup_refresh_clears_the_detach_mark() {
    for detach_again in [false, true] {
        let f = Fixture::new().await;
        let mut body = card();
        body["dedup_key"] = json!("tool-call-42");
        let id = f.raise(body.clone()).await;
        assert_eq!(f.detach(&id).await["detached"], true);
        assert_eq!(f.raise(body).await, id, "refresh keeps the card in place");
        if detach_again {
            let reply = f.detach(&id).await;
            assert_eq!(reply["state"], "pending");
            assert_eq!(reply["detached"], true);
        }
        assert_eq!(f.answer(&id, "allow_once").await["ok"], true);
        let reply = f.detach(&id).await;
        assert_eq!(reply["state"], "answered");
        f.deliver().await;
        if detach_again {
            assert_eq!(reply["detached"], true, "{reply}");
            assert_eq!(f.late_sent().len(), 1);
        } else {
            // Answered while the new call was held: no mark and no notice.
            assert!(reply.get("detached").is_none(), "{reply}");
            assert_eq!(f.late_sent(), Vec::<String>::new());
            assert_eq!(f.outbox_status(&id), None);
        }
    }
}
