//! Served samples for everyday cards and the person's setting that decides
//! whether allowing one needs "Verify it's you".

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use ck_cingulate::{Handler, Options, Stamp};
use serde_json::{json, Value};
use subc_client_rs::{
    config::{ConfigStatus, ConfigView, Layer},
    test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal},
    HandlerOutcome, ModuleHandler, RouteBindRequest, RouteHandle,
};
use subc_protocol::{scope::ScopeKind, FrameType};

use crate::{
    support::{answer_routes, operator, stamp, worker, AlfResolver, Fixture, TestClock, NOW},
    watch_pending::{Watch, INSTANCE},
};

pub const CORPUS: &str = "card-check-setting-v1";
const TAP: &str = "tap";
const TAP_AND_CHECK: &str = "tap_and_check";

fn features() -> Value {
    json!(["sandbox-escape-approval"])
}

fn website() -> Value {
    json!({
        "kind": "consent", "everyday": true,
        "title": "Use garden.example",
        "prompt": "Let ALF browse garden.example?",
        "options": [
            {"id": "allow", "label": "Allow", "effect": "grant"},
            {"id": "deny", "label": "Don't allow", "effect": "decline"}
        ],
        "default": "deny", "urgency": "normal", "on_expiry": "deny", "material_damage": false,
        "scope": {"site": "garden.example"}, "late_execution": "notify_only",
        "target": {"kind": "website", "label": "garden.example"},
        "expires_in_ms": 600_000
    })
}

fn sandbox() -> Value {
    json!({"kind": "sandbox_escape", "everyday": true, "sandbox_escape": {
        "call_key": "inventory", "command": "printf 'Garden inventory'",
        "cwd": "/example/orchard", "shell": "/example/bin/sh", "escapes_level": "standard",
        "background": false, "reason": "Show the inventory of the example folder.",
        "expires_in_ms": 600_000
    }})
}

/// The module that files website cards, on behalf of an agent.
fn browser() -> Stamp {
    Stamp {
        carried_agent_id: "agent-alf".into(),
        ..stamp("reserved:cerebellum")
    }
}

/// The module that runs commands, on the route of the agent's session.
fn commands() -> Stamp {
    worker::stamp("aft", ScopeKind::Head)
}

/// Deliver the setting the way the CortexKit service does.
async fn set(handler: &Handler, value: &str) -> Value {
    let effective = json!({"card_check": value});
    let sources = [("/card_check".to_owned(), Layer::User)].into();
    let view = ConfigView::new(
        1,
        effective.clone(),
        sources,
        vec![],
        ConfigStatus::Unstamped,
    );
    handler.config_apply(view).await.unwrap();
    effective
}

fn exchange(route: &str, method: &str, params: Value, reply: Value) -> Value {
    json!({"route": route, "method": method, "params": params, "reply": reply})
}

async fn call(handler: &Handler, stamp: &Stamp, route: &str, method: &str, params: Value) -> Value {
    let request = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
    let reply = match handler.handle_stamped(stamp, &request).await {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        HandlerOutcome::Error { code, message } => {
            json!({"error": {"code": code, "message": message}})
        }
        other => panic!("{method}: unexpected outcome {other:?}"),
    };
    exchange(route, method, params, reply)
}

fn result(case: &Value) -> &Value {
    case["reply"]
        .get("result")
        .unwrap_or_else(|| panic!("{case}"))
}

/// One app on its own route, answered by the real handler through a stand-in
/// for the daemon.
struct App {
    name: &'static str,
    daemon: ModuleHarness,
    route: RouteHandle,
}

impl App {
    async fn call(&mut self, method: &str, params: Value) -> Value {
        let request = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(5), async {
            let corr = self.daemon.send_request(self.route, request).await;
            self.daemon.read_reply(self.route, corr).await
        })
        .await
        .unwrap_or_else(|_| panic!("{method}: module did not reply"));
        let body: Value = serde_json::from_slice(&reply.body).unwrap();
        let reply = match reply.header.ty {
            FrameType::Response => body,
            FrameType::Error => json!({"error": body}),
            other => panic!("{method}: unexpected frame {other:?}"),
        };
        exchange(self.name, method, params, reply)
    }

    /// The texts of the checks that Approvals asked the daemon for.
    fn checks(&self) -> Vec<String> {
        self.daemon
            .confirm_requests()
            .map(|(_, request)| request.summary)
            .collect()
    }
}

/// One everyday card on one device under one value of the setting: served,
/// answered, and read back by the module that filed it.
async fn answered(
    name: &'static str,
    bind: RouteBindRequest,
    setting: &str,
    (filer, filing, choice): (Stamp, Value, &str),
) -> Value {
    let scratch = tempfile::tempdir().unwrap();
    let handler = Handler::new(Options {
        clock: Arc::new(TestClock::new(NOW)),
        number_floor: Some(Arc::new(|| 0)),
        uptime_clock: Some(Arc::new(|| Duration::from_millis(5_000))),
        resolver: Arc::new(AlfResolver),
        sweep_timer: false,
        data_home: scratch.path().to_str().unwrap().into(),
        ..Options::default()
    });
    let served = handler.clone();
    let answers = [
        OperatorAnswer::Refused {
            refusal: OperatorRefusal::Declined,
            reason: "declined".into(),
        },
        OperatorAnswer::Confirmed,
    ];
    let mut daemon = ModuleHarness::start(|_| served, answers).await;
    let route = daemon.bind_route(bind).await;
    let mut app = App {
        name,
        daemon,
        route,
    };
    let required = setting == TAP_AND_CHECK;
    let mut case = json!({"setting": set(&handler, setting).await});
    case["file"] = call(&handler, &filer, "requester", "consent.request", filing).await;
    let id = result(&case["file"])["elicitation_id"].clone();

    let list = json!({"clientFeatures": features()});
    case["list"] = app.call("consent.list_pending", list).await;
    let read = json!({"elicitationId": id, "clientFeatures": features()});
    case["get"] = app.call("consent.get", read.clone()).await;
    let card = result(&case["get"]);
    assert_eq!(result(&case["list"])["records"], json!([card]));
    // On a paired computer a command says so, too, when it needs no check.
    let says_no = name == "paired_desktop" && choice == "run_once" && !required;
    assert_eq!(
        card.get("requirePresence"),
        (required || says_no).then_some(&json!(required))
    );

    let mut answer = read;
    answer["choiceId"] = json!(choice);
    if required {
        let refused = app.call("consent.answer", answer.clone()).await;
        case["answer_without_check_refused"] = refused;
        if name == "phone" {
            answer["userPresence"] = json!("verified");
        }
    }
    case["answer"] = app.call("consent.answer", answer).await;
    let settled = &result(&case["answer"])["elicitation"];
    assert_eq!(settled["state"], "answered", "{case}");
    assert_eq!(
        settled.get("presence"),
        required.then_some(&json!("verified"))
    );
    let checks = app.checks();
    let expected = if required && name != "phone" { 2 } else { 0 };
    assert_eq!(checks.len(), expected, "{checks:?}");
    case["operator_confirms"] = json!(checks);
    let own = json!({"elicitation_id": id});
    case["requester_get"] = call(&handler, &filer, "requester", "consent.get", own).await;
    assert_eq!(result(&case["requester_get"])["everyday"], true);
    app.daemon.shutdown().await;
    case
}

async fn device(name: &'static str, bind: fn() -> RouteBindRequest) -> Value {
    let mut cards = json!({});
    for setting in [TAP, TAP_AND_CHECK] {
        let site = (browser(), website(), "allow");
        cards["website"][setting] = answered(name, bind(), setting, site).await;
        let command = (commands(), sandbox(), "run_once");
        cards["sandbox"][setting] = answered(name, bind(), setting, command).await;
    }
    cards
}

fn phone() -> Stamp {
    Stamp::from_bind(&answer_routes::phone_bind())
}

/// The setting changes twice while a card is open and an app follows the list.
async fn switch_while_open() -> Value {
    let fixture = Fixture::open(None).await;
    fixture.pin_store_instance(INSTANCE);
    let handler = &fixture.handler;
    let phone = phone();
    let ask = |method: &'static str, params: Value| call(handler, &phone, "phone", method, params);
    let mut steps = vec![json!({"setting": set(handler, TAP).await})];
    let filed = call(
        handler,
        &browser(),
        "requester",
        "consent.request",
        website(),
    )
    .await;
    let id = result(&filed)["elicitation_id"].clone();
    steps.push(filed);
    let mut watch = Watch::open(handler, &phone, json!({}));
    steps.push(json!({"watch_item": watch.next_value().await}));
    let before = ask("consent.list_pending", json!({})).await;
    let mut revision = result(&before)["revision"].clone();
    steps.push(before);
    let answer = json!({"elicitationId": id, "choiceId": "allow"});
    for (setting, required) in [(TAP_AND_CHECK, true), (TAP, false), (TAP_AND_CHECK, true)] {
        steps.push(json!({"setting": set(handler, setting).await}));
        let item = watch.next_value().await;
        assert_eq!(item["type"], "changed");
        assert_eq!(
            item["card"].get("requirePresence"),
            required.then_some(&json!(true))
        );
        steps.push(json!({"watch_item": item}));
        let known = json!({"if_revision": revision});
        let list = ask("consent.list_pending", known).await;
        assert!(result(&list).get("unchanged").is_none());
        revision = result(&list)["revision"].clone();
        steps.push(list);
    }
    // The app on the phone still shows the card from before.
    let old = ask("consent.answer", answer.clone()).await;
    assert_eq!(result(&old)["code"], "elicitation_presence_required");
    assert_eq!(result(&old)["elicitation"]["state"], "pending");
    steps.push(old);
    let mut checked = answer;
    checked["userPresence"] = json!("verified");
    let accepted = ask("consent.answer", checked).await;
    assert_eq!(result(&accepted)["elicitation"]["presence"], "verified");
    steps.push(accepted);
    steps.push(json!({"watch_item": watch.next_value().await}));
    watch.unsubscribe();
    watch.outcome().await;
    json!({"steps": steps})
}

/// The filing asks for the check itself, so the setting doesn't matter.
async fn with_require_presence() -> Value {
    let mut cases = json!({});
    for setting in [TAP, TAP_AND_CHECK] {
        let fixture = Fixture::open(None).await;
        let handler = &fixture.handler;
        let mut filing = website();
        filing["require_presence"] = json!(true);
        let mut case = json!({"setting": set(handler, setting).await});
        case["file"] = call(handler, &browser(), "requester", "consent.request", filing).await;
        let id = result(&case["file"])["elicitation_id"].clone();
        let phone = phone();
        let read = json!({"elicitationId": id});
        case["get"] = call(handler, &phone, "phone", "consent.get", read.clone()).await;
        assert_eq!(result(&case["get"])["requirePresence"], true);
        let mut answer = read;
        answer["choiceId"] = json!("allow");
        let refused = call(handler, &phone, "phone", "consent.answer", answer.clone()).await;
        assert_eq!(result(&refused)["code"], "elicitation_presence_required");
        case["answer_without_check_refused"] = refused;
        answer["userPresence"] = json!("verified");
        case["answer"] = call(handler, &phone, "phone", "consent.answer", answer).await;
        assert_eq!(
            result(&case["answer"])["elicitation"]["presence"],
            "verified"
        );
        let own = json!({"elicitation_id": id});
        case["requester_get"] = call(handler, &browser(), "requester", "consent.get", own).await;
        cases[setting] = case;
    }
    cases
}

async fn filing_refusals() -> Value {
    let fixture = Fixture::open(None).await;
    let mut cases = json!({});
    for (name, value) in [
        ("null", Value::Null),
        ("string", json!("true")),
        ("number", json!(1)),
    ] {
        for (kind, filer, mut filing) in [
            ("website", browser(), website()),
            ("sandbox", commands(), sandbox()),
        ] {
            filing["everyday"] = value.clone();
            let case = call(
                &fixture.handler,
                &filer,
                "requester",
                "consent.request",
                filing,
            )
            .await;
            assert_eq!(
                case["reply"]["error"]["code"],
                "elicitation_invalid_request"
            );
            cases[kind][name] = case;
        }
    }
    cases
}

/// The query of a module that checks signed permissions itself.
async fn query() -> Value {
    let handler = Handler::new(Options {
        sweep_timer: false,
        ..Options::default()
    });
    let ask = |route: &'static str, stamp: Stamp| {
        let handler = handler.clone();
        async move { call(&handler, &stamp, route, "consent.card_check", json!({})).await }
    };
    let module = || stamp("reserved:claustrum");
    let mut cases = json!({"settings_not_read": ask("module", module()).await});
    assert_eq!(
        result(&cases["settings_not_read"])["card_check"],
        TAP_AND_CHECK
    );
    for setting in [TAP, TAP_AND_CHECK] {
        set(&handler, setting).await;
        cases[setting] = ask("module", module()).await;
        assert_eq!(result(&cases[setting])["card_check"], setting);
    }
    for (name, route, caller) in [
        ("agent", "session_of_a_fonso", commands()),
        ("local_program", "local_program", stamp("direct")),
        (
            "local_desktop",
            "local_desktop",
            Stamp::from_bind(&answer_routes::local_bind()),
        ),
        (
            "paired_desktop",
            "paired_desktop",
            Stamp::from_bind(&answer_routes::paired_bind()),
        ),
        ("phone", "phone", phone()),
        ("operator", "operator", operator()),
    ] {
        let refused = ask(route, caller).await;
        assert_eq!(
            refused["reply"]["error"]["code"],
            "elicitation_requester_refused"
        );
        cases["refused"][name] = refused;
    }
    cases
}

fn schema() -> Value {
    let handler = Handler::new(Options::default());
    handler.config_declaration().unwrap().schema
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    [
        ("schema.json", schema()),
        (
            "phone.json",
            device("phone", answer_routes::phone_bind).await,
        ),
        (
            "paired-desktop.json",
            device("paired_desktop", answer_routes::paired_bind).await,
        ),
        (
            "local-desktop.json",
            device("local_desktop", answer_routes::local_bind).await,
        ),
        ("switch-while-open.json", switch_while_open().await),
        ("with-require-presence.json", with_require_presence().await),
        ("filing-refusals.json", filing_refusals().await),
        ("query.json", query().await),
    ]
    .into_iter()
    .map(|(name, value)| {
        let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
        bytes.push(b'\n');
        (name.into(), bytes)
    })
    .collect()
}
