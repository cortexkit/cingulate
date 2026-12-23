use super::*;
use cingulate_store::ScopeIdentity;
use ck_cingulate::{AccessRuntime, NoticeResult, ScopeLife};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    scope::{ScopeAttributes, ScopeKind, ScopeStamp},
};

const DEVICE: &str = "11111111111111111111111111111111";
const BASE: i64 = 1_700_000_000_000;

struct MacosAccessRuntime;

#[async_trait]
impl AccessRuntime for MacosAccessRuntime {
    async fn describe(&self, _: &ScopeIdentity) -> Result<ScopeLife, String> {
        Ok(ScopeLife::Live(ScopeIdentity {
            scope_ref: "served-time-head".into(),
            scope_epoch: 1,
            agent_id: Some("agent-alf".into()),
        }))
    }

    async fn notice(&self, _: Value) -> NoticeResult {
        NoticeResult::Delivered
    }

    fn is_macos(&self) -> bool {
        true
    }
}

fn bound(harness: &str, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(1, 1),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new(harness, "served-time-session"),
    )
    .with_principal(principal)
}

fn phone() -> Stamp {
    Stamp::from_bind(
        &bound(
            &format!("fed-phone:{DEVICE}"),
            Principal::Reserved {
                module_id: "callosum".into(),
            },
        )
        .with_peer(RouteBindPeer::new().with_peer_build(Some("production".into()))),
    )
}

fn paired_desktop() -> Stamp {
    Stamp::from_bind(&bound(
        &format!("fed-app:{DEVICE}"),
        Principal::Reserved {
            module_id: "callosum".into(),
        },
    ))
}

fn local_desktop() -> Stamp {
    Stamp::from_bind(&bound("local-desktop", Principal::Direct).with_peer(
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
    ))
}

fn aft_filer() -> Stamp {
    let scope = ScopeStamp::new(
        Principal::Reserved {
            module_id: "prefrontal".into(),
        },
        "served-time-head",
        1,
        ScopeKind::Head,
    )
    .with_attributes(ScopeAttributes::new().with_agent_id(Some("agent-alf".into())))
    .with_owner_authorized(true);
    Stamp::from_bind(
        &bound(
            "aft",
            Principal::Reserved {
                module_id: "aft".into(),
            },
        )
        .with_scope(scope),
    )
}

fn consent_filer() -> Stamp {
    carrier()
}

fn expiring_consent_body() -> Value {
    let mut request = body();
    request["expires_in_ms"] = json!(600_000);
    request
}

fn tool_body(call_key: &str) -> Value {
    json!({
        "kind":"tool_permission", "call_key":call_key, "tool":"read", "operation":"read",
        "paths":["/example/report"], "reason":"Read the report", "args_hash":"hash",
        "pattern":"/example/report"
    })
}

fn macos_body() -> Value {
    json!({
        "kind":"macos_permission", "folder":"/protected", "program":"Terminal",
        "steps":"Open System Settings"
    })
}

struct QuietNotifier;

#[async_trait]
impl Notifier for QuietNotifier {
    async fn notify(&self, _: Value) -> Result<(), String> {
        Ok(())
    }
}

struct Scratch {
    handler: Handler,
    clock: Arc<TestClock>,
    _dir: tempfile::TempDir,
}

impl Scratch {
    async fn request(&self, filer: &Stamp, request: Value) -> String {
        ok(&self.handler, filer, "consent.request", request).await["elicitation_id"]
            .as_str()
            .expect("elicitation id")
            .to_owned()
    }
}

async fn scratch() -> Scratch {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(TestClock::new());
    let handler = Handler::new(Options {
        clock: clock.clone(),
        notifier: Arc::new(QuietNotifier),
        resolver: Arc::new(TestResolver::default()),
        sweep_timer: false,
        data_home: dir.path().to_str().unwrap().into(),
        ..Options::default()
    });
    handler
        .hello_ack(&ModuleHelloAckBody {
            negotiated_ver: 1,
            subc_ops: vec![],
            subc_capabilities: vec![],
            storage: Some(
                serde_json::to_value(StorageDescriptor {
                    module_id: "cingulate".into(),
                    storage_namespace: "main".into(),
                    isolation: Isolation::Module,
                    backend: StorageBackend::Sqlite {
                        path: dir.path().join("cards.sqlite").to_str().unwrap().into(),
                    },
                })
                .unwrap(),
            ),
            machine_id: None,
            resume_token: None,
        })
        .await;
    assert_eq!(handler.health_report().status, HealthStatus::Ok);
    Scratch {
        handler,
        clock,
        _dir: dir,
    }
}

fn without_served_at(mut card: Value) -> Value {
    card.as_object_mut()
        .expect("card object")
        .remove("servedAtMs");
    card
}

fn assert_no_served_at(value: &Value) {
    assert!(value.get("servedAtMs").is_none(), "{value}");
    for key in ["records", "elicitation"] {
        if let Some(inner) = value.get(key) {
            assert_no_served_at(inner);
        }
    }
    if let Some(records) = value.as_array() {
        for record in records {
            assert_no_served_at(record);
        }
    }
}

#[tokio::test]
async fn operator_reads_get_served_time_only_with_the_feature() {
    let f = scratch().await;
    f.clock.set(BASE);
    let filer = consent_filer();
    let id = f.request(&filer, expiring_consent_body()).await;

    for reader in [phone(), paired_desktop(), local_desktop()] {
        assert!(reader.operator_surface);
        f.clock.set(BASE + 1_000);
        let plain_list = ok(&f.handler, &reader, "consent.list_pending", json!({})).await;
        assert_eq!(plain_list["records"].as_array().unwrap().len(), 1);
        assert_no_served_at(&plain_list);
        let revision = plain_list["revision"].clone();

        f.clock.set(BASE + 2_000);
        let list = ok(
            &f.handler,
            &reader,
            "consent.list_pending",
            json!({"clientFeatures":["served-time"]}),
        )
        .await;
        let timed_revision = json!(format!("{}:served-time", revision.as_str().unwrap()));
        assert_eq!(list["revision"], timed_revision);
        assert_eq!(list["records"][0]["servedAtMs"], json!(BASE + 2_000));
        assert_eq!(
            without_served_at(list["records"][0].clone()),
            plain_list["records"][0],
            "only servedAtMs is added to a list record"
        );

        // A list without the feature is byte for byte what it was before the
        // clock moved and before a neighbouring reader asked for the time.
        let plain_list_later = ok(&f.handler, &reader, "consent.list_pending", json!({})).await;
        assert_eq!(plain_list_later, plain_list);

        let unchanged_plain = ok(
            &f.handler,
            &reader,
            "consent.list_pending",
            json!({"if_revision":revision}),
        )
        .await;
        let unchanged_featured = ok(
            &f.handler,
            &reader,
            "consent.list_pending",
            json!({"if_revision":timed_revision,"clientFeatures":["served-time"]}),
        )
        .await;
        let list_cached_without_time = ok(
            &f.handler,
            &reader,
            "consent.list_pending",
            json!({"if_revision":revision,"clientFeatures":["served-time"]}),
        )
        .await;
        assert_eq!(list_cached_without_time["revision"], timed_revision);
        assert!(list_cached_without_time["records"][0]["servedAtMs"].is_i64());
        assert_eq!(
            unchanged_plain,
            json!({"unchanged":true,"revision":revision})
        );
        assert_eq!(
            unchanged_featured,
            json!({"unchanged":true,"revision":timed_revision})
        );

        f.clock.set(BASE + 3_000);
        let get = ok(
            &f.handler,
            &reader,
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":["served-time"]}),
        )
        .await;
        assert_eq!(get["servedAtMs"], json!(BASE + 3_000));
        assert_eq!(
            get["expiresAtMs"].as_i64().unwrap() - get["servedAtMs"].as_i64().unwrap(),
            600_000 - 3_000,
            "countdown baseline is the computer's clock at this read"
        );

        f.clock.set(BASE + 4_000);
        let plain_get = ok(
            &f.handler,
            &reader,
            "consent.get",
            json!({"elicitationId":id}),
        )
        .await;
        assert_no_served_at(&plain_get);
        assert_eq!(without_served_at(get), plain_get);

        // The filing module's own reads never get servedAtMs, even if its body
        // declares the feature.
        f.clock.set(BASE + 5_000);
        for (method, mut params) in [
            ("consent.get", json!({"elicitation_id":id})),
            ("consent.await", json!({"elicitation_id":id,"timeout_ms":0})),
        ] {
            let plain = ok(&f.handler, &filer, method, params.clone()).await;
            assert_no_served_at(&plain);
            params["clientFeatures"] = json!(["served-time"]);
            let featured = ok(&f.handler, &filer, method, params).await;
            assert_eq!(featured, plain, "{method} requester read unchanged");
        }
    }
}

#[tokio::test]
async fn served_time_reaches_permission_cards_and_every_answer_card_outcome() {
    let f = scratch().await;
    f.handler.set_access_runtime(Arc::new(MacosAccessRuntime));
    let phone = phone();
    let consent_owner = consent_filer();
    let aft = aft_filer();

    f.clock.set(BASE);
    let consent_id = f.request(&consent_owner, expiring_consent_body()).await;
    let tool_id = f.request(&aft, tool_body("served-time-tool-1")).await;
    let mac_id = f.request(&aft, macos_body()).await;
    let tool_id_2 = f.request(&aft, tool_body("served-time-tool-2")).await;

    f.clock.set(BASE + 1_000);
    let list = ok(
        &f.handler,
        &phone,
        "consent.list_pending",
        json!({"clientFeatures":["served-time"]}),
    )
    .await;
    let kinds: Vec<&str> = list["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|card| {
            assert_eq!(card["servedAtMs"], json!(BASE + 1_000), "{card}");
            card["kind"].as_str().unwrap()
        })
        .collect();
    assert_eq!(kinds.len(), 4);
    for kind in ["consent", "tool_permission", "macos_permission"] {
        assert!(kinds.contains(&kind), "{kind} missing from {kinds:?}");
    }

    for (id, kind) in [
        (&consent_id, "consent"),
        (&tool_id, "tool_permission"),
        (&mac_id, "macos_permission"),
    ] {
        f.clock.set(BASE + 2_000);
        let get = ok(
            &f.handler,
            &phone,
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":["served-time"]}),
        )
        .await;
        assert_eq!(get["kind"], kind);
        assert_eq!(get["servedAtMs"], json!(BASE + 2_000));
    }

    // Requester gets and awaits on permission asks stay byte for byte plain.
    for (filer, id, params) in [
        (
            consent_owner.clone(),
            &consent_id,
            json!({"elicitation_id":consent_id,"clientFeatures":["served-time"]}),
        ),
        (
            aft.clone(),
            &tool_id,
            json!({"elicitation_id":tool_id,"clientFeatures":["served-time"]}),
        ),
        (
            aft.clone(),
            &mac_id,
            json!({"elicitation_id":mac_id,"clientFeatures":["served-time"]}),
        ),
    ] {
        let get = ok(&f.handler, &filer, "consent.get", params).await;
        assert_no_served_at(&get);
        let await_params = json!({
            "elicitation_id":id, "timeout_ms":0, "clientFeatures":["served-time"]
        });
        let plain_await_params = json!({"elicitation_id":id,"timeout_ms":0});
        let plain_await = outcome(
            &f.handler,
            &filer,
            "consent.await",
            plain_await_params.clone(),
        )
        .await;
        let featured_await = outcome(&f.handler, &filer, "consent.await", await_params).await;
        match (plain_await, featured_await) {
            (HandlerOutcome::Response(a), HandlerOutcome::Response(b)) => {
                let a: Value = serde_json::from_slice(&a).unwrap();
                let b: Value = serde_json::from_slice(&b).unwrap();
                assert_eq!(a, b);
                assert_no_served_at(&a);
            }
            (plain @ HandlerOutcome::Error { .. }, featured @ HandlerOutcome::Error { .. }) => {
                // macos_permission has no waiting call; its refusal is unchanged.
                assert_eq!(format!("{featured:?}"), format!("{plain:?}"));
            }
            other => panic!("consent.await outcomes disagree: {other:?}"),
        }
    }

    // An accepted answer, an alreadyAnswered reply, a conflict and a refusal
    // that carries a card all carry servedAtMs on elicitation.
    f.clock.set(BASE + 10_000);
    let accepted = ok(
        &f.handler,
        &phone,
        "consent.answer",
        json!({"elicitationId":consent_id,"choiceId":"allow_once","clientFeatures":["served-time"]}),
    )
    .await;
    assert_eq!(accepted["ok"], true);
    assert_eq!(accepted["alreadyAnswered"], false);
    assert_eq!(accepted["elicitation"]["servedAtMs"], json!(BASE + 10_000));

    f.clock.set(BASE + 20_000);
    let already = ok(
        &f.handler,
        &phone,
        "consent.answer",
        json!({"elicitationId":consent_id,"choiceId":"allow_once","clientFeatures":["served-time"]}),
    )
    .await;
    assert_eq!(already["ok"], true);
    assert_eq!(already["alreadyAnswered"], true);
    assert_eq!(already["elicitation"]["servedAtMs"], json!(BASE + 20_000));

    f.clock.set(BASE + 30_000);
    let conflict = ok(
        &f.handler,
        &phone,
        "consent.answer",
        json!({"elicitationId":consent_id,"choiceId":"deny","clientFeatures":["served-time"]}),
    )
    .await;
    assert_eq!(conflict["ok"], false);
    assert_eq!(conflict["code"], "conflict");
    assert_eq!(conflict["elicitation"]["servedAtMs"], json!(BASE + 30_000));

    f.clock.set(BASE + 40_000);
    let settled_get = ok(
        &f.handler,
        &phone,
        "consent.get",
        json!({"elicitationId":consent_id,"clientFeatures":["served-time"]}),
    )
    .await;
    assert_eq!(settled_get["state"], "answered");
    assert_eq!(settled_get["servedAtMs"], json!(BASE + 40_000));

    // Outcomes with no card keep every byte even with the feature declared.
    let missing_plain = ok(
        &f.handler,
        &phone,
        "consent.answer",
        json!({"elicitationId":"el_missing","choiceId":"allow_once"}),
    )
    .await;
    let missing_featured = ok(
        &f.handler,
        &phone,
        "consent.answer",
        json!({"elicitationId":"el_missing","choiceId":"allow_once","clientFeatures":["served-time"]}),
    )
    .await;
    assert_eq!(missing_featured, missing_plain);
    assert_eq!(missing_featured, json!({"ok":false,"code":"not_found"}));

    // card_answer_refused: an option needing "Verify it's you" answered through
    // the in-process entry (where no confirmation route confirms) is refused
    // with the card attached.
    let mut presence_body = expiring_consent_body();
    presence_body["options"] = json!([
        {"id":"always","label":"Always allow","effect":"grant","require_presence":true},
        {"id":"deny","label":"Not now","effect":"decline"}
    ]);
    let presence_id = f.request(&consent_owner, presence_body).await;
    f.clock.set(BASE + 45_000);
    let refused = ok(
        &f.handler,
        &phone,
        "consent.answer",
        json!({"elicitationId":presence_id,"choiceId":"always",
            "clientFeatures":["served-time","option-presence"]}),
    )
    .await;
    assert_eq!(refused["ok"], false);
    assert_eq!(refused["code"], "elicitation_presence_required");
    assert_eq!(refused["elicitation"]["servedAtMs"], json!(BASE + 45_000));

    // Permission asks answered on the access path (access.rs).
    f.clock.set(BASE + 50_000);
    let tool_answer = ok(
        &f.handler,
        &phone,
        "consent.answer",
        json!({"elicitationId":tool_id,"choiceId":"allow_once","clientFeatures":["served-time"]}),
    )
    .await;
    assert_eq!(tool_answer["ok"], true);
    assert_eq!(
        tool_answer["elicitation"]["servedAtMs"],
        json!(BASE + 50_000)
    );

    f.clock.set(BASE + 60_000);
    let tool_conflict = ok(
        &f.handler,
        &phone,
        "consent.answer",
        json!({"elicitationId":tool_id,"choiceId":"deny","clientFeatures":["served-time"]}),
    )
    .await;
    assert_eq!(tool_conflict["ok"], false);
    assert_eq!(tool_conflict["code"], "conflict");
    assert_eq!(
        tool_conflict["elicitation"]["servedAtMs"],
        json!(BASE + 60_000)
    );

    f.clock.set(BASE + 70_000);
    let settled_tool_get = ok(
        &f.handler,
        &phone,
        "consent.get",
        json!({"elicitationId":tool_id,"clientFeatures":["served-time"]}),
    )
    .await;
    assert_ne!(settled_tool_get["state"], "pending");
    assert_eq!(settled_tool_get["servedAtMs"], json!(BASE + 70_000));

    // A refusal built directly in access.rs (selections on a permission ask).
    f.clock.set(BASE + 80_000);
    let access_refusal = ok(
        &f.handler,
        &phone,
        "consent.answer",
        json!({"elicitationId":tool_id_2,"choiceId":"allow_once",
            "selections":{"part":["a"]},"clientFeatures":["served-time"]}),
    )
    .await;
    assert_eq!(access_refusal["ok"], false);
    assert_eq!(
        access_refusal["elicitation"]["servedAtMs"],
        json!(BASE + 80_000)
    );

    // Informational macOS cards refuse answers with the card and settle by
    // withdrawal; both settled get and answer refusal carry servedAtMs.
    f.clock.set(BASE + 90_000);
    let mac_refusal = ok(
        &f.handler,
        &phone,
        "consent.answer",
        json!({"elicitationId":mac_id,"choiceId":"allow_once","clientFeatures":["served-time"]}),
    )
    .await;
    assert_eq!(mac_refusal["ok"], false);
    assert_eq!(
        mac_refusal["elicitation"]["servedAtMs"],
        json!(BASE + 90_000)
    );

    ok(
        &f.handler,
        &aft,
        "consent.withdraw",
        json!({"elicitation_id":mac_id}),
    )
    .await;
    f.clock.set(BASE + 100_000);
    let settled_mac_get = ok(
        &f.handler,
        &phone,
        "consent.get",
        json!({"elicitationId":mac_id,"clientFeatures":["served-time"]}),
    )
    .await;
    assert_eq!(settled_mac_get["state"], "withdrawn");
    assert_eq!(settled_mac_get["servedAtMs"], json!(BASE + 100_000));
}

#[tokio::test]
async fn watch_items_carry_served_time_exactly_when_the_watch_declares_it() {
    let f = scratch().await;
    f.handler.set_access_runtime(Arc::new(MacosAccessRuntime));
    let reader = phone();

    let open = |features: Value| {
        let (send, items) = mpsc::unbounded_channel();
        let handler = f.handler.clone();
        let stamp = reader.clone();
        let body = serde_json::to_vec(
            &json!({"method":"consent.watch_pending","params":{"clientFeatures":features}}),
        )
        .unwrap();
        let task = tokio::spawn(async move {
            handler
                .handle_watch_stamped(&stamp, &body, &OperatorWatch(send))
                .await
        });
        (task, items)
    };
    let (plain_task, mut plain_items) = open(json!([]));
    let (featured_task, mut featured_items) = open(json!(["served-time"]));
    assert_eq!(
        next_operator_item(&mut plain_items).await,
        json!({"type":"reread"})
    );
    assert_eq!(
        next_operator_item(&mut featured_items).await,
        json!({"type":"reread"})
    );

    f.clock.set(BASE + 1_000);
    let consent_id = f.request(&consent_filer(), expiring_consent_body()).await;
    let plain_item = next_operator_item(&mut plain_items).await;
    let featured_item = next_operator_item(&mut featured_items).await;
    assert_eq!(plain_item["type"], "changed");
    assert_eq!(featured_item["type"], "changed");
    assert_no_served_at(&plain_item);
    assert_eq!(featured_item["card"]["servedAtMs"], json!(BASE + 1_000));

    // With the clock held at one value, the watch card and a consent.get read
    // are byte for byte equal.
    let get = ok(
        &f.handler,
        &reader,
        "consent.get",
        json!({"elicitationId":consent_id,"clientFeatures":["served-time"]}),
    )
    .await;
    assert_eq!(featured_item["card"], get);

    f.clock.set(BASE + 2_000);
    let tool_id = f
        .request(&aft_filer(), tool_body("served-time-watch-tool"))
        .await;
    let plain_tool_item = next_operator_item(&mut plain_items).await;
    let featured_tool_item = next_operator_item(&mut featured_items).await;
    assert_no_served_at(&plain_tool_item);
    assert_eq!(featured_tool_item["card"]["kind"], "tool_permission");
    assert_eq!(featured_tool_item["card"]["elicitationId"], tool_id);
    assert_eq!(
        plain_tool_item["card"],
        without_served_at(featured_tool_item["card"].clone())
    );
    assert_eq!(
        featured_tool_item["card"]["servedAtMs"],
        json!(BASE + 2_000)
    );
    assert_eq!(
        featured_tool_item["cursor"], plain_tool_item["cursor"],
        "both watches describe the same change at the same cursor"
    );
    f.handler.stop_watches();
    assert_eq!(plain_task.await.unwrap(), HandlerOutcome::Streamed);
    assert_eq!(featured_task.await.unwrap(), HandlerOutcome::Streamed);
}

#[tokio::test]
async fn malformed_client_features_keep_their_existing_replies_and_refusals() {
    let f = scratch().await;
    let phone = phone();
    let filer = consent_filer();
    let consent_id = f.request(&filer, expiring_consent_body()).await;

    // Non-access paths already refuse malformed clientFeatures through
    // option_group_declared. Adding served-time to a malformed value must not
    // change which refusal comes back.
    for (method, base) in [
        ("consent.list_pending", json!({})),
        ("consent.get", json!({"elicitationId":consent_id})),
        (
            "consent.answer",
            json!({"elicitationId":consent_id,"choiceId":"allow_once"}),
        ),
    ] {
        for (with_ours, without_ours) in [
            (json!("served-time"), json!("option-group")),
            (json!(["served-time", 7]), json!(["option-group", 7])),
            (json!({"served-time":true}), json!({"option-group":true})),
            (json!(true), json!(false)),
        ] {
            // Fresh cards for both calls so an answer sees identical card
            // state whether or not it is refused before answering.
            let a = f.request(&filer, expiring_consent_body()).await;
            let b = f.request(&filer, expiring_consent_body()).await;
            let mut pa = base.clone();
            let mut pb = base.clone();
            if method != "consent.list_pending" {
                pa["elicitationId"] = json!(a);
                pb["elicitationId"] = json!(b);
            }
            pa["clientFeatures"] = with_ours;
            pb["clientFeatures"] = without_ours;
            let oa = outcome(&f.handler, &phone, method, pa).await;
            let ob = outcome(&f.handler, &phone, method, pb).await;
            let code_of = |o: HandlerOutcome| match o {
                HandlerOutcome::Error { code, message } => (code, message),
                other => panic!("{method} must refuse malformed clientFeatures: {other:?}"),
            };
            assert_eq!(code_of(oa), code_of(ob), "{method}");
        }
    }

    // Watch admission refuses malformed clientFeatures before the first item.
    for bad in [json!("served-time"), json!(["served-time", 1])] {
        let body = serde_json::to_vec(
            &json!({"method":"consent.watch_pending","params":{"clientFeatures":bad}}),
        )
        .unwrap();
        let (send, _items) = mpsc::unbounded_channel();
        let outcome = f
            .handler
            .handle_watch_stamped(&phone, &body, &OperatorWatch(send))
            .await;
        assert!(
            matches!(outcome, HandlerOutcome::Error { ref code, .. } if code == "elicitation_invalid_request"),
            "{outcome:?}"
        );
    }

    // Paths that never refused malformed clientFeatures (permission asks in
    // access.rs, requester get) still succeed with the exact bytes they had,
    // never gaining servedAtMs and never gaining a new refusal.
    let aft = aft_filer();
    f.handler.set_access_runtime(Arc::new(MacosAccessRuntime));
    let mac_id = f.request(&aft, macos_body()).await;
    for bad in [
        json!("served-time"),
        json!(["served-time", 7]),
        json!({"served-time":true}),
        json!(null),
    ] {
        // Informational cards refuse every answer without settling, so both
        // calls below read the same card state.
        for (method, params) in [
            ("consent.get", json!({"elicitationId":mac_id})),
            (
                "consent.answer",
                json!({"elicitationId":mac_id,"choiceId":"allow_once"}),
            ),
        ] {
            let mut featured = params.clone();
            featured["clientFeatures"] = bad.clone();
            let with_malformed = ok(&f.handler, &phone, method, featured).await;
            let plain = ok(&f.handler, &phone, method, params).await;
            assert_eq!(with_malformed, plain, "{method} with {bad}");
            assert_no_served_at(&with_malformed);
        }
        let requester_get = ok(
            &f.handler,
            &filer,
            "consent.get",
            json!({"elicitation_id":consent_id,"clientFeatures":bad.clone()}),
        )
        .await;
        let plain_requester_get = ok(
            &f.handler,
            &filer,
            "consent.get",
            json!({"elicitation_id":consent_id}),
        )
        .await;
        assert_eq!(
            requester_get, plain_requester_get,
            "requester get with {bad}"
        );
        assert_no_served_at(&requester_get);
    }
}
