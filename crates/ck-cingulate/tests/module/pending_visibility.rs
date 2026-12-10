use super::*;
use std::collections::BTreeSet;
use subc_protocol::peer::{OperatorApp, RouteBindPeer};

const PHONE: &str = "fed-phone:11111111111111111111111111111111";
const SECRET_FEATURES: [&str; 2] = ["secret-use-approval", "manifest-binding-approval"];
const CONFIG_FEATURE: &str = "config-plan";

fn phone() -> Stamp {
    bound_surface(
        Principal::Reserved {
            module_id: "callosum".into(),
        },
        PHONE,
    )
}

fn plain_direct() -> Stamp {
    bound_surface(Principal::Direct, "desktop")
}

fn params(vector: &str) -> Value {
    serde_json::from_str::<Value>(vector).unwrap()["params"].take()
}

fn secret_requests() -> [(Stamp, Value); 3] {
    let scoped = Stamp {
        scope: Some(
            serde_json::from_value(json!({
                "owner":{"kind":"reserved","module_id":"prefrontal-core"},
                "ref":"H", "scope_epoch":7, "kind":"head",
                "attributes":{"agent_id":"agent-A"}, "owner_authorized":true
            }))
            .unwrap(),
        ),
        carried_agent_id: "agent-A".into(),
        ..stamp("reserved:aft")
    };
    [
        (
            scoped.clone(),
            params(include_str!(
                "../../../../test-vectors/secret-use-approval-v1/filer-request.json"
            )),
        ),
        (
            stamp("reserved:plexus"),
            params(include_str!(
                "../../../../test-vectors/manifest-binding-v1/filer-request.json"
            )),
        ),
        (
            Stamp {
                principal: Some("reserved:prefrontal-core".into()),
                ..scoped
            },
            params(include_str!(
                "../../../../test-vectors/flow-install-secrets-v1/filing.json"
            )),
        ),
    ]
}

async fn open_watch(
    f: &Fixture,
    stamp: &Stamp,
    params: &Value,
) -> (
    tokio::task::JoinHandle<HandlerOutcome>,
    mpsc::UnboundedReceiver<Value>,
) {
    let (send, mut items) = mpsc::unbounded_channel();
    let handler = f.handler.clone();
    let stamp = stamp.clone();
    let body =
        serde_json::to_vec(&json!({"method":"consent.watch_pending", "params":params})).unwrap();
    let watch = tokio::spawn(async move {
        handler
            .handle_watch_stamped(&stamp, &body, &OperatorWatch(send))
            .await
    });
    assert_eq!(
        next_operator_item(&mut items).await,
        json!({"type":"reread"})
    );
    (watch, items)
}

async fn listed_ids(f: &Fixture, stamp: &Stamp, params: &Value) -> BTreeSet<String> {
    ok(&f.handler, stamp, "consent.list_pending", params.clone()).await["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|card| card["elicitationId"].as_str().unwrap().into())
        .collect()
}

async fn changes_before(items: &mut mpsc::UnboundedReceiver<Value>, last_id: &str) -> Vec<Value> {
    let mut changes = Vec::new();
    loop {
        let item = next_operator_item(items).await;
        match item["type"].as_str() {
            Some("changed") if item["card"]["elicitationId"] == last_id => return changes,
            Some("changed" | "removed") => changes.push(item),
            _ => panic!("unexpected watch item: {item}"),
        }
    }
}

fn item_id(item: &Value) -> &str {
    if item["type"] == "changed" {
        item["card"]["elicitationId"].as_str().unwrap()
    } else {
        item["elicitation_id"].as_str().unwrap()
    }
}

#[tokio::test]
async fn pending_watch_and_list_agree_for_each_card_kind_and_route() {
    let f = Fixture::open(None).await;
    f.clock.set(1_700_000_000_000);

    let routes = [("phone", phone()), ("plain operator", operator())];
    let direct = plain_direct();
    let direct_params =
        json!({"clientFeatures":[SECRET_FEATURES[0], SECRET_FEATURES[1], CONFIG_FEATURE]});
    error(
        &f.handler,
        &direct,
        "consent.list_pending",
        direct_params.clone(),
        "elicitation_operator_required",
    )
    .await;
    let (send, _items) = mpsc::unbounded_channel();
    let direct_watch =
        serde_json::to_vec(&json!({"method":"consent.watch_pending", "params":direct_params}))
            .unwrap();
    assert!(matches!(
        bounded(f.handler.handle_watch_stamped(&direct, &direct_watch, &OperatorWatch(send))).await,
        HandlerOutcome::Error { code, .. } if code == "elicitation_operator_required"
    ));

    let mut watches = Vec::new();
    for (route, stamp) in &routes {
        for features in [
            &[][..],
            &[SECRET_FEATURES[0]],
            &[SECRET_FEATURES[1]],
            &[CONFIG_FEATURE],
            &[SECRET_FEATURES[0], SECRET_FEATURES[1], CONFIG_FEATURE],
        ] {
            let params = json!({"clientFeatures":features});
            let (watch, items) = open_watch(&f, stamp, &params).await;
            watches.push((route, stamp, features, params, watch, items));
        }
    }

    let flow = stamp("reserved:prefrontal-core");
    let config = params(include_str!(
        "../../../../test-vectors/config-plan-v4/filing.json"
    ));
    let always_visible = BTreeSet::from([
        f.request(&flow, kind_body("flow_install")).await,
        f.request(&flow, package_body()).await,
        f.request(&stamp("reserved:basal"), kind_body("flow_decision"))
            .await,
    ]);
    let config_id = f.request(&stamp("reserved:callosum"), config).await;
    let mut secret_ids = Vec::new();
    for ((filer, request), feature) in secret_requests().into_iter().zip([
        SECRET_FEATURES[0],
        SECRET_FEATURES[1],
        SECRET_FEATURES[0],
    ]) {
        secret_ids.push((f.request(&filer, request).await, feature));
    }
    let last_id = f.request(&carrier(), body()).await;

    let mut tasks = Vec::new();
    for (&route, stamp, features, params, watch, mut items) in watches {
        let mut watched = BTreeSet::from([last_id.clone()]);
        for item in changes_before(&mut items, &last_id).await {
            assert_eq!(item["type"], "changed", "{route}, {features:?}: {item}");
            assert_eq!(item["card"]["state"], "pending");
            watched.insert(item_id(&item).into());
        }
        let listed = listed_ids(&f, stamp, &params).await;
        assert_eq!(watched, listed, "{route}, {features:?}");

        let mut expected = always_visible.clone();
        expected.insert(last_id.clone());
        if route == "phone" && features.contains(&CONFIG_FEATURE) {
            expected.insert(config_id.clone());
        }
        if route != "plain operator" {
            expected.extend(
                secret_ids
                    .iter()
                    .filter(|(_, feature)| features.contains(feature))
                    .map(|(id, _)| id.clone()),
            );
        }
        assert_eq!(listed, expected, "{route}, {features:?}");
        tasks.push(watch);
    }
    f.handler.stop_watches();
    for watch in tasks {
        assert_eq!(watch.await.unwrap(), HandlerOutcome::Streamed);
    }
}

fn picks_body() -> Value {
    let mut request = body();
    request["card_picks"] = json!({"sections":[
        {"key":"reminders","kind":"reminders","label":"Reminder lists","min":1,"max":1,
         "provider_module":"reminder-kit","options":[{"id":"garden","label":"Garden"}]},
        {"key":"calendars","kind":"calendar","label":"Calendars","min":0,"max":1,
         "options":[{"id":"orchard","label":"Orchard shifts"}]}
    ]});
    request["picks_digest"] = json!("opaque filer digest");
    request
}

#[tokio::test]
async fn card_pick_item_noun_round_trips_on_requester_and_operator_reads() {
    let f = Fixture::open(None).await;
    let requester = carrier();
    let phone = phone();
    let desktop = Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(2, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("local-desktop", "desktop-session"),
        )
        .with_principal(Principal::Direct)
        .with_peer(
            RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
        ),
    );
    let (phone_watch, mut phone_items) = open_watch(&f, &phone, &json!({})).await;
    let (desktop_watch, mut desktop_items) = open_watch(&f, &desktop, &json!({})).await;

    let mut request = picks_body();
    request["card_picks"]["sections"][0]["item_noun"] = json!("reminder list");
    let id = f.request(&requester, request.clone()).await;
    for (method, params) in [
        ("consent.get", json!({"elicitation_id":id})),
        ("consent.await", json!({"elicitation_id":id,"timeout_ms":0})),
    ] {
        let card = ok(&f.handler, &requester, method, params).await;
        assert_eq!(card["card_picks"], request["card_picks"], "{method}");
        assert_eq!(card["picks_digest"], request["picks_digest"], "{method}");
    }

    let expected_picks = json!({"sections":[
        {"key":"reminders","kind":"reminders","label":"Reminder lists","min":1,"max":1,
         "itemNoun":"reminder list","providerModule":"reminder-kit",
         "options":[{"id":"garden","label":"Garden"}]},
        {"key":"calendars","kind":"calendar","label":"Calendars","min":0,"max":1,
         "options":[{"id":"orchard","label":"Orchard shifts"}]}
    ]});
    for (stamp, items) in [(&phone, &mut phone_items), (&desktop, &mut desktop_items)] {
        let card = ok(
            &f.handler,
            stamp,
            "consent.get",
            json!({"elicitationId":id}),
        )
        .await;
        assert_eq!(card["cardPicks"], expected_picks);
        assert_eq!(card["picksDigest"], request["picks_digest"]);
        let list = ok(&f.handler, stamp, "consent.list_pending", json!({})).await;
        assert_eq!(list["records"], json!([card]));
        let changed = next_operator_item(items).await;
        assert_eq!(changed["type"], "changed");
        assert_eq!(changed["card"], card);
    }
    f.handler.stop_watches();
    assert_eq!(phone_watch.await.unwrap(), HandlerOutcome::Streamed);
    assert_eq!(desktop_watch.await.unwrap(), HandlerOutcome::Streamed);
}

#[tokio::test]
async fn card_pick_item_noun_grammar_identifies_the_invalid_section() {
    let f = Fixture::open(None).await;
    let requester = carrier();
    let mut request = picks_body();

    for (index, bad) in [
        (0, json!("")),
        (1, json!("x".repeat(41))),
        (1, json!("Calendar")),
        (1, json!("caléndar")),
        (1, json!("calendar2")),
        (1, json!("reminder-list")),
        (1, json!(" calendar")),
        (1, json!("calendar ")),
        (1, json!("reminder  list")),
        (1, json!("reminder\tlist")),
        (1, json!("reminder\nlist")),
        (1, json!("reminder\u{a0}list")),
        (1, json!("a calendar")),
        (1, json!("an app")),
        (1, json!("the conversation")),
        (1, json!("person of the year")),
        (1, Value::Null),
        (1, json!(false)),
        (1, json!(7)),
        (1, json!(["calendar"])),
        (1, json!({"noun":"calendar"})),
    ] {
        let mut invalid = request.clone();
        invalid["card_picks"]["sections"][index]["item_noun"] = bad.clone();
        let message = error(
            &f.handler,
            &requester,
            "consent.request",
            invalid,
            "elicitation_invalid_request",
        )
        .await;
        assert_eq!(
            message,
            format!("card_picks.sections[{index}].item_noun is invalid"),
            "{bad}"
        );
    }

    request["card_picks"]["sections"][0]["item_noun"] = json!("x");
    request["card_picks"]["sections"][1]["item_noun"] = json!("x".repeat(40));
    f.request(&requester, request).await;
}
