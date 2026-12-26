//! `consent.app_features`: what the person's apps can show, for modules.
use super::*;
use ck_cingulate::{PermissionsCallError, PermissionsCatalog, PermissionsRuntime, WATCH_PENDING};
use subc_protocol::peer::{OperatorApp, RouteBindPeer};

const QUERY: &str = "consent.app_features";
const LIST: &str = "consent.list_pending";
const PHONE: &str = "11111111111111111111111111111111";
const LAPTOP: &str = "22222222222222222222222222222222";

fn route(principal: Principal, harness: &str, app: Option<&str>) -> Stamp {
    let peer = RouteBindPeer::new().with_operator_app(app.map(|app| OperatorApp::new(app, 5)));
    let target = RouteTarget::ManagementSurface {
        module_id: "cingulate".into(),
    };
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            target,
            BindIdentity::new(harness, "session"),
        )
        .with_principal(principal)
        .with_peer(peer),
    )
}

fn module(id: &str) -> Stamp {
    let module_id = id.into();
    route(Principal::Reserved { module_id }, id, None)
}

fn paired(class: &str, device: &str) -> Stamp {
    let module_id = "callosum".into();
    let harness = format!("fed-{class}:{device}");
    route(Principal::Reserved { module_id }, &harness, None)
}

fn desktop() -> Stamp {
    route(Principal::Direct, "local", Some("alfonso-desktop"))
}
fn phone() -> Stamp {
    paired("phone", PHONE)
}
fn laptop() -> Stamp {
    paired("app", LAPTOP)
}

/// Let an app read the open cards.
async fn look(f: &Fixture, app: &Stamp, features: &[&str]) {
    ok(&f.handler, app, LIST, json!({"clientFeatures": features})).await;
}

/// What a module, here the Credential Vault, hears about these features.
async fn ask(f: &Fixture, features: &[&str]) -> Value {
    let params = json!({"features": features});
    ok(&f.handler, &module("claustrum"), QUERY, params).await
}

fn rows(f: &Fixture) -> i64 {
    f.db()
        .query_row("SELECT count(*) FROM app_features", [], |row| row.get(0))
        .unwrap()
}

/// Let the tasks run that a request has started.
async fn settle() {
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
}

/// Connected Devices, which knows the paired devices or doesn't answer.
#[derive(Clone)]
enum Devices {
    Paired(&'static [&'static str]),
    Named(Value),
    NoSuchMethod,
    Malformed,
    Silent,
}

#[derive(Clone)]
struct ConnectedDevices(Arc<Mutex<(Devices, usize)>>);

#[async_trait]
impl PermissionsRuntime for ConnectedDevices {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        Err("not needed here".into())
    }
    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, PermissionsCallError> {
        assert_eq!((module, method), ("callosum", "callosum.device_names"));
        assert_eq!(params, json!({"fingerprints": [PHONE, LAPTOP]}));
        let devices = {
            let mut state = self.0.lock().unwrap();
            state.1 += 1;
            state.0.clone()
        };
        match devices {
            Devices::Paired(paired) => {
                // A device whose name can't be shown is still paired.
                let names = paired.iter().map(|id| ((*id).to_owned(), json!({})));
                Ok(json!({"names": names.collect::<serde_json::Map<_, _>>()}))
            }
            Devices::Named(names) => Ok(json!({ "names": names })),
            Devices::NoSuchMethod => Err(PermissionsCallError::Refused("unknown_method".into())),
            Devices::Malformed => Ok(json!({"names": "none"})),
            Devices::Silent => std::future::pending().await,
        }
    }
}

impl ConnectedDevices {
    fn install(f: &Fixture, devices: Devices) -> Self {
        let this = Self(Arc::new(Mutex::new((devices, 0))));
        f.handler.set_permissions_runtime(Arc::new(this.clone()));
        this
    }
    fn say(&self, devices: Devices) {
        self.0.lock().unwrap().0 = devices;
    }
    fn calls(&self) -> usize {
        self.0.lock().unwrap().1
    }
}

#[tokio::test]
async fn the_kind_of_an_app_comes_from_its_route_and_only_apps_are_remembered() {
    let callers = [
        (desktop(), Some("desktop")),
        (phone(), Some("phone")),
        (laptop(), Some("other_computer")),
        (paired("sim", PHONE), None),
        (paired("computer", LAPTOP), None),
        (route(Principal::Direct, "local", Some("another-app")), None),
        (route(Principal::Direct, "local", None), None),
        (route(Principal::Direct, "fed-phone:x", None), None),
        (module("prefrontal-core"), None),
        (module("claustrum"), None),
        (operator(), None),
    ];
    for (stamp, kind) in callers {
        let f = Fixture::open(None).await;
        // What a request says about its sender means nothing.
        let claim = json!({"clientFeatures": ["a"], "kind": "phone", "device": PHONE});
        outcome(&f.handler, &stamp, LIST, claim).await;
        let watch = json!({"method": WATCH_PENDING, "params": {"clientFeatures": ["a"]}});
        let (items, mut watched) = mpsc::unbounded_channel();
        let (handler, caller) = (f.handler.clone(), stamp.clone());
        let watch = tokio::spawn(async move {
            let request = serde_json::to_vec(&watch).unwrap();
            let sink = OperatorWatch(items);
            handler.handle_watch_stamped(&caller, &request, &sink).await
        });
        watched.recv().await;
        settle().await;
        let apps = match kind {
            Some(kind) => json!([{"kind": kind, "lacks": ["b"]}]),
            None => json!([]),
        };
        assert_eq!(
            ask(&f, &["a", "b"]).await,
            json!({"apps": apps}),
            "{stamp:?}"
        );
        watch.abort();
    }
}

#[tokio::test]
async fn the_apps_seen_last_come_first_with_what_they_lack_in_the_order_of_the_question() {
    let mut f = Fixture::open(None).await;
    assert_eq!(ask(&f, &["a"]).await, json!({"apps": []}));
    for (at, app, features) in [
        (2_000, desktop(), &["a", "b", "c"][..]),
        (3_000, laptop(), &[][..]),
        (4_000, phone(), &["b"][..]),
    ] {
        f.clock.set(at);
        look(&f, &app, features).await;
    }
    let apps = json!({"apps": [
        {"kind": "phone", "lacks": ["c", "a"]},
        {"kind": "other_computer", "lacks": ["c", "b", "a"]},
        {"kind": "desktop", "lacks": []},
    ]});
    assert_eq!(ask(&f, &["c", "b", "a"]).await, apps);
    // It's all in the store.
    settle().await;
    f.reopen(None).await;
    assert_eq!(ask(&f, &["c", "b", "a"]).await, apps);

    f.clock.set(1_000 + 2_000 + 30 * RETENTION_MS);
    let left = json!({"apps": [{"kind": "phone", "lacks": []}]});
    assert_eq!(ask(&f, &["b"]).await, left);
}

#[tokio::test]
async fn what_an_app_named_last_counts_at_once() {
    let f = Fixture::open(None).await;
    // Nothing gives the task that writes them a chance to run in between.
    look(&f, &phone(), &["a"]).await;
    look(&f, &phone(), &["a", "b"]).await;
    let updated = json!({"apps": [{"kind": "phone", "lacks": []}]});
    assert_eq!(ask(&f, &["a", "b"]).await, updated);
    // An app that names no features can show no card that needs one.
    ok(&f.handler, &phone(), LIST, json!({})).await;
    let older = json!({"apps": [{"kind": "phone", "lacks": ["a"]}]});
    assert_eq!(ask(&f, &["a"]).await, older);
}

#[tokio::test]
async fn only_the_list_and_a_watch_that_starts_count() {
    let f = Fixture::open(None).await;
    look(&f, &phone(), &["a"]).await;
    let id = f.request(&direct(), body()).await;
    let shorter = json!({"elicitationId": id, "clientFeatures": ["b"]});
    let mut answer = shorter.clone();
    answer["choiceId"] = json!("deny");
    for (method, params) in [
        ("consent.get", shorter),
        ("consent.answer", answer),
        ("consent.history", json!({"clientFeatures": ["b"]})),
    ] {
        ok(&f.handler, &phone(), method, params).await;
    }
    // Refused, so the app hasn't seen any cards.
    let code = "elicitation_invalid_request";
    let malformed = json!({"clientFeatures": ["b", 7]});
    error(&f.handler, &phone(), LIST, malformed.clone(), code).await;
    let malformed = json!({"method": WATCH_PENDING, "params": malformed});
    let malformed = serde_json::to_vec(&malformed).unwrap();
    let (items, _watched) = mpsc::unbounded_channel();
    let sink = OperatorWatch(items);
    let refused = f
        .handler
        .handle_watch_stamped(&phone(), &malformed, &sink)
        .await;
    assert!(matches!(refused, HandlerOutcome::Error { .. }));
    let unchanged = json!({"apps": [{"kind": "phone", "lacks": ["b"]}]});
    assert_eq!(ask(&f, &["a", "b"]).await, unchanged);

    let (items, mut watched) = mpsc::unbounded_channel();
    let handler = f.handler.clone();
    let watch = tokio::spawn(async move {
        let request = br#"{"method":"consent.watch_pending","params":{"clientFeatures":["b"]}}"#;
        let sink = OperatorWatch(items);
        handler.handle_watch_stamped(&phone(), request, &sink).await
    });
    assert_eq!(next_operator_item(&mut watched).await["type"], "reread");
    let watching = json!({"apps": [{"kind": "phone", "lacks": ["a"]}]});
    assert_eq!(ask(&f, &["a", "b"]).await, watching);
    watch.abort();
}

fn fail_feature_writes(f: &Fixture) {
    f.db()
        .execute_batch(
            "CREATE TRIGGER full_disk BEFORE INSERT ON app_features
             BEGIN SELECT RAISE(ABORT,'full'); END",
        )
        .unwrap();
}

#[tokio::test]
async fn a_list_neither_waits_for_the_write_nor_fails_with_it() {
    let f = Fixture::open(None).await;
    look(&f, &phone(), &["a"]).await;
    assert_eq!(rows(&f), 0);
    settle().await;
    assert_eq!(rows(&f), 1);
    fail_feature_writes(&f);
    // The failed background write is retried by the next question. The list
    // still worked, but the module must not hear an answer from stale data.
    look(&f, &phone(), &["a", "b"]).await;
    settle().await;
    error(
        &f.handler,
        &module("claustrum"),
        QUERY,
        json!({"features":["a","b"]}),
        "elicitation_store_error",
    )
    .await;
    f.db().execute_batch("DROP TRIGGER full_disk").unwrap();
    assert_eq!(
        ask(&f, &["a", "b"]).await,
        json!({"apps": [{"kind": "phone", "lacks": []}]})
    );
}

#[tokio::test]
async fn a_failed_write_keeps_the_latest_features_of_each_device_until_the_next_write() {
    let mut f = Fixture::open(None).await;
    look(&f, &phone(), &["a", "b"]).await;
    settle().await;
    fail_feature_writes(&f);
    for (at, app, features) in [
        (2_000, phone(), &["b"][..]),
        (3_000, laptop(), &["a", "b"][..]),
        (4_000, phone(), &["a"][..]),
    ] {
        f.clock.set(at);
        look(&f, &app, features).await;
    }
    error(
        &f.handler,
        &module("claustrum"),
        QUERY,
        json!({"features":["a","b"]}),
        "elicitation_store_error",
    )
    .await;
    settle().await;
    f.db().execute_batch("DROP TRIGGER full_disk").unwrap();
    f.clock.set(5_000);
    look(&f, &desktop(), &[]).await;
    settle().await;
    assert_eq!(rows(&f), 3);
    f.reopen(None).await;
    assert_eq!(
        ask(&f, &["a", "b"]).await,
        json!({"apps":[
            {"kind":"desktop","lacks":["a","b"]},
            {"kind":"phone","lacks":["b"]},
            {"kind":"other_computer","lacks":[]}
        ]})
    );
}

#[tokio::test]
async fn an_app_that_lacks_something_has_the_name_of_its_device() {
    let f = Fixture::open(None).await;
    let names = json!({
        PHONE: {"name": "Zoe's old phone", "class": "phone"},
        LAPTOP: {"name": "Laptop", "class": "computer"},
    });
    let devices = ConnectedDevices::install(&f, Devices::Named(names));
    for (at, app, features) in [
        (2_000, desktop(), &[][..]),
        (3_000, laptop(), &["a"][..]),
        (4_000, phone(), &["a", "b"][..]),
    ] {
        f.clock.set(at);
        look(&f, &app, features).await;
    }
    // The app on this computer needs no name, and nobody has to do anything about an
    // app that lacks nothing.
    assert_eq!(
        ask(&f, &["a", "b"]).await,
        json!({"apps": [
            {"kind": "phone", "lacks": []},
            {"kind": "other_computer", "lacks": ["b"], "name": "Laptop"},
            {"kind": "desktop", "lacks": ["a", "b"]},
        ]})
    );

    f.clock.set(5_000);
    look(&f, &phone(), &[]).await;
    let named = json!({"kind": "phone", "lacks": ["a"], "name": "Zoe's old phone"});
    assert_eq!(ask(&f, &["a"]).await["apps"][0], named);
    // Without a name that can be shown the member is missing.
    let nameless = json!({"kind": "phone", "lacks": ["a"]});
    for answer in [
        Devices::Paired(&[PHONE, LAPTOP]),
        Devices::Named(json!({PHONE: {"name": "  "}, LAPTOP: {}})),
        Devices::Silent,
    ] {
        devices.say(answer);
        assert_eq!(ask(&f, &["a"]).await["apps"][0], nameless);
    }
}

#[tokio::test]
async fn a_device_that_is_not_paired_any_more_is_left_out() {
    let f = Fixture::open(None).await;
    let devices = ConnectedDevices::install(&f, Devices::Paired(&[]));
    look(&f, &desktop(), &[]).await;
    let desktop = json!({"kind": "desktop", "lacks": ["a"]});
    // The app on this computer has no pairing, so nobody is asked about it.
    assert_eq!(ask(&f, &["a"]).await, json!({"apps": [desktop]}));
    assert_eq!(devices.calls(), 0);

    f.clock.set(2_000);
    look(&f, &laptop(), &[]).await;
    f.clock.set(3_000);
    look(&f, &phone(), &[]).await;
    let laptop = json!({"kind": "other_computer", "lacks": ["a"]});
    let phone = json!({"kind": "phone", "lacks": ["a"]});
    let all = json!({"apps": [phone, laptop, desktop]});
    for (answer, apps) in [
        (Devices::Paired(&[PHONE, LAPTOP]), all.clone()),
        (
            Devices::Paired(&[LAPTOP]),
            json!({"apps": [laptop, desktop]}),
        ),
        (Devices::Paired(&[]), json!({"apps": [desktop]})),
        // Nobody knows, so all stay.
        (Devices::NoSuchMethod, all.clone()),
        (Devices::Malformed, all.clone()),
        (Devices::Silent, all),
    ] {
        devices.say(answer);
        assert_eq!(ask(&f, &["a"]).await, apps);
    }
    // Names are kept for the history of answers, and nobody has answered anything.
    let names: i64 = f
        .db()
        .query_row("SELECT count(*) FROM device_names", [], |row| row.get(0))
        .unwrap();
    assert_eq!(names, 0);
}

#[tokio::test]
async fn only_a_module_on_its_own_route_may_ask() {
    let f = Fixture::open(None).await;
    let mut for_an_agent = module("claustrum");
    for_an_agent.carried_agent_id = "agent-alf".into();
    for stamp in [
        for_an_agent,
        desktop(),
        phone(),
        laptop(),
        paired("sim", PHONE),
        paired("computer", LAPTOP),
        direct(),
        Stamp::default(),
    ] {
        // The caller is checked before what it asks.
        for params in [json!({"features": ["a"]}), Value::Null] {
            let code = "elicitation_requester_refused";
            error(&f.handler, &stamp, QUERY, params, code).await;
        }
    }
    let unopened = Fixture::unopened();
    let params = json!({"features": ["a"]});
    let code = "consent_unavailable";
    error(&unopened.handler, &module("claustrum"), QUERY, params, code).await;
}

#[tokio::test]
async fn a_question_in_another_form_is_refused() {
    let f = Fixture::open(None).await;
    let names = |count: usize| -> Vec<_> { (0..count).map(|n| format!("feature-{n}")).collect() };
    let long = "ö".repeat(64);
    for features in [json!(names(1)), json!(names(32)), json!([long])] {
        let params = json!({ "features": features });
        let reply = ok(&f.handler, &module("claustrum"), QUERY, params).await;
        assert_eq!(reply, json!({"apps": []}));
    }
    let object = "params must be an object";
    let closed = "consent.app_features takes only features";
    let form = "features must be 1 to 32 different strings of 1 to 64 characters each";
    for (params, message) in [
        (Value::Null, object),
        (json!(["a"]), object),
        (json!({"features": ["a"], "clientFeatures": []}), closed),
        (json!({}), form),
        (json!({"features": null}), form),
        (json!({"features": "a"}), form),
        (json!({"features": []}), form),
        (json!({"features": names(33)}), form),
        (json!({"features": ["a", "b", "a"]}), form),
        (json!({"features": ["a", 7]}), form),
        (json!({"features": [""]}), form),
        (json!({"features": [format!("{long}x")]}), form),
    ] {
        let code = "elicitation_invalid_request";
        let actual = error(
            &f.handler,
            &module("claustrum"),
            QUERY,
            params.clone(),
            code,
        )
        .await;
        assert_eq!(actual, message, "{params}");
    }
}
