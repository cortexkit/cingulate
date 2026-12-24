//! `consent.history`: who may read it, what a page holds and where it ends.
use super::*;

const HISTORY: &str = "consent.history";
const KIB_256: usize = 256 * 1024;

fn route(principal: Principal, harness: &str, app: Option<&str>) -> Stamp {
    let peer = subc_protocol::peer::RouteBindPeer::new()
        .with_operator_app(app.map(|app| subc_protocol::peer::OperatorApp::new(app, 5)));
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new(harness, "session"),
        )
        .with_principal(principal)
        .with_peer(peer),
    )
}

fn module(id: &str) -> Principal {
    Principal::Reserved {
        module_id: id.into(),
    }
}

async fn page(f: &Fixture, params: Value) -> Value {
    ok(&f.handler, &operator(), HISTORY, params).await
}

/// An answer that was recorded at `at`, with a prompt of `bytes` bytes.
fn record(f: &Fixture, at: i64, agent: &str, bytes: usize) {
    let entry = json!({"v":1,"kind":"consent","summary":"Allow app access",
        "subject":{"agent_id":agent,"head_agent_id":agent,"label":"Cedar"},
        "prompt":"p".repeat(bytes),"choice":{"id":"deny"},"answered_by":{"kind":"person"}});
    f.db()
        .execute(
            "INSERT INTO answer_history(elicitation_id,answered_at_ms,agent_id,by_person,entry_json) \
             VALUES ('el_'||?1,?1,?2,1,?3)",
            rusqlite::params![at, agent, entry.to_string()],
        )
        .unwrap();
    f.db()
        .execute(
            "INSERT INTO answer_history_agents(agent_id,answered_at_ms,seq,by_person) \
             SELECT agent_id,answered_at_ms,seq,by_person FROM answer_history WHERE answered_at_ms=?1",
            [at],
        )
        .unwrap();
}

/// Read page after page, and check that each one follows the rules.
async fn walk(f: &Fixture, limit: usize) -> Vec<Vec<i64>> {
    let mut pages = Vec::new();
    let mut params = json!({ "limit": limit });
    loop {
        let reply = page(f, params.clone()).await;
        assert!(json!({ "result": reply }).to_string().len() <= KIB_256);
        let entries = reply["entries"].as_array().unwrap();
        assert!((1..=limit).contains(&entries.len()));
        pages.push(
            entries
                .iter()
                .map(|entry| entry["answeredAtMs"].as_i64().unwrap())
                .collect(),
        );
        match reply.get("next_before") {
            Some(next) => params["before"] = next.clone(),
            None => return pages,
        }
    }
}

#[tokio::test]
async fn whoever_may_list_the_open_cards_may_read_the_history() {
    let f = Fixture::open(None).await;
    let id = f.request(&direct(), body()).await;
    f.answer(&id, "allow_once").await;
    let device = "0123456789abcdef0123456789abcdef";
    let callosum = |class: &str| route(module("callosum"), &format!("fed-{class}:{device}"), None);
    let readers = [
        (
            "local desktop",
            route(Principal::Direct, "local", Some("alfonso-desktop")),
            true,
        ),
        ("paired phone", callosum("phone"), true),
        ("paired desktop", callosum("app"), true),
        ("simulator", callosum("sim"), false),
        ("paired computer", callosum("computer"), false),
        (
            "local program",
            route(Principal::Direct, "local", None),
            false,
        ),
        (
            "another desktop's harness",
            route(Principal::Direct, "fed-app:a", None),
            false,
        ),
        (
            "orchestrator",
            route(module("prefrontal-core"), "core", None),
            false,
        ),
        ("module", route(module("aft"), "aft", None), false),
        ("nobody", Stamp::default(), false),
    ];
    for (name, stamp, allowed) in readers {
        for method in [HISTORY, "consent.list_pending"] {
            let reply = outcome(&f.handler, &stamp, method, json!({})).await;
            match reply {
                HandlerOutcome::Response(_) => assert!(allowed, "{name} {method}"),
                HandlerOutcome::Error { code, .. } => {
                    assert!(!allowed, "{name} {method}: {code}");
                    assert_eq!(code, "elicitation_operator_required", "{name} {method}");
                }
                other => panic!("{name} {method}: {other:?}"),
            }
        }
    }
}

#[tokio::test]
async fn an_answered_card_is_in_the_history_and_reading_changes_nothing() {
    let f = Fixture::open(None).await;
    *f.resolver.reply.lock().unwrap() = Some(Ok(Some(ResolvedAgent {
        name: Some("Cedar".into()),
        retired: false,
    })));
    let empty = page(&f, Value::Null).await;
    assert_eq!(empty, json!({"entries":[],"names":{},"servedAtMs":1000}));

    let id = f.request(&carrier(), body()).await;
    // A card past its deadline isn't settled by reading the history.
    let mut short = body();
    short["expires_in_ms"] = json!(10);
    f.request(&direct(), short).await;
    f.answer(&id, "allow_once").await;
    f.clock.set(5_000);
    let before = f.rows();
    let reply = page(&f, json!({})).await;
    assert_eq!(f.rows(), before);
    assert_eq!(reply["servedAtMs"], 5_000);
    assert_eq!(reply["names"], json!({"agent-alf":"Cedar"}));
    assert!(reply.get("next_before").is_none());
    let entries = reply["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["id"], id);
    assert_eq!(entries[0]["answeredAtMs"], 1_000);
    assert_eq!(entries[0]["subject"]["agentId"], "agent-alf");
    assert_eq!(entries[0]["answeredBy"]["kind"], "person");
    assert_eq!(entries[0]["choice"]["id"], "allow_once");
}

#[tokio::test]
async fn the_filters_choose_by_answerer_and_agent() {
    let f = Fixture::open(None).await;
    record(&f, 1, "agent-cedar", 1);
    record(&f, 2, "agent-marble", 1);
    record(&f, 3, "agent-cedar", 1);
    f.db()
        .execute_batch(
            "UPDATE answer_history SET by_person=0 WHERE answered_at_ms=3;
             UPDATE answer_history_agents SET by_person=0 WHERE answered_at_ms=3",
        )
        .unwrap();
    for (params, expected) in [
        (json!({}), vec![3, 2, 1]),
        (
            json!({"limit":null,"before":null,"answered_by":null,"agent_id":null}),
            vec![3, 2, 1],
        ),
        (json!({"answered_by":"person"}), vec![2, 1]),
        (json!({"answered_by":"fonso"}), vec![3]),
        (json!({"agent_id":"agent-cedar"}), vec![3, 1]),
        (
            json!({"agent_id":"agent-cedar","answered_by":"person"}),
            vec![1],
        ),
        (
            json!({"agent_id":"agent-marble","answered_by":"fonso"}),
            vec![],
        ),
    ] {
        let reply = page(&f, params.clone()).await;
        let times: Vec<_> = reply["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["answeredAtMs"].as_i64().unwrap())
            .collect();
        assert_eq!(times, expected, "{params}");
    }
}

#[tokio::test]
async fn wrong_parameters_are_refused() {
    let f = Fixture::open(None).await;
    for (params, message) in [
        (json!({"limit":0}), "limit must be from 1 to 100"),
        (json!({"limit":101}), "limit must be from 1 to 100"),
        (json!({"limit":-1}), "limit must be a nonnegative integer"),
        (json!({"limit":"50"}), "limit must be a nonnegative integer"),
        (json!({"before":7}), "before must be a string"),
        (
            json!({"before":"el_1"}),
            "before must be the next_before of an earlier page",
        ),
        (
            json!({"before":""}),
            "before must be the next_before of an earlier page",
        ),
        (
            json!({"answered_by":"agent"}),
            "answered_by must be person or fonso",
        ),
        (
            json!({"answered_by":["person"]}),
            "answered_by must be a string",
        ),
        (json!({"agent_id":7}), "agent_id must be a string"),
        (json!({"agent_id":" "}), "agent_id must not be empty"),
    ] {
        let code = "elicitation_invalid_request";
        let actual = error(&f.handler, &operator(), HISTORY, params.clone(), code).await;
        assert_eq!(actual, message, "{params}");
    }
}

#[tokio::test]
async fn a_page_ends_at_its_limit_or_at_256_kib() {
    let f = Fixture::open(None).await;
    for at in 1..=120 {
        record(&f, at, &format!("agent-{at}"), 1);
    }
    assert_eq!(
        page(&f, json!({})).await["entries"]
            .as_array()
            .unwrap()
            .len(),
        50
    );
    let pages = walk(&f, 100).await;
    assert_eq!(pages.iter().map(Vec::len).collect::<Vec<_>>(), [100, 20]);
    assert_eq!(pages.concat(), (1..=120).rev().collect::<Vec<_>>());
    // The last page is full, and still says that nothing follows.
    assert_eq!(
        walk(&f, 60).await.iter().map(Vec::len).collect::<Vec<_>>(),
        [60, 60]
    );

    // Long entries and long names end a page before the limit.
    *f.resolver.reply.lock().unwrap() = Some(Ok(Some(ResolvedAgent {
        name: Some("ö".repeat(64)),
        retired: false,
    })));
    f.db()
        .execute(
            "UPDATE answer_history SET entry_json=json_set(entry_json,'$.prompt',?1)",
            ["p".repeat(7_000)],
        )
        .unwrap();
    let pages = walk(&f, 100).await;
    assert!(
        pages[0].len() > 30 && pages[0].len() < 40,
        "{}",
        pages[0].len()
    );
    assert_eq!(pages.concat(), (1..=120).rev().collect::<Vec<_>>());
}

#[tokio::test]
async fn a_page_has_an_entry_even_if_that_one_is_too_large() {
    let f = Fixture::open(None).await;
    record(&f, 1, "agent-cedar", 1);
    record(&f, 2, "agent-cedar", KIB_256);
    record(&f, 3, "agent-cedar", 1);
    let mut params = json!({});
    for expected in [3, 2, 1] {
        let reply = page(&f, params.clone()).await;
        assert_eq!(reply["entries"].as_array().unwrap().len(), 1);
        assert_eq!(reply["entries"][0]["answeredAtMs"], expected);
        params["before"] = reply.get("next_before").cloned().unwrap_or(Value::Null);
    }
    assert_eq!(params["before"], Value::Null);
}

struct SlowNames;
#[async_trait]
impl Resolver for SlowNames {
    async fn resolve(&self, agent: &str) -> Result<Option<ResolvedAgent>, String> {
        let name = match agent {
            "agent-cedar" => Some("Cedar".into()),
            "agent-gone" => None,
            // Apps refuse a name that hides something, so it counts as missing.
            "agent-hidden" => Some("Mar\u{202e}ble".into()),
            "agent-failed" => return Err("offline".into()),
            _ => std::future::pending().await,
        };
        Ok(Some(ResolvedAgent {
            name,
            retired: false,
        }))
    }
}

#[tokio::test]
async fn a_name_that_is_not_found_in_time_is_left_out() {
    let mut f = Fixture::unopened();
    f.handler = Handler::new(Options {
        clock: f.clock.clone(),
        resolver: Arc::new(SlowNames),
        sweep_timer: false,
        data_home: f._dir.path().to_str().unwrap().into(),
        ..Options::default()
    });
    f.handler.hello_ack(&f.ack(None)).await;
    let agents = [
        "agent-cedar",
        "agent-failed",
        "agent-gone",
        "agent-hidden",
        "agent-slow",
    ];
    for (at, agent) in (1..).zip(agents) {
        record(&f, at, agent, 1);
    }
    let reply = page(&f, json!({})).await;
    assert_eq!(reply["entries"].as_array().unwrap().len(), agents.len());
    assert_eq!(reply["names"], json!({"agent-cedar":"Cedar"}));
}

const PHONE: &str = "11111111111111111111111111111111";

/// What Connected Devices says about names, one answer for each step of a test.
#[derive(Clone)]
enum Devices {
    Names(Value),
    NoSuchMethod,
    Silent,
}

struct ConnectedDevices(Mutex<Devices>);

#[async_trait]
impl ck_cingulate::PermissionsRuntime for ConnectedDevices {
    async fn catalog(&self) -> Result<ck_cingulate::PermissionsCatalog, String> {
        Err("not needed for names".into())
    }
    async fn call(
        &self,
        module: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, ck_cingulate::PermissionsCallError> {
        assert_eq!((module, method), ("callosum", "callosum.device_names"));
        assert_eq!(params, json!({"fingerprints":[PHONE]}));
        let devices = self.0.lock().unwrap().clone();
        match devices {
            Devices::Names(names) => Ok(json!({ "names": names })),
            Devices::NoSuchMethod => Err(ck_cingulate::PermissionsCallError::Refused(
                "unknown_method".into(),
            )),
            Devices::Silent => std::future::pending().await,
        }
    }
}

impl ConnectedDevices {
    fn install(f: &Fixture, devices: Devices) -> Arc<Self> {
        let this = Arc::new(Self(Mutex::new(devices)));
        f.handler.set_permissions_runtime(this.clone());
        this
    }
    fn say(&self, devices: Devices) {
        *self.0.lock().unwrap() = devices;
    }
}

async fn answer_on_the_phone(f: &Fixture) {
    let id = f.request(&direct(), body()).await;
    let stamp = route(module("callosum"), &format!("fed-phone:{PHONE}"), None);
    let params = json!({"elicitationId":id,"choiceId":"deny"});
    let reply = ok(&f.handler, &stamp, "consent.answer", params).await;
    assert_eq!(reply["ok"], true);
}

async fn answered_by(f: &Fixture) -> Value {
    page(f, json!({})).await["entries"][0]["answeredBy"].clone()
}

#[tokio::test]
async fn a_device_that_was_unpaired_after_its_answer_keeps_its_name() {
    let f = Fixture::open(None).await;
    let named = Devices::Names(json!({PHONE:{"name":"Zoe's phone","class":"phone"}}));
    let devices = ConnectedDevices::install(&f, named);
    answer_on_the_phone(&f).await;
    // Nobody opens the page while the device is still paired.
    bounded(async {
        let count = || -> i64 {
            f.db()
                .query_row("SELECT count(*) FROM device_names", [], |row| row.get(0))
                .unwrap()
        };
        while count() == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;

    devices.say(Devices::Names(json!({})));
    let removed = json!({"kind":"person","device":PHONE,"deviceName":"Zoe's phone","deviceKind":"phone","deviceRemoved":true});
    assert_eq!(answered_by(&f).await, removed);
    // Without an answer nobody knows whether it's still paired.
    let kept =
        json!({"kind":"person","device":PHONE,"deviceName":"Zoe's phone","deviceKind":"phone"});
    for silence in [Devices::NoSuchMethod, Devices::Silent] {
        devices.say(silence);
        assert_eq!(answered_by(&f).await, kept);
    }
    // A new name takes the place of the old one, and is kept as well.
    devices.say(Devices::Names(
        json!({PHONE:{"name":"Pocket","class":"phone"}}),
    ));
    assert_eq!(answered_by(&f).await["deviceName"], "Pocket");
    devices.say(Devices::NoSuchMethod);
    assert_eq!(answered_by(&f).await["deviceName"], "Pocket");
}

#[tokio::test]
async fn an_answer_does_not_wait_for_the_name_of_its_device() {
    let f = Fixture::open(None).await;
    let devices = ConnectedDevices::install(&f, Devices::Silent);
    let started = std::time::Instant::now();
    answer_on_the_phone(&f).await;
    // The lookup itself is given up only after 500 ms.
    assert!(started.elapsed() < Duration::from_millis(400));

    let unnamed = json!({"kind":"person","device":PHONE});
    assert_eq!(answered_by(&f).await, unnamed);
    devices.say(Devices::NoSuchMethod);
    assert_eq!(answered_by(&f).await, unnamed);
    // A reply in another form is no answer either.
    devices.say(Devices::Names(json!("none")));
    assert_eq!(answered_by(&f).await, unnamed);
    devices.say(Devices::Names(json!({})));
    let mut removed = unnamed;
    removed["deviceRemoved"] = json!(true);
    assert_eq!(answered_by(&f).await, removed);
}

/// An app draws a picture for the two kinds it knows, and none for others.
#[tokio::test]
async fn a_device_kind_is_given_only_when_it_is_known() {
    let f = Fixture::open(None).await;
    let devices = ConnectedDevices::install(&f, Devices::NoSuchMethod);
    answer_on_the_phone(&f).await;
    for (class, kind) in [
        (json!("phone"), json!("phone")),
        (json!("computer"), json!("computer")),
        (json!("app"), json!("computer")),
        (json!("unknown"), Value::Null),
        (json!("watch"), Value::Null),
        (json!(7), Value::Null),
        (Value::Null, Value::Null),
    ] {
        devices.say(Devices::Names(
            json!({PHONE:{"name":"Pocket","class":class}}),
        ));
        let by = answered_by(&f).await;
        assert_eq!(by["deviceName"], "Pocket");
        assert_eq!(by["deviceKind"], kind, "{class}");
        assert_eq!(by.get("deviceKind").is_none(), kind.is_null(), "{class}");
    }
}

#[tokio::test]
async fn the_page_names_the_fonsos_a_card_is_for() {
    let f = Fixture::open(None).await;
    *f.resolver.reply.lock().unwrap() = Some(Ok(Some(ResolvedAgent {
        name: Some("Cedar".into()),
        retired: false,
    })));
    let mut card = body();
    card["scope"] = json!({"agent_id":"agent-cedar"});
    let id = f.request(&stamp("reserved:astrocyte"), card).await;
    let params = json!({"elicitationId":id,"choiceId":"deny"});
    ok(&f.handler, &operator(), "consent.answer", params).await;
    let page = page(&f, json!({"agent_id":"agent-cedar"})).await;
    assert_eq!(page["entries"][0]["about"], json!(["agent-cedar"]));
    assert!(page["entries"][0]["subject"].get("agentId").is_none());
    assert_eq!(page["names"], json!({"agent-cedar":"Cedar"}));
}
