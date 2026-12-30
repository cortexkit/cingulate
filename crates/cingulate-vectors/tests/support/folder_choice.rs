use std::{collections::BTreeMap, fs};

use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;
use subc_protocol::scope::{ScopeAttributes, ScopeKind};

use crate::{
    support::{answer_routes, corpus, worker, Fixture},
    watch_pending::{Watch, INSTANCE},
};

pub const CORPUS: &str = "folder-choice-v1";
const HOME: &str = "/Users/alice";
const PROJECT: &str = "/Users/alice/Work/orchard/**";
const FILE: &str =
    "/Users/alice/Work/orchard/plans/2027/may/week-two-inventory-archive/inventory.txt";
const SCOPES: [&str; 6] = [
    "/Users/alice/Work/orchard/plans/2027/may/week-two-inventory-archive/**",
    "/Users/alice/Work/orchard/plans/2027/may/**",
    "/Users/alice/Work/orchard/plans/2027/**",
    "/Users/alice/Work/orchard/plans/**",
    PROJECT,
    "/Users/alice/Work/**",
];

pub fn features() -> Value {
    json!(["folder-choice"])
}

pub fn filing(key: &str) -> Value {
    json!({"kind":"tool_permission", "call_key":key, "tool":"write", "operation":"write",
        "paths":[FILE], "pattern":PROJECT, "reason":"Update the orchard inventory.", "args_hash":"example-hash",
        "scopes":SCOPES, "suggested_is":"project", "words":{"reason":{"code":"permission_write_tree"}}})
}

pub fn asker() -> Stamp {
    worker::stamp("aft", ScopeKind::Head)
}

pub fn routes() -> [(&'static str, Stamp); 3] {
    [
        ("desktop", Stamp::from_bind(&answer_routes::local_bind())),
        (
            "paired_app",
            Stamp::from_bind(&answer_routes::paired_bind()),
        ),
        ("phone", Stamp::from_bind(&answer_routes::phone_bind())),
    ]
}

pub async fn call(f: &Fixture, route: &Stamp, method: &str, params: Value) -> Value {
    let request = json!({"method":method, "params":params});
    let reply: Value = match f
        .handler
        .handle_stamped(route, &serde_json::to_vec(&request).unwrap())
        .await
    {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        HandlerOutcome::Error { code, message } => json!({"error":{"code":code,"message":message}}),
        outcome => panic!("{method}: {outcome:?}"),
    };
    json!({"request":request, "reply":reply})
}

fn result(exchange: &Value) -> &Value {
    exchange["reply"]
        .get("result")
        .unwrap_or_else(|| panic!("{exchange}"))
}

fn option_ids(card: &Value) -> Vec<&str> {
    card["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value["id"].as_str().unwrap())
        .collect()
}

fn assert_pending(card: &Value, feature: bool) {
    assert_eq!(card["home"], HOME);
    assert_eq!(card["paths"], json!([FILE]));
    assert_eq!(card["pattern"], PROJECT);
    assert_eq!(card["default"], "deny");
    if feature {
        assert_eq!(
            option_ids(card),
            [
                "allow_once",
                "allow_scope_1",
                "allow_scope_2",
                "allow_scope_3",
                "allow_scope_4",
                "allow_scope",
                "allow_scope_6",
                "deny"
            ]
        );
        assert_eq!(card["suggestedIs"], "project");
        for (i, pattern) in SCOPES.iter().enumerate() {
            let option = &card["options"][i + 1];
            assert_eq!(option["folder"], pattern.strip_suffix("/**").unwrap());
            assert_eq!(option["effect"], "grant");
        }
        assert!(card["facts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["label"] != "Covers"));
    } else {
        assert_eq!(option_ids(card), ["allow_once", "allow_scope", "deny"]);
        assert!(card.get("suggestedIs").is_none());
        assert!(card["options"][1].get("folder").is_none());
        assert_eq!(
            card["options"][1]["label"],
            "Always allow changes to everything in ~/Work/orchard"
        );
    }
}

async fn pending_routes(f: &Fixture, output: &mut BTreeMap<String, Value>) {
    let mut watches = Vec::new();
    for (name, stamp) in routes() {
        for (mode, list, declared) in [("with", features(), true), ("without", json!([]), false)] {
            let params = json!({"clientFeatures":list});
            let mut watch = Watch::open(&f.handler, &stamp, params.clone());
            let first = watch.next_value().await;
            assert_eq!(first, json!({"type":"reread"}));
            watches.push((name, stamp.clone(), mode, params, declared, first, watch));
        }
    }
    let filed = call(f, &asker(), "consent.request", filing("six-folders")).await;
    let id = result(&filed)["elicitation_id"].as_str().unwrap();
    for (name, stamp, mode, params, declared, first, mut watch) in watches {
        let changed = watch.next_value().await;
        assert_eq!(changed["type"], "changed");
        assert_pending(&changed["card"], declared);
        watch.unsubscribe();
        assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
        let list = call(f, &stamp, "consent.list_pending", params.clone()).await;
        assert_eq!(
            result(&list)["revision"]
                .as_str()
                .unwrap()
                .contains(":folder-choice"),
            declared
        );
        let card = &result(&list)["records"][0];
        assert_pending(card, declared);
        let get = call(
            f,
            &stamp,
            "consent.get",
            json!({"elicitationId":id, "clientFeatures":params["clientFeatures"]}),
        )
        .await;
        assert_pending(result(&get), declared);
        output.insert(format!("{name}-{mode}"), json!({"list":list, "get":get,
            "watch":{"request":{"method":"consent.watch_pending","params":params},"items":[first,changed]}}));
    }
    output.insert("six-folders".into(), filed);
}

async fn other_paths(f: &Fixture, output: &mut BTreeMap<String, Value>) {
    let (_, reader) = &routes()[0];
    for (name, file, scopes) in [
        (
            "rtl-folder",
            "/Users/alice/Work/מסמכים/notes/plan.md",
            [
                "/Users/alice/Work/מסמכים/notes/**",
                "/Users/alice/Work/מסמכים/**",
            ],
        ),
        (
            "windows-drive",
            r"C:\Users\zoe\garden\notes\plan.md",
            [r"C:\Users\zoe\garden\notes\**", r"C:\Users\zoe\garden\**"],
        ),
        (
            "windows-share",
            r"\\server\share\garden\notes\plan.md",
            [
                r"\\server\share\garden\notes\**",
                r"\\server\share\garden\**",
            ],
        ),
    ] {
        let mut body = filing(name);
        body["paths"] = json!([file]);
        body["scopes"] = json!(scopes);
        body["pattern"] = json!(scopes[0]);
        body["suggested_is"] = json!("folder");
        let file = call(f, &asker(), "consent.request", body).await;
        let get = call(
            f,
            reader,
            "consent.get",
            json!({"elicitationId":result(&file)["elicitation_id"],"clientFeatures":features()}),
        )
        .await;
        let card = result(&get);
        assert_eq!(card["suggestedIs"], "folder");
        assert_eq!(
            option_ids(card),
            ["allow_once", "allow_scope", "allow_scope_2", "deny"]
        );
        assert_eq!(
            card["options"][1]["folder"],
            &scopes[0][..scopes[0].len() - 3]
        );
        if name.starts_with("windows-") {
            assert!(card.get("home").is_none());
        }
        output.insert(name.into(), json!({"file":file, "get":get}));
    }
}

async fn answers(f: &Fixture) -> BTreeMap<String, Value> {
    let asker = asker();
    let routes = routes();
    let mut cases = BTreeMap::new();
    for (i, (name, choice, scope)) in [
        ("narrower", "allow_scope_1", SCOPES[0]),
        ("suggested", "allow_scope", PROJECT),
        ("wider", "allow_scope_6", SCOPES[5]),
    ]
    .into_iter()
    .enumerate()
    {
        let reader = &routes[i].1;
        let file = call(f, &asker, "consent.request", filing(name)).await;
        let id = result(&file)["elicitation_id"].as_str().unwrap();
        let params = json!({"elicitationId":id,"choiceId":choice,"clientFeatures":features()});
        if i == 0 {
            let missing_feature = call(
                f,
                reader,
                "consent.answer",
                json!({"elicitationId":id,"choiceId":choice}),
            )
            .await;
            let not_offered = call(
                f,
                reader,
                "consent.answer",
                json!({"elicitationId":id,"choiceId":"allow_scope_5","clientFeatures":features()}),
            )
            .await;
            for refusal in [&missing_feature, &not_offered] {
                assert_eq!(result(refusal)["ok"], false);
                assert_eq!(result(refusal)["code"], "elicitation_choice_not_offered");
                assert_eq!(result(refusal)["elicitation"]["state"], "pending");
            }
            cases.insert("missing-feature".into(), missing_feature);
            cases.insert("not-offered".into(), not_offered);
        }
        let answer = call(f, reader, "consent.answer", params).await;
        let settled = &result(&answer)["elicitation"];
        assert_eq!(result(&answer)["ok"], true, "{answer}");
        assert_eq!(option_ids(settled), [choice]);
        assert_eq!(settled["answeredChoiceId"], choice);
        assert_eq!(settled["outcome"], "allow_scope");
        let app = call(
            f,
            reader,
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":features()}),
        )
        .await;
        assert_eq!(result(&app), settled);
        let old_app = call(f, reader, "consent.get", json!({"elicitationId":id})).await;
        let old_card = result(&old_app);
        assert_eq!(option_ids(old_card), [choice]);
        assert_eq!(old_card["answeredChoiceId"], choice);
        assert_eq!(
            old_card["options"][0]["label"],
            settled["options"][0]["label"]
        );
        assert!(old_card["options"][0].get("folder").is_none());

        let get = call(f, &asker, "consent.get", json!({"elicitation_id":id})).await;
        let waited = call(
            f,
            &asker,
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":0}),
        )
        .await;
        let withdrew = call(f, &asker, "consent.withdraw", json!({"elicitation_id":id})).await;
        for read in [&get, &waited, &withdrew] {
            assert_eq!(result(read)["outcome"], "allow_scope");
            assert_eq!(result(read)["granted_pattern"], scope);
            assert_eq!(result(read)["pattern"], PROJECT);
        }
        let notice = f
            .queued_notices()
            .into_iter()
            .find(|notice| notice["elicitation_id"] == id && notice["purpose"] == "settled")
            .unwrap();
        assert_eq!(notice["fields"]["outcome"], "allow_scope");
        assert_eq!(notice["fields"]["granted_pattern"], scope);
        let history = call(f, reader, "consent.history", json!({})).await;
        let entry = result(&history)["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap();
        assert_eq!(entry["choice"]["id"], choice);
        assert_eq!(entry["choice"]["label"], settled["options"][0]["label"]);
        if i == 0 {
            assert_eq!(
                entry["choice"]["label"],
                "Always allow changes to everything in ~/Work/…/week-two-inventory-archive"
            );
            assert!(entry["facts"].as_array().unwrap().contains(&json!({"label":"Covers","value":"~/Work/orchard/plans/2027/may/week-two-inventory-archive and everything in it"})));
        }
        cases.insert(name.into(), json!({"file":file,"answer":answer,"app":app,"old_app":old_app,"get":get,"await":waited,"withdraw":withdrew,"notice":notice,"history":history}));
    }
    cases
}

async fn refused_filings(f: &Fixture) -> BTreeMap<String, Value> {
    let head = asker();
    let worker = worker::stamp("aft", ScopeKind::Worker);
    let mut quick = head.clone();
    quick.scope = quick
        .scope
        .map(|scope| scope.with_attributes(ScopeAttributes::new()));
    let mut bad = BTreeMap::new();
    for (name, field, value, wrong) in [
        ("empty-scopes", "scopes", json!([]), "scopes"),
        ("one-scope", "scopes", json!([PROJECT]), "scopes"),
        ("too-many", "scopes", json!(vec![PROJECT; 9]), "scopes"),
        ("not-list", "scopes", json!(null), "scopes"),
        ("not-string", "scopes", json!([42, PROJECT]), "scopes[0]"),
        (
            "relative-folder",
            "scopes",
            json!(["orchard/plans/**", PROJECT]),
            "scopes[0]",
        ),
        (
            "not-a-tree",
            "scopes",
            json!(["/Users/alice/Work/orchard/plans/*", PROJECT]),
            "scopes[0]",
        ),
        (
            "glob-folder",
            "scopes",
            json!(["/Users/alice/Work/*/plans/**", PROJECT]),
            "scopes[0]",
        ),
        (
            "upward-folder",
            "scopes",
            json!(["/Users/alice/Work/orchard/../plans/**", PROJECT]),
            "scopes[0]",
        ),
        (
            "windows-slash",
            "scopes",
            json!([r"C:\Windows/Users\**", r"C:\Windows\**"]),
            "scopes[0]",
        ),
        (
            "disjoint",
            "scopes",
            json!(["/Users/alice/Work/orchard-other/**", PROJECT]),
            "scopes[1]",
        ),
        (
            "wrong-order",
            "scopes",
            json!([PROJECT, SCOPES[0]]),
            "scopes[1]",
        ),
        (
            "duplicate",
            "scopes",
            json!([PROJECT, PROJECT]),
            "scopes[1]",
        ),
        (
            "the-home",
            "scopes",
            json!([PROJECT, "/Users/alice/**"]),
            "scopes[1]",
        ),
        (
            "above-home",
            "scopes",
            json!([PROJECT, "/Users/**"]),
            "scopes[1]",
        ),
        ("unix-root", "scopes", json!([PROJECT, "/**"]), "scopes[1]"),
        (
            "drive-root",
            "scopes",
            json!([r"C:\Users\zoe\**", r"C:\**"]),
            "scopes[1]",
        ),
        (
            "share-root",
            "scopes",
            json!([r"\\server\share\garden\**", r"\\server\share\**"]),
            "scopes[1]",
        ),
        (
            "pattern-mismatch",
            "pattern",
            json!("/Users/alice/Work/orchard/elsewhere/**"),
            "pattern",
        ),
        (
            "kind-of-suggestion",
            "suggested_is",
            json!("workspace"),
            "suggested_is",
        ),
        ("unnamed-file", "paths", json!([]), "paths"),
    ] {
        let mut body = filing(name);
        body[field] = value;
        bad.insert(name, (&head, body, wrong));
    }
    let mut without = filing("suggestion-without-scopes");
    without.as_object_mut().unwrap().remove("scopes");
    bad.insert(
        "suggestion-without-scopes",
        (&head, without, "suggested_is"),
    );
    let mut command = filing("command");
    command["operation"] = json!("exec");
    command["command"] = json!("ls");
    bad.insert("command", (&head, command, "operation"));
    bad.insert(
        "macos",
        (
            &head,
            json!({"kind":"macos_permission","scopes":SCOPES}),
            "scopes",
        ),
    );
    bad.insert("worker", (&worker, filing("worker"), "scopes"));
    bad.insert("quick-session", (&quick, filing("quick-session"), "scopes"));

    let mut cases = BTreeMap::new();
    for (name, (stamp, body, field)) in bad {
        let refusal = call(f, stamp, "consent.request", body).await;
        assert_refusal(&refusal, field);
        cases.insert(name.into(), refusal);
    }
    cases
}

pub fn assert_refusal(exchange: &Value, field: &str) {
    let error = &exchange["reply"]["error"];
    assert_eq!(error["code"], "invalid_params", "{exchange}");
    assert_eq!(
        serde_json::from_str::<Value>(error["message"].as_str().unwrap()).unwrap(),
        json!({"field":field})
    );
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let f = Fixture::open_with_home(HOME).await;
    f.pin_store_instance(INSTANCE);
    let mut cards = BTreeMap::new();
    pending_routes(&f, &mut cards).await;
    other_paths(&f, &mut cards).await;
    let number_open = f
        .sql()
        .query_row("SELECT count(*) FROM access_asks", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap();
    let refusals = refused_filings(&f).await;
    assert_eq!(
        f.sql()
            .query_row("SELECT count(*) FROM access_asks", [], |row| row
                .get::<_, i64>(0))
            .unwrap(),
        number_open
    );
    let answers = answers(&f).await;
    let mut files = BTreeMap::from([
        (
            "README.md".into(),
            fs::read(corpus(CORPUS).join("README.md")).unwrap(),
        ),
        ("cards.json".into(), pretty(&cards)),
        ("answers.json".into(), pretty(&answers)),
        ("refusals.json".into(), pretty(&refusals)),
    ]);
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}

fn pretty(value: &BTreeMap<String, Value>) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(value).unwrap();
    bytes.push(b'\n');
    bytes
}
