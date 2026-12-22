#![allow(dead_code)]

use std::{collections::BTreeMap, fs, path::Path};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;

use crate::{config_plan, config_plan_desktop, config_plan_local, support, watch_pending};

pub const CORPUS: &str = "config-plan-files-v1";
/// What an app declares once it shows the three members.
pub const SHOWS: &[&str] = &["config-plan", "config-plan-files"];
/// What an app declared before the members existed.
pub const PREDATES: &[&str] = &["config-plan"];

pub fn routes() -> [(&'static str, Stamp); 3] {
    [
        ("phone", config_plan::phone()),
        ("paired-desktop", config_plan_desktop::desktop()),
        ("local-desktop", config_plan_desktop::local_desktop()),
    ]
}

pub fn filing() -> Value {
    let mut params = config_plan_local::filing();
    let plan = &mut params["config_plan"];
    plan["files"] = json!([
        {"module_id":"example-module","operation":"write","scope":"project",
         "scope_id":"example-project","folder":"/home/example/repos/project",
         "file":".cortexkit/example-module.jsonc"},
        {"module_id":"example-module","operation":"adopt","scope":"workspace",
         "scope_id":"example-workspace","folder":"/home/example/repos",
         "file":".cortexkit/example-module.jsonc"},
        {"module_id":"another-module","operation":"removed","scope":"project",
         "scope_id":"example-project","folder":"/home/example/repos/project",
         "file":".cortexkit/another-module.jsonc"}
    ]);
    plan["safety_level"] = json!({"old":"balanced","new":"locked"});
    plan["replaces_unreadable_settings"] = json!({
        "module_id":"example-module",
        "message":"The settings file isn't valid JSON: expected a comma on line 3.",
        "path":"/home/example/.config/example/settings.jsonc"
    });
    params
}

/// A plan with one of the new members and nothing else to approve.
pub fn only(member: &str) -> Value {
    let mut params = filing();
    let plan = params["config_plan"].as_object_mut().unwrap();
    plan.insert("changes".into(), json!([]));
    for other in ["files", "safety_level", "replaces_unreadable_settings"] {
        if other != member {
            plan.remove(other);
        }
    }
    params
}

pub fn answer(id: &str, choice: &str, route: &str, features: &[&str]) -> Value {
    let mut params = config_plan_local::signed_answer(id, choice, route == "local-desktop");
    if route == "paired-desktop" {
        let mut statement: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(params["statement"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        statement["device_fingerprint"] = json!(config_plan_desktop::DEVICE);
        params["statement"] = json!(URL_SAFE_NO_PAD.encode(statement.to_string()));
    }
    params["clientFeatures"] = json!(features);
    params
}

pub async fn capture(f: &support::Fixture, stamp: &Stamp, method: &str, params: Value) -> Value {
    let reply = match f.call(stamp, method, params.clone()).await {
        Ok(result) => json!({"result":result}),
        Err(error) => json!({"error":error}),
    };
    json!({"method":method,"params":params,"reply":reply})
}

/// The first item of a watch that replays from the start of the change log:
/// the card's latest state.
pub async fn watch_item(f: &support::Fixture, stamp: &Stamp, features: &[&str]) -> Value {
    let params = json!({
        "cursor":{"instance":watch_pending::INSTANCE,"version":0},"clientFeatures":features,
    });
    let mut watch = watch_pending::Watch::open(&f.handler, stamp, params.clone());
    let item = watch.next_value().await;
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
    json!({"method":"consent.watch_pending","params":params,"item":item})
}

/// The list, get and watch reads of one pending card on one route.
pub async fn operator_reads(
    f: &support::Fixture,
    stamp: &Stamp,
    id: &str,
    features: &[&str],
) -> Value {
    json!([
        capture(
            f,
            stamp,
            "consent.list_pending",
            json!({"clientFeatures":features})
        )
        .await,
        capture(
            f,
            stamp,
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":features})
        )
        .await,
        watch_item(f, stamp, features).await,
    ])
}

pub fn card(read: &Value) -> &Value {
    match read["method"].as_str().unwrap() {
        "consent.list_pending" => &read["reply"]["result"]["records"][0],
        "consent.get" => &read["reply"]["result"],
        "consent.watch_pending" => &read["item"]["card"],
        "consent.answer" => &read["reply"]["result"]["elicitation"],
        method => panic!("unexpected operator read: {method}"),
    }
}

async fn requester_reads(f: &support::Fixture, id: &str) -> Value {
    let filer = config_plan::filer();
    let reads = json!([
        capture(f, &filer, "consent.get", json!({"elicitation_id":id})).await,
        capture(
            f,
            &filer,
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":0})
        )
        .await,
    ]);
    for read in reads.as_array().unwrap() {
        assert_eq!(
            read["reply"]["result"]["config_plan"],
            filing()["config_plan"]
        );
    }
    reads
}

pub async fn open(params: Value) -> (support::Fixture, Value, String) {
    let f = support::Fixture::open(None).await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let filed = capture(&f, &config_plan::filer(), "consent.request", params).await;
    let id = filed["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{filed}"))
        .to_owned();
    (f, filed, id)
}

/// One card from filing to answer, for an app that shows every member.
async fn answered_case(route: &str, stamp: &Stamp, choice: &str) -> Value {
    let (f, filed, id) = open(filing()).await;
    let reads = operator_reads(&f, stamp, &id, SHOWS).await;
    let answered = capture(
        &f,
        stamp,
        "consent.answer",
        answer(&id, choice, route, SHOWS),
    )
    .await;
    assert_eq!(answered["reply"]["result"]["ok"], true, "{answered}");
    for read in reads.as_array().unwrap().iter().chain([&answered]) {
        assert_eq!(card(read)["configPlan"], filing()["config_plan"]);
    }
    json!({
        "filing":filed,"operator_reads":reads,"answer":answered,
        "answered_watch":watch_item(&f, stamp, SHOWS).await,
        "requester_reads":requester_reads(&f, &id).await,
    })
}

/// The same card for an app that doesn't know the members: its reads, its
/// refused approval, the card still pending, and its accepted decline.
async fn predating_case(route: &str, stamp: &Stamp) -> Value {
    let (f, filed, id) = open(filing()).await;
    let reads = operator_reads(&f, stamp, &id, PREDATES).await;
    let refused = capture(
        &f,
        stamp,
        "consent.answer",
        answer(&id, "approve", route, PREDATES),
    )
    .await;
    assert_eq!(
        refused["reply"]["error"]["code"],
        "elicitation_invalid_choice"
    );
    let still_open = capture(
        &f,
        stamp,
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":PREDATES}),
    )
    .await;
    assert_eq!(card(&still_open)["state"], "pending");
    let declined = capture(
        &f,
        stamp,
        "consent.answer",
        answer(&id, "decline", route, PREDATES),
    )
    .await;
    assert_eq!(declined["reply"]["result"]["ok"], true, "{declined}");
    let answered_watch = watch_item(&f, stamp, PREDATES).await;
    for read in reads
        .as_array()
        .unwrap()
        .iter()
        .chain([&still_open, &declined, &answered_watch])
    {
        let plan = &card(read)["configPlan"];
        assert_eq!(
            plan["other_sections"],
            json!({"not_shown":["files","safety_level","replaces_unreadable_settings"]})
        );
    }
    json!({
        "filing":filed,"operator_reads":reads,"refused_approve":refused,
        "after_refusal":still_open,"decline":declined,"answered_watch":answered_watch,
        "requester_reads":requester_reads(&f, &id).await,
    })
}

/// An ordinary settings change that also sets a safety level.
pub fn with_safety_level(old: Value) -> Value {
    let mut params = config_plan_local::filing();
    params["config_plan"]["safety_level"] = json!({"old":old,"new":"locked"});
    params
}

/// A filing with one of the new members, read by a phone of each kind.
async fn single_member_case(member: &str, params: Value) -> Value {
    let (f, filed, id) = open(params.clone()).await;
    let phone = config_plan::phone();
    let mut reads = Vec::new();
    for features in [SHOWS, PREDATES] {
        reads.push(
            capture(
                &f,
                &phone,
                "consent.get",
                json!({"elicitationId":id,"clientFeatures":features}),
            )
            .await,
        );
    }
    assert_eq!(
        card(&reads[0])["configPlan"],
        params["config_plan"],
        "{member}"
    );
    assert_eq!(
        card(&reads[1])["configPlan"]["other_sections"],
        json!({"not_shown":[member]})
    );
    json!({"filing":filed,"operator_reads":reads})
}

/// Somebody moved the file from one checkout of a project to another.
fn moved_file() -> Value {
    let mut params = only("files");
    let mut gone = params["config_plan"]["files"][0].clone();
    gone["operation"] = json!("removed");
    let mut accepted = gone.clone();
    accepted["operation"] = json!("adopt");
    accepted["folder"] = json!("/home/example/repos/project-second-checkout");
    params["config_plan"]["files"] = json!([gone, accepted]);
    params
}

async fn refused_filings() -> Value {
    let row = filing()["config_plan"]["files"][0].clone();
    let changed = |pointer: &str, value: Value| {
        let mut params = filing();
        *params["config_plan"].pointer_mut(pointer).unwrap() = value;
        params
    };
    let mut safety_level_only = only("safety_level");
    safety_level_only["config_plan"]["changes"] = json!([]);
    let mut reserved = filing();
    reserved["config_plan"]["other_sections"] = json!({"not_shown":["files"]});
    let mut missing = filing();
    missing["config_plan"]["files"][0]
        .as_object_mut()
        .unwrap()
        .remove("folder");
    let mut unknown = filing();
    unknown["config_plan"]["files"][0]["reason"] = json!("example");
    let f = support::Fixture::open(None).await;
    let mut cases = Vec::new();
    for (name, params) in [
        ("files-null", changed("/files", Value::Null)),
        ("files-empty", changed("/files", json!([]))),
        ("files-65-rows", {
            let rows: Vec<_> = (0..65)
                .map(|i| {
                    let mut row = row.clone();
                    row["scope_id"] = json!(format!("example-project-{i}"));
                    row
                })
                .collect();
            changed("/files", json!(rows))
        }),
        ("files-repeated", changed("/files", json!([row, row]))),
        ("files-missing-folder", missing),
        ("files-unknown-member", unknown),
        (
            "files-unknown-operation",
            changed("/files/0/operation", json!("delete")),
        ),
        (
            "files-unknown-scope",
            changed("/files/0/scope", json!("computer")),
        ),
        (
            "files-absolute-file",
            changed("/files/0/file", json!("/etc/example.jsonc")),
        ),
        (
            "files-drive-letter",
            changed("/files/0/file", json!("C:\\example.jsonc")),
        ),
        (
            "files-parent-segment",
            changed("/files/0/file", json!("../example.jsonc")),
        ),
        (
            "files-hidden-character",
            changed("/files/0/folder", json!("/home/example/\u{202e}repos")),
        ),
        ("safety-level-null", changed("/safety_level", Value::Null)),
        (
            "safety-level-unknown",
            changed("/safety_level/new", json!("strict")),
        ),
        (
            "safety-level-new-custom",
            changed("/safety_level/new", json!("custom")),
        ),
        (
            "safety-level-without-old",
            changed("/safety_level", json!({"new":"locked"})),
        ),
        ("safety-level-only", safety_level_only),
        (
            "replaces-unreadable-settings-null",
            changed("/replaces_unreadable_settings", Value::Null),
        ),
        (
            "replaces-unreadable-settings-path-null",
            changed("/replaces_unreadable_settings/path", Value::Null),
        ),
        (
            "replaces-unreadable-settings-two-line-message",
            changed(
                "/replaces_unreadable_settings/message",
                json!("line one\nline two"),
            ),
        ),
        (
            "replaces-unreadable-settings-513-byte-message",
            changed(
                "/replaces_unreadable_settings/message",
                json!("x".repeat(513)),
            ),
        ),
        ("other-sections-not-shown", reserved),
    ] {
        let mut case = capture(&f, &config_plan::filer(), "consent.request", params).await;
        assert_eq!(
            case["reply"]["error"]["code"], "elicitation_invalid_request",
            "{name}"
        );
        case["name"] = json!(name);
        cases.push(case);
    }
    json!({"filings":cases})
}

pub async fn generate(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for (route, stamp) in routes() {
        for choice in ["approve", "decline"] {
            files.insert(
                format!("{route}-{choice}.json"),
                pretty(answered_case(route, &stamp, choice).await),
            );
        }
        files.insert(
            format!("{route}-without-feature.json"),
            pretty(predating_case(route, &stamp).await),
        );
    }
    files.insert(
        "files-only.json".into(),
        pretty(single_member_case("files", only("files")).await),
    );
    files.insert(
        "file-moved-between-folders.json".into(),
        pretty(single_member_case("files", moved_file()).await),
    );
    files.insert(
        "replaces-unreadable-settings-only.json".into(),
        pretty(
            single_member_case(
                "replaces_unreadable_settings",
                only("replaces_unreadable_settings"),
            )
            .await,
        ),
    );
    for (name, old) in [
        ("safety-level-custom-before", json!("custom")),
        ("safety-level-unknown-before", Value::Null),
    ] {
        files.insert(
            format!("{name}.json"),
            pretty(single_member_case("safety_level", with_safety_level(old)).await),
        );
    }
    files.insert(
        "refused-filings.json".into(),
        pretty(refused_filings().await),
    );
    let manifest = serde_json::to_value(ck_cingulate::manifest()).unwrap();
    let provides: Vec<_> = manifest["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|value| **value == "config-plan-files/v1")
        .collect();
    assert_eq!(provides.len(), 1);
    files.insert(
        "capability.json".into(),
        pretty(json!({"capabilities":{"provides":provides}})),
    );
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}

fn pretty(value: Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
    bytes.push(b'\n');
    bytes
}
