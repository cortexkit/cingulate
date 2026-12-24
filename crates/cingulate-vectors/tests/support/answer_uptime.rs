use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use ck_cingulate::{Handler, Options, Stamp};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{test_support::ModuleHarness, HandlerOutcome, RouteHandle};
use subc_protocol::FrameType;

use crate::support::{
    self,
    answer_routes::{local_bind, paired_bind, phone_bind},
    TestClock, NOW,
};

const CORPUS: &str = "answer-uptime-v1";
type Files = BTreeMap<String, Vec<u8>>;

fn record(files: &mut Files, name: &str, request: Vec<u8>, reply: Vec<u8>) -> Value {
    let value: Value = serde_json::from_slice(&reply).unwrap();
    assert!(files
        .insert(format!("{name}-request.json"), request)
        .is_none());
    assert!(files.insert(format!("{name}-reply.json"), reply).is_none());
    value.get("result").expect("response result").clone()
}

fn request(method: &str, params: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"method":method,"params":params})).unwrap()
}

async fn requester(
    files: &mut Files,
    handler: &Handler,
    stamp: &Stamp,
    name: &str,
    method: &str,
    params: Value,
) -> Value {
    let request = request(method, params);
    let reply = handler.handle_stamped(stamp, &request).await;
    let HandlerOutcome::Response(reply) = reply else {
        panic!("{name}: {reply:?}");
    };
    record(files, name, request, reply)
}

async fn operator(
    files: &mut Files,
    daemon: &mut ModuleHarness,
    route: RouteHandle,
    name: &str,
    method: &str,
    params: Value,
) -> Value {
    let request = request(method, params);
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        let corr = daemon.send_request(route, request.clone()).await;
        daemon.read_reply(route, corr).await
    })
    .await
    .unwrap_or_else(|_| panic!("{name}: no operator response"));
    assert_eq!(
        reply.header.ty,
        FrameType::Response,
        "{name}: {:?}",
        reply.body
    );
    record(files, name, request, reply.body.to_vec())
}

async fn file_card(
    files: &mut Files,
    handler: &Handler,
    filer: &Stamp,
    prefix: &str,
    params: Value,
) -> String {
    requester(
        files,
        handler,
        filer,
        &format!("{prefix}-filing"),
        "consent.request",
        params,
    )
    .await["elicitation_id"]
        .as_str()
        .unwrap()
        .into()
}

async fn get(files: &mut Files, handler: &Handler, filer: &Stamp, name: &str, id: &str) -> Value {
    requester(
        files,
        handler,
        filer,
        name,
        "consent.get",
        json!({"elicitation_id":id}),
    )
    .await
}

fn no_uptime(value: &Value) {
    assert!(
        value.is_object()
            && value.get("answered_uptime_ms").is_none()
            && value.get("answeredUptimeMs").is_none(),
        "{value}"
    );
}

async fn generate() -> Files {
    let mut files = Files::new();
    let scratch = tempfile::tempdir().unwrap();
    let data_home = scratch.path().to_str().unwrap();
    let wall = Arc::new(TestClock::new(NOW));
    let uptime_us = Arc::new(AtomicU64::new(0));
    let handler = Handler::new(Options {
        number_floor: Some(std::sync::Arc::new(|| 0)),
        data_home: data_home.into(),
        sweep_timer: false,
        clock: wall.clone(),
        uptime_clock: Some(Arc::new({
            let uptime_us = uptime_us.clone();
            move || Duration::from_micros(uptime_us.load(Ordering::SeqCst))
        })),
        ..Default::default()
    });
    let mut daemon = ModuleHarness::start(|_| handler.clone(), []).await;
    let phone = daemon.bind_route(phone_bind()).await;
    let paired = daemon.bind_route(paired_bind()).await;
    let local = daemon.bind_route(local_bind()).await;
    let filer = support::stamp("direct");
    let mut cursor = 0;
    for (prefix, route, micros, expected_ms) in [
        ("phone", phone, 123_999, 123),
        ("paired-desktop", paired, 456_999, 456),
        ("local-desktop", local, 789_999, 789),
    ] {
        let id = file_card(&mut files, &handler, &filer, prefix, support::app_body()).await;
        uptime_us.store(micros, Ordering::SeqCst);
        let answer = operator(
            &mut files,
            &mut daemon,
            route,
            &format!("{prefix}-answer"),
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once"}),
        )
        .await;
        assert_eq!(answer["ok"], true, "{prefix}: {answer}");
        assert_eq!(answer["alreadyAnswered"], false);
        no_uptime(&answer["elicitation"]);
        let operator_get = operator(
            &mut files,
            &mut daemon,
            route,
            &format!("{prefix}-operator-get"),
            "consent.get",
            json!({"elicitationId":id}),
        )
        .await;
        assert_eq!(operator_get["state"], "answered");
        no_uptime(&operator_get);

        uptime_us.store(micros + 5_000, Ordering::SeqCst);
        let get = get(
            &mut files,
            &handler,
            &filer,
            &format!("{prefix}-requester-get"),
            &id,
        )
        .await;
        let waited = requester(
            &mut files,
            &handler,
            &filer,
            &format!("{prefix}-requester-await"),
            "consent.await",
            json!({"elicitation_id":id,"timeout_ms":0}),
        )
        .await;
        let feed = requester(
            &mut files,
            &handler,
            &filer,
            &format!("{prefix}-requester-answers"),
            "consent.answers",
            json!({"since":cursor}),
        )
        .await;
        cursor = feed["cursor"].as_i64().unwrap();
        assert_eq!(feed["records"].as_array().unwrap().len(), 1);
        for value in [&get, &waited, &feed["records"][0]] {
            assert_eq!(value["elicitation_id"], id);
            assert_eq!(value["answered_at_ms"], NOW);
            assert_eq!(value["answered_uptime_ms"], expected_ms, "{prefix}");
        }
    }

    let core = support::stamp("reserved:prefrontal");
    let outcomes = requester(
        &mut files,
        &handler,
        &core,
        "core-outcomes",
        "consent.outcomes",
        json!({"since":0}),
    )
    .await;
    let recorded_ms: Vec<_> = outcomes["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["answered_uptime_ms"].as_u64().unwrap())
        .collect();
    assert_eq!(recorded_ms, [123, 456, 789]);

    for (prefix, choice, micros) in [
        ("repeat", "allow_once", 900_999),
        ("conflict", "deny", 910_999),
    ] {
        uptime_us.store(micros, Ordering::SeqCst);
        let answer = operator(
            &mut files,
            &mut daemon,
            phone,
            &format!("{prefix}-answer"),
            "consent.answer",
            json!({"elicitationId":"el_1","choiceId":choice}),
        )
        .await;
        if prefix == "repeat" {
            assert_eq!(answer["ok"], true);
            assert_eq!(answer["alreadyAnswered"], true);
        } else {
            assert_eq!(answer["ok"], false);
            assert_eq!(answer["code"], "conflict");
        }
        no_uptime(&answer["elicitation"]);
        let settled = get(
            &mut files,
            &handler,
            &filer,
            &format!("{prefix}-requester-get"),
            "el_1",
        )
        .await;
        assert_eq!(settled["answered_choice_id"], "allow_once");
        assert_eq!(settled["answered_uptime_ms"], 123);
    }

    let mut finite = support::app_body();
    finite["expires_in_ms"] = json!(1);
    let id = file_card(&mut files, &handler, &filer, "expired", finite).await;
    wall.set(NOW + 1);
    let refused = operator(
        &mut files,
        &mut daemon,
        phone,
        "expired-answer",
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"allow_once"}),
    )
    .await;
    assert_eq!(refused["code"], "conflict");
    assert_eq!(refused["elicitation"]["state"], "expired");
    no_uptime(&refused["elicitation"]);
    let expired = get(&mut files, &handler, &filer, "expired-requester-get", &id).await;
    assert_eq!(expired["state"], "expired");
    no_uptime(&expired);

    let id = file_card(
        &mut files,
        &handler,
        &filer,
        "withdrawn",
        support::app_body(),
    )
    .await;
    let withdrawn = requester(
        &mut files,
        &handler,
        &filer,
        "withdrawn-withdraw",
        "consent.withdraw",
        json!({"elicitation_id":id}),
    )
    .await;
    assert_eq!(withdrawn["state"], "withdrawn");
    no_uptime(&withdrawn);
    let withdrawn = get(&mut files, &handler, &filer, "withdrawn-requester-get", &id).await;
    assert_eq!(withdrawn["state"], "withdrawn");
    no_uptime(&withdrawn);

    // Reproduce a 0.49.0 record in the unchanged SQLite schema, then read it
    // through the requester handler, without synthesizing the reply.
    let mut setup = Files::new();
    let id = file_card(
        &mut setup,
        &handler,
        &filer,
        "historical",
        support::app_body(),
    )
    .await;
    let answer = operator(
        &mut setup,
        &mut daemon,
        phone,
        "historical-answer",
        "consent.answer",
        json!({"elicitationId":id,"choiceId":"allow_once"}),
    )
    .await;
    assert_eq!(answer["ok"], true);
    let cingulate_store::StorageBackend::Sqlite { path } =
        cingulate_store::storage_descriptor(None, data_home).backend
    else {
        unreachable!("fallback storage is SQLite");
    };
    let changed = rusqlite::Connection::open(path).unwrap().execute(
        "UPDATE elicitation_records SET record_json=json_remove(record_json,'$.answeredUptimeMs') \
         WHERE elicitation_id=?1 AND json_type(record_json,'$.answeredUptimeMs')='integer'", [&id],
    ).unwrap();
    assert_eq!(
        changed, 1,
        "historical fixture must start with an answered record"
    );
    let historical = get(
        &mut files,
        &handler,
        &filer,
        "historical-requester-get",
        &id,
    )
    .await;
    assert_eq!(historical["state"], "answered");
    no_uptime(&historical);

    // Withdrawing an already-answered card changes nothing and returns the
    // same requester record as consent.get, stored uptime included. Checked
    // after every recorded call and kept out of the corpus files.
    let mut unrecorded = Files::new();
    uptime_us.store(990_999, Ordering::SeqCst);
    let settled = get(&mut unrecorded, &handler, &filer, "settled-get", "el_1").await;
    let withdraw = requester(
        &mut unrecorded,
        &handler,
        &filer,
        "settled-withdraw",
        "consent.withdraw",
        json!({"elicitation_id":"el_1"}),
    )
    .await;
    assert_eq!(withdraw, settled);
    assert_eq!(withdraw["state"], "answered");
    assert_eq!(withdraw["answered_uptime_ms"], 123);
    daemon.shutdown().await;
    files
}

pub async fn check_or_write(check: bool) {
    let root = support::corpus(CORPUS);
    let mut files = generate().await;
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    if check {
        let actual: BTreeSet<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(
            actual,
            files.keys().cloned().collect(),
            "corpus file coverage"
        );
    }
    for (name, bytes) in &files {
        let path = root.join(name);
        if check {
            assert_eq!(fs::read(path).unwrap(), *bytes, "{name}");
        } else if name != "README.md" {
            fs::write(path, bytes).unwrap();
        }
    }
    println!(
        "{} {} files for {CORPUS}",
        if check { "Checked" } else { "Generated" },
        files.len()
    );
}
