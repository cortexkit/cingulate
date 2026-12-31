use std::{collections::BTreeMap, fs};

use ck_cingulate::{ScopeLife, Stamp};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;
use subc_protocol::scope::ScopeKind;

use crate::{
    sandbox,
    support::{answer_routes, app_body, corpus, worker, Fixture, NOW},
};

pub const CORPUS: &str = "consent-awaits-execution-v1";

async fn call(f: &Fixture, route: &Stamp, method: &str, params: Value) -> Value {
    let request = json!({"method":method, "params":params});
    let bytes = serde_json::to_vec(&request).unwrap();
    let reply = match f.handler.handle_stamped(route, &bytes).await {
        HandlerOutcome::Response(bytes) => serde_json::from_slice::<Value>(&bytes).unwrap(),
        outcome => panic!("{method}: {outcome:?}"),
    };
    json!({"request":request, "reply":reply})
}

/// One card from its filing on: open, answered, and after what follows the answer.
async fn case(filer: &Stamp, filing: Value, choice: &str, report: Option<&str>) -> Value {
    let f = Fixture::open(None).await;
    let phone = Stamp::from_bind(&answer_routes::phone_bind());
    let filed = call(&f, filer, "consent.request", filing).await;
    let id = filed["reply"]["result"]["elicitation_id"].clone();
    let get = json!({"elicitationId":id, "clientFeatures":[
        sandbox::FEATURE,
        sandbox::ALWAYS_FEATURE,
        "served-time",
    ]});
    let mut case = json!({"filing":filed});
    case["open"] = call(&f, &phone, "consent.get", get.clone()).await;
    let mut answer = get.clone();
    answer["choiceId"] = json!(choice);
    case["answer"] = call(&f, &phone, "consent.answer", answer).await;
    case["answered"] = call(&f, &phone, "consent.get", get.clone()).await;
    if let Some(execution) = report {
        let report = json!({"elicitation_id":id, "execution":execution});
        case["report"] = call(&f, filer, "consent.report_execution", report).await;
        case["after_the_report"] = call(&f, &phone, "consent.get", get.clone()).await;
    } else {
        f.clock.set(NOW + 1_800_000);
        case["half_an_hour_later"] = call(&f, &phone, "consent.get", get.clone()).await;
    }
    f.handler
        .set_access_runtime(worker::Runtime::new(Ok(ScopeLife::Gone)));
    f.handler.timer_tick().await.unwrap();
    case["after_the_session_ended"] = call(&f, &phone, "consent.get", get).await;
    case
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let reports = worker::stamp("cerebellum", ScopeKind::Head);
    let never = worker::stamp("broca", ScopeKind::Head);
    let code_tools = sandbox::filer("aft");
    let command = sandbox::filing("example-command");
    let always = sandbox::always_filing("example-command", false);
    let cases = BTreeMap::from([
        (
            "reported",
            case(&reports, app_body(), "allow_once", Some("executed")).await,
        ),
        (
            "session_ended_before_a_report",
            case(&reports, app_body(), "allow_once", None).await,
        ),
        ("declined", case(&reports, app_body(), "deny", None).await),
        (
            "a_service_that_never_reports",
            case(&never, app_body(), "allow_once", None).await,
        ),
        (
            "programs_always_allowed",
            case(&code_tools, always, "always_programs", None).await,
        ),
        (
            "command_outside_the_sandbox",
            case(&code_tools, command, "run_once", Some("executed")).await,
        ),
    ]);
    let mut bytes = serde_json::to_vec_pretty(&cases).unwrap();
    bytes.push(b'\n');
    let mut files = BTreeMap::from([
        (
            "README.md".to_owned(),
            fs::read(corpus(CORPUS).join("README.md")).unwrap(),
        ),
        ("cases.json".to_owned(), bytes),
    ]);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".to_owned(), sums.into_bytes());
    files
}
