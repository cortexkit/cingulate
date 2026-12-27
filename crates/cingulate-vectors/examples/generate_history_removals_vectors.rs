//! Record the reports and the history the real handler serves from a scratch store.
#[path = "support/output.rs"]
mod output;

use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use async_trait::async_trait;
use ck_cingulate::{Clock, Handler, Options, Stamp};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::HandlerOutcome;
use subc_protocol::scope::{ScopeKind, ScopeStamp};
use subc_protocol::{ModuleHelloAckBody, Principal};

const METHOD: &str = "permissions.report_removed";
const PHONE: &str = "0123456789abcdef0123456789abcdef";
const NOW: i64 = 1_798_355_500_000;

struct SampleClock;

#[async_trait]
impl Clock for SampleClock {
    fn now_ms(&self) -> i64 {
        NOW
    }

    async fn sleep_until(&self, _: i64) {
        std::future::pending().await
    }
}

fn row(id: &str, agent: &str, label: &str) -> Value {
    json!({"id":id,"holder":{"kind":"agent","agent_id":agent},"scope_label":label})
}

fn report(id: &str, pressed: &str, scope: &str, rows: Vec<Value>) -> Value {
    json!({"id":id,"removed_at_ms":NOW - 30_000,"scope":scope,"pressed":pressed,"rows":rows})
}

fn stamp(principal: &str) -> Stamp {
    Stamp {
        principal: Some(principal.into()),
        ..Stamp::default()
    }
}

async fn call(handler: &Handler, route: &Stamp, request: &Value) -> Value {
    match handler
        .handle_stamped(route, &serde_json::to_vec(request).unwrap())
        .await
    {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        HandlerOutcome::Error { code, message } => json!({"error":{"code":code,"message":message}}),
        HandlerOutcome::ErrorWithDetail {
            code,
            message,
            detail,
            ..
        } => json!({"error":{"code":code,"message":message,"detail":detail}}),
        other => panic!("unexpected outcome {other:?}"),
    }
}

async fn sample(route: Stamp, reports: Vec<Value>, break_store: bool) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let descriptor = cingulate_store::storage_descriptor(None, dir.path().to_str().unwrap());
    let handler = Handler::new(Options {
        clock: Arc::new(SampleClock),
        sweep_timer: false,
        data_home: dir.path().to_str().unwrap().into(),
        number_floor: Some(Arc::new(|| 0)),
        ..Options::default()
    });
    handler
        .hello_ack(&ModuleHelloAckBody {
            negotiated_ver: 1,
            subc_ops: vec![],
            subc_capabilities: vec![],
            storage: Some(serde_json::to_value(&descriptor).unwrap()),
            machine_id: None,
            resume_token: None,
        })
        .await;
    if break_store {
        let cingulate_store::StorageBackend::Sqlite { path } = descriptor.backend else {
            panic!("expected a scratch SQLite store");
        };
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER no_history BEFORE INSERT ON answer_history
             BEGIN SELECT RAISE(ABORT, 'no room for the entry'); END;",
            )
            .unwrap();
    }
    let mut calls = Vec::new();
    for params in reports {
        let request = json!({"method":METHOD,"params":params});
        let reply = call(&handler, &route, &request).await;
        calls.push(json!({"call":request,"reply":reply}));
    }
    let operator = Stamp {
        operator_surface: true,
        ..stamp("reserved:callosum")
    };
    let request = json!({"method":"consent.history","params":{}});
    let history = call(&handler, &operator, &request).await;
    json!({"reporter":{"principal":route.principal,"scoped":route.scope.is_some(),"harness":route.harness},
        "reports":calls,"history":{"call":request,"reply":history}})
}

fn write(files: &mut BTreeMap<String, Vec<u8>>, name: &str, value: Value) {
    let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
    bytes.push(b'\n');
    files.insert(format!("{name}.json"), bytes);
}

async fn generate(readme: PathBuf) -> BTreeMap<String, Vec<u8>> {
    let plugins = stamp("reserved:plexus");
    let abilities = stamp("reserved:cerebellum");
    let mut plugin = report(
        "plugin-off",
        "plugin_off",
        "all_computers",
        vec![row("mail-allow", "agent-cedar", "Cedar may use Mail")],
    );
    plugin["by"] = json!({"place":"this_computer"});

    let mut files = BTreeMap::new();
    write(
        &mut files,
        "plugin-off",
        sample(plugins.clone(), vec![plugin.clone()], false).await,
    );
    let mut duplicate = plugin.clone();
    duplicate["rows"].as_array_mut().unwrap().push(row(
        "second-mail-allow",
        "agent-cedar",
        "Cedar may use Mail",
    ));
    write(
        &mut files,
        "duplicate-permission",
        sample(plugins.clone(), vec![duplicate], false).await,
    );
    let mut changed = plugin.clone();
    changed["rows"][0]["scope_label"] = json!("Change Mail settings");
    write(
        &mut files,
        "repeat",
        sample(
            plugins.clone(),
            vec![plugin.clone(), plugin.clone(), changed],
            false,
        )
        .await,
    );

    let mut server = report(
        "server-removed",
        "server_removed",
        "all_computers",
        (1..=64)
            .map(|i| {
                let (id, name) = [
                    ("agent-cedar", "Cedar"),
                    ("agent-birch", "Birch"),
                    ("agent-alder", "Alder"),
                ][(i - 1) % 3];
                row(
                    &format!("tool-{i}"),
                    id,
                    &format!("{name} may use Map tool {i}"),
                )
            })
            .collect(),
    );
    server["more"] = json!(6);
    write(
        &mut files,
        "server-removed",
        sample(plugins.clone(), vec![server], false).await,
    );

    let mut ability = report(
        "ability-reduced",
        "ability_reduced",
        "this_computer",
        vec![row("calendar", "agent-alder", "Calendar: Work and Home")],
    );
    ability["by"] = json!({"place":"phone","device":PHONE,"verified":true});
    write(
        &mut files,
        "ability-reduced",
        sample(abilities.clone(), vec![ability], false).await,
    );
    let mut deny = report(
        "denial-removed",
        "command_line",
        "this_computer",
        vec![row("mail-denial", "agent-cedar", "Mail to example.test")],
    );
    deny["rows"][0]["effect"] = json!("deny");
    write(
        &mut files,
        "denial-removed",
        sample(plugins.clone(), vec![deny], false).await,
    );
    let no_by = report(
        "ability-off",
        "ability_off",
        "this_computer",
        vec![row("maps", "agent-birch", "Birch may use Maps")],
    );
    write(
        &mut files,
        "without-by",
        sample(abilities, vec![no_by], false).await,
    );

    refusals(&mut files, plugins, plugin).await;
    files.insert("README.md".into(), std::fs::read(readme).unwrap());
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}

async fn refusals(files: &mut BTreeMap<String, Vec<u8>>, plugins: Stamp, good: Value) {
    let mut invalid_reports = Vec::new();
    for (field, invalid) in [
        ("id", json!("bad.press")),
        ("more", json!(0)),
        ("by", Value::Null),
        ("extra", json!(true)),
        ("rows", json!([])),
    ] {
        let mut bad = good.clone();
        bad[field] = invalid;
        invalid_reports.push(bad);
    }
    let session = Stamp {
        scope: Some(
            ScopeStamp::new(
                Principal::Reserved {
                    module_id: "prefrontal".into(),
                },
                "sample-session",
                1,
                ScopeKind::Head,
            )
            .with_owner_authorized(true),
        ),
        ..plugins.clone()
    };
    let phone = Stamp {
        harness: format!("fed-phone:{PHONE}"),
        ..stamp("reserved:callosum")
    };
    write(
        files,
        "refusals",
        json!([
            sample(plugins.clone(), invalid_reports, false).await,
            sample(session, vec![good.clone()], false).await,
            sample(phone, vec![good.clone()], false).await,
            sample(stamp("direct"), vec![good.clone()], false).await,
            sample(plugins, vec![good], true).await,
        ]),
    );
}

#[tokio::main]
async fn main() {
    let root =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors/history-removals-v1");
    output::config_plan(
        &root,
        "generate_history_removals_vectors",
        generate(root.join("README.md")),
        output::ConfigPlanFiles::Complete("history removal vector files"),
    )
    .await;
}
