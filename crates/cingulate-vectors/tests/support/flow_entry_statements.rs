use std::{collections::BTreeMap, fs};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Principal, RouteTarget,
};

use crate::{
    flow_secrets::{alter_statement, body, envelope, GOLDEN},
    secret_use::{encoded, fixture, phone, DEVICE, NOW},
    support::{corpus, worker::principal, Fixture},
    watch_pending::{Watch, INSTANCE},
};

pub const CORPUS: &str = "flow-install-entry-statements-v1";
pub const SOURCE: &str = "secret-flow-credential-v1.json";
const VAULT_DEADLINE: i64 = 1_700_086_400_000;
const LEGACY_DEADLINE: i64 = NOW + 600_000;
const SECRET: &str = "secret-use-approval";
const ENTRIES: &str = "flow-install-entry-statements";
const FEATURES: [&str; 2] = [SECRET, ENTRIES];

fn bind(harness: &str, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(1, 1),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new(harness, "flow-install-entry-statements"),
    )
    .with_principal(principal)
}

fn basal() -> Stamp {
    Stamp::from_bind(&bind("basal", principal("basal")))
}

fn paired_desktop() -> Stamp {
    Stamp::from_bind(&bind(&format!("fed-app:{DEVICE}"), principal("callosum")))
}

fn local_desktop() -> Stamp {
    Stamp::from_bind(&bind("local-desktop", Principal::Direct).with_peer(
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 1))),
    ))
}

fn vault_entry(source: &Value, case: &str, sha256: &str) -> (Value, Value) {
    let vector = source["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["case"] == case)
        .unwrap();
    let hex = vector["statement_jcs_hex"].as_str().unwrap();
    assert_eq!(hex.len() % 2, 0);
    let bytes: Vec<_> = (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect();
    assert_eq!(vector["statement_sha256"], sha256);
    assert_eq!(format!("{:x}", Sha256::digest(&bytes)), sha256);
    let statement: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(statement["request_expires_at_ms"], VAULT_DEADLINE);
    (
        statement["flow"].clone(),
        json!({"request_id":statement["request_id"],"statement_b64url":URL_SAFE_NO_PAD.encode(&bytes)}),
    )
}

fn legacy_entry(flow: &Value, expires_at_ms: i64) -> Value {
    let mut statement: Value = serde_json::from_str(GOLDEN).unwrap();
    statement["flow"] = flow.clone();
    statement["request_id"] = json!("01HF7YAT000000000000000003");
    statement["request_expires_at_ms"] = json!(expires_at_ms);
    json!({"request_id":statement["request_id"],"statement_b64url":encoded(&statement)})
}

fn filing(flow: &Value, entries: &[Value]) -> Value {
    let mut request = body();
    request["title"] = json!("Install crash watcher");
    request["target"]["label"] = json!("crash watcher");
    request["flow_install"] =
        json!({"flow":"crash watcher","flow_identity":flow,"secrets":entries});
    request
}

async fn seeded() -> Fixture {
    let fixture = fixture().await;
    fixture.pin_store_instance(INSTANCE);
    fixture
}

// Capture the request and actual handler result, or the handler's refusal.
async fn call(fixture: &Fixture, stamp: &Stamp, method: &str, params: Value) -> Value {
    let reply = match fixture.call(stamp, method, params.clone()).await {
        Ok(result) => json!({"result":result}),
        Err(error) => json!({"error":error}),
    };
    json!({"method":method,"params":params,"reply":reply})
}

async fn close(watch: Watch) {
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
}

#[derive(Clone, Copy)]
enum Answer {
    Envelope,
    Decline,
    Local,
}

async fn accepted(request: Value, deadline: i64, route: &Stamp, answer: Answer) -> Value {
    let fixture = seeded().await;
    let features = json!({"clientFeatures":FEATURES});
    let mut watch = Watch::open(&fixture.handler, route, features.clone());
    let initial = watch.next_value().await;
    assert_eq!(initial, json!({"type":"reread"}));
    let filing = call(&fixture, &basal(), "consent.request", request.clone()).await;
    let id = filing["reply"]["result"]["elicitation_id"]
        .as_str()
        .unwrap();
    let pending = call(&fixture, route, "consent.list_pending", features.clone()).await;
    let get = call(
        &fixture,
        route,
        "consent.get",
        json!({"elicitationId":id,"clientFeatures":FEATURES}),
    )
    .await;
    let card = &get["reply"]["result"];
    assert_eq!(card["flowInstall"], request["flow_install"]);
    assert_eq!(card["expiresAtMs"], deadline);
    assert_eq!(card["default"], "decline");
    assert_eq!(pending["reply"]["result"]["records"], json!([card]));
    let changed = watch.next_value().await;
    assert_eq!(changed["type"], "changed");
    assert_eq!(&changed["card"], card);

    let choice = if matches!(answer, Answer::Decline) {
        "decline"
    } else {
        "install"
    };
    let mut params = json!({"elicitationId":id,"choiceId":choice,"clientFeatures":FEATURES});
    let mut expected_digest = None;
    if matches!(answer, Answer::Envelope) {
        let envelope = envelope(&request);
        let bytes = serde_jcs::to_vec(&envelope).unwrap();
        expected_digest = Some(format!("{:x}", Sha256::digest(&bytes)));
        params["envelope_b64url"] = json!(URL_SAFE_NO_PAD.encode(&bytes));
    }
    let answered = call(&fixture, route, "consent.answer", params).await;
    let result = &answered["reply"]["result"];
    assert_eq!(result["ok"], true, "{answered}");
    let settled = &result["elicitation"];
    assert_eq!(settled["answeredChoiceId"], choice);
    let binding = &settled["secretUseAnswer"];
    match answer {
        Answer::Envelope => {
            assert_eq!(settled["answeredDevice"], DEVICE);
            assert_eq!(binding["duration"], "version");
            assert_eq!(binding["envelope_sha256"], expected_digest.unwrap());
            assert_eq!(
                binding["items"].as_array().unwrap().len(),
                request["flow_install"]["secrets"].as_array().unwrap().len()
            );
        }
        Answer::Decline => {
            assert_eq!(settled["answeredDevice"], DEVICE);
            assert!(binding.is_object());
            assert!(binding.get("envelope_sha256").is_none());
        }
        Answer::Local => {
            assert_eq!(settled["answeredSurface"], "operator_app");
            assert!(settled.get("answeredDevice").is_none());
            assert!(settled.get("secretUseAnswer").is_none());
        }
    }
    close(watch).await;
    json!({
        "filing":filing,"list_pending":pending,"get":get,"answer":answered,
        "watch_pending":{"method":"consent.watch_pending","params":features,"items":[initial,changed]},
    })
}

async fn visibility(new: Value, legacy: Value) -> Value {
    let fixture = seeded().await;
    let phone = phone(DEVICE);
    let new_id = fixture.request(&basal(), new).await;
    let old_id = fixture.request(&basal(), legacy).await;
    let list = call(
        &fixture,
        &phone,
        "consent.list_pending",
        json!({"clientFeatures":[SECRET]}),
    )
    .await;
    let records = list["reply"]["result"]["records"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["elicitationId"], old_id);
    let get = call(
        &fixture,
        &phone,
        "consent.get",
        json!({"elicitationId":new_id,"clientFeatures":[SECRET]}),
    )
    .await;
    assert_eq!(get["reply"]["error"]["code"], "elicitation_not_found");
    let answer = call(
        &fixture,
        &phone,
        "consent.answer",
        json!({"elicitationId":new_id,"choiceId":"decline","clientFeatures":[SECRET]}),
    )
    .await;
    assert_eq!(
        answer["reply"]["error"]["code"],
        "elicitation_secret_use_approval_required"
    );

    let no_base_feature = fixture
        .ok(
            &phone,
            "consent.list_pending",
            json!({"clientFeatures":[ENTRIES]}),
        )
        .await;
    assert_eq!(no_base_feature["records"], json!([]));
    let updated = fixture
        .ok(
            &phone,
            "consent.list_pending",
            json!({"clientFeatures":FEATURES,"if_revision":list["reply"]["result"]["revision"]}),
        )
        .await;
    assert_eq!(updated["records"].as_array().unwrap().len(), 2);

    let watch_params =
        json!({"clientFeatures":[SECRET],"cursor":{"instance":INSTANCE,"version":0}});
    let mut watch = Watch::open(&fixture.handler, &phone, watch_params.clone());
    let item = watch.next_value().await;
    assert_eq!(item["type"], "changed");
    assert_eq!(item["card"]["elicitationId"], old_id);
    close(watch).await;

    // Both cards are removed in the same sweep. Resume from the last answer so
    // the watch must use the flags on the deletion rows, not earlier changes.
    let mut watch = Watch::open(
        &fixture.handler,
        &phone,
        json!({"clientFeatures":FEATURES,"cursor":item["cursor"]}),
    );
    for (id, features) in [(&new_id, json!(FEATURES)), (&old_id, json!([SECRET]))] {
        let reply = fixture
            .ok(
                &phone,
                "consent.answer",
                json!({"elicitationId":id,"choiceId":"decline","clientFeatures":features}),
            )
            .await;
        assert_eq!(reply["ok"], true);
    }
    assert_eq!(watch.next_value().await["card"]["elicitationId"], new_id);
    let last = watch.next_value().await;
    assert_eq!(last["card"]["elicitationId"], old_id);
    fixture.clock.set(NOW + cingulate_store::RETENTION_MS);
    fixture
        .ok(
            &phone,
            "consent.list_pending",
            json!({"clientFeatures":FEATURES}),
        )
        .await;
    let (a, b) = (watch.next_value().await, watch.next_value().await);
    for (item, expected_id) in if a["elicitation_id"] == new_id {
        [(&a, &new_id), (&b, &old_id)]
    } else {
        [(&b, &new_id), (&a, &old_id)]
    } {
        assert_eq!(item["type"], "removed");
        assert_eq!(&item["elicitation_id"], expected_id);
    }
    close(watch).await;
    let pruned_params = json!({"clientFeatures":[SECRET],"cursor":last["cursor"]});
    let mut replay = Watch::open(&fixture.handler, &phone, pruned_params.clone());
    let removed = replay.next_value().await;
    assert_eq!(removed["type"], "removed");
    assert_eq!(removed["elicitation_id"], old_id);
    replay.quiet().await;
    close(replay).await;

    json!({
        "list_pending":list,"get":get,"answer":answer,
        "watch_pending":{"method":"consent.watch_pending","params":watch_params,"items":[item]},
        "watch_after_pruning":{"method":"consent.watch_pending","params":pruned_params,"items":[removed]},
    })
}

async fn refusals(mixed: &Value) -> Value {
    type Alteration = fn(&mut Value);
    let scenarios: [(&str, usize, Alteration, &str); 5] = [
        (
            "asking-member",
            0,
            |s| s["asking_member_id"] = json!("fed-computer:33333333333333333333333333333333"),
            "elicitation_invalid_flow_secrets",
        ),
        (
            "wrong-flow",
            1,
            |s| s["flow"]["version"] = json!(8),
            "elicitation_flow_identity_mismatch",
        ),
        (
            "mismatched-member",
            2,
            |s| s["member_id"] = json!("fed-computer:33333333333333333333333333333333"),
            "elicitation_invalid_flow_secrets",
        ),
        (
            "bad-durations",
            0,
            |s| s["durations"] = json!(["permanent"]),
            "elicitation_invalid_flow_durations",
        ),
        (
            "unknown-kind",
            1,
            |s| s["v"] = json!("ck-secret-flow-connect-statement/v2"),
            "elicitation_invalid_flow_secrets",
        ),
    ];
    let fixture = seeded().await;
    let mut records = serde_json::Map::new();
    for (name, index, change, code) in scenarios {
        let mut bad = mixed.clone();
        alter_statement(&mut bad, index, change);
        let result = call(&fixture, &basal(), "consent.request", bad).await;
        assert_eq!(result["reply"]["error"]["code"], code, "{name}");
        records.insert(name.into(), result);
    }
    assert!(fixture.rows().iter().all(Vec::is_empty));
    Value::Object(records)
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let root = corpus(CORPUS);
    let source_bytes = fs::read(root.join(SOURCE)).unwrap();
    let source: Value = serde_json::from_slice(&source_bytes).unwrap();
    let (flow, credential) = vault_entry(
        &source,
        "cred",
        "a6ca29aa72f6b427dfa5db1a7b91b59c28ce3d9786db62a57e6713d7c60cc96c",
    );
    let (connect_flow, connect) = vault_entry(
        &source,
        "connect",
        "d0b23bb1371f47ad22e766b9916a40e9d0cc8a7cfbbf12a0d5716453e2e08011",
    );
    assert_eq!(flow, connect_flow);
    let legacy = legacy_entry(&flow, LEGACY_DEADLINE);
    let legacy_card = filing(&flow, std::slice::from_ref(&legacy));
    let credential_card = filing(&flow, std::slice::from_ref(&credential));
    let connect_card = filing(&flow, std::slice::from_ref(&connect));
    let mixed = filing(&flow, &[credential, connect, legacy]);
    let phone = phone(DEVICE);
    let cases = [
        (
            "credential-phone.json",
            accepted(credential_card, VAULT_DEADLINE, &phone, Answer::Envelope).await,
        ),
        (
            "connect-phone.json",
            accepted(connect_card, VAULT_DEADLINE, &phone, Answer::Decline).await,
        ),
        (
            "mixed-paired-desktop.json",
            accepted(
                mixed.clone(),
                LEGACY_DEADLINE,
                &paired_desktop(),
                Answer::Envelope,
            )
            .await,
        ),
        (
            "mixed-local-desktop.json",
            accepted(
                mixed.clone(),
                LEGACY_DEADLINE,
                &local_desktop(),
                Answer::Local,
            )
            .await,
        ),
        (
            "old-reader.json",
            visibility(mixed.clone(), legacy_card).await,
        ),
        ("filing-refusals.json", refusals(&mixed).await),
    ];
    let mut files: BTreeMap<_, _> = cases
        .into_iter()
        .map(|(name, value)| {
            let mut bytes = serde_json::to_vec_pretty(&value).unwrap();
            bytes.push(b'\n');
            (name.to_owned(), bytes)
        })
        .collect();
    files.insert(SOURCE.into(), source_bytes);
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    files
}

/// Compare the generated files with the folder, byte for byte, and the folder's
/// list of files with the generated names, so a stray file also fails.
pub fn check(files: BTreeMap<String, Vec<u8>>) {
    let root = corpus(CORPUS);
    let listed: std::collections::BTreeSet<String> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(listed, files.keys().cloned().collect());
    for (name, bytes) in files {
        assert!(
            fs::read(root.join(&name)).is_ok_and(|actual| actual == bytes),
            "{CORPUS}/{name} differs from the handler's output"
        );
    }
}
