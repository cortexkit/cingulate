use crate::config_plan;
use crate::flow_secrets;
use crate::secret_use;
use crate::support;

use std::{collections::BTreeMap, fs, sync::Arc, time::Duration};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use cingulate_store::StorageBackend;
use ck_cingulate::{Handler, Options, Stamp, MODULE_ID};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal},
    HandlerOutcome, RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    scope::{
        FederatedAttributes, FederatedPeerClass, ParentState, ScopeAttributes, ScopeKind,
        ScopeStamp,
    },
    BindIdentity, Frame, FrameType, RouteTarget,
};
use support::{worker::principal, TestClock};

const CORPUS: &str = "desktop-paired-vault-cards-v1";
const DEVICE: &str = secret_use::DEVICE;
const SIM: &str = "33333333333333333333333333333333";
const PAIR: &str = "sample-pair";
const STORE_INSTANCE: &str = "0123456789abcdef0123456789abcdef";

struct Sample {
    name: &'static str,
    now: i64,
    filer: Stamp,
    filing: Value,
    answer: Value,
}

fn samples() -> [Sample; 5] {
    let flow = flow_secrets::body();
    let access: Value = serde_json::from_slice(include_bytes!(
        "../../../../test-vectors/vault-access-cards-served-v1/grant-without-computer-filing-request.json"
    ))
    .unwrap();
    let recovery: Value = serde_json::from_slice(include_bytes!(
        "../../../../test-vectors/vault-recovery-passkey-served-v1/recovery-passkey-filing-request.json"
    ))
    .unwrap();
    let now = |filing: &Value, kind: &str| {
        secret_use::decoded(&filing["params"][kind]["statement_b64url"])["issued_at_ms"]
            .as_i64()
            .unwrap()
    };
    [
        Sample {
            name: "secret-use",
            now: secret_use::NOW,
            filer: secret_use::filer("aft", Some("agent-A")),
            filing: secret_use::body("approval"),
            answer: secret_use::answer("", "approval"),
        },
        Sample {
            name: "vault-access",
            now: now(&access, "vault_access"),
            filer: support::stamp("reserved:claustrum"),
            filing: access["params"].clone(),
            answer: json!({"choiceId":"allow","clientFeatures":["vault-access-approval"]}),
        },
        Sample {
            name: "config-plan",
            now: support::NOW,
            filer: config_plan::filer(),
            filing: config_plan::plain_body(),
            answer: config_plan::answer("", "approve"),
        },
        Sample {
            name: "flow-install-secrets",
            now: secret_use::NOW,
            filer: secret_use::filer("prefrontal", None),
            answer: flow_secrets::answer("", &flow_secrets::envelope(&flow)),
            filing: flow,
        },
        Sample {
            name: "vault-recovery-passkey",
            now: now(&recovery, "vault_recovery_passkey"),
            filer: support::stamp("reserved:claustrum"),
            filing: recovery["params"].clone(),
            answer: json!({"choiceId":"allow","clientFeatures":["vault-recovery-passkey"]}),
        },
    ]
}

fn paired_bind(
    channel: u16,
    harness: String,
    class: FederatedPeerClass,
    fingerprint: &str,
) -> RouteBindRequest {
    let callosum = principal("callosum");
    let scope = ScopeStamp::new(callosum.clone(), PAIR, 1, ScopeKind::Federated)
        .with_attributes(
            ScopeAttributes::new().with_federated(Some(FederatedAttributes::new(
                class,
                fingerprint.into(),
                PAIR.into(),
                "Example device".into(),
            ))),
        )
        .with_parent_state(Some(ParentState::Linked));
    RouteBindRequest::new(
        RouteHandle::detached(channel, 3),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new(harness, "sample-session"),
    )
    .with_principal(callosum)
    .with_scope(scope)
}

fn request(method: &str, params: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"method":method,"params":params})).unwrap()
}

async fn capture(
    files: &mut BTreeMap<String, Vec<u8>>,
    case: &str,
    step: &str,
    daemon: &mut ModuleHarness,
    route: RouteHandle,
    method: &str,
    params: Value,
) -> Frame {
    let request = request(method, params);
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        let corr = daemon.send_request(route, request.clone()).await;
        daemon.read_reply(route, corr).await
    })
    .await
    .unwrap_or_else(|_| panic!("{case}/{step}: module did not reply"));
    let suffix = match reply.header.ty {
        FrameType::Response => "reply",
        FrameType::Error => "refusal",
        ty => panic!("{case}/{step}: unexpected frame {ty:?}"),
    };
    files.insert(format!("{case}-{step}-request.json"), request);
    let bytes = if reply.header.ty == FrameType::Error {
        let body = serde_json::from_slice(&reply.body).unwrap();
        serde_json::to_vec(&crate::support::historical_refusal(body)).unwrap()
    } else {
        reply.body.to_vec()
    };
    files.insert(format!("{case}-{step}-{suffix}.json"), bytes);
    reply
}

fn result(frame: Frame, case: &str) -> Value {
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(frame.header.ty, FrameType::Response, "{case}: {body}");
    body["result"].clone()
}

async fn record(files: &mut BTreeMap<String, Vec<u8>>, sample: Sample) {
    let Sample {
        name,
        now,
        filer,
        mut filing,
        mut answer,
    } = sample;
    let scratch = tempfile::tempdir().unwrap();
    let data_home = scratch.path().to_str().unwrap();
    let handler = Handler::new(Options {
        number_floor: Some(std::sync::Arc::new(|| 0)),
        data_home: data_home.into(),
        sweep_timer: false,
        clock: Arc::new(TestClock::new(now)),
        ..Options::default()
    });
    let mut daemon = ModuleHarness::start(
        |_| handler.clone(),
        [
            OperatorAnswer::Refused {
                refusal: OperatorRefusal::Declined,
                reason: "The person declined the presence check".into(),
            },
            OperatorAnswer::Confirmed,
        ],
    )
    .await;
    let app = daemon
        .bind_route(paired_bind(
            17,
            format!("fed-app:{DEVICE}"),
            FederatedPeerClass::App,
            DEVICE,
        ))
        .await;
    let sim = daemon
        .bind_route(paired_bind(
            19,
            format!("fed-sim:{SIM}"),
            FederatedPeerClass::Sim,
            SIM,
        ))
        .await;

    // The filer fixtures already carry the daemon-stamped owners and scopes.
    filing["require_presence"] = json!(true);
    let outcome = handler
        .handle_stamped(&filer, &request("consent.request", filing))
        .await;
    let HandlerOutcome::Response(filed) = outcome else {
        panic!("{name}: filing failed: {outcome:?}");
    };
    let filed: Value = serde_json::from_slice(&filed).unwrap();
    let id = filed["result"]["elicitation_id"].as_str().unwrap();
    answer["elicitationId"] = json!(id);
    if name == "config-plan" {
        let mut statement = config_plan::statement(id, "approve", 0, false);
        statement["device_fingerprint"] = json!(DEVICE);
        statement["pairing_id"] = json!(PAIR);
        answer["statement"] = json!(URL_SAFE_NO_PAD.encode(statement.to_string()));
    }

    // The fallback store has a random instance name in the list cursor.
    let StorageBackend::Sqlite { path } =
        cingulate_store::storage_descriptor(None, data_home).backend
    else {
        unreachable!("fallback storage is SQLite");
    };
    let updated = rusqlite::Connection::open(path)
        .unwrap()
        .execute(
            "UPDATE cingulate_change_log SET instance=?1 WHERE singleton=1",
            [STORE_INSTANCE],
        )
        .unwrap();
    assert_eq!(updated, 1);

    let features = &answer["clientFeatures"];
    let mut capture = async |step, route, method, params| {
        capture(files, name, step, &mut daemon, route, method, params).await
    };
    let listed = result(
        capture(
            "list-pending",
            app,
            "consent.list_pending",
            json!({"clientFeatures":features}),
        )
        .await,
        name,
    );
    let hidden = result(
        capture("list-hidden", app, "consent.list_pending", json!({})).await,
        name,
    );
    assert_eq!(hidden["records"], json!([]), "{name}");
    let card = result(
        capture(
            "get",
            app,
            "consent.get",
            json!({"elicitationId":id,"clientFeatures":features}),
        )
        .await,
        name,
    );
    assert_eq!(listed["records"], json!([card]), "{name}");
    assert_eq!(card["elicitationId"], id);
    assert_eq!(card["requirePresence"], true);
    assert_eq!(card["state"], "pending");
    assert_eq!(card["default"], "decline");

    // Use the very same answer for all three attempts on the same pending card.
    let refused = capture("answer-sim", sim, "consent.answer", answer.clone()).await;
    assert_eq!(
        refused.header.ty,
        FrameType::Error,
        "{name}: {:?}",
        refused.body
    );
    let error: Value = serde_json::from_slice(&refused.body).unwrap();
    assert_eq!(error["code"], "elicitation_operator_required", "{name}");
    let declined = result(
        capture(
            "answer-presence-declined",
            app,
            "consent.answer",
            answer.clone(),
        )
        .await,
        name,
    );
    assert_eq!(
        declined,
        json!({"ok":false,"code":"elicitation_presence_required","elicitation":card}),
        "{name}"
    );
    let approved = result(
        capture("answer-confirmed", app, "consent.answer", answer.clone()).await,
        name,
    );
    assert_eq!(approved["ok"], true, "{name}: {approved}");
    let settled = &approved["elicitation"];
    assert_eq!(settled["state"], "answered");
    assert_eq!(settled["presence"], "verified");
    assert_eq!(settled["answeredDevice"], DEVICE);
    assert!(settled.get("answeredSurface").is_none());
    assert_eq!(settled["answeredChoiceId"], answer["choiceId"]);

    let prompts: Vec<_> = daemon.confirm_requests().collect();
    assert_eq!(prompts.len(), 2, "{name}: only paired app answers prompt");
    let expected =
        json!({"op":"operator.confirm","summary":card["title"],"route_channel":17,"route_epoch":3});
    let prompt_file = format!("{name}-operator-confirm.json");
    for (corr, _) in prompts {
        let frame = daemon
            .observed_frames()
            .iter()
            .find(|frame| {
                frame.header.channel == 0
                    && frame.header.ty == FrameType::Request
                    && frame.header.corr == corr
            })
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&frame.body).unwrap(),
            expected,
            "{name}"
        );
        assert_eq!(
            files
                .entry(prompt_file.clone())
                .or_insert_with(|| frame.body.to_vec())
                .as_slice(),
            frame.body.as_slice(),
            "{name}: both attempts must send the same confirmation body"
        );
    }
    daemon.shutdown().await;
}

/// An app can send its whole list of features with every call, also with names that
/// the card doesn't need or that this version doesn't know.
#[tokio::test]
async fn feature_names_that_a_card_does_not_need_change_nothing() {
    let mut plain = BTreeMap::new();
    for sample in samples() {
        record(&mut plain, sample).await;
    }
    let mut more = BTreeMap::new();
    for mut sample in samples() {
        let features = sample.answer["clientFeatures"].as_array_mut().unwrap();
        features.extend([json!("folder-choice"), json!("a-later-feature")]);
        record(&mut more, sample).await;
    }
    for sample in samples() {
        for step in ["get-reply", "answer-confirmed-reply"] {
            let file = format!("{}-{step}.json", sample.name);
            assert_eq!(more[&file], plain[&file], "{file}");
        }
    }
}

#[tokio::test]
async fn desktop_paired_vault_cards_vectors_match_real_handler() {
    let root = support::corpus(CORPUS);
    let mut files = BTreeMap::new();
    for sample in samples() {
        record(&mut files, sample).await;
    }
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    if std::env::var_os("CK_EMIT_DESKTOP_PAIRED_VAULT_CARDS_VECTORS").is_some() {
        for (name, bytes) in &files {
            if name != "README.md" {
                fs::write(root.join(name), bytes).unwrap();
            }
        }
    }
    let mut actual: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    actual.sort_unstable();
    assert!(actual.iter().eq(files.keys()), "corpus file coverage");
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}
