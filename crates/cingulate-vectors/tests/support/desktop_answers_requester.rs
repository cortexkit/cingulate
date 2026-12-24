//! What a filing module reads (`consent.await`, `consent.get` and its row in
//! `consent.answers`) after a card is answered on the trusted local desktop
//! route, with a paired phone answer, an expired card and a presence-checked
//! backup-join card alongside for contrast. Every reply is captured from the
//! real handler over a temporary store; nothing is synthesized by hand.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ck_cingulate::{Handler, PermissionsCallError, PermissionsCatalog, PermissionsRuntime, Stamp};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer},
    HandlerOutcome, RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, FrameType, Principal, RouteTarget,
};

use crate::{
    manifest_binding, secret_use,
    support::{answer_routes, stamp, Fixture, ANSWERED, NOW},
};

pub const CORPUS: &str = "desktop-answers-requester-v1";
pub const STORE_INSTANCE: &str = "0123456789abcdef0123456789abcdef";

/// Exact corpus files other than `README.md` and `SHA256SUMS`, in name order.
pub const JSON_FILES: [&str; 14] = [
    "backup-join-allow.json",
    "backup-join-decline.json",
    "expired-secret-use-api-key.json",
    "flow-install-secrets-allow.json",
    "flow-install-secrets-decline.json",
    "manifest-binding-allow.json",
    "manifest-binding-decline.json",
    "secret-use-api-key-allow.json",
    "secret-use-api-key-decline.json",
    "secret-use-api-key-phone-allow.json",
    "secret-use-local-program-allow.json",
    "secret-use-local-program-decline.json",
    "secret-use-site-login-allow.json",
    "secret-use-site-login-decline.json",
];

struct VaultCase {
    slug: &'static str,
    kind: &'static str,
    feature: &'static str,
    filer: Stamp,
    body: Value,
    filed_at: i64,
    allow_choice: &'static str,
}

fn api_key_case() -> VaultCase {
    VaultCase {
        slug: "secret-use-api-key",
        kind: "secret_use",
        feature: "secret-use-approval",
        filer: secret_use::filer("aft", Some("agent-A")),
        body: secret_use::body("approval"),
        filed_at: secret_use::NOW,
        allow_choice: "allow",
    }
}

fn site_login_case() -> VaultCase {
    // The vault's published v1 login statement for https://x.test. The browser
    // and computer-use module files website sign-ins on its own route.
    let statements: Value = serde_json::from_slice(include_bytes!(
        "../../../../test-vectors/vault-statements-v1/statements.json"
    ))
    .unwrap();
    let entry = statements["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "use-v1-login")
        .expect("use-v1-login statement in vault-statements-v1");
    let statement = secret_use::decoded(&entry["statement_b64url"]);
    VaultCase {
        slug: "secret-use-site-login",
        kind: "secret_use",
        feature: "secret-use-approval",
        filer: secret_use::filer("cerebellum", Some("agent-A")),
        body: json!({
            "kind": "secret_use",
            "secret_use": {
                "items": [{
                    "request_id": statement["request_id"],
                    "statement_b64url": entry["statement_b64url"],
                }]
            }
        }),
        filed_at: secret_use::NOW,
        allow_choice: "allow",
    }
}

fn local_program_case() -> VaultCase {
    // The local sudo statement request recorded in local-secret-cards-served-v1.3,
    // kept byte for byte (same route and statement clock as that recording).
    let body: Value = serde_json::from_slice(include_bytes!(
        "../../../../test-vectors/local-secret-cards-served-v1.3/sudo-vault-request.json"
    ))
    .unwrap();
    assert_eq!(body["kind"], "secret_use");
    VaultCase {
        slug: "secret-use-local-program",
        kind: "secret_use",
        feature: "secret-use-approval",
        filer: secret_use::filer("aft", Some("agent-A")),
        body,
        filed_at: secret_use::NOW,
        allow_choice: "allow",
    }
}

fn manifest_binding_case() -> VaultCase {
    VaultCase {
        slug: "manifest-binding",
        kind: "manifest_binding",
        feature: "manifest-binding-approval",
        filer: manifest_binding::filer(),
        body: manifest_binding::body(),
        filed_at: manifest_binding::NOW,
        allow_choice: "allow",
    }
}

async fn open_fixture(at_ms: i64) -> Fixture {
    let fixture = Fixture::open(None).await;
    fixture.pin_store_instance(STORE_INSTANCE);
    fixture.clock.set(at_ms);
    fixture
}

fn desktop_stamp() -> Stamp {
    Stamp::from_bind(&answer_routes::local_bind())
}

fn phone_stamp() -> Stamp {
    Stamp::from_bind(&answer_routes::phone_bind())
}

fn result(step: &Value) -> &Value {
    step["reply"]
        .get("result")
        .unwrap_or_else(|| panic!("expected result envelope in {step}"))
}

async fn in_process_call(
    handler: &Handler,
    route_stamp: &Stamp,
    route_name: &str,
    method: &str,
    params: Value,
) -> Value {
    let request = json!({"method": method, "params": params});
    let bytes = serde_json::to_vec(&request).unwrap();
    let outcome = tokio::time::timeout(
        Duration::from_secs(5),
        handler.handle_stamped(route_stamp, &bytes),
    )
    .await
    .unwrap_or_else(|_| panic!("{method} on {route_name}: no handler reply within 5 s"));
    let reply = match outcome {
        HandlerOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
        HandlerOutcome::Error { code, message } => {
            json!({"error": {"code": code, "message": message}})
        }
        other => panic!("{method} on {route_name}: unexpected outcome {other:?}"),
    };
    json!({"route": route_name, "request": request, "reply": reply})
}

async fn daemon_call(
    daemon: &mut ModuleHarness,
    route_handle: RouteHandle,
    route_name: &str,
    method: &str,
    params: Value,
) -> Value {
    let request = json!({"method": method, "params": params});
    let bytes = serde_json::to_vec(&request).unwrap();
    let frame = tokio::time::timeout(Duration::from_secs(5), async {
        let correlation = daemon.send_request(route_handle, bytes).await;
        daemon.read_reply(route_handle, correlation).await
    })
    .await
    .unwrap_or_else(|_| panic!("{method} on {route_name}: no daemon reply within 5 s"));
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{method} on {route_name}: {:?}",
        frame.body
    );
    let reply: Value = serde_json::from_slice(&frame.body).unwrap();
    json!({"route": route_name, "request": request, "reply": reply})
}

fn assert_app_answer_shape(step: &Value, choice: &str, answered_surface: bool) {
    let answer = result(step);
    assert_eq!(answer["ok"], true, "{step}");
    assert_eq!(answer["alreadyAnswered"], false, "{step}");
    let card = &answer["elicitation"];
    assert_eq!(card["state"], "answered", "{step}");
    assert_eq!(card["answeredChoiceId"], choice, "{step}");
    if answered_surface {
        assert_eq!(card["answeredSurface"], "operator_app", "{step}");
        assert!(card.get("answeredDevice").is_none(), "{step}");
    } else {
        assert!(card.get("answeredSurface").is_none(), "{step}");
        assert_eq!(card["answeredDevice"], answer_routes::DEVICE, "{step}");
    }
}

/// Read a settled card back on its raising route and check that all three
/// requester reads carry the same full record.
async fn read_back(f: &Fixture, filer: &Stamp, id: &str) -> Map<String, Value> {
    let awaited = in_process_call(
        &f.handler,
        filer,
        "requester",
        "consent.await",
        json!({"elicitation_id": id, "timeout_ms": 0}),
    )
    .await;
    let got = in_process_call(
        &f.handler,
        filer,
        "requester",
        "consent.get",
        json!({"elicitation_id": id}),
    )
    .await;
    let answers = in_process_call(
        &f.handler,
        filer,
        "requester",
        "consent.answers",
        json!({"since": 0}),
    )
    .await;

    let feed = result(&answers);
    let records = feed["records"].as_array().expect("consent.answers records");
    assert_eq!(records.len(), 1, "expected one feed row, got {feed}");
    assert_eq!(
        &records[0],
        result(&got),
        "consent.answers row differs from get"
    );
    assert_eq!(
        result(&awaited),
        result(&got),
        "consent.await record differs from consent.get"
    );
    assert_eq!(result(&got)["elicitation_id"], id);
    assert!(feed.get("continuation").is_none(), "single page expected");

    let row = records[0].clone();
    let mut answers_with_row = answers;
    answers_with_row["row"] = row;
    Map::from_iter([
        ("requester_await".into(), awaited),
        ("requester_get".into(), got),
        ("requester_answers".into(), answers_with_row),
    ])
}

fn records_of(doc: &Map<String, Value>) -> [&Value; 3] {
    [
        result(&doc["requester_await"]),
        result(&doc["requester_get"]),
        &doc["requester_answers"]["row"],
    ]
}

async fn vault_desktop(vault: &VaultCase, allow: bool) -> (String, Value) {
    let f = open_fixture(vault.filed_at).await;
    let filing = in_process_call(
        &f.handler,
        &vault.filer,
        "requester",
        "consent.request",
        vault.body.clone(),
    )
    .await;
    let id = result(&filing)["elicitation_id"]
        .as_str()
        .expect("elicitation id")
        .to_owned();

    let choice = if allow { vault.allow_choice } else { "decline" };
    f.clock.set(vault.filed_at + 5_000);
    let app_answer = in_process_call(
        &f.handler,
        &desktop_stamp(),
        "local_desktop",
        "consent.answer",
        json!({"elicitationId": id, "choiceId": choice, "clientFeatures": [vault.feature]}),
    )
    .await;
    assert_app_answer_shape(&app_answer, choice, true);

    let mut reads = read_back(&f, &vault.filer, &id).await;
    for record in records_of(&reads) {
        assert_eq!(record["kind"], vault.kind);
        assert_eq!(record["state"], "answered");
        assert_eq!(record["answered_choice_id"], choice);
        assert_eq!(record["answered_surface"], "operator_app");
        assert!(record.get("answered_device").is_none(), "{record}");
        assert!(record.get("secret_use_answer").is_none(), "{record}");
        if vault.kind == "manifest_binding" {
            assert!(record.get("manifest_binding_answer").is_none(), "{record}");
        }
    }

    reads.insert("filing".into(), filing);
    reads.insert("app_answer".into(), app_answer);
    let name = format!(
        "{}-{}.json",
        vault.slug,
        if allow { "allow" } else { "decline" }
    );
    (name, Value::Object(reads))
}

async fn phone_allow_on_api_key() -> (String, Value) {
    let vault = api_key_case();
    let f = open_fixture(vault.filed_at).await;
    let filing = in_process_call(
        &f.handler,
        &vault.filer,
        "requester",
        "consent.request",
        vault.body.clone(),
    )
    .await;
    let id = result(&filing)["elicitation_id"]
        .as_str()
        .expect("elicitation id")
        .to_owned();

    f.clock.set(vault.filed_at + 5_000);
    let app_answer = in_process_call(
        &f.handler,
        &phone_stamp(),
        "phone",
        "consent.answer",
        secret_use::answer(&id, "approval"),
    )
    .await;
    assert_app_answer_shape(&app_answer, "allow", false);

    let expected_envelope_hash = format!(
        "{:x}",
        Sha256::digest(
            URL_SAFE_NO_PAD
                .decode(
                    app_answer["request"]["params"]["envelope_b64url"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap(),
        )
    );
    let expected_request_id = vault.body["secret_use"]["items"][0]["request_id"].clone();
    let mut reads = read_back(&f, &vault.filer, &id).await;
    for record in records_of(&reads) {
        assert_eq!(record["state"], "answered");
        assert_eq!(record["answered_choice_id"], "allow");
        assert_eq!(record["answered_device"], answer_routes::DEVICE);
        assert!(record.get("answered_surface").is_none(), "{record}");
        let summary = &record["secret_use_answer"];
        assert_eq!(summary["decision"], "allow", "{record}");
        assert_eq!(summary["duration"], "hour", "{record}");
        assert_eq!(summary["envelope_sha256"], expected_envelope_hash);
        assert_eq!(
            summary["items"],
            json!([{"request_id": expected_request_id, "decision": "allow"}])
        );
    }

    reads.insert("filing".into(), filing);
    reads.insert("app_answer".into(), app_answer);
    (
        format!("{}-phone-allow.json", vault.slug),
        Value::Object(reads),
    )
}

async fn expired_api_key() -> (String, Value) {
    let vault = api_key_case();
    let f = open_fixture(vault.filed_at).await;
    let filing = in_process_call(
        &f.handler,
        &vault.filer,
        "requester",
        "consent.request",
        vault.body.clone(),
    )
    .await;
    let id = result(&filing)["elicitation_id"]
        .as_str()
        .expect("elicitation id")
        .to_owned();

    let statement = secret_use::decoded(&vault.body["secret_use"]["items"][0]["statement_b64url"]);
    let expiry = statement["request_expires_at_ms"].as_i64().unwrap();
    f.clock.set(expiry);
    let app_answer = in_process_call(
        &f.handler,
        &desktop_stamp(),
        "local_desktop",
        "consent.answer",
        json!({"elicitationId": id, "choiceId": "allow", "clientFeatures": [vault.feature]}),
    )
    .await;
    assert_eq!(
        app_answer["reply"]["error"]["code"], "elicitation_expired",
        "an answer at expiry must be refused, not recorded: {app_answer}"
    );

    let mut reads = read_back(&f, &vault.filer, &id).await;
    for record in records_of(&reads) {
        assert_eq!(record["state"], "expired", "{record}");
        assert!(record.get("answered_choice_id").is_none(), "{record}");
        assert!(record.get("answered_surface").is_none(), "{record}");
        assert!(record.get("answered_device").is_none(), "{record}");
        assert!(record.get("secret_use_answer").is_none(), "{record}");
    }

    reads.insert("filing".into(), filing);
    reads.insert("app_answer".into(), app_answer);
    (format!("expired-{}.json", vault.slug), Value::Object(reads))
}

const GRANT_NOW: i64 = 1_800_000_000_000;
const GRANT_SELF_MACHINE: &str = "10000000000000000000000000000000";
const GRANT_THIS_COMPUTER: &str = "0000000000000000000000000000000b";
const GRANT_PAIRED_COMPUTER: &str = "20000000000000000000000000000000";

/// Computer-list reply behind `flow-install-grants-v1`: the grant entry's
/// holder rows resolve computer names through this runtime call, so the
/// sample fixture must answer it the same way for the reused filing to serve
/// and verify signatures identically to its source recording.
struct GrantInstallComputers;

#[async_trait]
impl PermissionsRuntime for GrantInstallComputers {
    async fn catalog(&self) -> Result<PermissionsCatalog, String> {
        Err("no module list".into())
    }

    async fn call(
        &self,
        module: &str,
        method: &str,
        _params: Value,
    ) -> Result<Value, PermissionsCallError> {
        // An answer also asks for the device's name. This set is older than that.
        if method == "callosum.device_names" {
            return Err(PermissionsCallError::Refused("unknown_method".into()));
        }
        assert_eq!((module, method), ("callosum", "callosum.computers_read"));
        Ok(json!({
            "self": {
                "machine_id": GRANT_THIS_COMPUTER,
                "fingerprint": "78".repeat(32),
                "name": "Study computer",
            },
            "computers": [{
                "machine_id": GRANT_PAIRED_COMPUTER,
                "fingerprint": "90".repeat(32),
                "name": "Travel computer",
            }],
        }))
    }
}

fn basal_grant_filer() -> Stamp {
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("grant-filer", "ignored"),
        )
        .with_principal(Principal::Reserved {
            module_id: "basal".into(),
        }),
    )
}

fn flow_desktop_stamp() -> Stamp {
    Stamp::from_bind(
        &RouteBindRequest::new(
            RouteHandle::detached(1, 1),
            RouteTarget::ManagementSurface {
                module_id: "cingulate".into(),
            },
            BindIdentity::new("desktop", "ignored"),
        )
        .with_principal(Principal::Direct)
        .with_peer(
            RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 1))),
        ),
    )
}

/// Real `reserved:basal` automation install filing from
/// `flow-install-grants-v1/vault-declared.json`, with `approve`/`decline` options
/// and one vault-prepared grant entry. Filing params and desktop answer params
/// (including `grantSignatures` on `approve`) are taken unchanged from that file;
/// the two output filenames are unchanged.
async fn vault_grant_flow_desktop(allow: bool) -> (String, Value) {
    let source: Value = serde_json::from_slice(include_bytes!(
        "../../../../test-vectors/flow-install-grants-v1/vault-declared.json"
    ))
    .unwrap();
    assert_eq!(source["requester"], "reserved:basal");
    let local = &source["routes"]["local-desktop"];
    let body = local["file"]["params"].clone();
    assert_eq!(local["file"]["method"], "consent.request");
    assert_eq!(body["kind"], "flow_install");
    assert_eq!(body["options"][0]["id"], "approve");
    assert_eq!(body["options"][1]["id"], "decline");

    let f = Fixture::open(Some(GRANT_SELF_MACHINE)).await;
    f.pin_store_instance(STORE_INSTANCE);
    f.clock.set(GRANT_NOW);
    f.handler
        .set_permissions_runtime(Arc::new(GrantInstallComputers));

    let filer = basal_grant_filer();
    let filing = in_process_call(
        &f.handler,
        &filer,
        "requester",
        "consent.request",
        body.clone(),
    )
    .await;
    let id = result(&filing)["elicitation_id"]
        .as_str()
        .expect("elicitation id")
        .to_owned();
    assert_eq!(id, "el_1", "fresh store id matches vault-declared params");

    let (choice, params) = if allow {
        assert_eq!(local["approve"]["method"], "consent.answer");
        ("approve", local["approve"]["params"].clone())
    } else {
        assert_eq!(local["decline"]["answer"]["method"], "consent.answer");
        ("decline", local["decline"]["answer"]["params"].clone())
    };
    let app_answer = in_process_call(
        &f.handler,
        &flow_desktop_stamp(),
        "local_desktop",
        "consent.answer",
        params,
    )
    .await;
    assert_app_answer_shape(&app_answer, choice, true);
    assert!(result(&app_answer)["elicitation"]
        .get("secretUseAnswer")
        .is_none());

    let mut reads = read_back(&f, &filer, &id).await;
    for record in records_of(&reads) {
        assert_eq!(record["kind"], "flow_install");
        assert_eq!(record["state"], "answered");
        assert_eq!(record["answered_choice_id"], choice);
        assert_eq!(record["answered_surface"], "operator_app");
        assert!(record.get("answered_device").is_none(), "{record}");
        assert!(record.get("secret_use_answer").is_none(), "{record}");
        assert_eq!(record["binding"], body["binding"], "{record}");
        assert_eq!(record["dedup_key"], body["dedup_key"], "{record}");
        assert_eq!(
            record["flow_install"]["flow_id"],
            body["flow_install"]["flow_id"]
        );
        if allow {
            assert_eq!(
                record["grant_containers"].as_array().map(Vec::len),
                Some(1),
                "{record}"
            );
        } else {
            assert!(record.get("grant_containers").is_none(), "{record}");
        }
    }

    reads.insert("filing".into(), filing);
    reads.insert("app_answer".into(), app_answer);
    (
        format!(
            "flow-install-secrets-{}.json",
            if allow { "allow" } else { "decline" }
        ),
        Value::Object(reads),
    )
}

fn backup_join_filing() -> Value {
    let envelope: Value = serde_json::from_slice(include_bytes!(
        "../../../../test-vectors/consent-requester-engram-v1/filing.json"
    ))
    .unwrap();
    assert_eq!(envelope["method"], "consent.request");
    assert_eq!(envelope["params"]["kind"], "consent");
    assert_eq!(envelope["params"]["require_presence"], true);
    envelope["params"].clone()
}

async fn backup_join(allow: bool) -> (String, Value) {
    let f = open_fixture(NOW).await;
    let filer = stamp("reserved:engram");
    let body = backup_join_filing();
    // A presence check needs the daemon channel that `ModuleHarness` drives,
    // so the app's answer travels on a bound desktop route. The harness has a
    // scripted confirmation; assertions below verify a decline never asks.
    let mut daemon = ModuleHarness::start(|_| f.handler.clone(), [OperatorAnswer::Confirmed]).await;
    let desktop_route = daemon.bind_route(answer_routes::local_bind()).await;

    let filing = in_process_call(
        &f.handler,
        &filer,
        "requester",
        "consent.request",
        body.clone(),
    )
    .await;
    let id = result(&filing)["elicitation_id"]
        .as_str()
        .expect("elicitation id")
        .to_owned();

    f.clock.set(ANSWERED);
    let choice = if allow { "allow" } else { "deny" };
    let app_answer = daemon_call(
        &mut daemon,
        desktop_route,
        "local_desktop",
        "consent.answer",
        json!({"elicitationId": id, "choiceId": choice}),
    )
    .await;
    assert_app_answer_shape(&app_answer, choice, true);

    let prompts: Vec<_> = daemon.confirm_requests().collect();
    let operator_confirm = if allow {
        assert_eq!(
            prompts.len(),
            1,
            "allow runs exactly one check: {prompts:?}"
        );
        let frame = daemon
            .observed_frames()
            .iter()
            .find(|frame| {
                frame.header.channel == 0
                    && frame.header.ty == FrameType::Request
                    && frame.header.corr == prompts[0].0
            })
            .expect("observed operator.confirm request frame");
        let confirm: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(
            confirm,
            json!({
                "op": "operator.confirm",
                "summary": "Approve the request shown in Alfonso",
                "route_channel": 17,
                "route_epoch": 1,
            })
        );
        confirm
    } else {
        assert!(
            prompts.is_empty(),
            "decline must not prompt operator.confirm: {prompts:?}"
        );
        Value::Null
    };

    let mut reads = read_back(&f, &filer, &id).await;
    for record in records_of(&reads) {
        assert_eq!(record["kind"], "consent");
        assert_eq!(record["state"], "answered");
        assert_eq!(record["answered_choice_id"], choice);
        assert_eq!(record["answered_surface"], "operator_app");
        assert_eq!(record["binding"], body["binding"]);
        if allow {
            assert_eq!(record["presence"], "verified", "{record}");
        } else {
            assert!(record.get("presence").is_none(), "{record}");
        }
    }

    daemon.shutdown().await;

    reads.insert("filing".into(), filing);
    reads.insert("app_answer".into(), app_answer);
    reads.insert("operator_confirm".into(), operator_confirm);
    (
        format!(
            "backup-join-{}.json",
            if allow { "allow" } else { "decline" }
        ),
        Value::Object(reads),
    )
}

pub async fn generate() -> BTreeMap<String, Vec<u8>> {
    let mut docs = Vec::new();
    for vault in [
        api_key_case(),
        site_login_case(),
        local_program_case(),
        manifest_binding_case(),
    ] {
        docs.push(vault_desktop(&vault, true).await);
        docs.push(vault_desktop(&vault, false).await);
    }
    docs.push(vault_grant_flow_desktop(true).await);
    docs.push(vault_grant_flow_desktop(false).await);
    docs.push(phone_allow_on_api_key().await);
    docs.push(expired_api_key().await);
    docs.push(backup_join(true).await);
    docs.push(backup_join(false).await);

    let mut files = BTreeMap::new();
    for (name, doc) in docs {
        assert!(
            JSON_FILES.contains(&name.as_str()),
            "unexpected generated file {name}"
        );
        let mut bytes = serde_json::to_vec_pretty(&doc).unwrap();
        bytes.push(b'\n');
        assert!(files.insert(name, bytes).is_none(), "duplicate file name");
    }
    assert_eq!(files.len(), JSON_FILES.len(), "every listed case generated");
    files
}
