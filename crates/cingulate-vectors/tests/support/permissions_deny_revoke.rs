//! Samples for removing a "Don't allow" rule: every revoke is sent through the
//! real Approvals handler behind a fake daemon that records the exact
//! `operator.confirm` request and answers it as scripted.
#![allow(dead_code)]
use std::{collections::BTreeMap, fs, path::PathBuf, sync::Arc};

use ck_cingulate::Stamp;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal},
    RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    BindIdentity, Frame, FrameType, Principal, RouteTarget,
};

use super::served_permissions::{
    request_revoke, Answer, DurableFixture, Provider, RoutedPermissions, Runtime, NOW_MS,
};

pub const CORPUS: &str = "permissions-deny-revoke-v1";
const MODULE: &str = "plexus";
const DISPLAY_NAME: &str = "Service Connections";
const PHONE: &str = "0123456789abcdef0123456789abcdef";
const DESKTOP: &str = "fedcba9876543210fedcba9876543210";
pub const UNBLOCK: &str = "permissions.unblock";
pub const REVOKE: &str = "permissions.revoke";

pub fn corpus() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(CORPUS)
}

fn rule(id: &str, effect: Option<&str>, scope_label: &str) -> Value {
    let mut row = json!({"id":id,"agent_id":"agent-alf",
        "holder":{"kind":"agent","agent_id":"agent-alf","label":"Alf"},
        "module":MODULE,"subject_label":"Send email","scope":"target_rule",
        "scope_label":scope_label,"granted_at_ms":1_000_000});
    if let Some(effect) = effect {
        row["effect"] = json!(effect);
    }
    row
}

pub fn rows() -> Vec<Value> {
    vec![
        rule("plxr_allow", None, "Sending email to anyone"),
        rule("plxr_deny", Some("deny"), "Sending email to example.test"),
        rule(
            "plxr_hold",
            Some("hold_for_review"),
            "Holding email to example.org for review",
        ),
    ]
}

fn long_rows() -> Vec<Value> {
    let mut rows = rows();
    for (id, domain) in [
        ("plxr_deny_long_1", "first-long-partner-domain.example.test"),
        (
            "plxr_deny_long_2",
            "second-long-partner-domain.example.test",
        ),
        ("plxr_deny_long_3", "third-long-partner-domain.example.test"),
        (
            "plxr_deny_long_4",
            "fourth-long-partner-domain.example.test",
        ),
    ] {
        rows.push(rule(
            id,
            Some("deny"),
            &format!("{domain}: sending email to anyone there from any account"),
        ));
    }
    rows
}

fn provider(rows: Vec<Value>) -> Provider {
    let mut provider = Provider::new(MODULE, json!(rows)).durable();
    provider.display_name = Some(DISPLAY_NAME.into());
    provider
}

fn bind(harness: &str, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(7, 11),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new(harness, "surface"),
    )
    .with_principal(principal)
}

fn callosum() -> Principal {
    Principal::Reserved {
        module_id: "callosum".into(),
    }
}

/// The four routes that may revoke: a production phone, a paired Desktop,
/// the local trusted Desktop and a `ck` command (the CortexKit command-line
/// tool) run in a terminal on this computer.
pub fn routes() -> [(&'static str, RouteBindRequest); 4] {
    [
        (
            "phone",
            bind(&format!("fed-phone:{PHONE}"), callosum())
                .with_peer(RouteBindPeer::new().with_peer_build(Some("production".into()))),
        ),
        (
            "paired-desktop",
            bind(&format!("fed-app:{DESKTOP}"), callosum()),
        ),
        (
            "local-desktop",
            bind("local-desktop", Principal::Direct).with_peer(
                RouteBindPeer::new()
                    .with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
            ),
        ),
        ("ck", bind("ck", Principal::Direct)),
    ]
}

fn route_sample(bind: &RouteBindRequest) -> Value {
    let stamp = Stamp::from_bind(bind);
    let mut route = json!({"principal":stamp.principal,"harness":stamp.harness,
        "operator_surface":stamp.operator_surface});
    if stamp.production_peer_build {
        route["production_peer_build"] = json!(true);
    }
    if let Some(app) = &stamp.operator_app {
        route["operator_app"] = json!(app);
    }
    route
}

fn body(frame: &Frame) -> Value {
    serde_json::from_slice(&frame.body).unwrap()
}

/// Send one revoke on a fresh store and record what Approvals asked the
/// daemon, what it answered, what it called and what it published.
async fn record(
    runtime: Runtime,
    bind: RouteBindRequest,
    request: Value,
    answer: OperatorAnswer,
) -> Value {
    let runtime = Arc::new(runtime);
    let fixture = DurableFixture::open(runtime.clone(), false).await;
    let route = route_sample(&bind);
    let mut daemon = ModuleHarness::start(
        |_| RoutedPermissions(fixture.handler.clone()),
        [answer.clone()],
    )
    .await;
    let handle = daemon.bind_route(bind).await;
    let reply = request_revoke(&mut daemon, handle, request.clone()).await;
    daemon.shutdown().await;
    let confirms: Vec<_> = daemon.confirm_requests().collect();
    assert_eq!(confirms.len(), 1, "one check per revoke");
    let corr = confirms[0].0;
    let confirm = daemon
        .observed_frames()
        .iter()
        .find(|frame| {
            frame.header.channel == 0
                && frame.header.ty == FrameType::Request
                && frame.header.corr == corr
        })
        .map(body)
        .expect("observed operator.confirm request");
    let daemon_answer = match &answer {
        OperatorAnswer::Confirmed => json!({"result":"confirmed"}),
        OperatorAnswer::Refused { refusal, .. } => json!({"refused":refusal.code()}),
        _ => unreachable!("samples script only confirmations and refusals"),
    };
    let events: Vec<_> = fixture
        .publisher
        .calls
        .lock()
        .unwrap()
        .iter()
        .map(|event| serde_json::to_value(event).unwrap())
        .collect();
    let calls: Vec<_> = runtime
        .calls
        .lock()
        .unwrap()
        .iter()
        .map(|(module, method, params)| json!({"module":module,"method":method,"params":params}))
        .collect();
    let mut case = json!({"route":route,"request":request,"operator_confirm":confirm,
        "daemon_answer":daemon_answer,"provider_calls":calls,"published":events});
    match reply {
        Ok(reply) => case["reply"] = reply,
        Err(error) => case["error"] = error,
    }
    case
}

fn single(id: &str) -> Value {
    json!({"module":MODULE,"id":id})
}

fn declined(refusal: OperatorRefusal) -> OperatorAnswer {
    OperatorAnswer::Refused {
        refusal,
        reason: "sample refusal".into(),
    }
}

/// An unconfirmed revoke of the denial queued by an older Approvals, which
/// sent no device check. A guard keeps the denial and confirms
/// `check_required`; the inventory then lists the same row without
/// `revoke_pending`.
async fn check_required() -> Value {
    let runtime = Arc::new(Runtime::new(vec![provider(rows())]));
    let fixture = DurableFixture::open(runtime, false).await;
    let list = || async {
        super::served_permissions::call(
            &fixture.handler,
            &super::served_permissions::phone(),
            "permissions.list_all",
            json!({}),
        )
        .await
        .unwrap()
    };
    let before_request = list().await;
    fixture
        .sql()
        .execute(
            "INSERT INTO grant_revokes(revoke_id,module,grant_id,granted_at_ms,requested_at_ms,last_published_at_ms) \
             VALUES ('rvk_older',?1,'plxr_deny',1000000,?2,?2)",
            rusqlite::params![MODULE, NOW_MS - 1_000],
        )
        .unwrap();
    let pending = list().await;
    let confirmation = json!({"revoke_id":"rvk_older","grant_id":"plxr_deny",
        "outcome":"check_required","applied_at_ms":NOW_MS});
    fixture
        .handler
        .ingest_grant_revoke_confirmation(MODULE, &serde_json::to_vec(&confirmation).unwrap())
        .await
        .unwrap();
    let after = list().await;
    let deny = |inventory: &Value| {
        inventory["modules"][0]["grants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "plxr_deny")
            .cloned()
            .unwrap()
    };
    assert!(deny(&pending).get("revoke_pending").is_some());
    assert!(deny(&after).get("revoke_pending").is_none());
    assert_eq!(deny(&after), deny(&before_request));
    assert_ne!(after["version"], pending["version"]);
    assert_eq!(after["version"], before_request["version"]);
    json!({"inventory_before_request":before_request,"inventory_revoke_pending":pending,
        "confirmation":confirmation,"inventory_after_confirmation":after})
}

pub async fn cases() -> BTreeMap<String, Value> {
    let mut cases = BTreeMap::new();
    for (route, bind) in routes() {
        for (row, id) in [
            ("allow", "plxr_allow"),
            ("deny", "plxr_deny"),
            ("unknown-effect", "plxr_hold"),
        ] {
            cases.insert(
                format!("revoke-{row}-{route}"),
                record(
                    Runtime::new(vec![provider(rows())]),
                    bind.clone(),
                    single(id),
                    OperatorAnswer::Confirmed,
                )
                .await,
            );
        }
    }
    let [(_, phone), (_, paired_desktop), ..] = routes();
    cases.insert(
        "revoke-deny-check-declined".into(),
        record(
            Runtime::new(vec![provider(rows())]),
            phone.clone(),
            single("plxr_deny"),
            declined(OperatorRefusal::Declined),
        )
        .await,
    );
    cases.insert(
        "revoke-deny-check-failed".into(),
        record(
            Runtime::new(vec![provider(rows())]),
            paired_desktop,
            single("plxr_deny"),
            declined(OperatorRefusal::PresenceUnavailable),
        )
        .await,
    );
    let mut unreadable = provider(rows());
    unreadable.list = Answer::Lost;
    unreadable.revoke = Answer::Lost;
    cases.insert(
        "revoke-inventory-read-failed".into(),
        record(
            Runtime::new(vec![unreadable]),
            phone.clone(),
            single("plxr_deny"),
            OperatorAnswer::Confirmed,
        )
        .await,
    );
    let target = |id: &str| json!({"module":MODULE,"id":id});
    cases.insert(
        "targets-allow-and-deny".into(),
        record(
            Runtime::new(vec![provider(rows())]),
            phone.clone(),
            json!({"scope":"this_computer","targets":[target("plxr_allow"),target("plxr_deny")]}),
            OperatorAnswer::Confirmed,
        )
        .await,
    );
    cases.insert(
        "targets-long-labels-shortened".into(),
        record(
            Runtime::new(vec![provider(long_rows())]),
            phone.clone(),
            json!({"scope":"this_computer","targets":[
                target("plxr_allow"),target("plxr_deny_long_1"),target("plxr_deny_long_2")]}),
            OperatorAnswer::Confirmed,
        )
        .await,
    );
    cases.insert(
        "targets-too-long-counted".into(),
        record(
            Runtime::new(vec![provider(long_rows())]),
            phone,
            json!({"scope":"this_computer","targets":[
                target("plxr_allow"),target("plxr_deny_long_1"),target("plxr_deny_long_2"),
                target("plxr_deny_long_3"),target("plxr_deny_long_4")]}),
            OperatorAnswer::Confirmed,
        )
        .await,
    );
    cases.insert(
        "guard-confirms-check-required".into(),
        check_required().await,
    );
    cases
}

pub async fn generate() -> BTreeMap<&'static str, Vec<u8>> {
    let sample = json!({"provider":{"module":MODULE,"display_name":DISPLAY_NAME,"rows":rows()},
            "cases":cases().await});
    let mut cases = serde_json::to_vec_pretty(&sample).unwrap();
    cases.push(b'\n');
    let mut files = BTreeMap::from([
        ("README.md", fs::read(corpus().join("README.md")).unwrap()),
        ("cases.json", cases),
    ]);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
