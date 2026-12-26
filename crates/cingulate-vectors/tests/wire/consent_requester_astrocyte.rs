use crate::support;

use crate::watch_pending;

use std::{collections::BTreeMap, fs, time::Duration};

use ck_cingulate::{Stamp, MODULE_ID};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer},
    HandlerOutcome, RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    scope::{
        FederatedAttributes, FederatedPeerClass, ParentState, ScopeAttributes, ScopeKind,
        ScopeStamp,
    },
    BindIdentity, FrameType, Principal, RouteTarget,
};
use support::worker::principal;
use watch_pending::Watch;

const CORPUS: &str = "consent-requester-astrocyte-v1";
const MEDIA_CORPUS: &str = "consent-requester-astrocyte-media-v1";
const MEDIA_CORPUS_V1_1: &str = "consent-requester-astrocyte-media-v1.1";
const MEDIA_CORPUS_V1_2: &str = "consent-requester-astrocyte-media-v1.2";
const MEDIA_CORPUS_V1_3: &str = "consent-requester-astrocyte-media-v1.3";
const DEVICE: &str = "11111111111111111111111111111111";
const STORE_INSTANCE: &str = "0123456789abcdef0123456789abcdef";

fn astrocyte_stamp() -> Stamp {
    support::stamp("reserved:astrocyte")
}

fn local_bind() -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(17, 1),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new("local-desktop", "sample-session"),
    )
    .with_principal(Principal::Direct)
    .with_peer(RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))))
}

fn paired_bind() -> RouteBindRequest {
    let callosum = principal("callosum");
    let scope = ScopeStamp::new(callosum.clone(), "sample-pair", 1, ScopeKind::Federated)
        .with_attributes(
            ScopeAttributes::new().with_federated(Some(FederatedAttributes::new(
                FederatedPeerClass::App,
                DEVICE.into(),
                "sample-pair".into(),
                "Example device".into(),
            ))),
        )
        .with_parent_state(Some(ParentState::Linked));
    RouteBindRequest::new(
        RouteHandle::detached(19, 3),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new(format!("fed-app:{DEVICE}"), "sample-session"),
    )
    .with_principal(callosum)
    .with_scope(scope)
}

fn phone_bind() -> RouteBindRequest {
    // Paired phone route, as other served sets record it: the Connected
    // Devices principal `reserved:callosum`, harness `fed-phone:<device>`,
    // federated peer class `phone`, with the production build mark
    // (`peer_build: "production"`) the existing phone samples carry.
    let callosum = principal("callosum");
    let scope = ScopeStamp::new(callosum.clone(), "sample-pair", 1, ScopeKind::Federated)
        .with_attributes(
            ScopeAttributes::new().with_federated(Some(FederatedAttributes::new(
                FederatedPeerClass::Phone,
                DEVICE.into(),
                "sample-pair".into(),
                "Example device".into(),
            ))),
        )
        .with_parent_state(Some(ParentState::Linked));
    RouteBindRequest::new(
        RouteHandle::detached(21, 3),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new(format!("fed-phone:{DEVICE}"), "sample-session"),
    )
    .with_principal(callosum)
    .with_scope(scope)
    .with_peer(RouteBindPeer::new().with_peer_build(Some("production".into())))
}

fn request_envelope(method: &str, params: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({"method": method, "params": params})).unwrap()
}

async fn capture_daemon(
    files: &mut BTreeMap<String, Vec<u8>>,
    case: &str,
    step: &str,
    daemon: &mut ModuleHarness,
    route: RouteHandle,
    method: &str,
    params: Value,
) -> Value {
    let request = request_envelope(method, params);
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        let corr = daemon.send_request(route, request.clone()).await;
        daemon.read_reply(route, corr).await
    })
    .await
    .unwrap_or_else(|_| panic!("{case}/{step}: module did not reply"));
    assert_eq!(
        reply.header.ty,
        FrameType::Response,
        "{case}/{step}: {:?}",
        reply.body
    );
    files.insert(format!("{case}-{step}-request.json"), request);
    files.insert(format!("{case}-{step}-reply.json"), reply.body.to_vec());
    serde_json::from_slice::<Value>(&reply.body).unwrap()["result"].clone()
}

fn filing_params(corpus: &str, name: &str) -> Value {
    let verbatim: Value = serde_json::from_slice(
        &fs::read(support::corpus(corpus).join(format!("filing-{name}.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(verbatim["method"], "consent.request");
    verbatim["params"].clone()
}

async fn record_case(files: &mut BTreeMap<String, Vec<u8>>, corpus: &str, name: &str) {
    let params = filing_params(corpus, name);
    let expects_presence = params.get("require_presence").and_then(Value::as_bool) == Some(true);
    let prefix = name;
    let scratch = tempfile::tempdir().unwrap();
    let data_home = scratch.path().to_str().unwrap().to_owned();
    let handler = ck_cingulate::Handler::new(ck_cingulate::Options {
        number_floor: Some(std::sync::Arc::new(|| 0)),
        data_home: data_home.clone(),
        sweep_timer: false,
        clock: std::sync::Arc::new(support::TestClock::new(support::NOW)),
        ..Default::default()
    });
    let mut daemon = ModuleHarness::start(|_| handler.clone(), [OperatorAnswer::Confirmed]).await;
    let local_route = daemon.bind_route(local_bind()).await;
    let paired_route = daemon.bind_route(paired_bind()).await;
    let local_stamp = Stamp::from_bind(&local_bind());
    let paired_stamp = Stamp::from_bind(&paired_bind());

    // Pin the store instance so watch cursors are reproducible, like the
    // existing paired samples.
    let cingulate_store::StorageBackend::Sqlite { path } =
        cingulate_store::storage_descriptor(None, &data_home).backend
    else {
        unreachable!("fallback storage is SQLite");
    };
    let updated = rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE cingulate_change_log SET instance=?1 WHERE singleton=1",
            [STORE_INSTANCE],
        )
        .unwrap();
    assert_eq!(updated, 1, "{prefix} pin failed");
    let mut local_watch = Watch::open(&handler, &local_stamp, json!({}));
    assert_eq!(
        local_watch.next_value().await,
        json!({"type": "reread"}),
        "{prefix} local watch must start with reread"
    );
    let mut paired_watch = Watch::open(&handler, &paired_stamp, json!({}));
    assert_eq!(
        paired_watch.next_value().await,
        json!({"type": "reread"}),
        "{prefix} paired watch must start with reread"
    );
    let filer = astrocyte_stamp();
    let filing_request = request_envelope("consent.request", params.clone());
    let filed_bytes = match tokio::time::timeout(
        Duration::from_secs(5),
        handler.handle_stamped(&filer, &filing_request),
    )
    .await
    .expect("filing did not reply")
    {
        HandlerOutcome::Response(bytes) => bytes,
        other => panic!("{prefix}: filing failed: {other:?}"),
    };
    let filed: Value = serde_json::from_slice(&filed_bytes).unwrap();
    let id = filed["result"]["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(id.starts_with("el_"));
    files.insert(format!("{prefix}-filing-request.json"), filing_request);
    files.insert(format!("{prefix}-filing-reply.json"), filed_bytes);

    let local_item = local_watch.next_value().await;
    let paired_item = paired_watch.next_value().await;
    for item in [&local_item, &paired_item] {
        assert_eq!(item["type"], "changed", "{prefix}");
        assert_eq!(item["card"]["elicitationId"], id, "{prefix}");
        assert_eq!(item["card"]["scope"], params["scope"], "{prefix}");
    }
    assert_eq!(local_item["card"], paired_item["card"], "{prefix}");
    files.insert(
        format!("{prefix}-desktop-watch.json"),
        serde_json::to_vec(&local_item).unwrap(),
    );
    files.insert(
        format!("{prefix}-paired-watch.json"),
        serde_json::to_vec(&paired_item).unwrap(),
    );

    let local_list = capture_daemon(
        files,
        prefix,
        "desktop-list",
        &mut daemon,
        local_route,
        "consent.list_pending",
        json!({}),
    )
    .await;
    let paired_list = capture_daemon(
        files,
        prefix,
        "paired-list",
        &mut daemon,
        paired_route,
        "consent.list_pending",
        json!({}),
    )
    .await;
    assert_eq!(
        local_list["records"].as_array().unwrap().len(),
        1,
        "{prefix}"
    );
    assert_eq!(paired_list, local_list, "{prefix}");
    let card = &local_list["records"][0];
    assert_eq!(card["elicitationId"], id, "{prefix}");
    assert_eq!(card["requesterLabel"], "reserved:astrocyte", "{prefix}");
    assert_eq!(card["requesterName"], "Spending Tracker", "{prefix}");
    assert_eq!(card["target"], params["target"], "{prefix}");
    assert_eq!(card["scope"], params["scope"], "{prefix}");
    assert_eq!(card["state"], "pending", "{prefix}");
    if expects_presence {
        assert_eq!(card["requirePresence"], true, "{prefix}");
    } else {
        assert!(
            card.get("requirePresence").is_none() || card["requirePresence"] == json!(false),
            "{prefix}"
        );
    }
    assert_eq!(card["default"], "deny", "{prefix}");

    let local_get = capture_daemon(
        files,
        prefix,
        "desktop-get",
        &mut daemon,
        local_route,
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await;
    let paired_get = capture_daemon(
        files,
        prefix,
        "paired-get",
        &mut daemon,
        paired_route,
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await;
    assert_eq!(local_get, *card, "{prefix}");
    assert_eq!(paired_get, *card, "{prefix}");
    assert_eq!(local_item["card"], *card, "{prefix}");

    let answer = json!({"elicitationId": id, "choiceId": "allow_once"});
    let approved = capture_daemon(
        files,
        prefix,
        "paired-answer",
        &mut daemon,
        paired_route,
        "consent.answer",
        answer.clone(),
    )
    .await;
    assert_eq!(approved["ok"], true, "{prefix}: {approved}");
    let settled = &approved["elicitation"];
    assert_eq!(settled["state"], "answered", "{prefix}");
    assert_eq!(settled["answeredChoiceId"], "allow_once", "{prefix}");
    assert_eq!(settled["scope"], params["scope"], "{prefix}");
    assert!(settled.get("answeredSurface").is_none(), "{prefix}");

    let prompts: Vec<_> = daemon.confirm_requests().collect();
    if expects_presence {
        assert_eq!(settled["presence"], "verified", "{prefix}");
        assert_eq!(settled["answeredDevice"], DEVICE, "{prefix}");
        assert_eq!(prompts.len(), 1, "{prefix}: only the paired answer prompts");
        let expected = json!({"op":"operator.confirm","summary":card["title"],"route_channel":19,"route_epoch":3});
        let prompt_frame = daemon
            .observed_frames()
            .iter()
            .find(|frame| {
                frame.header.channel == 0
                    && frame.header.ty == FrameType::Request
                    && frame.header.corr == prompts[0].0
            })
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&prompt_frame.body).unwrap(),
            expected,
            "{prefix}"
        );
        files.insert(
            format!("{prefix}-paired-operator-confirm.json"),
            prompt_frame.body.to_vec(),
        );
    } else {
        assert!(
            prompts.is_empty(),
            "{prefix}: no presence prompt without require_presence"
        );
        assert!(
            settled.get("presence").is_none(),
            "{prefix}: no verified presence without require_presence"
        );
        assert_eq!(settled["answeredDevice"], DEVICE, "{prefix}");
    }

    for (label, watch) in [("local", &mut local_watch), ("paired", &mut paired_watch)] {
        let answered = watch.next_value().await;
        assert_eq!(answered["type"], "changed", "{prefix} {label}");
        assert_eq!(answered["card"]["elicitationId"], id, "{prefix} {label}");
        assert_eq!(answered["card"]["state"], "answered", "{prefix} {label}");
    }
    for watch in [local_watch, paired_watch] {
        watch.unsubscribe();
        assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
    }

    let requester_get_request = request_envelope("consent.get", json!({"elicitation_id": id}));
    let requester_get_bytes = match handler.handle_stamped(&filer, &requester_get_request).await {
        HandlerOutcome::Response(bytes) => support::historical_reply_bytes(bytes),
        other => panic!("{prefix} requester get failed: {other:?}"),
    };
    let requester_get: Value =
        serde_json::from_slice::<Value>(&requester_get_bytes).unwrap()["result"].clone();
    assert_eq!(requester_get["elicitation_id"], id, "{prefix}");
    assert_eq!(
        requester_get["requester_label"], "reserved:astrocyte",
        "{prefix}"
    );
    assert!(
        requester_get["subject"].get("agent_id").is_none(),
        "{prefix}"
    );
    assert_eq!(
        requester_get["subject"]["label"], "reserved:astrocyte",
        "{prefix}"
    );
    assert_eq!(requester_get["target"], params["target"], "{prefix}");
    assert_eq!(requester_get["scope"], params["scope"], "{prefix}");
    assert_eq!(requester_get["state"], "answered", "{prefix}");
    files.insert(
        format!("{prefix}-requester-get-request.json"),
        requester_get_request,
    );
    files.insert(
        format!("{prefix}-requester-get-reply.json"),
        requester_get_bytes,
    );

    let answers_request = request_envelope("consent.answers", json!({"since": 0}));
    let answers_bytes = match handler.handle_stamped(&filer, &answers_request).await {
        HandlerOutcome::Response(bytes) => support::historical_reply_bytes(bytes),
        other => panic!("{prefix} answers failed: {other:?}"),
    };
    let answers: Value = serde_json::from_slice::<Value>(&answers_bytes).unwrap()["result"].clone();
    assert_eq!(answers["records"].as_array().unwrap().len(), 1, "{prefix}");
    assert_eq!(answers["records"][0]["elicitation_id"], id, "{prefix}");
    assert_eq!(answers["records"][0]["scope"], params["scope"], "{prefix}");
    files.insert(
        format!("{prefix}-requester-answers-request.json"),
        answers_request,
    );
    files.insert(
        format!("{prefix}-requester-answers-reply.json"),
        answers_bytes,
    );

    daemon.shutdown().await;
}

/// Record the paired-phone list, get, watch and answer for one media case in
/// a second isolated store, so the first store's desktop and paired-desktop
/// recordings stay byte-identical to v1. The phone's answer is the initial
/// settlement here: limit cards send the owner's verified mark, media cards
/// send no presence mark, and the handler never asks the phone route for
/// `operator.confirm`.
async fn record_phone_case(files: &mut BTreeMap<String, Vec<u8>>, corpus: &str, name: &str) {
    let params = filing_params(corpus, name);
    let expects_presence = params.get("require_presence").and_then(Value::as_bool) == Some(true);
    let prefix = name;
    let scratch = tempfile::tempdir().unwrap();
    let data_home = scratch.path().to_str().unwrap().to_owned();
    let handler = ck_cingulate::Handler::new(ck_cingulate::Options {
        number_floor: Some(std::sync::Arc::new(|| 0)),
        data_home: data_home.clone(),
        sweep_timer: false,
        clock: std::sync::Arc::new(support::TestClock::new(support::NOW)),
        ..Default::default()
    });
    let mut daemon = ModuleHarness::start(|_| handler.clone(), [OperatorAnswer::Confirmed]).await;
    let phone_route = daemon.bind_route(phone_bind()).await;
    let phone_stamp = Stamp::from_bind(&phone_bind());

    // Pin the store instance so watch cursors are reproducible, like the
    // existing paired samples.
    let cingulate_store::StorageBackend::Sqlite { path } =
        cingulate_store::storage_descriptor(None, &data_home).backend
    else {
        unreachable!("fallback storage is SQLite");
    };
    let updated = rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE cingulate_change_log SET instance=?1 WHERE singleton=1",
            [STORE_INSTANCE],
        )
        .unwrap();
    assert_eq!(updated, 1, "{prefix} phone pin failed");
    let mut phone_watch = Watch::open(&handler, &phone_stamp, json!({}));
    assert_eq!(
        phone_watch.next_value().await,
        json!({"type": "reread"}),
        "{prefix} phone watch must start with reread"
    );
    let filer = astrocyte_stamp();
    let filing_request = request_envelope("consent.request", params.clone());
    let filed_bytes = match tokio::time::timeout(
        Duration::from_secs(5),
        handler.handle_stamped(&filer, &filing_request),
    )
    .await
    .expect("phone filing did not reply")
    {
        HandlerOutcome::Response(bytes) => bytes,
        other => panic!("{prefix}: phone filing failed: {other:?}"),
    };
    let filed: Value = serde_json::from_slice(&filed_bytes).unwrap();
    let id = filed["result"]["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(id, "el_1", "{prefix}");

    let phone_item = phone_watch.next_value().await;
    assert_eq!(phone_item["type"], "changed", "{prefix}");
    assert_eq!(phone_item["card"]["elicitationId"], id, "{prefix}");
    assert_eq!(phone_item["card"]["scope"], params["scope"], "{prefix}");
    files.insert(
        format!("{prefix}-phone-watch.json"),
        serde_json::to_vec(&phone_item).unwrap(),
    );

    let phone_list = capture_daemon(
        files,
        prefix,
        "phone-list",
        &mut daemon,
        phone_route,
        "consent.list_pending",
        json!({}),
    )
    .await;
    assert_eq!(
        phone_list["records"].as_array().unwrap().len(),
        1,
        "{prefix}"
    );
    let phone_card = &phone_list["records"][0];
    assert_eq!(phone_card["elicitationId"], id, "{prefix}");
    assert_eq!(
        phone_card["requesterLabel"], "reserved:astrocyte",
        "{prefix}"
    );
    assert_eq!(phone_card["requesterName"], "Spending Tracker", "{prefix}");
    assert_eq!(phone_card["target"], params["target"], "{prefix}");
    assert_eq!(phone_card["scope"], params["scope"], "{prefix}");
    assert_eq!(phone_card["state"], "pending", "{prefix}");
    if expects_presence {
        assert_eq!(phone_card["requirePresence"], true, "{prefix}");
    } else {
        assert!(
            phone_card.get("requirePresence").is_none()
                || phone_card["requirePresence"] == json!(false),
            "{prefix}"
        );
    }
    assert_eq!(phone_card["default"], "deny", "{prefix}");

    let phone_get = capture_daemon(
        files,
        prefix,
        "phone-get",
        &mut daemon,
        phone_route,
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await;
    assert_eq!(phone_get, *phone_card, "{prefix}");
    assert_eq!(phone_item["card"], *phone_card, "{prefix}");

    let mut answer = json!({"elicitationId": id, "choiceId": "allow_once"});
    if expects_presence {
        answer["userPresence"] = json!("verified");
    }
    let approved = capture_daemon(
        files,
        prefix,
        "phone-answer",
        &mut daemon,
        phone_route,
        "consent.answer",
        answer,
    )
    .await;
    assert_eq!(approved["ok"], true, "{prefix}: {approved}");
    let settled = &approved["elicitation"];
    assert_eq!(settled["state"], "answered", "{prefix}");
    assert_eq!(settled["answeredChoiceId"], "allow_once", "{prefix}");
    assert_eq!(settled["scope"], params["scope"], "{prefix}");
    assert!(settled.get("answeredSurface").is_none(), "{prefix}");
    // The phone route proves the person with its own verified mark; the
    // handler never asks the phone for `operator.confirm`.
    assert!(
        daemon.confirm_requests().next().is_none(),
        "{prefix}: phone answer must not prompt operator.confirm"
    );
    if expects_presence {
        assert_eq!(settled["presence"], "verified", "{prefix}");
        assert_eq!(settled["answeredDevice"], DEVICE, "{prefix}");
    } else {
        assert!(
            settled.get("presence").is_none(),
            "{prefix}: no verified presence without require_presence"
        );
        assert_eq!(settled["answeredDevice"], DEVICE, "{prefix}");
    }

    let answered = phone_watch.next_value().await;
    assert_eq!(answered["type"], "changed", "{prefix}");
    assert_eq!(answered["card"]["elicitationId"], id, "{prefix}");
    assert_eq!(answered["card"]["state"], "answered", "{prefix}");
    phone_watch.unsubscribe();
    assert!(matches!(
        phone_watch.outcome().await,
        HandlerOutcome::Streamed
    ));

    daemon.shutdown().await;
}

#[tokio::test]
async fn astrocyte_cards_match_real_handler() {
    let root = support::corpus(CORPUS);
    let mut files = BTreeMap::new();
    for name in ["alfonso-limit", "overall-limit"] {
        record_case(&mut files, CORPUS, name).await;
    }
    for name in ["filing-alfonso-limit.json", "filing-overall-limit.json"] {
        files.insert(name.into(), fs::read(root.join(name)).unwrap());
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
    if std::env::var_os("CK_EMIT_ASTROCYTE_VECTORS").is_some() {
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
    let mut expected: Vec<_> = files.keys().cloned().collect();
    expected.sort_unstable();
    assert!(actual.iter().eq(expected.iter()), "corpus file coverage");
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

const MEDIA_CASES: [&str; 6] = [
    "default-ask",
    "rule-ask",
    "allowance-exhausted",
    "ordinary-limit-only",
    "alfonso-limit",
    "overall-limit",
];

const MEDIA_FILING_FILES: [&str; 6] = [
    "filing-default-ask.json",
    "filing-rule-ask.json",
    "filing-allowance-exhausted.json",
    "filing-ordinary-limit-only.json",
    "filing-alfonso-limit.json",
    "filing-overall-limit.json",
];

const MEDIA_CASES_V1_2: [&str; 7] = [
    "default-ask",
    "rule-ask",
    "allowance-exhausted",
    "ordinary-limit-only",
    "scoped-limit",
    "alfonso-limit",
    "overall-limit",
];

const MEDIA_FILING_FILES_V1_2: [&str; 7] = [
    "filing-default-ask.json",
    "filing-rule-ask.json",
    "filing-allowance-exhausted.json",
    "filing-ordinary-limit-only.json",
    "filing-scoped-limit.json",
    "filing-alfonso-limit.json",
    "filing-overall-limit.json",
];

#[tokio::test]
async fn astrocyte_media_cards_match_real_handler() {
    let root = support::corpus(MEDIA_CORPUS);
    // Every filing carries the typed spending scope: media cards use
    // `spend_kind: "media"` with a full `media` object, limit cards use
    // `spend_kind: "limit"` with no `media` object.
    for name in MEDIA_CASES {
        let params = filing_params(MEDIA_CORPUS, name);
        let scope = &params["scope"];
        let spend_kind = scope["spend_kind"].as_str().unwrap_or_default();
        if matches!(
            name,
            "default-ask" | "rule-ask" | "allowance-exhausted" | "ordinary-limit-only"
        ) {
            assert_eq!(spend_kind, "media", "{name}");
            assert!(scope["media"].is_object(), "{name}");
        } else {
            assert_eq!(spend_kind, "limit", "{name}");
            assert!(scope.get("media").is_none(), "{name}");
        }
    }
    let mut files = BTreeMap::new();
    for name in MEDIA_CASES {
        record_case(&mut files, MEDIA_CORPUS, name).await;
    }
    for name in MEDIA_FILING_FILES {
        files.insert(name.into(), fs::read(root.join(name)).unwrap());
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
    if std::env::var_os("CK_EMIT_ASTROCYTE_MEDIA_VECTORS").is_some() {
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
    let mut expected: Vec<_> = files.keys().cloned().collect();
    expected.sort_unstable();
    assert!(actual.iter().eq(expected.iter()), "corpus file coverage");
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

/// Record the paired-desktop answer with the shipped desktop's extra
/// `clientFeatures: ["option-group"]` member in a third isolated store, so
/// the v1-identical files stay unchanged. The answer is the initial
/// settlement there; the extra member does not change processing for these
/// cards, which carry no option group.
async fn record_option_group_answer(
    files: &mut BTreeMap<String, Vec<u8>>,
    corpus: &str,
    name: &str,
) {
    let params = filing_params(corpus, name);
    let expects_presence = params.get("require_presence").and_then(Value::as_bool) == Some(true);
    let prefix = name;
    let scratch = tempfile::tempdir().unwrap();
    let data_home = scratch.path().to_str().unwrap().to_owned();
    let handler = ck_cingulate::Handler::new(ck_cingulate::Options {
        number_floor: Some(std::sync::Arc::new(|| 0)),
        data_home: data_home.clone(),
        sweep_timer: false,
        clock: std::sync::Arc::new(support::TestClock::new(support::NOW)),
        ..Default::default()
    });
    let mut daemon = ModuleHarness::start(|_| handler.clone(), [OperatorAnswer::Confirmed]).await;
    let paired_route = daemon.bind_route(paired_bind()).await;
    let paired_stamp = Stamp::from_bind(&paired_bind());
    let cingulate_store::StorageBackend::Sqlite { path } =
        cingulate_store::storage_descriptor(None, &data_home).backend
    else {
        unreachable!("fallback storage is SQLite");
    };
    let updated = rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE cingulate_change_log SET instance=?1 WHERE singleton=1",
            [STORE_INSTANCE],
        )
        .unwrap();
    assert_eq!(updated, 1, "{prefix} option-group pin failed");
    let mut watch = Watch::open(&handler, &paired_stamp, json!({}));
    assert_eq!(
        watch.next_value().await,
        json!({"type": "reread"}),
        "{prefix} option-group watch must start with reread"
    );
    let filer = astrocyte_stamp();
    let filing_request = request_envelope("consent.request", params.clone());
    let filed_bytes = match tokio::time::timeout(
        Duration::from_secs(5),
        handler.handle_stamped(&filer, &filing_request),
    )
    .await
    .expect("option-group filing did not reply")
    {
        HandlerOutcome::Response(bytes) => bytes,
        other => panic!("{prefix}: option-group filing failed: {other:?}"),
    };
    let filed: Value = serde_json::from_slice(&filed_bytes).unwrap();
    let id = filed["result"]["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(id, "el_1", "{prefix}");
    let item = watch.next_value().await;
    assert_eq!(item["type"], "changed", "{prefix}");
    assert_eq!(item["card"]["elicitationId"], id, "{prefix}");
    assert_eq!(item["card"]["scope"], params["scope"], "{prefix}");
    let answer = json!({
        "elicitationId": id,
        "choiceId": "allow_once",
        "clientFeatures": ["option-group"],
    });
    let approved = capture_daemon(
        files,
        prefix,
        "paired-desktop-answer-option-group",
        &mut daemon,
        paired_route,
        "consent.answer",
        answer,
    )
    .await;
    assert_eq!(approved["ok"], true, "{prefix}: {approved}");
    let settled = &approved["elicitation"];
    assert_eq!(settled["state"], "answered", "{prefix}");
    assert_eq!(settled["answeredChoiceId"], "allow_once", "{prefix}");
    assert_eq!(settled["scope"], params["scope"], "{prefix}");
    assert!(settled.get("answeredSurface").is_none(), "{prefix}");
    let prompts: Vec<_> = daemon.confirm_requests().collect();
    if expects_presence {
        assert_eq!(settled["presence"], "verified", "{prefix}");
        assert_eq!(settled["answeredDevice"], DEVICE, "{prefix}");
        assert_eq!(
            prompts.len(),
            1,
            "{prefix}: only the option-group answer prompts"
        );
        let expected = json!({"op":"operator.confirm","summary":item["card"]["title"],"route_channel":19,"route_epoch":3});
        let prompt_frame = daemon
            .observed_frames()
            .iter()
            .find(|frame| {
                frame.header.channel == 0
                    && frame.header.ty == FrameType::Request
                    && frame.header.corr == prompts[0].0
            })
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&prompt_frame.body).unwrap(),
            expected,
            "{prefix}"
        );
    } else {
        assert!(
            prompts.is_empty(),
            "{prefix}: no presence prompt without require_presence"
        );
        assert!(
            settled.get("presence").is_none(),
            "{prefix}: no verified presence without require_presence"
        );
        assert_eq!(settled["answeredDevice"], DEVICE, "{prefix}");
    }
    let answered = watch.next_value().await;
    assert_eq!(answered["type"], "changed", "{prefix}");
    assert_eq!(answered["card"]["elicitationId"], id, "{prefix}");
    assert_eq!(answered["card"]["state"], "answered", "{prefix}");
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));
    daemon.shutdown().await;
}

#[tokio::test]
async fn astrocyte_media_phone_cards_match_real_handler() {
    let root = support::corpus(MEDIA_CORPUS_V1_1);
    let v1_root = support::corpus(MEDIA_CORPUS);
    // Same typed-scope shape as v1: media cards use `spend_kind: "media"`
    // with a full `media` object, limit cards use `spend_kind: "limit"`
    // with no `media` object. Read the filings from v1: v1.1 carries the
    // same six filings under the same names.
    for name in MEDIA_CASES {
        let params = filing_params(MEDIA_CORPUS, name);
        let scope = &params["scope"];
        let spend_kind = scope["spend_kind"].as_str().unwrap_or_default();
        if matches!(
            name,
            "default-ask" | "rule-ask" | "allowance-exhausted" | "ordinary-limit-only"
        ) {
            assert_eq!(spend_kind, "media", "{name}");
            assert!(scope["media"].is_object(), "{name}");
        } else {
            assert_eq!(spend_kind, "limit", "{name}");
            assert!(scope.get("media").is_none(), "{name}");
        }
    }
    let mut files = BTreeMap::new();
    // First store per case: the v1-identical desktop and paired-desktop
    // recordings. Second store per case: the paired-phone recordings, where
    // the phone's answer is the initial settlement. Third store per case:
    // the paired-desktop answer with the shipped `option-group` member,
    // also as the initial settlement.
    for name in MEDIA_CASES {
        record_case(&mut files, MEDIA_CORPUS, name).await;
    }
    for name in MEDIA_CASES {
        record_phone_case(&mut files, MEDIA_CORPUS, name).await;
    }
    for name in MEDIA_CASES {
        record_option_group_answer(&mut files, MEDIA_CORPUS, name).await;
    }
    for name in MEDIA_FILING_FILES {
        files.insert(name.into(), fs::read(v1_root.join(name)).unwrap());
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
    if std::env::var_os("CK_EMIT_ASTROCYTE_MEDIA_VECTORS").is_some() {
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
    let mut expected: Vec<_> = files.keys().cloned().collect();
    expected.sort_unstable();
    assert!(actual.iter().eq(expected.iter()), "corpus file coverage");
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

#[tokio::test]
async fn astrocyte_media_v1_2_phone_cards_match_real_handler() {
    let root = support::corpus(MEDIA_CORPUS_V1_2);
    // Same typed-scope shape as v1: media cards use `spend_kind: "media"`
    // with a full `media` object, limit cards use `spend_kind: "limit"`
    // with no `media` object. v1.2 carries five media filings (including
    // the project-scoped limit) and the two ordinary limit filings.
    for name in MEDIA_CASES_V1_2 {
        let params = filing_params(MEDIA_CORPUS_V1_2, name);
        let scope = &params["scope"];
        let spend_kind = scope["spend_kind"].as_str().unwrap_or_default();
        if matches!(
            name,
            "default-ask"
                | "rule-ask"
                | "allowance-exhausted"
                | "ordinary-limit-only"
                | "scoped-limit"
        ) {
            assert_eq!(spend_kind, "media", "{name}");
            assert!(scope["media"].is_object(), "{name}");
        } else {
            assert_eq!(spend_kind, "limit", "{name}");
            assert!(scope.get("media").is_none(), "{name}");
        }
    }
    let mut files = BTreeMap::new();
    // First store per case: the desktop and paired-desktop recordings.
    // Second store per case: the paired-phone recordings, where the phone's
    // answer is the initial settlement. Third store per case: the
    // paired-desktop answer with the shipped `option-group` member, also as
    // the initial settlement.
    for name in MEDIA_CASES_V1_2 {
        record_case(&mut files, MEDIA_CORPUS_V1_2, name).await;
    }
    for name in MEDIA_CASES_V1_2 {
        record_phone_case(&mut files, MEDIA_CORPUS_V1_2, name).await;
    }
    for name in MEDIA_CASES_V1_2 {
        record_option_group_answer(&mut files, MEDIA_CORPUS_V1_2, name).await;
    }
    for name in MEDIA_FILING_FILES_V1_2 {
        files.insert(name.into(), fs::read(root.join(name)).unwrap());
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
    if std::env::var_os("CK_EMIT_ASTROCYTE_MEDIA_VECTORS").is_some() {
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
    let mut expected: Vec<_> = files.keys().cloned().collect();
    expected.sort_unstable();
    assert!(actual.iter().eq(expected.iter()), "corpus file coverage");
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}
#[tokio::test]
async fn astrocyte_media_v1_3_phone_cards_match_real_handler() {
    let root = support::corpus(MEDIA_CORPUS_V1_3);
    // Same typed-scope shape as v1.2: media cards use `spend_kind: "media"`
    // with a full `media` object, limit cards use `spend_kind: "limit"`
    // with no `media` object. v1.3 serves the same seven cases from the
    // newer `budget-media-v1.6` media filings; only `allowance-exhausted`
    // changed there.
    for name in MEDIA_CASES_V1_2 {
        let params = filing_params(MEDIA_CORPUS_V1_3, name);
        let scope = &params["scope"];
        let spend_kind = scope["spend_kind"].as_str().unwrap_or_default();
        if matches!(
            name,
            "default-ask"
                | "rule-ask"
                | "allowance-exhausted"
                | "ordinary-limit-only"
                | "scoped-limit"
        ) {
            assert_eq!(spend_kind, "media", "{name}");
            assert!(scope["media"].is_object(), "{name}");
        } else {
            assert_eq!(spend_kind, "limit", "{name}");
            assert!(scope.get("media").is_none(), "{name}");
        }
    }
    let mut files = BTreeMap::new();
    // First store per case: the desktop and paired-desktop recordings.
    // Second store per case: the paired-phone recordings, where the phone's
    // answer is the initial settlement. Third store per case: the
    // paired-desktop answer with the shipped `option-group` member, also as
    // the initial settlement.
    for name in MEDIA_CASES_V1_2 {
        record_case(&mut files, MEDIA_CORPUS_V1_3, name).await;
    }
    for name in MEDIA_CASES_V1_2 {
        record_phone_case(&mut files, MEDIA_CORPUS_V1_3, name).await;
    }
    for name in MEDIA_CASES_V1_2 {
        record_option_group_answer(&mut files, MEDIA_CORPUS_V1_3, name).await;
    }
    for name in MEDIA_FILING_FILES_V1_2 {
        files.insert(name.into(), fs::read(root.join(name)).unwrap());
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
    if std::env::var_os("CK_EMIT_ASTROCYTE_MEDIA_VECTORS").is_some() {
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
    let mut expected: Vec<_> = files.keys().cloned().collect();
    expected.sort_unstable();
    assert!(actual.iter().eq(expected.iter()), "corpus file coverage");
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}
const WITHDRAW_CORPUS: &str = "consent-requester-astrocyte-withdraw-v1";
const WITHDRAW_FILING: &str = "rule-ask";

/// One isolated store for a withdraw case: the handler the requester calls
/// directly, plus the daemon the paired phone answers through.
struct WithdrawCase {
    _scratch: tempfile::TempDir,
    handler: ck_cingulate::Handler,
    daemon: ModuleHarness,
    phone_route: RouteHandle,
}

async fn withdraw_case_store(case: &str) -> WithdrawCase {
    let scratch = tempfile::tempdir().unwrap();
    let data_home = scratch.path().to_str().unwrap().to_owned();
    let handler = ck_cingulate::Handler::new(ck_cingulate::Options {
        number_floor: Some(std::sync::Arc::new(|| 0)),
        data_home: data_home.clone(),
        sweep_timer: false,
        clock: std::sync::Arc::new(support::TestClock::new(support::NOW)),
        ..Default::default()
    });
    let mut daemon = ModuleHarness::start(|_| handler.clone(), [OperatorAnswer::Confirmed]).await;
    let phone_route = daemon.bind_route(phone_bind()).await;

    // Pin the store instance so recorded bytes are reproducible, like the
    // existing paired samples.
    let cingulate_store::StorageBackend::Sqlite { path } =
        cingulate_store::storage_descriptor(None, &data_home).backend
    else {
        unreachable!("fallback storage is SQLite");
    };
    let updated = rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE cingulate_change_log SET instance=?1 WHERE singleton=1",
            [STORE_INSTANCE],
        )
        .unwrap();
    assert_eq!(updated, 1, "{case} withdraw pin failed");
    WithdrawCase {
        _scratch: scratch,
        handler,
        daemon,
        phone_route,
    }
}

/// Record a requester op through the real handler: successes as `-reply.json`
/// response bytes, transport refusals as `-refusal.json` code/message pairs.
async fn capture_requester(
    files: &mut BTreeMap<String, Vec<u8>>,
    handler: &ck_cingulate::Handler,
    stamp: &Stamp,
    name: &str,
    method: &str,
    params: Value,
) -> Value {
    let request = request_envelope(method, params);
    files.insert(format!("{name}-request.json"), request.clone());
    match tokio::time::timeout(
        Duration::from_secs(5),
        handler.handle_stamped(stamp, &request),
    )
    .await
    .expect("withdraw vector op did not reply")
    {
        HandlerOutcome::Response(bytes) => {
            let bytes = support::historical_reply_bytes(bytes);
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            files.insert(format!("{name}-reply.json"), bytes);
            value["result"].clone()
        }
        // Keep only the code and message in these samples; the frame can also have a detail.
        HandlerOutcome::Error { code, message }
        | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
            files.insert(
                format!("{name}-refusal.json"),
                serde_json::to_vec(&json!({"code": code, "message": message})).unwrap(),
            );
            Value::Null
        }
        other => panic!("{name}: unexpected outcome {other:?}"),
    }
}

/// File the shared rule-ask media card in a fresh withdraw-case store.
async fn withdraw_file(
    files: &mut BTreeMap<String, Vec<u8>>,
    case: &WithdrawCase,
    prefix: &str,
) -> String {
    let params = filing_params(MEDIA_CORPUS_V1_3, WITHDRAW_FILING);
    let filed = capture_requester(
        files,
        &case.handler,
        &astrocyte_stamp(),
        &format!("{prefix}-filing"),
        "consent.request",
        params,
    )
    .await;
    let id = filed["elicitation_id"].as_str().unwrap().to_owned();
    assert_eq!(id, "el_1", "{prefix}");
    id
}

#[tokio::test]
async fn astrocyte_withdraw_cards_match_real_handler() {
    let root = support::corpus(WITHDRAW_CORPUS);
    // Every case files the same rule-ask media card: it carries no
    // `require_presence`, so the paired-phone `allow_once` answers below
    // settle with no presence mark, exactly as the media v1.3 phone samples
    // show.
    let params = filing_params(MEDIA_CORPUS_V1_3, WITHDRAW_FILING);
    assert_eq!(params["scope"]["spend_kind"], "media");
    assert!(params["scope"]["media"].is_object());
    assert!(params.get("require_presence").is_none());
    let mut files = BTreeMap::new();

    // Withdrawing a pending card settles it as withdrawn with no choice.
    {
        let prefix = "withdraw-pending";
        let mut case = withdraw_case_store(prefix).await;
        let filer = astrocyte_stamp();
        let id = withdraw_file(&mut files, &case, prefix).await;
        let withdrawn = capture_requester(
            &mut files,
            &case.handler,
            &filer,
            &format!("{prefix}-withdraw"),
            "consent.withdraw",
            json!({"elicitation_id": id}),
        )
        .await;
        assert_eq!(withdrawn["state"], "withdrawn", "{prefix}");
        assert!(withdrawn.get("answered_choice_id").is_none(), "{prefix}");
        let get = capture_requester(
            &mut files,
            &case.handler,
            &filer,
            &format!("{prefix}-requester-get"),
            "consent.get",
            json!({"elicitation_id": id}),
        )
        .await;
        assert_eq!(get, withdrawn, "{prefix} get reads the withdrawn card");
        let late = capture_daemon(
            &mut files,
            prefix,
            "phone-answer",
            &mut case.daemon,
            case.phone_route,
            "consent.answer",
            json!({"elicitationId": id, "choiceId": "allow_once"}),
        )
        .await;
        assert_eq!(late["ok"], false, "{prefix}: {late}");
        assert_eq!(late["code"], "conflict", "{prefix}: {late}");
        assert_eq!(late["elicitation"]["elicitationId"], id, "{prefix}");
        assert_eq!(late["elicitation"]["state"], "withdrawn", "{prefix}");
        case.daemon.shutdown().await;
    }

    // Withdrawing an answered card leaves the answer in place: the first
    // settlement wins.
    {
        let prefix = "answered-then-withdraw";
        let mut case = withdraw_case_store(prefix).await;
        let filer = astrocyte_stamp();
        let id = withdraw_file(&mut files, &case, prefix).await;
        let approved = capture_daemon(
            &mut files,
            prefix,
            "phone-answer",
            &mut case.daemon,
            case.phone_route,
            "consent.answer",
            json!({"elicitationId": id, "choiceId": "allow_once"}),
        )
        .await;
        assert_eq!(approved["ok"], true, "{prefix}: {approved}");
        assert_eq!(approved["elicitation"]["state"], "answered", "{prefix}");
        assert_eq!(
            approved["elicitation"]["answeredChoiceId"], "allow_once",
            "{prefix}"
        );
        let mut unrecorded = BTreeMap::new();
        let before = capture_requester(
            &mut unrecorded,
            &case.handler,
            &filer,
            &format!("{prefix}-requester-get"),
            "consent.get",
            json!({"elicitation_id": id}),
        )
        .await;
        assert_eq!(before["state"], "answered", "{prefix}");
        let kept = capture_requester(
            &mut files,
            &case.handler,
            &filer,
            &format!("{prefix}-withdraw"),
            "consent.withdraw",
            json!({"elicitation_id": id}),
        )
        .await;
        assert_eq!(kept, before, "{prefix} withdraw keeps the answer");
        case.daemon.shutdown().await;
    }

    // Withdrawing a withdrawn card returns the same record.
    {
        let prefix = "withdraw-twice";
        let mut case = withdraw_case_store(prefix).await;
        let filer = astrocyte_stamp();
        let id = withdraw_file(&mut files, &case, prefix).await;
        let first = capture_requester(
            &mut files,
            &case.handler,
            &filer,
            &format!("{prefix}-withdraw"),
            "consent.withdraw",
            json!({"elicitation_id": id}),
        )
        .await;
        assert_eq!(first["state"], "withdrawn", "{prefix}");
        assert!(first.get("answered_choice_id").is_none(), "{prefix}");
        let second = capture_requester(
            &mut files,
            &case.handler,
            &filer,
            &format!("{prefix}-withdraw-again"),
            "consent.withdraw",
            json!({"elicitation_id": id}),
        )
        .await;
        assert_eq!(second, first, "{prefix} repeat keeps the record");
        case.daemon.shutdown().await;
    }

    // Withdrawing an id that names no card refuses ownership, like any id
    // outside this route's owner.
    {
        let prefix = "withdraw-unknown";
        let mut case = withdraw_case_store(prefix).await;
        capture_requester(
            &mut files,
            &case.handler,
            &astrocyte_stamp(),
            &format!("{prefix}-withdraw"),
            "consent.withdraw",
            json!({"elicitation_id": "el_missing"}),
        )
        .await;
        let refusal_name = format!("{prefix}-withdraw-refusal.json");
        let refusal: Value = serde_json::from_slice(&files[refusal_name.as_str()]).unwrap();
        assert_eq!(
            refusal["code"], "elicitation_not_owner",
            "{prefix}: {refusal}"
        );
        case.daemon.shutdown().await;
    }

    files.insert(
        "filing-rule-ask.json".into(),
        fs::read(root.join("filing-rule-ask.json")).unwrap(),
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
    if std::env::var_os("CK_EMIT_ASTROCYTE_WITHDRAW_VECTORS").is_some() {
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
    let mut expected: Vec<_> = files.keys().cloned().collect();
    expected.sort_unstable();
    assert!(actual.iter().eq(expected.iter()), "corpus file coverage");
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

const CARD_WAIT_CORPUS: &str = "consent-requester-astrocyte-card-wait-v1";
const CARD_WAIT_FILING: &str = "search";

/// Served Spending Tracker search card with the call stopped and cancelled,
/// then settled by the phone: one withdraw store for the pending readbacks
/// and the requester withdraw, plus one answer store for the phone allow_once.
#[tokio::test]
async fn astrocyte_card_wait_search_cards_match_real_handler() {
    let root = support::corpus(CARD_WAIT_CORPUS);
    let params = filing_params(CARD_WAIT_CORPUS, CARD_WAIT_FILING);
    // The search filing is a typed limit card that requires the person's check.
    assert_eq!(params["scope"]["spend_kind"], json!("limit"));
    assert!(params["scope"].get("media").is_none());
    assert_eq!(params["scope"]["limit"], json!("overall"));
    assert_eq!(params["require_presence"], json!(true));
    assert_eq!(params["title"], json!("Spending limit reached"));
    assert_eq!(
        params["target"],
        json!({"kind": "spend", "label": "Spending Tracker"})
    );
    let mut files = BTreeMap::new();

    // Pending readbacks, then the requester withdraws the waiting call.
    {
        let prefix = "search";
        let scratch = tempfile::tempdir().unwrap();
        let data_home = scratch.path().to_str().unwrap().to_owned();
        let handler = ck_cingulate::Handler::new(ck_cingulate::Options {
            number_floor: Some(std::sync::Arc::new(|| 0)),
            data_home: data_home.clone(),
            sweep_timer: false,
            clock: std::sync::Arc::new(support::TestClock::new(support::NOW)),
            ..Default::default()
        });
        let mut daemon =
            ModuleHarness::start(|_| handler.clone(), [OperatorAnswer::Confirmed]).await;
        let local_route = daemon.bind_route(local_bind()).await;
        let paired_route = daemon.bind_route(paired_bind()).await;
        let phone_route = daemon.bind_route(phone_bind()).await;
        let phone_stamp = Stamp::from_bind(&phone_bind());

        let cingulate_store::StorageBackend::Sqlite { path } =
            cingulate_store::storage_descriptor(None, &data_home).backend
        else {
            unreachable!("fallback storage is SQLite");
        };
        let updated = rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE cingulate_change_log SET instance=?1 WHERE singleton=1",
                [STORE_INSTANCE],
            )
            .unwrap();
        assert_eq!(updated, 1, "{prefix} pin failed");
        let mut phone_watch = Watch::open(&handler, &phone_stamp, json!({}));
        assert_eq!(
            phone_watch.next_value().await,
            json!({"type": "reread"}),
            "{prefix} phone watch must start with reread"
        );

        let filed = capture_requester(
            &mut files,
            &handler,
            &astrocyte_stamp(),
            &format!("{prefix}-filing"),
            "consent.request",
            params.clone(),
        )
        .await;
        let id = filed["elicitation_id"].as_str().unwrap().to_owned();
        assert_eq!(id, "el_1", "{prefix}");

        let phone_item = phone_watch.next_value().await;
        assert_eq!(phone_item["type"], "changed", "{prefix}");
        assert_eq!(phone_item["card"]["elicitationId"], id, "{prefix}");
        assert_eq!(phone_item["card"]["scope"], params["scope"], "{prefix}");
        files.insert(
            format!("{prefix}-phone-watch.json"),
            serde_json::to_vec(&phone_item).unwrap(),
        );

        let phone_list = capture_daemon(
            &mut files,
            prefix,
            "phone-list",
            &mut daemon,
            phone_route,
            "consent.list_pending",
            json!({}),
        )
        .await;
        assert_eq!(
            phone_list["records"].as_array().unwrap().len(),
            1,
            "{prefix}"
        );
        let card = &phone_list["records"][0];
        assert_eq!(card["elicitationId"], id, "{prefix}");
        assert_eq!(card["requesterLabel"], "reserved:astrocyte", "{prefix}");
        assert_eq!(card["requesterName"], "Spending Tracker", "{prefix}");
        assert_eq!(card["target"], params["target"], "{prefix}");
        assert_eq!(card["scope"], params["scope"], "{prefix}");
        assert_eq!(card["state"], "pending", "{prefix}");
        assert_eq!(card["requirePresence"], true, "{prefix}");
        assert_eq!(card["default"], "deny", "{prefix}");
        assert_eq!(card["title"], params["title"], "{prefix}");
        assert_eq!(card["prompt"], params["prompt"], "{prefix}");
        assert_eq!(card["facts"], params["facts"], "{prefix}");
        assert_eq!(card["options"], params["options"], "{prefix}");
        assert_eq!(card["noAnswer"], params["no_answer"], "{prefix}");
        assert_eq!(phone_item["card"], *card, "{prefix}");

        let phone_get = capture_daemon(
            &mut files,
            prefix,
            "phone-get",
            &mut daemon,
            phone_route,
            "consent.get",
            json!({"elicitationId": id}),
        )
        .await;
        assert_eq!(phone_get, *card, "{prefix}");

        let paired_get = capture_daemon(
            &mut files,
            prefix,
            "paired-get",
            &mut daemon,
            paired_route,
            "consent.get",
            json!({"elicitationId": id}),
        )
        .await;
        assert_eq!(paired_get, *card, "{prefix}");

        let desktop_get = capture_daemon(
            &mut files,
            prefix,
            "desktop-get",
            &mut daemon,
            local_route,
            "consent.get",
            json!({"elicitationId": id}),
        )
        .await;
        assert_eq!(desktop_get, *card, "{prefix}");

        let withdrawn = capture_requester(
            &mut files,
            &handler,
            &astrocyte_stamp(),
            &format!("{prefix}-withdraw"),
            "consent.withdraw",
            json!({"elicitation_id": id}),
        )
        .await;
        assert_eq!(withdrawn["state"], "withdrawn", "{prefix}");
        assert!(withdrawn.get("answered_choice_id").is_none(), "{prefix}");
        assert_eq!(withdrawn["elicitation_id"], id, "{prefix}");

        let withdrawn_card = capture_daemon(
            &mut files,
            prefix,
            "phone-get-withdrawn",
            &mut daemon,
            phone_route,
            "consent.get",
            json!({"elicitationId": id}),
        )
        .await;
        assert_eq!(withdrawn_card["elicitationId"], id, "{prefix}");
        assert_eq!(withdrawn_card["state"], "withdrawn", "{prefix}");
        assert_eq!(withdrawn_card["title"], params["title"], "{prefix}");
        assert_eq!(withdrawn_card["prompt"], params["prompt"], "{prefix}");
        assert_eq!(withdrawn_card["facts"], params["facts"], "{prefix}");
        assert_eq!(withdrawn_card["options"], params["options"], "{prefix}");
        assert_eq!(withdrawn_card["noAnswer"], params["no_answer"], "{prefix}");
        assert_eq!(withdrawn_card["scope"], params["scope"], "{prefix}");

        let withdrawn_item = phone_watch.next_value().await;
        assert_eq!(withdrawn_item["type"], "changed", "{prefix}");
        assert_eq!(withdrawn_item["card"]["elicitationId"], id, "{prefix}");
        assert_eq!(withdrawn_item["card"]["state"], "withdrawn", "{prefix}");
        assert_eq!(withdrawn_item["card"], withdrawn_card, "{prefix}");
        files.insert(
            format!("{prefix}-phone-watch-withdrawn.json"),
            serde_json::to_vec(&withdrawn_item).unwrap(),
        );

        phone_watch.unsubscribe();
        assert!(matches!(
            phone_watch.outcome().await,
            HandlerOutcome::Streamed
        ));
        daemon.shutdown().await;
    }
    // The same search card settled by the paired phone's allow_once answer.
    {
        let prefix = "search-answered";
        let scratch = tempfile::tempdir().unwrap();
        let data_home = scratch.path().to_str().unwrap().to_owned();
        let handler = ck_cingulate::Handler::new(ck_cingulate::Options {
            number_floor: Some(std::sync::Arc::new(|| 0)),
            data_home: data_home.clone(),
            sweep_timer: false,
            clock: std::sync::Arc::new(support::TestClock::new(support::NOW)),
            ..Default::default()
        });
        let mut daemon =
            ModuleHarness::start(|_| handler.clone(), [OperatorAnswer::Confirmed]).await;
        let phone_route = daemon.bind_route(phone_bind()).await;

        let cingulate_store::StorageBackend::Sqlite { path } =
            cingulate_store::storage_descriptor(None, &data_home).backend
        else {
            unreachable!("fallback storage is SQLite");
        };
        let updated = rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE cingulate_change_log SET instance=?1 WHERE singleton=1",
                [STORE_INSTANCE],
            )
            .unwrap();
        assert_eq!(updated, 1, "{prefix} pin failed");

        let filed = capture_requester(
            &mut files,
            &handler,
            &astrocyte_stamp(),
            &format!("{prefix}-filing"),
            "consent.request",
            params.clone(),
        )
        .await;
        let id = filed["elicitation_id"].as_str().unwrap().to_owned();
        assert_eq!(id, "el_1", "{prefix}");

        let answer = json!({
            "elicitationId": id,
            "choiceId": "allow_once",
            "userPresence": "verified",
        });
        let approved = capture_daemon(
            &mut files,
            prefix,
            "phone-answer",
            &mut daemon,
            phone_route,
            "consent.answer",
            answer,
        )
        .await;
        assert_eq!(approved["ok"], true, "{prefix}: {approved}");
        let settled = &approved["elicitation"];
        assert_eq!(settled["state"], "answered", "{prefix}");
        assert_eq!(settled["answeredChoiceId"], "allow_once", "{prefix}");
        assert_eq!(settled["scope"], params["scope"], "{prefix}");
        assert_eq!(settled["presence"], "verified", "{prefix}");
        assert_eq!(settled["answeredDevice"], DEVICE, "{prefix}");
        assert!(settled.get("answeredSurface").is_none(), "{prefix}");
        // The phone proves the person with its own verified mark; the handler
        // never asks the phone route for `operator.confirm`.
        assert!(
            daemon.confirm_requests().next().is_none(),
            "{prefix}: phone answer must not prompt operator.confirm"
        );

        let settled_get = capture_daemon(
            &mut files,
            prefix,
            "phone-get",
            &mut daemon,
            phone_route,
            "consent.get",
            json!({"elicitationId": id}),
        )
        .await;
        assert_eq!(settled_get["elicitationId"], id, "{prefix}");
        assert_eq!(settled_get["state"], "answered", "{prefix}");
        assert_eq!(settled_get["answeredChoiceId"], "allow_once", "{prefix}");
        assert_eq!(settled_get["presence"], "verified", "{prefix}");
        assert_eq!(settled_get["answeredDevice"], DEVICE, "{prefix}");
        assert_eq!(settled_get["title"], params["title"], "{prefix}");
        assert_eq!(settled_get["prompt"], params["prompt"], "{prefix}");
        assert_eq!(settled_get["facts"], params["facts"], "{prefix}");
        assert_eq!(settled_get["options"], params["options"], "{prefix}");
        assert_eq!(settled_get["noAnswer"], params["no_answer"], "{prefix}");
        assert_eq!(settled_get["scope"], params["scope"], "{prefix}");
        assert_eq!(settled_get, *settled, "{prefix}");

        daemon.shutdown().await;
    }

    files.insert(
        "filing-search.json".into(),
        fs::read(root.join("filing-search.json")).unwrap(),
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
    if std::env::var_os("CK_EMIT_ASTROCYTE_CARD_WAIT_VECTORS").is_some() {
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
    let mut expected: Vec<_> = files.keys().cloned().collect();
    expected.sort_unstable();
    assert!(actual.iter().eq(expected.iter()), "corpus file coverage");
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}

const AWAITED_WORK_MEDIA_CORPUS: &str = "awaited-work-media-v1";
const AWAITED_WORK_MEDIA_CORPUS_V1_1: &str = "awaited-work-media-v1.1";
const AWAITED_WORK_SOURCE_FILING: &str = "filing-allowance-exhausted.json";
const SAMPLE_ELICITATION_ID: &str = "el_sample_spending_01";
const SAMPLE_AGENT_ID: &str = "agent-a";
/// The Alfonso id the vendored body uses everywhere it names its Alfonso.
const SOURCE_AGENT_ID: &str = "example-agent";
/// Media rules and allowances with this `scope` belong to one Alfonso, and
/// their `id` is that Alfonso's id.
const FONSO_SCOPE: &str = "alfonso";
/// Every place in the v1.1 filing that names the card's Alfonso, as JSON
/// pointers into the `consent.request` envelope. The phone reads a media card
/// as plain unless each Alfonso-scoped rule or allowance id equals
/// `scope.agent_id`, so all of them are rewritten together.
const FONSO_ID_PATHS_V1_1: [&str; 3] = [
    "/params/scope/agent_id",
    "/params/scope/media/allowances/0/id",
    "/params/scope/media/rule/id",
];

/// Vendored allowance-exhausted filing with only `scope.agent_id` rewritten.
/// Allowance ids that also say `example-agent` are not the card's agent id.
fn awaited_work_media_filing() -> (Vec<u8>, Value) {
    let source = support::corpus(MEDIA_CORPUS_V1_3).join(AWAITED_WORK_SOURCE_FILING);
    let original = fs::read(&source).unwrap();
    let text = String::from_utf8(original.clone()).unwrap();
    let agent_field = "\"agent_id\": \"example-agent\"";
    assert_eq!(
        text.matches(agent_field).count(),
        1,
        "vendored body must name scope.agent_id once"
    );
    let normalized = text.replacen(agent_field, "\"agent_id\": \"agent-a\"", 1);
    let restored = normalized.replacen("\"agent_id\": \"agent-a\"", agent_field, 1);
    assert_eq!(
        restored.as_bytes(),
        original.as_slice(),
        "agent_id is the only byte change in the vendored body"
    );
    assert_eq!(
        normalized.matches("\"id\": \"example-agent\"").count(),
        text.matches("\"id\": \"example-agent\"").count(),
        "allowance ids are not the card agent id"
    );
    let bytes = normalized.into_bytes();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["method"], "consent.request");
    let params = value["params"].clone();
    assert_eq!(params["scope"]["spend_kind"], json!("media"));
    assert!(params["scope"]["media"].is_object());
    assert_eq!(params["scope"]["agent_id"], json!(SAMPLE_AGENT_ID));
    assert_eq!(params["require_presence"], json!(true));
    assert_no_job_identity(&value);
    (bytes, params)
}

/// JSON pointers to the `id` of every Alfonso-scoped media rule and
/// allowance in a `consent.request` envelope. Ids of other scopes (project,
/// overall, …) are not listed.
fn fonso_scoped_id_paths(envelope: &Value) -> Vec<String> {
    let media = &envelope["params"]["scope"]["media"];
    let mut paths = Vec::new();
    if let Some(allowances) = media["allowances"].as_array() {
        for (index, allowance) in allowances.iter().enumerate() {
            if allowance["scope"] == FONSO_SCOPE {
                paths.push(format!("/params/scope/media/allowances/{index}/id"));
            }
        }
    }
    if media["rule"]["scope"] == FONSO_SCOPE {
        paths.push("/params/scope/media/rule/id".to_owned());
    }
    paths.sort_unstable();
    paths
}

/// Rewrite every listed Alfonso id from `example-agent` to `agent-a` and
/// check that nothing else in the vendored bytes moved.
fn normalize_fonso_ids(original: &[u8]) -> Vec<u8> {
    let source: Value = serde_json::from_slice(original).unwrap();
    let mut listed: Vec<String> = FONSO_ID_PATHS_V1_1[1..]
        .iter()
        .map(|path| (*path).to_owned())
        .collect();
    listed.sort_unstable();
    assert_eq!(
        fonso_scoped_id_paths(&source),
        listed,
        "the listed paths are exactly the vendored body's Alfonso-scoped ids"
    );
    for path in FONSO_ID_PATHS_V1_1 {
        assert_eq!(
            source.pointer(path),
            Some(&json!(SOURCE_AGENT_ID)),
            "{path}"
        );
    }

    let text = std::str::from_utf8(original).unwrap();
    let from = format!("\"{SOURCE_AGENT_ID}\"");
    let to = format!("\"{SAMPLE_AGENT_ID}\"");
    assert_eq!(
        text.matches(from.as_str()).count(),
        FONSO_ID_PATHS_V1_1.len(),
        "vendored body names its Alfonso only at the listed paths"
    );
    assert!(
        !text.contains(to.as_str()),
        "vendored body already says agent-a"
    );
    let normalized = text.replace(&from, &to);

    let mut expected = source;
    for path in FONSO_ID_PATHS_V1_1 {
        *expected.pointer_mut(path).unwrap() = json!(SAMPLE_AGENT_ID);
    }
    let parsed: Value = serde_json::from_str(&normalized).unwrap();
    assert_eq!(parsed, expected, "only the listed paths changed");
    assert_eq!(
        normalized.replace(&to, &from).as_bytes(),
        original,
        "restoring the listed values recovers the vendored bytes"
    );
    normalized.into_bytes()
}

/// Every Alfonso-scoped media id must name the card's own Alfonso, or the
/// phone reads the card as plain media.
fn assert_fonso_ids_match(scope: &Value) {
    let envelope = json!({"params": {"scope": scope}});
    let paths = fonso_scoped_id_paths(&envelope);
    assert!(!paths.is_empty(), "media body has an Alfonso-scoped id");
    assert_eq!(scope["agent_id"], SAMPLE_AGENT_ID);
    for path in paths {
        assert_eq!(
            envelope.pointer(&path),
            Some(&json!(SAMPLE_AGENT_ID)),
            "{path} must equal scope.agent_id"
        );
    }
}

/// Vendored allowance-exhausted filing with `scope.agent_id` and every
/// Alfonso-scoped media id rewritten to `agent-a`.
fn awaited_work_media_filing_v1_1() -> (Vec<u8>, Value) {
    let source = support::corpus(MEDIA_CORPUS_V1_3).join(AWAITED_WORK_SOURCE_FILING);
    let bytes = normalize_fonso_ids(&fs::read(&source).unwrap());
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["method"], "consent.request");
    let params = value["params"].clone();
    assert_eq!(params["scope"]["spend_kind"], json!("media"));
    assert!(params["scope"]["media"].is_object());
    assert_fonso_ids_match(&params["scope"]);
    assert_eq!(params["require_presence"], json!(true));
    assert_no_job_identity(&value);
    (bytes, params)
}

/// The published v1.1 filing names no `example-agent` in any Alfonso-scoped
/// id, and equals the vendored source byte for byte apart from the paths the
/// README lists.
#[test]
fn awaited_work_media_v1_1_filing_normalizes_every_fonso_id() {
    let source =
        fs::read(support::corpus(MEDIA_CORPUS_V1_3).join(AWAITED_WORK_SOURCE_FILING)).unwrap();
    let published =
        fs::read(support::corpus(AWAITED_WORK_MEDIA_CORPUS_V1_1).join(AWAITED_WORK_SOURCE_FILING))
            .unwrap();
    let value: Value = serde_json::from_slice(&published).unwrap();
    let fonso_paths = fonso_scoped_id_paths(&value);
    assert_eq!(
        fonso_paths.len(),
        2,
        "rule and one allowance are Alfonso-scoped"
    );
    for path in &fonso_paths {
        assert_eq!(
            value.pointer(path),
            Some(&json!(SAMPLE_AGENT_ID)),
            "{path} still names example-agent"
        );
    }
    assert_fonso_ids_match(&value["params"]["scope"]);
    assert!(
        !std::str::from_utf8(&published)
            .unwrap()
            .contains(SOURCE_AGENT_ID),
        "no example-agent remains"
    );
    assert_eq!(
        value["params"]["scope"]["media"]["allowances"][1]["id"], "example-project",
        "ids of other scopes are unchanged"
    );

    // Put the vendored value back at each listed path: the bytes must then be
    // the vendored source exactly, so nothing else was rewritten.
    let text = std::str::from_utf8(&published).unwrap();
    let from = format!("\"{SAMPLE_AGENT_ID}\"");
    assert_eq!(
        text.matches(from.as_str()).count(),
        FONSO_ID_PATHS_V1_1.len()
    );
    let restored = text.replace(&from, &format!("\"{SOURCE_AGENT_ID}\""));
    assert_eq!(restored.as_bytes(), source.as_slice());
    let mut restored_value = value.clone();
    for path in FONSO_ID_PATHS_V1_1 {
        *restored_value.pointer_mut(path).unwrap() = json!(SOURCE_AGENT_ID);
    }
    assert_eq!(
        restored_value,
        serde_json::from_slice::<Value>(&source).unwrap()
    );
    assert_eq!(
        fs::read(support::corpus(AWAITED_WORK_MEDIA_CORPUS_V1_1).join("filing-request.json"))
            .unwrap(),
        published,
        "filing-request.json is the filing as sent"
    );
}

/// The vendored body does not name a job. A later filing that adds a `job`
/// object, or any object with both `module` and `key`, fails this check.
/// Those values would have to be rewritten to `media-a` and `voice-media-job`
/// before filing; this function does not rewrite them.
fn assert_no_job_identity(value: &Value) {
    match value {
        Value::Object(map) => {
            let names_job =
                map.contains_key("job") || (map.contains_key("module") && map.contains_key("key"));
            assert!(
                !names_job,
                "vendored body names a job module and key; rewrite them before filing"
            );
            for child in map.values() {
                assert_no_job_identity(child);
            }
        }
        Value::Array(items) => {
            for item in items {
                assert_no_job_identity(item);
            }
        }
        _ => {}
    }
}

/// Replace the handler-assigned elicitation id where it appears as a quoted
/// JSON string. An unquoted hash or cursor is left unchanged.
fn rewrite_assigned_id(bytes: &[u8], assigned: &str) -> Vec<u8> {
    let text = std::str::from_utf8(bytes).unwrap();
    let from = format!("\"{assigned}\"");
    let to = format!("\"{SAMPLE_ELICITATION_ID}\"");
    assert_eq!(
        text.matches(from.as_str()).count(),
        1,
        "assigned elicitation id must appear once: {text}"
    );
    text.replace(&from, &to).into_bytes()
}

/// One pending Spending Tracker media card as the paired phone lists, gets,
/// and watches it. The elicitation id and `scope.agent_id` are normalized so
/// a waiting-approvals row can join this served card; no other filing byte
/// changes.
#[tokio::test]
async fn awaited_work_media_phone_card_matches_real_handler() {
    record_awaited_work_media(
        AWAITED_WORK_MEDIA_CORPUS,
        awaited_work_media_filing(),
        "CK_EMIT_AWAITED_WORK_MEDIA_VECTORS",
        |scope| {
            assert_eq!(
                scope["media"]["allowances"][0]["id"], SOURCE_AGENT_ID,
                "allowance id must survive normalization"
            );
        },
    )
    .await;
}

/// The same pending card as v1, filed with every Alfonso-scoped media id
/// rewritten to `agent-a` alongside `scope.agent_id`, so the phone reads it
/// as the media card of its own Alfonso.
#[tokio::test]
async fn awaited_work_media_v1_1_phone_card_matches_real_handler() {
    record_awaited_work_media(
        AWAITED_WORK_MEDIA_CORPUS_V1_1,
        awaited_work_media_filing_v1_1(),
        "CK_EMIT_AWAITED_WORK_MEDIA_V1_1_VECTORS",
        assert_fonso_ids_match,
    )
    .await;
}

/// File one media card, record what the paired phone lists, gets and
/// watches, and compare against `corpus`. `check_served_scope` runs on the
/// stored get reply's `scope`.
async fn record_awaited_work_media(
    corpus: &str,
    filing: (Vec<u8>, Value),
    emit_var: &str,
    check_served_scope: fn(&Value),
) {
    let root = support::corpus(corpus);
    let (filing_request, params) = filing;
    let mut files = BTreeMap::new();
    files.insert(
        "filing-allowance-exhausted.json".into(),
        filing_request.clone(),
    );
    files.insert("filing-request.json".into(), filing_request.clone());

    let scratch = tempfile::tempdir().unwrap();
    let data_home = scratch.path().to_str().unwrap().to_owned();
    let handler = ck_cingulate::Handler::new(ck_cingulate::Options {
        number_floor: Some(std::sync::Arc::new(|| 0)),
        data_home: data_home.clone(),
        sweep_timer: false,
        clock: std::sync::Arc::new(support::TestClock::new(support::NOW)),
        ..Default::default()
    });
    let mut daemon = ModuleHarness::start(|_| handler.clone(), [OperatorAnswer::Confirmed]).await;
    let phone_route = daemon.bind_route(phone_bind()).await;
    let phone_stamp = Stamp::from_bind(&phone_bind());

    let cingulate_store::StorageBackend::Sqlite { path } =
        cingulate_store::storage_descriptor(None, &data_home).backend
    else {
        unreachable!("fallback storage is SQLite");
    };
    let updated = rusqlite::Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE cingulate_change_log SET instance=?1 WHERE singleton=1",
            [STORE_INSTANCE],
        )
        .unwrap();
    assert_eq!(updated, 1, "awaited-work media pin failed");
    let mut phone_watch = Watch::open(&handler, &phone_stamp, json!({}));
    assert_eq!(
        phone_watch.next_value().await,
        json!({"type": "reread"}),
        "phone watch must start with reread"
    );

    let filed_bytes = match tokio::time::timeout(
        Duration::from_secs(5),
        handler.handle_stamped(&astrocyte_stamp(), &filing_request),
    )
    .await
    .expect("filing did not reply")
    {
        HandlerOutcome::Response(bytes) => bytes,
        other => panic!("filing failed: {other:?}"),
    };
    let filed: Value = serde_json::from_slice(&filed_bytes).unwrap();
    assert!(
        filed.get("result").is_some(),
        "filing reply must be a result frame"
    );
    let id = filed["result"]["elicitation_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(id, "el_1");
    files.insert(
        "filing-reply.json".into(),
        rewrite_assigned_id(&filed_bytes, &id),
    );

    let phone_item = phone_watch.next_value().await;
    assert_eq!(phone_item["type"], "changed");
    assert!(
        phone_item.get("result").is_none(),
        "watch item is not a result frame"
    );
    assert_eq!(phone_item["card"]["elicitationId"], id);
    assert_eq!(phone_item["card"]["scope"], params["scope"]);
    files.insert(
        "phone-watch.json".into(),
        rewrite_assigned_id(&serde_json::to_vec(&phone_item).unwrap(), &id),
    );

    let phone_list = capture_daemon(
        &mut files,
        "phone",
        "list",
        &mut daemon,
        phone_route,
        "consent.list_pending",
        json!({}),
    )
    .await;
    assert_eq!(phone_list["records"].as_array().unwrap().len(), 1);
    let card = phone_list["records"][0].clone();
    assert_eq!(card["elicitationId"], id);
    assert_eq!(card["requesterLabel"], "reserved:astrocyte");
    assert_eq!(card["requesterName"], "Spending Tracker");
    assert_eq!(card["target"], params["target"]);
    assert_eq!(card["scope"], params["scope"]);
    assert_eq!(card["scope"]["agent_id"], SAMPLE_AGENT_ID);
    assert_eq!(card["scope"]["spend_kind"], "media");
    assert_eq!(card["state"], "pending");
    assert_eq!(card["requirePresence"], true);
    assert_eq!(card["title"], params["title"]);
    assert_eq!(card["prompt"], params["prompt"]);
    assert_eq!(phone_item["card"], card);
    let list_reply = files["phone-list-reply.json"].clone();
    assert!(
        list_reply.starts_with(b"{\"result\":"),
        "list reply must be a result frame"
    );
    files.insert(
        "phone-list-reply.json".into(),
        rewrite_assigned_id(&list_reply, &id),
    );
    assert!(
        !files["phone-list-request.json"]
            .windows(id.len())
            .any(|window| window == id.as_bytes()),
        "list request has no elicitation id"
    );

    let phone_get = capture_daemon(
        &mut files,
        "phone",
        "get",
        &mut daemon,
        phone_route,
        "consent.get",
        json!({"elicitationId": id}),
    )
    .await;
    assert_eq!(phone_get, card);
    let get_reply = files["phone-get-reply.json"].clone();
    let get_request = files["phone-get-request.json"].clone();
    assert!(
        get_reply.starts_with(b"{\"result\":"),
        "get reply must be a result frame"
    );
    files.insert(
        "phone-get-request.json".into(),
        rewrite_assigned_id(&get_request, &id),
    );
    files.insert(
        "phone-get-reply.json".into(),
        rewrite_assigned_id(&get_reply, &id),
    );

    phone_watch.unsubscribe();
    assert!(matches!(
        phone_watch.outcome().await,
        HandlerOutcome::Streamed
    ));
    daemon.shutdown().await;

    for (name, bytes) in &files {
        let text = std::str::from_utf8(bytes).unwrap();
        assert!(
            !text.contains("\"el_1\""),
            "{name} still has the handler-assigned id"
        );
        if text.contains("elicitation") {
            assert!(
                text.contains(SAMPLE_ELICITATION_ID),
                "{name} missing the normalized elicitation id"
            );
        }
    }
    let stored_get: Value = serde_json::from_slice(&files["phone-get-reply.json"]).unwrap();
    assert_eq!(stored_get["result"]["elicitationId"], SAMPLE_ELICITATION_ID);
    assert_eq!(stored_get["result"]["scope"]["agent_id"], SAMPLE_AGENT_ID);
    check_served_scope(&stored_get["result"]["scope"]);

    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    if std::env::var_os(emit_var).is_some() {
        fs::create_dir_all(&root).unwrap();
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
    let mut expected: Vec<_> = files.keys().cloned().collect();
    expected.sort_unstable();
    assert!(actual.iter().eq(expected.iter()), "corpus file coverage");
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}
