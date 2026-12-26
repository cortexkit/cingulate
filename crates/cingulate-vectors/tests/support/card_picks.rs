use std::{collections::BTreeMap, fs, sync::Arc, time::Duration};

use ck_cingulate::{Handler, Options, MODULE_ID};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{
    test_support::{ModuleHarness, OperatorAnswer, OperatorRefusal},
    RouteBindRequest, RouteHandle,
};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    scope::{ScopeAttributes, ScopeKind, ScopeStamp},
    BindIdentity, FrameType, Principal, RouteTarget,
};

use crate::support::{corpus, worker::principal, AlfResolver, TestClock};

#[derive(Clone, Copy)]
pub enum Version {
    V1,
    V2,
}

impl Version {
    pub fn corpus(self) -> &'static str {
        match self {
            Self::V1 => "consent-card-picks-v1",
            Self::V2 => "consent-card-picks-v2",
        }
    }
}

const NOW: i64 = 1_800_000_000_000;
const PHONE: &str = "fed-phone:0123456789abcdef0123456789abcdef";
const OTHER_PHONE: &str = "fed-phone:abcdef0123456789abcdef0123456789";

pub fn filing() -> Value {
    json!({
        "kind": "consent", "title": "Install Garden Planner", "prompt": "Let Garden Planner use these calendars and chats?",
        "options": [
            {"id":"approve", "label":"Approve", "effect":"grant"},
            {"id":"decline", "label":"Decline", "effect":"decline"}
        ],
        "default":"decline", "urgency":"normal", "on_expiry":"deny", "material_damage":true,
        "late_execution":"notify_only", "target":{"kind":"pack","label":"Garden Planner"},
        "scope":{"pack":"garden-planner"}, "dedup_key":"garden-planner",
        "require_presence":true,
        "card_picks":{"sections":[
            {"key":"calendars", "kind":"calendar", "label":"Calendars for River Example", "provider_module":"calendar-kit",
             "reads":"events.read", "min":1, "max":2,
             "options":[{"id":"orchard", "label":"Orchard shifts"}, {"id":"volunteers", "label":"Volunteer calendar"}]},
            {"key":"chats", "kind":"chat", "label":"Chats for Sky Example", "min":0, "max":1,
             "options":[{"id":"garden-club", "label":"Garden Club"}]}
        ]},
        "picks_digest":"garden-planner example v1"
    })
}

fn bind(channel: u16, harness: &str, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(channel, 1),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new(harness, "sample-session"),
    )
    .with_principal(principal)
}

async fn call(
    daemon: &mut ModuleHarness,
    route: RouteHandle,
    method: &str,
    params: Value,
) -> Value {
    let mut sample = json!({"method": method, "params": params});
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        let corr = daemon
            .send_request(route, serde_json::to_vec(&sample).unwrap())
            .await;
        daemon.read_reply(route, corr).await
    })
    .await
    .expect("module reply");
    let kind = match reply.header.ty {
        FrameType::Response => "response",
        FrameType::Error => "error",
        other => panic!("expected a unary reply, got {other:?}"),
    };
    let body = serde_json::from_slice(&reply.body).unwrap();
    let body = if reply.header.ty == FrameType::Error {
        crate::support::historical_refusal(body)
    } else {
        crate::support::historical_reply(body)
    };
    sample["reply"] = json!({"frame_type": kind, "body": body});
    sample
}

fn result(sample: &Value) -> &Value {
    assert_eq!(sample["reply"]["frame_type"], "response", "{sample}");
    &sample["reply"]["body"]["result"]
}

fn id(sample: &Value) -> &str {
    result(sample)["elicitation_id"]
        .as_str()
        .expect("filed card id")
}

fn approval(id: &str, digest: &Value, selections: Value) -> Value {
    json!({"elicitationId":id, "choiceId":"approve", "clientFeatures":["option-group"],
           "picksDigest":digest, "selections":selections})
}

fn assert_pending_refusal(sample: &Value, code: &str, section: Option<&str>) {
    let result = result(sample);
    assert_eq!(result["ok"], false, "{sample}");
    assert_eq!(result["code"], code, "{sample}");
    if let Some(section) = section {
        assert_eq!(result["message"], json!({"section":section}), "{sample}");
    } else {
        assert!(result.get("message").is_none(), "{sample}");
    }
    let card = &result["elicitation"];
    assert_eq!(card["state"], "pending");
    assert!(card.get("answeredChoiceId").is_none());
    assert!(card.get("presence").is_none());
    assert!(card.get("selections").is_none());
}

fn assert_approved(card: &Value, digest_key: &str, digest: &Value, selections: &Value) {
    assert_eq!(card["state"], "answered");
    assert_eq!(card[digest_key], *digest);
    assert_eq!(card["selections"], *selections);
    assert_eq!(card["presence"], "verified");
}

async fn request_refusals(daemon: &mut ModuleHarness, owner: RouteHandle) -> Value {
    let mut samples = BTreeMap::new();
    for (name, pointer, bad, field) in [
        ("non-consent", "/kind", json!("flow_decision"), "card_picks"),
        (
            "presence-type",
            "/require_presence",
            Value::Null,
            "require_presence",
        ),
        (
            "picks-object",
            "/card_picks",
            json!({"sections":[],"unknown":true}),
            "card_picks",
        ),
        (
            "sections-array",
            "/card_picks/sections",
            json!([]),
            "card_picks.sections",
        ),
        (
            "section-object",
            "/card_picks/sections/0",
            json!({"unknown":true}),
            "card_picks.sections",
        ),
        (
            "duplicate-section",
            "/card_picks/sections/1/key",
            json!("calendars"),
            "card_picks.sections.key",
        ),
        (
            "section-kind",
            "/card_picks/sections/0/kind",
            json!("Calendar"),
            "card_picks.sections.kind",
        ),
        (
            "section-label",
            "/card_picks/sections/0/label",
            json!(" Calendars"),
            "card_picks.sections.label",
        ),
        (
            "provider-module",
            "/card_picks/sections/0/provider_module",
            json!("Calendar Kit"),
            "card_picks.sections.provider_module",
        ),
        (
            "reads",
            "/card_picks/sections/0/reads",
            Value::Null,
            "card_picks.sections.reads",
        ),
        (
            "selection-min",
            "/card_picks/sections/0/min",
            json!(-1),
            "card_picks.sections.min",
        ),
        (
            "selection-max",
            "/card_picks/sections/0/max",
            json!(3),
            "card_picks.sections.max",
        ),
        (
            "options-array",
            "/card_picks/sections/0/options",
            json!([]),
            "card_picks.sections.options",
        ),
        (
            "option-object",
            "/card_picks/sections/0/options/0",
            json!({"id":"orchard","label":"Orchard shifts","extra":1}),
            "card_picks.sections.options",
        ),
        (
            "duplicate-option",
            "/card_picks/sections/0/options/1/id",
            json!("orchard"),
            "card_picks.sections.options.id",
        ),
        (
            "option-label",
            "/card_picks/sections/0/options/0/label",
            json!("Orchard\nshifts"),
            "card_picks.sections.options.label",
        ),
        ("digest-type", "/picks_digest", json!("é"), "picks_digest"),
    ] {
        let mut body = filing();
        *body.pointer_mut(pointer).unwrap() = bad;
        let sample = call(daemon, owner, "consent.request", body).await;
        assert_shape_refusal(&sample, field);
        samples.insert(name, sample);
    }
    for (name, dropped) in [
        ("digest-missing", "picks_digest"),
        ("digest-without-picks", "card_picks"),
    ] {
        let mut body = filing();
        body.as_object_mut().unwrap().remove(dropped);
        let sample = call(daemon, owner, "consent.request", body).await;
        assert_shape_refusal(&sample, "picks_digest");
        samples.insert(name, sample);
    }
    let mut body = filing();
    let template = body["card_picks"]["sections"][1].clone();
    body["card_picks"]["sections"] = (0..17)
        .map(|i| {
            let mut section = template.clone();
            section["key"] = json!(format!("chat-{i}"));
            section
        })
        .collect();
    let sample = call(daemon, owner, "consent.request", body).await;
    assert_eq!(sample["reply"]["frame_type"], "error");
    assert_eq!(
        sample["reply"]["body"]["code"],
        "elicitation_card_picks_too_large"
    );
    samples.insert("too-many-sections", sample);
    json!(samples)
}

fn assert_shape_refusal(sample: &Value, field: &str) {
    assert_eq!(sample["reply"]["frame_type"], "error", "{sample}");
    assert_eq!(
        sample["reply"]["body"]["code"], "elicitation_invalid_request",
        "{sample}"
    );
    let message = sample["reply"]["body"]["message"].as_str().unwrap();
    assert_eq!(message.split(' ').next(), Some(field), "{sample}");
}

async fn cases(version: Version) -> Value {
    let scratch = tempfile::tempdir().unwrap();
    let handler = Handler::new(Options {
        number_floor: Some(std::sync::Arc::new(|| 0)),
        data_home: scratch.path().to_str().unwrap().into(),
        sweep_timer: false,
        clock: Arc::new(TestClock::new(NOW)),
        resolver: Arc::new(AlfResolver),
        ..Options::default()
    });
    let mut daemon = ModuleHarness::start(
        |_| handler,
        [
            OperatorAnswer::Refused {
                refusal: OperatorRefusal::Declined,
                reason: "check cancelled".into(),
            },
            OperatorAnswer::Confirmed,
        ],
    )
    .await;
    let owner = daemon
        .bind_route(
            bind(3, "entorhinal", principal("entorhinal")).with_scope(
                ScopeStamp::new(principal("prefrontal"), "sample-head", 7, ScopeKind::Head)
                    .with_attributes(ScopeAttributes::new().with_agent_id(Some("agent-alf".into())))
                    .with_owner_authorized(true),
            ),
        )
        .await;
    let core = daemon
        .bind_route(bind(5, "prefrontal", principal("prefrontal")))
        .await;
    let desktop = daemon
        .bind_route(bind(17, "local-desktop", Principal::Direct).with_peer(
            RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
        ))
        .await;
    let phone = daemon
        .bind_route(
            bind(19, PHONE, principal("callosum"))
                .with_peer(RouteBindPeer::new().with_peer_build(Some("production".into()))),
        )
        .await;
    let development_phone = daemon
        .bind_route(
            bind(21, OTHER_PHONE, principal("callosum"))
                .with_peer(RouteBindPeer::new().with_peer_build(Some("development".into()))),
        )
        .await;

    let request_refusals = request_refusals(&mut daemon, owner).await;
    let mut body = filing();
    if matches!(version, Version::V2) {
        body["card_picks"]["sections"][0]["item_noun"] = json!("calendar");
    }
    let first_digest = body["picks_digest"].clone();
    let filed = call(&mut daemon, owner, "consent.request", body.clone()).await;
    let card_id = id(&filed);
    let phone_pending = call(
        &mut daemon,
        phone,
        "consent.list_pending",
        json!({"clientFeatures":["option-group"]}),
    )
    .await;
    let desktop_pending = call(
        &mut daemon,
        desktop,
        "consent.get",
        json!({"elicitationId":card_id, "clientFeatures":["option-group"]}),
    )
    .await;
    let pending = result(&desktop_pending);
    assert_eq!(result(&phone_pending)["records"], json!([pending]));
    assert_eq!(pending["requirePresence"], true);
    assert_eq!(pending["picksDigest"], first_digest);
    assert_eq!(
        pending["cardPicks"]["sections"][0]["providerModule"],
        "calendar-kit"
    );
    assert!(pending["cardPicks"]["sections"][0]
        .get("provider_module")
        .is_none());

    body["picks_digest"] = json!("garden-planner example v2");
    body["card_picks"]["sections"][0]["options"][0] =
        json!({"id":"greenhouse", "label":"Greenhouse shifts"});
    let digest = &body["picks_digest"];
    let refresh = call(&mut daemon, owner, "consent.request", body.clone()).await;
    assert_eq!(id(&refresh), card_id);
    let old_selections = json!({"calendars":["orchard"], "chats":[]});
    let selections = json!({"calendars":["volunteers","greenhouse"], "chats":[]});
    let answer = approval(card_id, digest, selections.clone());

    let mut missing = approval(card_id, &first_digest, selections.clone());
    missing.as_object_mut().unwrap().remove("selections");
    let mut decline_with_picks = answer.clone();
    decline_with_picks["choiceId"] = json!("decline");
    let mut verified = answer.clone();
    verified["userPresence"] = json!("verified");
    let mut claimed_production = verified.clone();
    claimed_production["peer_build"] = json!("production");
    let mut early = BTreeMap::new();
    for (name, route, params, code, section) in [
        (
            "missing-selections",
            desktop,
            missing,
            "elicitation_invalid_choice",
            None,
        ),
        (
            "decline-with-picks",
            desktop,
            decline_with_picks,
            "elicitation_invalid_choice",
            None,
        ),
        (
            "stale-digest",
            desktop,
            approval(card_id, &first_digest, old_selections),
            "elicitation_card_changed",
            None,
        ),
        (
            "unknown-id",
            desktop,
            approval(
                card_id,
                digest,
                json!({"calendars":["unknown"], "extra":[]}),
            ),
            "elicitation_pick_invalid",
            Some("calendars"),
        ),
        (
            "too-few-picks",
            desktop,
            approval(card_id, digest, json!({"calendars":[], "chats":[]})),
            "elicitation_pick_invalid",
            Some("calendars"),
        ),
        (
            "duplicate-id",
            desktop,
            approval(
                card_id,
                digest,
                json!({"calendars":["greenhouse","greenhouse"], "chats":[]}),
            ),
            "elicitation_pick_invalid",
            Some("calendars"),
        ),
        (
            "extra-section",
            desktop,
            approval(
                card_id,
                digest,
                json!({"calendars":["greenhouse"], "chats":[], "z-extra":[], "a-extra":[]}),
            ),
            "elicitation_pick_invalid",
            Some("a-extra"),
        ),
        (
            "missing-phone-mark",
            phone,
            answer.clone(),
            "elicitation_presence_required",
            None,
        ),
        (
            "development-phone",
            development_phone,
            claimed_production,
            "elicitation_presence_required",
            None,
        ),
    ] {
        let sample = call(&mut daemon, route, "consent.answer", params).await;
        assert_pending_refusal(&sample, code, section);
        let card = &result(&sample)["elicitation"];
        assert_eq!(card["picksDigest"], *digest);
        assert_eq!(
            card["cardPicks"]["sections"][0]["options"][0]["id"],
            "greenhouse"
        );
        assert_eq!(
            daemon.confirm_requests().count(),
            0,
            "unexpected computer check for {name}"
        );
        early.insert(name, sample);
    }

    let desktop_cancelled = call(&mut daemon, desktop, "consent.answer", verified.clone()).await;
    assert_pending_refusal(&desktop_cancelled, "elicitation_presence_required", None);
    assert_eq!(daemon.confirm_requests().count(), 1);
    let empty = call(&mut daemon, owner, "consent.answers", json!({"since":0})).await;
    assert_eq!(result(&empty)["records"], json!([]));

    let phone_approved = call(&mut daemon, phone, "consent.answer", verified).await;
    assert_eq!(result(&phone_approved)["ok"], true);
    assert_approved(
        &result(&phone_approved)["elicitation"],
        "picksDigest",
        digest,
        &selections,
    );
    assert_eq!(daemon.confirm_requests().count(), 1);
    let requester_settled = call(
        &mut daemon,
        owner,
        "consent.get",
        json!({"elicitation_id":card_id}),
    )
    .await;
    let settled = result(&requester_settled);
    assert_approved(settled, "picks_digest", digest, &selections);
    assert_eq!(settled["card_picks"], body["card_picks"]);
    assert_eq!(settled["require_presence"], true);
    let awaited = call(
        &mut daemon,
        owner,
        "consent.await",
        json!({"elicitation_id":card_id,"timeout_ms":0}),
    )
    .await;
    assert_eq!(result(&awaited), settled);
    let answers = call(&mut daemon, owner, "consent.answers", json!({"since":0})).await;
    assert_eq!(result(&answers)["records"], json!([settled]));
    let outcomes = call(&mut daemon, core, "consent.outcomes", json!({"since":0})).await;
    assert_approved(
        &result(&outcomes)["records"][0],
        "picks_digest",
        digest,
        &selections,
    );

    let filed_desktop = call(&mut daemon, owner, "consent.request", body.clone()).await;
    let desktop_approved = call(
        &mut daemon,
        desktop,
        "consent.answer",
        approval(id(&filed_desktop), digest, selections.clone()),
    )
    .await;
    assert_eq!(result(&desktop_approved)["ok"], true);
    assert_approved(
        &result(&desktop_approved)["elicitation"],
        "picksDigest",
        digest,
        &selections,
    );
    assert_eq!(daemon.confirm_requests().count(), 2);
    let (corr, _) = daemon.confirm_requests().nth(1).unwrap();
    let confirm = daemon
        .observed_frames()
        .iter()
        .find(|frame| {
            frame.header.channel == 0
                && frame.header.ty == FrameType::Request
                && frame.header.corr == corr
        })
        .unwrap();
    let confirm: Value = serde_json::from_slice(&confirm.body).unwrap();
    assert_eq!(
        confirm,
        json!({"op":"operator.confirm", "summary":"Approve the request shown in Alfonso", "route_channel":17, "route_epoch":1})
    );

    let filed_decline = call(&mut daemon, owner, "consent.request", body.clone()).await;
    let decline = call(
        &mut daemon,
        desktop,
        "consent.answer",
        json!({"elicitationId":id(&filed_decline), "choiceId":"decline"}),
    )
    .await;
    assert_eq!(result(&decline)["ok"], true);
    let declined = &result(&decline)["elicitation"];
    assert_eq!(declined["answeredChoiceId"], "decline");
    assert_eq!(declined["picksDigest"], *digest);
    assert!(declined.get("selections").is_none());
    assert!(declined.get("presence").is_none());
    daemon.shutdown().await;
    assert_eq!(daemon.confirm_requests().count(), 2);

    json!({"request_refusals":request_refusals, "request":filed, "phone_pending":phone_pending,
           "desktop_pending":desktop_pending, "refresh":refresh, "answer_refusals":early,
           "desktop_cancelled":desktop_cancelled, "phone_approved":phone_approved,
           "requester_settled":requester_settled, "requester_answers":answers, "core_outcomes":outcomes,
           "desktop_approved":{"answer":desktop_approved,"operator_confirm":confirm}, "decline":decline})
}

pub async fn generate(version: Version) -> BTreeMap<&'static str, Vec<u8>> {
    let mut cases = serde_json::to_vec_pretty(&cases(version).await).unwrap();
    cases.push(b'\n');
    let mut files = BTreeMap::from([
        (
            "README.md",
            fs::read(corpus(version.corpus()).join("README.md")).unwrap(),
        ),
        ("cases.json", cases),
    ]);
    let sums: String = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect();
    files.insert("SHA256SUMS", sums.into_bytes());
    files
}
