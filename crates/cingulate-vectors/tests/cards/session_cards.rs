use crate::sandbox;
use crate::support;
use crate::watch_pending;

use std::{collections::BTreeMap, fs, sync::Arc};

use ck_cingulate::{Stamp, UnavailableResolver, MODULE_ID};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::{HandlerOutcome, RouteBindRequest, RouteHandle};
use subc_protocol::{
    peer::{OperatorApp, RouteBindPeer},
    scope::{FederatedAttributes, FederatedPeerClass, ScopeAttributes, ScopeKind, ScopeStamp},
    BindIdentity, Principal, RouteTarget,
};
use support::{worker::principal, Fixture};
use watch_pending::Watch;

const CORPUS: &str = "session-cards-v1";

fn bind(harness: &str, principal: Principal) -> RouteBindRequest {
    RouteBindRequest::new(
        RouteHandle::detached(1, 1),
        RouteTarget::ManagementSurface {
            module_id: MODULE_ID.into(),
        },
        BindIdentity::new(harness, "sample-session"),
    )
    .with_principal(principal)
}

fn filer(kind: ScopeKind, agent: Option<&str>, reference: &str) -> Stamp {
    Stamp::from_bind(
        &bind("sample-filer", principal("aft")).with_scope(
            ScopeStamp::new(principal("prefrontal"), reference, 7, kind)
                .with_owner_authorized(true)
                .with_attributes(ScopeAttributes::new().with_agent_id(agent.map(str::to_owned))),
        ),
    )
}

fn desktop() -> Stamp {
    Stamp::from_bind(&bind("sample-desktop", Principal::Direct).with_peer(
        RouteBindPeer::new().with_operator_app(Some(OperatorApp::new("alfonso-desktop", 5))),
    ))
}

fn paired_phone() -> Stamp {
    let callosum = principal("callosum");
    let scope = ScopeStamp::new(callosum.clone(), "sample-pair", 1, ScopeKind::Federated)
        .with_attributes(
            ScopeAttributes::new().with_federated(Some(FederatedAttributes::new(
                FederatedPeerClass::Phone,
                sandbox::DEVICE.into(),
                "sample-pair".into(),
                "Example phone".into(),
            ))),
        );
    Stamp::from_bind(
        &bind(&format!("fed-phone:{}", sandbox::DEVICE), callosum)
            .with_scope(scope)
            .with_peer(RouteBindPeer::new().with_peer_build(Some("production".into()))),
    )
}

fn access_filing(call_key: &str) -> Value {
    json!({
        "kind":"tool_permission", "call_key":call_key, "tool":"read", "operation":"read",
        "paths":["/example/orchard/inventory.txt"], "pattern":"/example/orchard/inventory.txt",
        "reason":"Read the garden inventory.", "args_hash":"example-hash"
    })
}

fn options(card: &Value) -> Vec<&str> {
    card["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|option| option["id"].as_str().unwrap())
        .collect()
}

fn assert_session_card(card: &Value, kind: &str) {
    assert_eq!(card["kind"], kind);
    assert_eq!(card["subject"]["agentId"].as_str().unwrap_or(""), "");
    assert!(card.get("quickSession").is_none());
    if kind == "sandbox_escape" {
        assert_eq!(options(card), ["run_once", "decline"]);
        assert_eq!(card["default"], "decline");
        assert!(card["sandboxEscape"].get("always_programs").is_none());
        assert!(card.get("includeWorktrees").is_none());
        let words = card["words"]["options"].as_object().unwrap();
        assert_eq!(words.len(), 2);
        assert!(!words.contains_key("always_programs"));
    } else {
        assert_eq!(options(card), ["allow_once", "deny"]);
        assert_eq!(card["default"], "deny");
        assert!(card.get("words").is_none());
    }
}

async fn capture(
    files: &mut BTreeMap<String, Vec<u8>>,
    fixture: &Fixture,
    stamp: &Stamp,
    name: &str,
    method: &str,
    params: Value,
) -> Value {
    let request = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
    let bytes = match fixture.handler.handle_stamped(stamp, &request).await {
        HandlerOutcome::Response(bytes) => bytes,
        other => panic!("{name}: expected response, got {other:?}"),
    };
    let reply: Value = serde_json::from_slice(&bytes).unwrap();
    assert!(files
        .insert(format!("{name}-request.json"), request)
        .is_none());
    assert!(files.insert(format!("{name}-reply.json"), bytes).is_none());
    reply["result"].clone()
}

#[tokio::test]
async fn quick_session_cards_offer_only_one_time_choices() {
    let f = Fixture::open(None).await;
    f.pin_store_instance(watch_pending::INSTANCE);
    let desktop = desktop();
    let phone = paired_phone();
    let features = json!({"clientFeatures":[sandbox::FEATURE,sandbox::ALWAYS_FEATURE]});
    let mut watch = Watch::open(&f.handler, &desktop, features.clone());
    assert_eq!(watch.next_value().await, json!({"type":"reread"}));
    let mut files = BTreeMap::new();
    let session = filer(ScopeKind::Head, None, "quick-session");
    let mut cards = Vec::new();
    for (name, body) in [
        ("access", access_filing("session-read")),
        ("sandbox", sandbox::always_filing("session-command", true)),
    ] {
        let kind = body["kind"].as_str().unwrap().to_owned();
        let reply = capture(
            &mut files,
            &f,
            &session,
            &format!("{name}-filing"),
            "consent.request",
            body,
        )
        .await;
        let id = reply["elicitation_id"].as_str().unwrap().to_owned();
        let bytes = watch.next().await;
        let event: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(event["type"], "changed");
        assert_eq!(event["card"]["elicitationId"], id);
        assert_session_card(&event["card"], &kind);
        files.insert(format!("{name}-watch-created.json"), bytes);
        cards.push((name, kind, id, event["card"].clone()));
    }
    drop(session);
    watch.unsubscribe();
    assert!(matches!(watch.outcome().await, HandlerOutcome::Streamed));

    let listed = capture(
        &mut files,
        &f,
        &desktop,
        "desktop-list",
        "consent.list_pending",
        features,
    )
    .await;
    assert_eq!(listed["records"].as_array().unwrap().len(), cards.len());
    for (name, kind, id, watched) in cards {
        let listed = listed["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|card| card["elicitationId"] == id)
            .unwrap();
        assert_session_card(listed, &kind);
        // A paired phone also reads that a command needs no check.
        let mut on_phone = watched.clone();
        if kind == "sandbox_escape" {
            on_phone["requirePresence"] = json!(false);
        }
        for (surface, reader, shown) in [
            ("desktop", &desktop, &watched),
            ("phone", &phone, &on_phone),
        ] {
            let card = capture(
                &mut files,
                &f,
                reader,
                &format!("{name}-{surface}-get"),
                "consent.get",
                sandbox::always_get(&id),
            )
            .await;
            assert_eq!(card, *shown);
        }

        let lasting = if name == "sandbox" {
            sandbox::always_answer(&id, Some(json!(true)))
        } else {
            // The reusable authorization is named allow_scope, not always.
            let always = json!({"elicitationId":id,"choiceId":"always"});
            let refused = f.ok(&phone, "consent.answer", always).await;
            assert_eq!(refused["code"], "elicitation_invalid_choice");
            assert_eq!(refused["elicitation"], on_phone);
            json!({"elicitationId":id,"choiceId":"allow_scope"})
        };
        let refused = capture(
            &mut files,
            &f,
            &phone,
            &format!("{name}-answer-lasting"),
            "consent.answer",
            lasting,
        )
        .await;
        assert_eq!(refused["ok"], false);
        assert_eq!(refused["code"], "elicitation_choice_not_offered");
        assert_eq!(refused["elicitation"], on_phone);
        assert_eq!(
            f.ok(&phone, "consent.get", sandbox::always_get(&id)).await,
            on_phone
        );

        let once = if name == "sandbox" {
            "run_once"
        } else {
            "allow_once"
        };
        let accepted = capture(
            &mut files,
            &f,
            &phone,
            &format!("{name}-answer-once"),
            "consent.answer",
            sandbox::answer(&id, once),
        )
        .await;
        assert_eq!(accepted["ok"], true);
        let settled = &accepted["elicitation"];
        assert_eq!(settled["state"], "answered");
        assert_eq!(settled["answeredChoiceId"], once);
        assert_session_card(settled, &kind);
        assert_eq!(settled["words"], on_phone["words"]);
    }

    verify_vectors(files);
}

#[tokio::test]
async fn alfonso_head_keeps_lasting_choices_and_agentless_non_head_access_is_unchanged() {
    let f = Fixture::open_with_resolver(
        None,
        cingulate_store::CHANGE_LOG_ROWS,
        Arc::new(UnavailableResolver),
    )
    .await;
    let phone = paired_phone();
    let head = filer(ScopeKind::Head, Some("agent-alf"), "alfonso-head");
    let ephemeral = filer(ScopeKind::Ephemeral, None, "ephemeral");
    for (filer, key) in [(&head, "head-read"), (&ephemeral, "other-read")] {
        let filed = f.ok(filer, "consent.request", access_filing(key)).await;
        let id = filed["elicitation_id"].as_str().unwrap();
        assert!(id.starts_with("acc_"));
        let card = f
            .ok(&phone, "consent.get", json!({"elicitationId":id}))
            .await;
        assert_eq!(options(&card), ["allow_once", "allow_scope", "deny"]);
        let answer = f
            .ok(
                &phone,
                "consent.answer",
                json!({"elicitationId":id,"choiceId":"allow_scope"}),
            )
            .await;
        assert_eq!(answer["ok"], true);
        assert_eq!(answer["elicitation"]["outcome"], "allow_scope");
    }

    let filing = sandbox::always_filing("head-command", true);
    let id = f.request(&head, filing.clone()).await;
    let card = f.ok(&phone, "consent.get", sandbox::always_get(&id)).await;
    assert_eq!(options(&card), ["run_once", "decline", "always_programs"]);
    assert_eq!(card["sandboxEscape"], filing["sandbox_escape"]);
    let answer = f
        .ok(
            &phone,
            "consent.answer",
            sandbox::always_answer(&id, Some(json!(true))),
        )
        .await;
    assert_eq!(answer["ok"], true);
    assert_eq!(answer["elicitation"]["answeredChoiceId"], "always_programs");
    assert_eq!(answer["elicitation"]["includeWorktrees"], true);
}

fn verify_vectors(mut files: BTreeMap<String, Vec<u8>>) {
    let root = support::corpus(CORPUS);
    files.insert(
        "README.md".into(),
        fs::read(root.join("README.md")).unwrap(),
    );
    let sums = files
        .iter()
        .map(|(name, bytes)| format!("{:x}  {name}\n", Sha256::digest(bytes)))
        .collect::<String>();
    files.insert("SHA256SUMS".into(), sums.into_bytes());
    if std::env::var_os("CK_EMIT_SESSION_CARD_VECTORS").is_some() {
        for (name, bytes) in &files {
            if name != "README.md" {
                fs::write(root.join(name), bytes).unwrap();
            }
        }
    }
    let actual: std::collections::BTreeSet<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(actual, files.keys().cloned().collect());
    for (name, bytes) in files {
        assert_eq!(fs::read(root.join(&name)).unwrap(), bytes, "{name}");
    }
}
