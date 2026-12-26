use crate::consent_requester_prefrontal;
use crate::support;

use std::fs;

use ck_cingulate::Stamp;
use serde_json::{json, Value};
use subc_client_rs::HandlerOutcome;

use consent_requester_prefrontal::{
    assert_requester_card, corpus, filing, requester, STORE_INSTANCE,
};
use support::{answer_routes, stamp, Fixture, ANSWERED};

#[tokio::test]
async fn prefrontal_vectors_regenerate_byte_for_byte() {
    let root = corpus();
    let generated = consent_requester_prefrontal::full_files().await;
    consent_requester_prefrontal::assert_corpus_coverage(&root, &generated);
    for (name, bytes) in generated {
        assert_eq!(
            fs::read(root.join(&name)).unwrap(),
            bytes,
            "served vector differs: {name}"
        );
    }
}

/// Replay the checked-in phone approval frames byte for byte on a fresh handler.
#[tokio::test]
async fn checked_in_phone_approval_replays_byte_for_byte() {
    let root = corpus();
    let fixture = Fixture::open(None).await;
    fixture.pin_store_instance(STORE_INSTANCE);
    let phone = Stamp::from_bind(&answer_routes::phone_bind());
    let paired = Stamp::from_bind(&answer_routes::paired_bind());
    let local = Stamp::from_bind(&answer_routes::local_bind());
    let owner = requester();

    for (name, route) in [
        ("phone-approval-filing", &owner),
        ("phone-approval-phone-list", &phone),
        ("phone-approval-phone-get", &phone),
        ("phone-approval-paired-get", &paired),
        ("phone-approval-desktop-get", &local),
        ("phone-approval-phone-answer-without-check", &phone),
    ] {
        let request = fs::read(root.join(format!("{name}-request.json"))).unwrap();
        let expected = fs::read(root.join(format!("{name}-reply.json"))).unwrap();
        match fixture.handler.handle_stamped(route, &request).await {
            HandlerOutcome::Response(bytes) => assert_eq!(bytes, expected, "{name}"),
            other => panic!("{name}: expected response, got {other:?}"),
        }
    }

    fixture.clock.set(ANSWERED);
    for (name, route) in [
        ("phone-approval-phone-answer", &phone),
        ("phone-approval-requester-get", &owner),
        ("phone-approval-requester-answers", &owner),
    ] {
        let request = fs::read(root.join(format!("{name}-request.json"))).unwrap();
        let expected = fs::read(root.join(format!("{name}-reply.json"))).unwrap();
        match fixture.handler.handle_stamped(route, &request).await {
            HandlerOutcome::Response(bytes) => assert_eq!(bytes, expected, "{name}"),
            other => panic!("{name}: expected response, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn checked_in_refusals_replay_from_disk_without_writes() {
    let root = corpus();
    for name in [
        "refuse-scope-with-agent",
        "refuse-scope-no-agent",
        "refuse-carried-agent",
        "refuse-core-scope-before-decode",
        "refuse-core-scope",
        "refuse-wrong-kind",
        "refuse-no-presence",
        "refuse-presence-false",
        "refuse-option-without-presence",
        "refuse-second-allow-option-without-presence",
    ] {
        let fixture = Fixture::open(None).await;
        let route = consent_requester_prefrontal::refusal_route(name);
        let request = fs::read(root.join(format!("{name}-request.json"))).unwrap();
        let expected: Value =
            serde_json::from_slice(&fs::read(root.join(format!("{name}-refusal.json"))).unwrap())
                .unwrap();
        let before = fixture.rows();
        match fixture.handler.handle_stamped(&route, &request).await {
            // Keep only the code and message in these samples; the frame can also have a detail.
            HandlerOutcome::Error { code, message }
            | HandlerOutcome::ErrorWithDetail { code, message, .. } => {
                assert_eq!(
                    json!({"code": code, "message": message}),
                    expected,
                    "{name}"
                );
            }
            other => panic!("{name}: expected refusal, got {other:?}"),
        }
        assert_eq!(fixture.rows(), before, "{name} wrote records");
    }
}

#[test]
fn filing_has_no_deadline_and_contract_example_matches() {
    assert!(filing().get("expires_in_ms").is_none());
    assert_eq!(filing()["require_presence"], true);

    let contract = include_str!("../../../../docs/contracts/consent-requester-v2.md");
    let section = contract
        .split("## Agent Coordination module card (0.77.0)")
        .nth(1)
        .expect("prefrontal contract section");
    let block = section
        .split("```json\n")
        .nth(1)
        .and_then(|rest| rest.split("\n```").next())
        .expect("filing JSON example");
    let example: Value = serde_json::from_str(block).unwrap();
    assert_eq!(example, filing(), "contract example must equal filing()");
}

#[tokio::test]
async fn prefrontal_card_owner_is_isolated_from_other_requesters() {
    let fixture = Fixture::open(None).await;
    let owner = requester();
    let id = fixture.request(&owner, filing()).await;
    let card = fixture
        .ok(&owner, "consent.get", json!({"elicitation_id": id}))
        .await;
    assert_requester_card(&card, &id, "reserved:prefrontal", &filing());
    assert_eq!(card["state"], "pending");

    let other = stamp("reserved:engram");
    for (method, params) in [
        ("consent.get", json!({"elicitation_id": id})),
        ("consent.withdraw", json!({"elicitation_id": id})),
    ] {
        let refusal = fixture.call(&other, method, params).await.unwrap_err();
        assert_eq!(refusal["code"], "elicitation_not_owner", "{method}");
    }

    // Also survives a store reopen with its no-expiry card and checked answer.
    let phone = Stamp::from_bind(&answer_routes::phone_bind());
    fixture.clock.set(ANSWERED);
    fixture
        .ok(
            &phone,
            "consent.answer",
            json!({"elicitationId": id, "choiceId": "allow", "userPresence": "verified"}),
        )
        .await;
    let mut fixture = fixture;
    fixture.restart(None).await;
    let after = fixture
        .ok(&owner, "consent.get", json!({"elicitation_id": id}))
        .await;
    assert_eq!(after["state"], "answered");
    assert_eq!(after["presence"], "verified");
    assert!(after.get("expires_at_ms").is_none());
}

#[test]
fn manifest_advertises_prefrontal_card_capability() {
    let capabilities = ck_cingulate::manifest().capabilities.unwrap();
    assert!(capabilities
        .provides
        .iter()
        .any(|c| c == "card-requester-prefrontal/v1"));
}
