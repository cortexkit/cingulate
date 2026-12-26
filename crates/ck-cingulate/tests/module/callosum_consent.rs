//! An ordinary question from Connected Devices: only from its own route, and every
//! approval needs "Verify it's you".

use super::*;
use subc_protocol::scope::{ScopeKind, ScopeStamp};

fn callosum(harness: &str, scope: Option<ScopeStamp>) -> Stamp {
    let bind = RouteBindRequest::new(
        RouteHandle::detached(5, 2),
        RouteTarget::ManagementSurface {
            module_id: "cingulate".into(),
        },
        BindIdentity::new(harness, "session"),
    )
    .with_principal(Principal::Reserved {
        module_id: "callosum".into(),
    });
    Stamp::from_bind(&match scope {
        Some(scope) => bind.with_scope(scope),
        None => bind,
    })
}

fn own_route() -> Stamp {
    callosum("callosum", None)
}

fn filing() -> Value {
    serde_json::from_str(include_str!(
        "../../../../test-vectors/consent-requester-callosum-v1/filing.json"
    ))
    .unwrap()
}

#[tokio::test]
async fn the_person_answers_a_question_from_connected_devices_with_a_check() {
    let f = Fixture::open(Some("m1")).await;
    let id = f.request(&own_route(), filing()).await;
    assert_eq!(f.request(&own_route(), filing()).await, id);
    let phone = Stamp {
        production_peer_build: true,
        ..paired_phone()
    };
    for app in [&phone, &paired_desktop(), &local_desktop()] {
        let card = ok(&f.handler, app, "consent.get", json!({"elicitationId": id})).await;
        assert_eq!(card["requesterName"], "Connected Devices");
        assert_eq!(card["subject"]["label"], "Connected Devices");
        assert!(card["subject"].get("agentId").is_none());
        assert_eq!(card["requirePresence"], true);
        assert!(card.get("expiresAtMs").is_none());
    }
    let mut answer = json!({"elicitationId": id, "choiceId": "use"});
    let tapped = ok(&f.handler, &phone, "consent.answer", answer.clone()).await;
    assert_eq!(tapped["code"], "elicitation_presence_required");
    answer["userPresence"] = json!("verified");
    let checked = ok(&f.handler, &phone, "consent.answer", answer).await;
    assert_eq!(checked["ok"], true);
    let by_key = json!({"dedup_key": filing()["dedup_key"]});
    let read = ok(&f.handler, &own_route(), "consent.get", by_key).await;
    assert_eq!(read["answered_choice_id"], "use");
    assert_eq!(read["presence"], "verified");
}

#[tokio::test]
async fn connected_devices_cannot_ask_for_a_device_or_without_the_check() {
    let f = Fixture::open(Some("m1")).await;
    let fingerprint = "11111111111111111111111111111111";
    let owner = Principal::Reserved {
        module_id: "callosum".into(),
    };
    let scope = ScopeStamp::new(owner, "sc", 1, ScopeKind::Head).with_owner_authorized(true);
    for route in [
        callosum(&format!("fed-phone:{fingerprint}"), None),
        callosum(&format!("fed-computer:{fingerprint}"), None),
        callosum(&format!("fed-sim:{fingerprint}"), None),
        callosum("callosum", Some(scope)),
        Stamp {
            carried_agent_id: "agent-alf".into(),
            ..own_route()
        },
    ] {
        let refused = "elicitation_requester_refused";
        f.unchanged_error(&route, "consent.request", filing(), refused)
            .await;
    }

    let mut unchecked = filing();
    unchecked["require_presence"] = json!(false);
    let invalid = "elicitation_invalid_request";
    f.unchanged_error(&own_route(), "consent.request", unchecked, invalid)
        .await;
    let mut package = filing();
    package["kind"] = json!("package");
    let refused = "elicitation_requester_refused";
    f.unchanged_error(&own_route(), "consent.request", package, refused)
        .await;
}
