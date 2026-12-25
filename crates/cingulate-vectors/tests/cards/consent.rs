use crate::support;

use serde_json::json;
use support::*;

#[tokio::test]
async fn consent_requester_record_matches_unfiltered_answered_owner_reply() {
    let fixture = Fixture::open(None).await;
    let direct = stamp("direct");
    let mut body = app_body();
    body["binding"] = json!({"k":1});
    let id = fixture.request(&direct, body).await;
    fixture.clock.set(ANSWERED);
    fixture
        .ok(
            &operator(),
            "consent.answer",
            json!({"elicitationId":id,"choiceId":"allow_once"}),
        )
        .await;
    let substitution = Substitution {
        id: &id,
        now: NOW,
        expires: NOW + 60_000,
        answered: ANSWERED,
    };
    let vector = substitution.apply(&vector("consent-records-v1", "requester-record.json"));
    let reply = fixture
        .ok(
            &direct,
            vector["method"].as_str().unwrap(),
            vector["request"].clone(),
        )
        .await;
    assert_eq!(support::historical_reply(reply), vector["reply"]);
}

// The tagged `consent-records-v1` console vectors (`phone-pending-at-console.json`
// and `answer-not-at-console.json`) pin the removed `at_console` behavior and are
// intentionally left untouched. A filing that still carries the field is refused
// as an unknown member, exactly like any other unknown key.
#[tokio::test]
async fn at_console_filing_is_refused_as_an_unknown_member() {
    let fixture = Fixture::open(Some("m1")).await;
    let direct = stamp("direct");
    let mut body = app_body();
    body["at_console"] = json!("m1");
    let rows = fixture.rows();
    let payloads = fixture.payloads();
    let error = fixture
        .call(&direct, "consent.request", body)
        .await
        .unwrap_err();
    assert_eq!(
        error,
        json!({
            "code": "elicitation_invalid_request",
            "message": "consent request fields are invalid"
        })
    );
    assert_eq!(fixture.rows(), rows);
    assert_eq!(fixture.payloads(), payloads);
}

#[tokio::test]
async fn tagged_package_vector_hash_is_pinned_and_card_is_stored_end_to_end() {
    use sha2::{Digest, Sha256};
    let bytes = include_bytes!("../../../../test-vectors/consent-package-card-v1/request.json");
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes)),
        "960d3fd19ee6bcec2cabc22c86063208e6dca5ded4da45bbe4e9b779262be5ed"
    );
    let fixture = Fixture::open(None).await;
    let requester = stamp("reserved:prefrontal-core");
    let reply = fixture.handler.handle_stamped(&requester, bytes).await;
    let subc_client_rs::HandlerOutcome::Response(reply) = reply else {
        panic!("package request refused: {reply:?}")
    };
    let reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
    let id = reply["result"]["elicitation_id"].as_str().unwrap();
    let request: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    let record = fixture
        .ok(&requester, "consent.get", json!({"elicitation_id":id}))
        .await;
    assert_eq!(record["kind"], "package");
    assert_eq!(record["package"], request["params"]["package"]);
    assert_eq!(record["binding"], request["params"]["binding"]);
    let rows = fixture.rows();
    assert_eq!(rows[0].len(), 1);
    assert!(rows[0][0].iter().any(|column| {
        let rusqlite::types::Value::Text(raw) = column else {
            return false;
        };
        serde_json::from_str::<serde_json::Value>(raw)
            .is_ok_and(|stored| stored["request"]["package"] == request["params"]["package"])
    }));
}
