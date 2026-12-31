use crate::support;

use cingulate_decode::ConsentRequest;
use cingulate_store::{AnswerOutcome, ConsentStore, ElicitationRecord, RequestIdentity, Subject};
use serde_json::{json, Value};
use support::*;

fn normalized_phone(record: &ElicitationRecord, fixture_id: &str) -> Value {
    let mut phone = record.phone(None);
    let object = phone.as_object_mut().unwrap();
    // Upstream uses symbolic ids and a clock starting at 1000. Only these
    // transport-independent values and cingulate's own additions may differ.
    assert_eq!(
        object.get("elicitationId"),
        Some(&json!(record.elicitation_id))
    );
    object.insert("elicitationId".into(), json!(fixture_id));
    for key in ["createdAtMs", "expiresAtMs", "answeredAtMs"] {
        if let Some(value) = object.get_mut(key) {
            *value = json!(value.as_i64().unwrap() - (NOW - 1000));
        }
    }
    object.remove("requesterLabel");
    object.remove("awaitsExecutionUntilMs");
    phone
}

#[tokio::test]
async fn stored_phone_projections_match_all_record_vectors() {
    let dir = tempfile::tempdir().unwrap();
    let (store, settlements) = ConsentStore::open_with_number_floor(
        &descriptor(&dir.path().join("records.sqlite")),
        NOW,
        std::sync::Arc::new(|| 0),
    )
    .unwrap();
    assert!(settlements.is_empty());
    let identity = RequestIdentity {
        quick_session: false,
        owner: json!(["reserved:plexus", "provider-session"]).to_string(),
        requester: "reserved:plexus".into(),
        subject: Subject {
            agent_id: Some("agent-alf".into()),
            head_agent_id: "agent-alf".into(),
            label: "ALF".into(),
            via_worker: false,
            worker_title: None,
            federated: None,
        },
        resolved_name: Some("ALF".into()),
        asker: None,
        head: None,
        project_id: None,
    };
    let head = store
        .create(
            &identity,
            ConsentRequest::decode(request_body()).unwrap(),
            NOW,
        )
        .unwrap()
        .record;
    let mut worker_body = request_body();
    worker_body["session_ref"] = json!("ses_worker");
    worker_body["parent_session_ref"] = json!("ses_head");
    // The record corpus explicitly includes this historical worker subject.
    // Store it verbatim, rather than resolving a carrier stamp as a head.
    let worker_identity = RequestIdentity {
        subject: Subject {
            agent_id: None,
            head_agent_id: "agent-alf".into(),
            label: "a worker of ALF".into(),
            via_worker: false,
            worker_title: None,
            federated: None,
        },
        resolved_name: None,
        ..identity.clone()
    };
    let worker = store
        .create(
            &worker_identity,
            ConsentRequest::decode(worker_body).unwrap(),
            NOW,
        )
        .unwrap()
        .record;
    let pending = store.open_cards().unwrap();
    assert_eq!(pending.len(), 2);
    let projections: Vec<Value> = pending
        .iter()
        .map(|open| {
            let record = store.get_phone(&open.elicitation_id, NOW).unwrap().unwrap();
            let id = if record.elicitation_id == head.elicitation_id {
                "el_head"
            } else {
                assert_eq!(record.elicitation_id, worker.elicitation_id);
                "el_worker"
            };
            normalized_phone(&record, id)
        })
        .collect();
    assert_eq!(
        json!(projections),
        vector("elicitation-records-v1", "list-pending.json")["reply"]["records"]
    );

    for (file, choice, variant) in [
        ("answer-success.json", "transfer:chrome", "answered"),
        ("answer-repeat.json", "transfer:chrome", "repeat"),
        ("answer-conflict.json", "deny", "conflict"),
    ] {
        let result = store
            .answer(&head.elicitation_id, choice, ANSWERED)
            .unwrap();
        match (variant, result.value) {
            ("answered", AnswerOutcome::Answered(_)) => assert_eq!(result.settlements.len(), 1),
            ("repeat", AnswerOutcome::AlreadyAnswered(_))
            | ("conflict", AnswerOutcome::Conflict(_)) => assert!(result.settlements.is_empty()),
            (_, other) => panic!("{file}: {other:?}"),
        }
        let stored = store.get(&head.elicitation_id, ANSWERED).unwrap().unwrap();
        assert_eq!(
            normalized_phone(&stored, "el_head"),
            vector("elicitation-records-v1", file)["reply"]["elicitation"],
            "{file}"
        );
    }
    store
        .report_execution(
            &identity.owner,
            &head.elicitation_id,
            "executed",
            None,
            ANSWERED,
        )
        .unwrap();
    let stored = store.get(&head.elicitation_id, ANSWERED).unwrap().unwrap();
    assert_eq!(
        normalized_phone(&stored, "el_head"),
        vector("elicitation-records-v1", "get-settled.json")["reply"]
    );

    let fixture = Fixture::open(None).await;
    let missing = fixture
        .ok(
            &operator(),
            "consent.answer",
            json!({"elicitationId":"el_missing", "choiceId":"deny"}),
        )
        .await;
    assert_eq!(
        missing,
        vector("elicitation-records-v1", "answer-not-found.json")["reply"]
    );
    assert!(fixture.queued_notices().is_empty());
}
