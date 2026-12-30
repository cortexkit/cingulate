use super::*;
use cingulate_decode::AccessRequest;
use cingulate_store::{AccessAnswer, AccessIdentity, ScopeIdentity};

fn everyday(key: &str) -> ConsentRequest {
    ConsentRequest {
        everyday: Some(true),
        dedup_key: Some(key.into()),
        ..request()
    }
}

fn answer(
    store: &ConsentStore,
    id: &str,
    presence: PresenceProof<'_>,
) -> cingulate_store::Mutation<AnswerOutcome> {
    let answer = CardPicksAnswer {
        presence,
        ..CardPicksAnswer::default()
    };
    let provenance = AnswerProvenance::default();
    store
        .answer_with_card_picks(id, "allow_once", provenance, None, None, answer, 200)
        .unwrap()
}

fn refused(outcome: AnswerOutcome) -> CardAnswerRefusal {
    match outcome {
        AnswerOutcome::CardRefused { record, refusal } => {
            assert_eq!(record.state, State::Pending);
            refusal
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn answered(outcome: AnswerOutcome) -> ElicitationRecord {
    match outcome {
        AnswerOutcome::Answered(record) => record,
        other => panic!("expected an answer, got {other:?}"),
    }
}

#[test]
fn an_everyday_card_asks_for_the_check_until_the_setting_is_known() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let owner = identity("direct", "session");
    let filed = store.create(&owner, everyday("a"), 100).unwrap().record;
    assert!(filed.requires_presence());
    let refusal = answer(&store, &filed.elicitation_id, PresenceProof::None);
    assert_eq!(refused(refusal.value), CardAnswerRefusal::PresenceRequired);
}

/// The person may have used the computer's check while the setting changed.
#[test]
fn a_passed_check_counts_although_the_setting_no_longer_asks_for_it() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let owner = identity("direct", "session");
    let shown = store.create(&owner, everyday("a"), 100).unwrap().record;
    let desktop = |confirmed| PresenceProof::Desktop {
        card: &shown,
        confirmed,
    };
    store.set_everyday_check(false).unwrap();
    let failed = answer(&store, &shown.elicitation_id, desktop(false));
    assert_eq!(refused(failed.value), CardAnswerRefusal::PresenceRequired);
    let passed = answered(answer(&store, &shown.elicitation_id, desktop(true)).value);
    assert_eq!(passed.presence, None);

    // The other way round, a tap isn't enough any more.
    let shown = store.create(&owner, everyday("b"), 100).unwrap().record;
    assert!(!shown.requires_presence());
    store.set_everyday_check(true).unwrap();
    let tapped = answer(&store, &shown.elicitation_id, PresenceProof::None);
    assert_eq!(refused(tapped.value), CardAnswerRefusal::PresenceRequired);
    let checked = answer(
        &store,
        &shown.elicitation_id,
        PresenceProof::ProductionPhone,
    );
    assert_eq!(
        answered(checked.value).presence.as_deref(),
        Some("verified")
    );
}

#[test]
fn a_repeated_filing_that_adds_or_removes_the_mark_changes_the_open_card() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let owner = identity("direct", "session");
    let plain = ConsentRequest {
        dedup_key: Some("a".into()),
        ..request()
    };
    let first = store.create(&owner, plain.clone(), 100).unwrap().record;
    assert!(!first.requires_presence());
    let mut position = store.changes_after(0, 64).unwrap().head;
    for (filing, required) in [(everyday("a"), true), (plain, false)] {
        let again = store.create(&owner, filing, 100).unwrap();
        assert!(!again.created);
        assert_eq!(again.record.elicitation_id, first.elicitation_id);
        assert_eq!(again.record.requires_presence(), required);
        let changes = store.changes_after(position, 64).unwrap();
        assert_eq!(changes.changes.len(), 1);
        position = changes.head;
    }

    // A check that was passed for the card without the mark doesn't count for it.
    let marked = store.create(&owner, everyday("a"), 100).unwrap().record;
    let shown = PresenceProof::Desktop {
        card: &first,
        confirmed: true,
    };
    let stale = answer(&store, &marked.elicitation_id, shown);
    assert_eq!(refused(stale.value), CardAnswerRefusal::CardChanged);
}

/// A full disk can keep the setting out of the open cards. No answer may count
/// under the old one then, and the cards follow as soon as writing works.
#[test]
fn no_answer_counts_before_the_open_cards_hold_a_stricter_setting() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    store.set_everyday_check(false).unwrap();
    let owner = identity("direct", "session");
    let card = store.create(&owner, everyday("a"), 100).unwrap().record;
    let id = &card.elicitation_id;
    let broken = scratch.sql();
    broken
        .execute_batch(
            "CREATE TRIGGER broken BEFORE UPDATE ON elicitation_records \
             WHEN NEW.state='pending' BEGIN SELECT RAISE(ABORT,'disk is full'); END;",
        )
        .unwrap();
    store.set_everyday_check(true).unwrap_err();
    store.answer(id, "allow_once", 200).unwrap_err();
    broken.execute_batch("DROP TRIGGER broken").unwrap();
    let tapped = store.answer(id, "allow_once", 200).unwrap();
    assert_eq!(refused(tapped.value), CardAnswerRefusal::PresenceRequired);
    let served = store.get_phone(id, 200).unwrap().unwrap();
    assert_eq!(served.phone(None)["requirePresence"], true);
}

#[test]
fn closed_cards_and_other_cards_keep_what_they_were() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let owner = identity("direct", "session");
    let closed = store.create(&owner, everyday("closed"), 100).unwrap();
    let id = closed.record.elicitation_id;
    answered(answer(&store, &id, PresenceProof::ProductionPhone).value);
    let other = store.create(&owner, request(), 100).unwrap().record;
    let before = store.changes_after(0, 64).unwrap().head;
    let revision = store.pending_revision().unwrap();
    store.set_everyday_check(false).unwrap();
    assert_eq!(store.changes_after(before, 64).unwrap().changes, []);
    assert_eq!(store.pending_revision().unwrap(), revision);
    let closed = store.get_phone(&id, 200).unwrap().unwrap().phone(None);
    assert_eq!(closed["requirePresence"], true);
    assert_eq!(closed["presence"], "verified");
    let other = store.get_phone(&other.elicitation_id, 200).unwrap();
    assert!(other.unwrap().phone(None).get("requirePresence").is_none());
}

/// The head may allow an everyday request only while a tap is enough.
#[test]
fn a_head_relay_follows_the_setting() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let head = ScopeIdentity {
        scope_ref: "head".into(),
        scope_epoch: 1,
        agent_id: Some("agent-alf".into()),
    };
    let identity = AccessIdentity {
        principal: "reserved:aft".into(),
        scope_owner: Some("reserved:prefrontal".into()),
        asker: ScopeIdentity {
            scope_ref: "worker".into(),
            scope_epoch: 1,
            agent_id: None,
        },
        scope_kind: "worker".into(),
        harness: "aft".into(),
        head: Some(head.clone()),
        project: None,
        worker_title: None,
    };
    let ask = json!({"kind":"tool_permission", "call_key":"call", "tool":"read",
        "operation":"read", "paths":["/example/report"], "reason":"Read the report",
        "args_hash":"hash", "pattern":"/example/report", "head_policy":"allow", "everyday":true});
    let ask = store
        .access_create(
            identity,
            AccessRequest::decode(ask).unwrap(),
            None,
            Default::default(),
            100,
        )
        .unwrap()
        .record;
    let id = &ask.elicitation_id;
    let relay = || {
        let answer = AccessAnswer {
            via: None,
            surface: "head".into(),
            principal: "reserved:prefrontal".into(),
            answer: "allow_once".into(),
            note: None,
            answered_by: Some(head.clone()),
        };
        store.access_answer(id, answer, 200).unwrap().unwrap()
    };
    assert_eq!(ask.answers(), ["deny", "escalate"]);
    assert_eq!(
        relay().code.as_deref(),
        Some("elicitation_presence_required")
    );
    store.set_everyday_check(false).unwrap();
    let open = store.access_get(id).unwrap().unwrap();
    assert_eq!(
        open.answers(),
        ["allow_once", "allow_scope", "deny", "escalate"]
    );
    assert_eq!(open.wire(false, None)["everyday"], true);
    assert_eq!(relay().code, None);
}
