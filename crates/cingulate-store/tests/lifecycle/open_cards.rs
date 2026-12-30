use super::*;
use cingulate_store::{AccessIdentity, OpenCard, ScopeIdentity, MAX_OPEN_CARDS};

fn keyed(key: &str) -> ConsentRequest {
    ConsentRequest {
        dedup_key: Some(key.into()),
        ..request()
    }
}

#[test]
fn a_filer_gets_no_more_than_500_open_cards_and_blocks_nobody_else() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let noisy = identity("reserved:plexus", "agent-a");
    let other = identity("reserved:plexus", "agent-b");
    let file = |request, now| store.create(&noisy, request, now);
    let mut first = keyed("first");
    first.expires_in_ms = Some(1_000);
    let first = file(first, 100).unwrap().record.elicitation_id;
    let second = file(request(), 100).unwrap().record.elicitation_id;
    for _ in 2..MAX_OPEN_CARDS {
        file(request(), 100).unwrap();
    }
    let error = file(request(), 200).unwrap_err();
    assert_eq!(error.code(), "elicitation_too_many_open");
    assert!(error.to_string().contains("dedup_key"));

    // A repeat of an open card isn't another one, not even with a new text.
    let repeated = file(keyed("first"), 200).unwrap();
    assert!(!repeated.created);
    assert_eq!(repeated.record.elicitation_id, first);
    let mut changed = keyed("first");
    changed.prompt = "Another question?".into();
    changed.expires_in_ms = Some(1_000);
    assert!(file(changed, 200).unwrap().created);
    assert!(store.create(&other, request(), 200).unwrap().created);

    // A closed card makes room, and so does one past its deadline.
    assert!(file(request(), 300).is_err());
    store.withdraw(&noisy.owner, &second, 300).unwrap();
    assert!(file(request(), 300).unwrap().created);
    assert!(file(request(), 300).is_err());
    assert!(file(request(), 1_200).unwrap().created);
}

#[test]
fn the_limit_for_permission_asks_counts_one_asking_session() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let ask = |session: &str, kind: &str, key: String| {
        let identity = AccessIdentity {
            principal: "reserved:aft".into(),
            scope_owner: Some("reserved:prefrontal".into()),
            asker: ScopeIdentity {
                scope_ref: session.into(),
                scope_epoch: 1,
                agent_id: None,
            },
            scope_kind: kind.into(),
            harness: "test".into(),
            head: None,
            project: None,
            worker_title: None,
        };
        let request = cingulate_decode::AccessRequest::decode(json!({
            "kind":"tool_permission", "call_key":key, "tool":"read", "operation":"read",
            "paths":["/scratch/file"], "reason":"Read file", "args_hash":"hash", "pattern":"*"
        }))
        .unwrap();
        store.access_create(identity, request, None, Default::default(), 100)
    };
    for n in 0..MAX_OPEN_CARDS {
        // Those that wait for the head count as well.
        let kind = if n % 2 == 0 { "worker" } else { "head" };
        ask("noisy", kind, format!("call-{n}")).unwrap();
    }
    let error = ask("noisy", "head", "one-more".into()).unwrap_err();
    assert_eq!(error.code(), "elicitation_too_many_open");
    assert!(!ask("noisy", "head", "call-1".into()).unwrap().changed);
    assert!(ask("quiet", "head", "first".into()).unwrap().changed);
}

#[test]
fn open_cards_are_listed_by_time_then_id_without_their_content() {
    let scratch = Scratch::new();
    let (store, _) = scratch.open(100);
    let owner = identity("direct", "s");
    let mut expected: Vec<_> = [300, 100, 100, 200]
        .into_iter()
        .map(|at| {
            let record = store.create(&owner, request(), at).unwrap().record;
            OpenCard {
                created_at_ms: at,
                elicitation_id: record.elicitation_id,
                permission_ask: false,
            }
        })
        .collect();
    let closed = expected.remove(3);
    store
        .withdraw(&owner.owner, &closed.elicitation_id, 300)
        .unwrap();
    expected.sort();
    assert_eq!(store.open_cards().unwrap(), expected);
}
