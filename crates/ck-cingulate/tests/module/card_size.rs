//! Cards that would be too large to read are refused at filing, and those that
//! an older version stored keep nobody from the other cards.

use super::*;
use cingulate_store::MAX_SERVED_CARD_BYTES;

/// More than a page of a list or feed holds.
const OVERSIZE: usize = 3_300_000;

fn agent() -> Stamp {
    Stamp {
        scope: Some(
            serde_json::from_value(json!({
                "owner":{"kind":"reserved","module_id":"prefrontal-core"},
                "ref":"H", "scope_epoch":7, "kind":"head",
                "attributes":{"agent_id":"agent-A"}, "owner_authorized":true
            }))
            .unwrap(),
        ),
        carried_agent_id: "agent-A".into(),
        ..stamp("reserved:aft")
    }
}

fn permission(path: &str) -> Value {
    json!({
        "kind":"tool_permission", "call_key":"long-path", "tool":"read", "operation":"read",
        "paths":[path], "reason":"Read the report", "args_hash":"hash", "pattern":"*"
    })
}

async fn refused(f: &Fixture, requester: &Stamp, filing: Value) {
    let bytes = serde_json::to_vec(&json!({"method":"consent.request","params":filing.clone()}))
        .unwrap()
        .len();
    assert!(bytes < 1_310_720, "the filing itself is allowed: {bytes}");
    match outcome(&f.handler, requester, "consent.request", filing).await {
        HandlerOutcome::Error { code, message } => {
            assert_eq!(code, "elicitation_request_too_large");
            assert!(message.contains("2 MiB"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

async fn listed(f: &Fixture) -> Vec<String> {
    let mut params = json!({});
    let mut ids = Vec::new();
    loop {
        let page = ok(&f.handler, &paired_phone(), "consent.list_pending", params).await;
        ids.extend(
            page["records"]
                .as_array()
                .unwrap()
                .iter()
                .map(|card| card["elicitationId"].as_str().unwrap().to_owned()),
        );
        match page.get("continuation") {
            Some(next) => params = json!({"continuation": next}),
            None => return ids,
        }
    }
}

/// Make a stored card as large as an older version let it become.
fn grow(f: &Fixture, id: &str) {
    f.db()
        .execute(
            "UPDATE elicitation_records \
             SET record_json=json_set(record_json,'$.request.prompt',?2) WHERE elicitation_id=?1",
            rusqlite::params![id, "x".repeat(OVERSIZE)],
        )
        .unwrap();
}

#[tokio::test]
async fn a_card_larger_than_two_mib_when_read_is_refused_and_leaves_nothing() {
    let f = Fixture::open(Some("m1")).await;
    // One path is served three times: as filed, in the sentence and as a fact.
    let path = format!("/{}", "x".repeat(MAX_SERVED_CARD_BYTES / 3));
    refused(&f, &agent(), permission(&path)).await;
    let path = format!("/{}", "x".repeat(MAX_SERVED_CARD_BYTES / 3 - 2_000));
    let ask = ok(&f.handler, &agent(), "consent.request", permission(&path)).await;
    let ask = ask["elicitation_id"].as_str().unwrap().to_owned();

    // U+FFFD takes three bytes where the hidden character took one.
    let mut hidden = body();
    hidden["dedup_key"] = json!("growing");
    hidden["prompt"] = json!("Read the calendar?");
    let open = f.request(&direct(), hidden.clone()).await;
    hidden["prompt"] = json!("\u{7f}".repeat(1_000_000));
    refused(&f, &direct(), hidden).await;

    // The refused filing would have replaced the open card, which is still there.
    let mut expected = vec![ask, open];
    let mut shown = listed(&f).await;
    expected.sort();
    shown.sort();
    assert_eq!(shown, expected);
}

#[tokio::test]
async fn a_stored_oversize_card_is_left_out_of_the_list_and_hides_no_other() {
    let f = Fixture::open(Some("m1")).await;
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(f.request(&direct(), body()).await);
    }
    grow(&f, &ids[1]);
    assert_eq!(listed(&f).await, [ids[0].clone(), ids[2].clone()]);
    grow(&f, &ids[0]);
    assert_eq!(listed(&f).await, [ids[2].clone()]);
    grow(&f, &ids[2]);
    assert!(listed(&f).await.is_empty());
}

#[tokio::test]
async fn feeds_serve_the_outcome_of_a_stored_oversize_card_without_its_content() {
    let f = Fixture::open(Some("m1")).await;
    let mut ids = Vec::new();
    for reference in ["first", "large", "last"] {
        let mut filing = body();
        filing["requester_ref"] = json!(reference);
        let id = f.request(&direct(), filing).await;
        f.answer(&id, "allow_once").await;
        ids.push(id);
    }
    grow(&f, &ids[1]);
    let core = stamp("reserved:prefrontal-core");
    for (reader, method) in [(direct(), "consent.answers"), (core, "consent.outcomes")] {
        let feed = ok(&f.handler, &reader, method, json!({"since":0})).await;
        assert!(feed.get("continuation").is_none(), "{method}");
        let records = feed["records"].as_array().unwrap();
        let shown: Vec<_> = records.iter().map(|r| &r["elicitation_id"]).collect();
        assert_eq!(shown, ids.iter().collect::<Vec<_>>());
        let large = &records[1];
        assert_eq!(large["content_omitted"], true);
        assert_eq!(large["state"], "answered");
        assert_eq!(large["answered_choice_id"], "allow_once");
        assert_eq!(large["requester_ref"], "large");
        for content in ["title", "prompt", "options", "facts", "scope", "target"] {
            assert!(large.get(content).is_none(), "{method}: {content}");
        }
        for whole in [&records[0], &records[2]] {
            assert!(whole.get("content_omitted").is_none());
            assert!(whole["prompt"].is_string());
        }
    }
}
