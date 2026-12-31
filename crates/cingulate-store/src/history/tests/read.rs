//! What the pages of the history hold, and how the database finds them.
use super::{
    super::read::{finished, Finished},
    *,
};

const STUDIO: &str = "10000000000000000000000000000000";

const NAME_AGENTS: &str =
    "INSERT INTO answer_history_agents(agent_id,answered_at_ms,seq,by_person) \
     SELECT agent_id,answered_at_ms,seq,by_person FROM answer_history";

/// Rows that say only when, for which Fonso and by whom.
fn insert(f: &Scratch, id: &str, at: i64, agent: &str, by_person: bool) {
    f.sql(&format!(
        "INSERT INTO answer_history(elicitation_id,answered_at_ms,agent_id,by_person,entry_json) \
         VALUES ('{id}',{at},'{agent}',{by_person},'{{\"v\":1,\"kind\":\"consent\"}}');
         {NAME_AGENTS} WHERE elicitation_id='{id}'"
    ));
}

fn read(f: &Scratch, filter: HistoryFilter<'_>, before: Option<&str>, limit: usize) -> HistoryPage {
    let before = before.map(|text| HistoryPosition::parse(text).unwrap());
    f.db().history(filter, before, limit).unwrap()
}

fn ids(page: &HistoryPage) -> Vec<String> {
    let shown = page.entries.iter().map(|entry| entry.wire()["id"].clone());
    shown.map(|id| id.as_str().unwrap().to_owned()).collect()
}

fn end(page: &HistoryPage) -> String {
    page.entries.last().unwrap().position().to_string()
}

#[test]
fn pages_follow_the_time_of_the_answer() {
    let mut f = Scratch::new();
    // Written in another order than answered, as after a clock was set back.
    for (id, at) in [
        ("c", 30),
        ("a", 10),
        ("e", 50),
        ("b1", 20),
        ("b2", 20),
        ("b3", 20),
    ] {
        insert(&f, id, at, "agent-cedar", true);
    }
    let all = HistoryFilter::default;
    let first = read(&f, all(), None, 3);
    assert_eq!(
        (ids(&first), first.more),
        (vec!["e".into(), "c".into(), "b3".into()], true)
    );
    let next = end(&first);

    // The place stays valid without its entry, and after a restart.
    f.sql("DELETE FROM answer_history WHERE elicitation_id IN ('b3','e')");
    f.reopen(1010);
    insert(&f, "late", 25, "agent-cedar", true);
    let second = read(&f, all(), Some(&next), 2);
    assert_eq!(
        (ids(&second), second.more),
        (vec!["b2".into(), "b1".into()], true)
    );
    let third = read(&f, all(), Some(&end(&second)), 2);
    assert_eq!((ids(&third), third.more), (vec!["a".into()], false));
    let after = read(&f, all(), Some(&end(&third)), 2);
    assert!(after.entries.is_empty() && !after.more);
}

#[test]
fn only_our_own_positions_are_read() {
    let own = HistoryPosition::parse("h1.1800000000000.12").unwrap();
    assert_eq!(own.to_string(), "h1.1800000000000.12");
    for text in [
        "",
        "12",
        "h1.",
        "h1.1",
        "h1.1.",
        "h1.1.2.3",
        "h1.+1.2",
        "h1.01.2",
        " h1.1.2",
        "h2.1.2",
        "h1.1.99999999999999999999",
        "el_1",
    ] {
        assert_eq!(HistoryPosition::parse(text), None, "{text:?}");
    }
}

#[test]
fn a_program_history_entry_remains_complete_when_its_phrase_is_unknown() {
    let f = Scratch::new();
    let mut filing = sample(
        "secret-program-input-v1/routes.json",
        "/local-desktop/file/params",
    );
    let item = &mut filing["secret_use"]["items"][0];
    let bytes = URL_SAFE_NO_PAD
        .decode(item["statement_b64url"].as_str().unwrap())
        .unwrap();
    let mut statement: Value = serde_json::from_slice(&bytes).unwrap();
    statement["request_expires_at_ms"] = json!(601_000);
    let bytes = cingulate_grant::canonicalize(&serde_json::to_vec(&statement).unwrap()).unwrap();
    item["statement_b64url"] = json!(URL_SAFE_NO_PAD.encode(bytes));
    let id = f.file(filing);
    let computer = statement["member_id"].as_str().unwrap();
    let answer = f
        .db()
        .answer_secret_use(
            &id,
            "decline",
            AnswerProvenance {
                device: None,
                surface: Some("operator_app"),
            },
            None,
            None,
            None,
            CardPicksAnswer::default(),
            Some("Studio"),
            1_001,
        )
        .unwrap();
    assert!(matches!(answer.value, AnswerOutcome::Answered(_)));

    let stored = f.entry(&id);
    assert_eq!(stored["details"][0]["value"], "Used by restic on Studio");
    let original = &f.shown()[0];
    assert_eq!(original["details"][0]["value"], "Used by restic on Studio");
    super::completeness::words_english::assert_entry(original, |_, _, _| None);

    let known = HistoryNames {
        computers: [(computer.to_owned(), "Workshop".into())].into(),
        ..HistoryNames::default()
    };
    let latest = read(&f, HistoryFilter::default(), None, 1)
        .entries
        .remove(0)
        .show(&known);
    assert_eq!(latest["details"][0]["value"], "Used by restic on Workshop");
    super::completeness::words_english::assert_entry(&latest, |_, _, _| None);

    // Hide the code from the reader without changing the saved English or facts.
    f.sql(
        "UPDATE answer_history SET entry_json=json_set(entry_json,
        '$.said.details[0].p[0].c', 'unrecognized_program_phrase')",
    );
    let earlier = read(&f, HistoryFilter::default(), None, 1)
        .entries
        .remove(0)
        .show(&known);
    assert_eq!(earlier["details"], original["details"]);
    assert_eq!(earlier["summary"], original["summary"]);
    assert!(earlier.get("words").is_none());
    assert!(!earlier.to_string().contains("{computer:"));
}

const FILTERS: [(Option<bool>, Option<&str>); 6] = [
    (None, None),
    (Some(true), None),
    (Some(false), None),
    (None, Some("agent-cedar")),
    (Some(true), Some("agent-cedar")),
    (Some(false), Some("agent-cedar")),
];

/// The database goes straight to the place in one index, whatever the filter, and
/// reads on from there in the right order. For one agent it reads the key of the
/// agents' table and gets each entry by its number.
#[test]
fn no_page_scans_or_sorts_the_table() {
    let f = Scratch::new();
    for (by_person, agent_id) in FILTERS {
        let filter = HistoryFilter {
            by_person,
            agent_id,
        };
        let before = HistoryPosition::parse("h1.20.1").unwrap();
        let (sql, values) = super::super::read::select(&filter, &before);
        let plan: Vec<String> = f
            .db()
            .read(|conn| {
                let mut query = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
                let rows = query.query_map(rusqlite::params_from_iter(values), |row| row.get(3))?;
                Ok(rows.collect::<rusqlite::Result<_>>()?)
            })
            .unwrap();
        let (start, rest): (_, &[&str]) = match (by_person, agent_id) {
            (_, Some(_)) => (
                "SEARCH named USING PRIMARY KEY (agent_id=? AND ",
                &["SEARCH entry USING INTEGER PRIMARY KEY (rowid=?)"],
            ),
            (Some(_), None) => (
                "SEARCH entry USING INDEX answer_history_person (by_person=? AND ",
                &[],
            ),
            (None, None) => ("SEARCH entry USING INDEX answer_history_time (", &[]),
        };
        assert!(plan[0].starts_with(start), "{filter:?}: {plan:?}");
        assert!(plan[0].contains("answered_at_ms"), "{filter:?}: {plan:?}");
        assert_eq!(plan[1..], *rest, "{filter:?}");
    }
}

#[test]
fn a_filter_fills_the_page_however_rare_its_entries_are() {
    let f = Scratch::new();
    f.sql(&format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<3000)
         INSERT INTO answer_history(elicitation_id,answered_at_ms,agent_id,by_person,entry_json)
             SELECT 'n'||i, i, CASE i%2 WHEN 0 THEN 'agent-cedar' ELSE 'agent-marble' END,
                 i%500=0 OR i%500=1, '{{\"v\":1,\"kind\":\"consent\"}}' FROM n;
         {NAME_AGENTS}"
    ));
    let page = |by_person, agent_id| {
        let page = read(
            &f,
            HistoryFilter {
                by_person,
                agent_id,
            },
            None,
            5,
        );
        (ids(&page), page.more)
    };
    let list = |ids: [&str; 5]| ids.map(str::to_owned).to_vec();
    let (cedar, marble) = (Some("agent-cedar"), Some("agent-marble"));
    assert_eq!(
        page(Some(true), None),
        (list(["n3000", "n2501", "n2500", "n2001", "n2000"]), true)
    );
    assert_eq!(
        page(Some(true), cedar),
        (list(["n3000", "n2500", "n2000", "n1500", "n1000"]), true)
    );
    assert_eq!(
        page(Some(false), marble),
        (list(["n2999", "n2997", "n2995", "n2993", "n2991"]), true)
    );
    assert_eq!(
        page(None, cedar),
        (list(["n3000", "n2998", "n2996", "n2994", "n2992"]), true)
    );
    assert_eq!(page(None, Some("agent-river")), (vec![], false));
}

#[test]
fn an_unreadable_row_is_left_out() {
    let f = Scratch::new();
    for (id, at) in [("a", 10), ("b", 20), ("c", 30)] {
        insert(&f, id, at, "agent-cedar", true);
    }
    f.sql("UPDATE answer_history SET entry_json='not json' WHERE elicitation_id IN ('b','c')");
    let page = read(&f, HistoryFilter::default(), None, 1);
    assert_eq!((ids(&page), page.more), (vec!["a".into()], false));
}

#[test]
fn an_app_gets_the_members_in_its_own_spelling_and_no_others() {
    let f = Scratch::new();
    let id = f.ask("worker", "own", |_| {});
    f.db()
        .access_answer(&id, fonso("allow_once"), 1003)
        .unwrap();
    f.sql("UPDATE answer_history SET entry_json=json_set(entry_json,'$.added_later',1)");
    let page = read(&f, HistoryFilter::default(), None, 1);
    let agents: Vec<_> = page.entries[0].agents().collect();
    assert_eq!(agents, ["agent-cedar"; 3]);
    let stored = f.entry(&id);
    assert_eq!(
        f.shown(),
        [json!({
            "id": id,
            "answeredAtMs": 1003,
            "kind": "tool_permission",
            "summary": "Run: npm test",
            "subject": {"agentId":"agent-cedar","headAgentId":"agent-cedar",
                "label":"agent-cedar in project garden","viaWorker":true,"project":"garden"},
            "title": stored["title"],
            "prompt": stored["prompt"],
            "facts": stored["facts"],
            "choice": {"id":"allow_once","label":"Allow once","effect":"grant","answer":"Allowed once"},
            "answeredBy": {"kind":"fonso","agentId":"agent-cedar"},
        })]
    );
}

#[test]
fn every_app_shows_the_same_word_for_an_answer() {
    let word = |kind: &str, choice: Value, refused| {
        let Finished { word, standing } = finished(kind, &choice, refused).unwrap();
        (word, standing)
    };
    for (choice, expected, standing) in [
        (
            json!({"effect":"remove","id":"all_computers"}),
            "Removed",
            false,
        ),
        (json!({"effect":"delete","id":"delete"}), "Deleted", false),
        (
            json!({"effect":"decline","id":"allow_once"}),
            "Not allowed",
            false,
        ),
        (
            json!({"effect":"decline","id":"deny","duration":"lasting","signed":true}),
            "Not allowed",
            false,
        ),
        (
            json!({"effect":"grant","id":"allow","duration":"once"}),
            "Allowed once",
            false,
        ),
        (
            json!({"effect":"grant","id":"approve","label":"Send","once":true}),
            "Allowed once",
            false,
        ),
        (
            json!({"effect":"grant","id":"allow_once"}),
            "Allowed once",
            false,
        ),
        (
            json!({"effect":"grant","id":"run_once"}),
            "Allowed once",
            false,
        ),
        (json!({"effect":"grant","id":"once"}), "Allowed once", false),
        (
            json!({"effect":"grant","id":"allow_run","label":"Allow $1 more"}),
            "Allowed for this run",
            false,
        ),
        (
            json!({"effect":"grant","id":"allow","duration":"hour"}),
            "Allowed for an hour",
            true,
        ),
        (
            json!({"effect":"grant","id":"allow","duration":"session"}),
            "Allowed for a day",
            true,
        ),
        (
            json!({"effect":"grant","id":"allow_scope","label":"Allow for this task"}),
            "Allowed for this task",
            true,
        ),
        (
            json!({"effect":"grant","id":"allow_scope","label":"Always allow reading in garden"}),
            "Always allowed",
            true,
        ),
        (
            json!({"effect":"grant","id":"allow_scope",
                "label":"Allow reading in garden until this worker ends"}),
            "Allowed for this worker",
            true,
        ),
        (
            json!({"effect":"grant","id":"allow_scope",
                 "label":"Until this worker ends, allow reading everything in garden"}),
            "Allowed for this worker",
            true,
        ),
        (
            json!({"effect":"grant","id":"allow","duration":"permanent"}),
            "Always allowed",
            true,
        ),
        (
            json!({"effect":"grant","id":"grant:1","duration":"lasting"}),
            "Always allowed",
            true,
        ),
        (
            json!({"effect":"grant","id":"always_programs"}),
            "Always allowed",
            true,
        ),
        (
            json!({"effect":"grant","id":"x","label":"Always allow emails to zoe@example.com"}),
            "Always allowed",
            true,
        ),
        (
            json!({"effect":"grant","id":"approve","label":"Approve"}),
            "Allowed",
            false,
        ),
        (
            json!({"effect":"grant","id":"approve","label":"Approve","signed":true}),
            "Allowed",
            true,
        ),
        // Another module's own idea of a session isn't a day.
        (
            json!({"effect":"grant","id":"session","label":"Allow for this session"}),
            "Allowed",
            false,
        ),
    ] {
        assert_eq!(
            word("consent", choice.clone(), false),
            (expected.into(), standing),
            "{choice}"
        );
    }
    let part = |duration| json!({"effect":"grant","id":"allow","duration":duration});
    assert_eq!(
        word("secret_use", part("once"), true),
        ("Allowed in part".into(), false)
    );
    assert_eq!(
        word("secret_use", part("session"), true),
        ("Allowed in part".into(), true)
    );
    let chosen = |id: &str, label: &str| json!({"effect":"choose","id":id,"label":label});
    assert_eq!(
        word("config_plan", chosen("approve", "Approve"), false),
        ("Allowed".into(), false)
    );
    let check = word("flow_decision", chosen("check_now", "Check now"), false);
    assert_eq!(check, ("Check now".into(), false));
    assert_eq!(finished("consent", &json!({"id":"unknown"}), false), None);
}

fn named(entry: Value, names: &HistoryNames) -> Value {
    let Value::Object(wire) = entry else {
        panic!("an entry is an object")
    };
    HistoryEntry::from_wire(wire).show(names)
}

#[test]
fn a_service_that_asked_itself_is_called_by_its_name() {
    for (kind, label, shown) in [
        ("consent", "reserved:astrocyte", "Spending Tracker"),
        ("consent", "reserved:callosum", "Connected Devices"),
        ("config_plan", "reserved:callosum", "CortexKit settings"),
        ("consent", "reserved:nobody-knows", "reserved:nobody-knows"),
        ("consent", "Cedar", "Cedar"),
    ] {
        let entry = json!({"kind": kind, "subject": {"label": label}});
        let entry = named(entry, &HistoryNames::default());
        assert_eq!(entry["subject"]["label"], shown, "{kind} {label}");
    }
}

#[test]
fn names_take_the_place_of_ids_in_composed_text_only() {
    let names = HistoryNames {
        agents: [("agent-cedar".into(), "Cedar {agent:agent-marble}".into())].into(),
        computers: [
            (STUDIO.into(), "Studio".into()),
            (format!("fed-computer:{STUDIO}"), "Laptop".into()),
        ]
        .into(),
        ..HistoryNames::default()
    };
    let own = "Say {agent:agent-cedar} on {computer:10000000000000000000000000000000}";
    let member = "{computer:fed-computer:10000000000000000000000000000000}";
    let grant = named(
        json!({"kind":"grant","title":own,"prompt":own,"facts":[{"label":own,"value":own}],
            "summary":"For {agent:agent-cedar} and {agent:gone}, on {computer:20000000000000000000000000000000}.",
            "details":[{"label":"{agent:agent-cedar}","value":"{Tidy} on {computer:no id} · {computer:10000000000000000000000000000000}"}]}),
        &names,
    );
    assert_eq!(
        (&grant["title"], &grant["prompt"]),
        (&json!(own), &json!(own))
    );
    assert_eq!(grant["facts"], json!([{"label":own,"value":own}]));
    // A name isn't searched again, and what has no name looks as on a card.
    assert_eq!(
        grant["summary"],
        "For Cedar {agent:agent-marble} and gone, on Unknown computer ‹20000000›."
    );
    assert_eq!(
        grant["details"],
        json!([{"label":"Cedar {agent:agent-marble}","value":"{Tidy} on {computer:no id} · Studio"}])
    );

    let sudo = named(
        json!({"kind":"secret_use","summary":own,"details":[
            {"label":"{agent:agent-cedar}","value":format!("Used by sudo on {member}")},
            {"label":"Command","value":own},
            {"label":"What for","value":format!("Used by sudo on {member}, I think. {member}")}]}),
        &names,
    );
    assert_eq!(sudo["summary"], own);
    assert_eq!(
        sudo["details"][0],
        json!({"label":"{agent:agent-cedar}","value":"Used by sudo on Laptop"})
    );
    assert_eq!(sudo["details"][1]["value"], own);
    assert!(sudo["details"][2]["value"]
        .as_str()
        .unwrap()
        .contains(member));

    let install = named(
        json!({"kind":"flow_install","summary":own,"details":[
            {"label":"Notifies","value":own},
            {"label":"daily-fetch","value":"key · Version 7 on {computer:10000000000000000000000000000000}"}]}),
        &names,
    );
    assert_eq!(install["summary"], own);
    assert_eq!(install["details"][0]["value"], own);
    assert_eq!(install["details"][1]["value"], "key · Version 7 on Studio");

    let command = named(
        json!({"kind":"tool_permission","summary":own,"details":[{"label":own,"value":own}]}),
        &names,
    );
    assert_eq!(command["summary"], own);
    assert_eq!(command["details"], json!([{"label":own,"value":own}]));
}

/// No recorded kind of card may leave one of the forms in what an app gets.
#[test]
fn a_real_card_shows_names_everywhere() {
    for (file, pointer, choice, expected) in [
        (
            "grant-card-secrets-v1/cases.json",
            "/cases/15/file/params",
            "decline",
            "Secret sudo-password, used by sudo on Studio. For agent-A, on Studio.",
        ),
        (
            "vault-recovery-passkey-served-v1.1/recovery-passkey-filing-request.json",
            "/params",
            "decline",
            "Make a recovery passkey file for Unknown computer ‹9a2db2e2›",
        ),
        (
            "local-secret-cards-served-v1.3/sudo-vault-request.json",
            "",
            "decline",
            "Use \"sudo\" for sudo",
        ),
    ] {
        let f = Scratch::new();
        let id = f.file(sample(file, pointer));
        f.answer(&id, choice, 1001).unwrap();
        let page = read(&f, HistoryFilter::default(), None, 1);
        let names = HistoryNames {
            computers: [(STUDIO.into(), "Studio".into())].into(),
            ..HistoryNames::default()
        };
        let (mut agents, mut computers) = Default::default();
        page.entries[0].collect_named(&mut agents, &mut computers);
        assert_eq!(computers.len(), 1, "{file}");
        let shown = page.entries.into_iter().next().unwrap().show(&names);
        assert_eq!(shown["summary"], expected);
        let text = shown.to_string();
        assert!(
            !text.contains("{computer:") && !text.contains("{agent:"),
            "{text}"
        );
    }
}
