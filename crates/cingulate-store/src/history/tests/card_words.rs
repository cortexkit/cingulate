use super::*;

fn sample(case: &str) -> Value {
    let samples: Value = serde_json::from_str(include_str!(
        "../../../../../test-vectors/card-words-v1/cards.json"
    ))
    .unwrap();
    samples[case]["request"]["params"].clone()
}

#[test]
fn history_keeps_only_words_for_the_texts_it_records() {
    let f = Scratch::new();
    let mut body = sample("picks-file");
    body["facts"] = json!([
        {"label":"Site","value":"example.com"}, {"label":"Code digest","value":"ab".repeat(32)},
        {"label":"Calendar","value":"Work"}
    ]);
    body["words"]["facts"] = json!([
        {"label":{"code":"site"},"value":"as_written"},
        {"label":{"code":"code_digest"},"value":"as_written"},
        {"label":{"code":"calendar"},"value":"as_written"}
    ]);
    let id = f.file(body.clone());
    f.db()
        .answer_with_card_picks(
            &id,
            "allow",
            AnswerProvenance {
                device: Some(PHONE),
                surface: None,
            },
            None,
            None,
            CardPicksAnswer {
                selections: Some(&json!({"calendars":["work"]})),
                digest: Some(&body["picks_digest"]),
                ..CardPicksAnswer::default()
            },
            1001,
        )
        .unwrap();
    let entry = f.entry(&id);
    let word = &body["words"];
    assert_eq!(entry["picked"], json!(["Work calendars"]));
    assert_eq!(
        entry["said"]["card"],
        json!({
            "title":word["title"], "prompt":word["prompt"], "target":word["target"],
            "facts":[word["facts"][0],word["facts"][2]],
            "options":{"allow":word["options"]["allow"]},
            "history_picked":["as_written"],
            "picks":{"calendars":{"rows":{"work":{"label":"as_written"}}}}
        })
    );
    let shown = &f.shown()[0];
    assert!(shown.get("said").is_none());
    assert_eq!(shown["words"]["summary"]["code"], "choose_calendars");
    assert!(shown["words"]["summary"]["module"].is_string());
    assert_eq!(shown["words"]["picked"], json!(["as_written"]));
    assert_eq!(shown["words"]["facts"].as_array().unwrap().len(), 2);
}

#[test]
fn oversized_card_words_do_not_displace_history_phrases() {
    let f = Scratch::new();
    let mut body = sample("automation-file");
    // The English is small enough to stay whole. The card's facts alone do not
    // fit beside it, but the history's own facts about the package do.
    let part = json!({"written":"x".repeat(400)});
    let nested = json!({"join":"lines","of":vec![part; 32]});
    body["words"]["prompt"] = json!({"join":"paragraphs","of":[nested.clone(), nested]});
    let id = f.file(body);
    f.answer(&id, "deny", 1001).unwrap();
    let entry = f.entry(&id);
    assert!(entry.get("shortened").is_none());
    assert_eq!(entry["said"]["summary"]["c"], "install_package");
    assert!(entry["said"].get("card").is_none());
    assert!(f.shown()[0].get("words").is_none());
}

#[test]
fn shortening_keeps_only_english_rather_than_words_for_cut_text() {
    let f = Scratch::new();
    let mut body = sample("spending-file");
    body["prompt"] = json!("A long explanation. ".repeat(1024));
    let id = f.file(body);
    f.answer(&id, "deny", 1001).unwrap();
    let entry = f.entry(&id);
    assert_eq!(entry["shortened"], true);
    assert!(entry.get("said").is_none());
    assert!(entry["prompt"].as_str().unwrap().ends_with('…'));
    assert!(f.shown()[0].get("words").is_none());
}

#[test]
fn permission_history_keeps_the_filers_words_and_literal_name_markers() {
    let f = Scratch::new();
    let reason = "Read the literal marker {agent:agent-cedar}.";
    let id = f.ask("head", "tool_permission", |request| {
        request["reason"] = json!(reason);
        request["words"] = json!({"reason":{"code":"orchard_reason"}});
    });
    f.db()
        .access_answer(&id, person(None, "allow_once"), 1001)
        .unwrap();
    let entry = f.entry(&id);
    assert_eq!(
        entry["said"]["card"]["reason"],
        json!({"code":"orchard_reason"})
    );
    let shown = f
        .db()
        .history(HistoryFilter::default(), None, 1)
        .unwrap()
        .entries
        .pop()
        .unwrap()
        .show(&HistoryNames {
            agents: [("agent-cedar".into(), "Cedar".into())].into(),
            ..HistoryNames::default()
        });
    assert!(shown["words"]["facts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["value"] == json!({"code":"orchard_reason","module":"aft"})));
    super::completeness::words_english::assert_entry(&shown, |module, code, _| {
        (module == "aft" && code == "orchard_reason").then(|| reason.to_owned())
    });
}

#[test]
fn untranslatable_facts_leave_no_partial_words() {
    let f = Scratch::new();
    let base = json!({"v":1,"kind":"tool_permission","requester":"reserved:aft",
        "summary":"Read /orchard","choice":{"id":"allow_once","effect":"grant"},
        "facts":[{"label":"Reason","value":"Read the inventory."}],"answered_by":{"kind":"person"},
        "said":{"summary":{"c":"use_files","v":{"operation":"read","path":"/orchard"}},
            "facts":[{"l":{"c":"reason"}}],"card":{"reason":"as_written"}}});
    let mut previous = base.clone();
    previous["said"].as_object_mut().unwrap().remove("card");
    let mut hidden = base.clone();
    hidden["facts"][0]["value"] = json!("Review the \u{202e}inventory.");
    let mut too_long = base.clone();
    too_long["said"]["card"]["reason"] = json!({"code":"reason","values":{"path":"x".repeat(401)}});
    let mut missing_name = base.clone();
    missing_name["kind"] = json!("vault_recovery_passkey");
    missing_name.as_object_mut().unwrap().remove("facts");
    missing_name["summary"] =
        json!("Make a recovery passkey file for {computer:10000000000000000000000000000000}");
    missing_name["said"] = json!({"summary":{"c":"recovery_file","v":{"computer":{"id":"10000000000000000000000000000000"}}}});
    for (i, (reason, saved)) in [
        ("valid", base),
        ("older permission without filed reason", previous),
        ("hidden character", hidden),
        ("name exceeds phrase bounds", too_long),
        ("unknown computer", missing_name),
    ]
    .into_iter()
    .enumerate()
    {
        f.db().read(|conn| Ok(conn.execute(
            "INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES(?1,?2,1,?3)",
            rusqlite::params![format!("el_case_{i}"), i as i64,saved.to_string()],
        )?)).unwrap();
        let shown = &f.shown()[0];
        assert_eq!(
            shown.get("words").is_some(),
            reason == "valid",
            "{reason}: {shown:#}"
        );
    }
}

#[test]
fn older_picks_are_only_served_if_the_words_cannot_switch_places() {
    let f = Scratch::new();
    let first = json!({"code":"second_row"});
    for (i, (picked, positional, reason)) in [
        (vec![first.clone()], None, "one older pick"),
        (
            vec![json!("as_written"), json!("as_written")],
            None,
            "identical older words",
        ),
        (
            vec![json!("as_written"), first.clone()],
            None,
            "older entry with several picks",
        ),
        (
            vec![json!("as_written"), first.clone()],
            Some(vec![first.clone(), json!("as_written")]),
            "new ordered picks",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut english = vec!["Garden group"];
        let mut keyed = json!({"z":{"label":picked[0]}});
        if picked.len() == 2 {
            english.push("Orchard group");
            keyed["a"] = json!({"label":picked[1]});
        }
        let mut stored = json!({"v":1,"kind":"consent","requester":"garden",
            "summary":"Open the inventory?","title":"Open the inventory?","picked":english,
            "choice":{"id":"allow","effect":"grant"},"answered_by":{"kind":"person"},
            "said":{"card":{"title":"as_written","picks":{"groups":{"rows":keyed}}}}});
        if let Some(positional) = positional {
            stored["said"]["card"]["history_picked"] = json!(positional);
        }
        f.db().read(|conn| Ok(conn.execute(
            "INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES(?1,?2,1,?3)",
            rusqlite::params![format!("el_case_{i}"), i as i64, stored.to_string()],
        )?)).unwrap();
        let shown = &f.shown()[0];
        if reason == "older entry with several picks" {
            assert!(shown.get("words").is_none(), "{reason}: {shown:#}");
        } else {
            assert!(shown.get("words").is_some(), "{reason}: {shown:#}");
            super::completeness::words_english::assert_entry(shown, |module, code, _| {
                (module == "garden" && code == "second_row").then(|| "Garden group".to_owned())
            });
        }
    }
}

/// A shortened entry may still hold the facts of its whole texts. Words made from
/// them would say more than the English that's shown.
#[test]
fn a_shortened_entry_stays_english() {
    let f = Scratch::new();
    for (i, shortened) in [false, true].into_iter().enumerate() {
        let mut stored = json!({"v":1,"kind":"access","choice":{"id":"allow_once","effect":"grant"},
            "answered_by":{"kind":"person"},"summary":"Run a command outside the sandbox",
            "said":{"summary":{"c":"run_outside_sandbox"}}});
        if shortened {
            stored["shortened"] = json!(true);
        }
        f.db().read(|conn| Ok(conn.execute(
            "INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES(?1,?2,1,?3)",
            rusqlite::params![format!("el_case_{i}"), i as i64, stored.to_string()],
        )?)).unwrap();
        let shown = &f.shown()[0];
        assert_eq!(shown.get("words").is_none(), shortened, "{shown:#}");
    }
}

#[test]
fn a_grant_that_stays_english_names_only_the_stored_name_slots() {
    let f = Scratch::new();
    let computer = "10000000000000000000000000000000";
    let fonso = "agent-cedar";
    let marker = "{agent:agent-cedar} / {agent:not-a-fonso}";
    let stored = json!({
        "v":1,"kind":"grant","choice":{"id":"approve","effect":"grant"},"answered_by":{"kind":"person"},
        "summary":format!("Notes in {marker}: read. For {{agent:{fonso}}}, on {{computer:{computer}}}."),
        "details":[
            {"label":format!("{{agent:{fonso}}}"),"value":format!("Notes in {marker} · Can read: Read notes")},
            {"label":"Computers","value":format!("{{computer:{computer}}}")},
        ],
        "said":{
            "summary":{"c":"one_permission"},
            "details":[
                {"l":{"c":"holder_fonso","v":{"fonso":{"id":fonso}}},"p":[
                    {"c":"subject","v":{"kind":"ability","subject":{"id":"notes","name":"Notes"},"place":"in","resource":{"id":"orchard","name":marker}}},
                    {"c":"can_read","v":{"what":[{"id":"read","name":"Read notes"}]}},
                ]},
                {"l":{"c":"computers"},"p":[{"c":"computers","v":{"computers":[{"id":computer}]}}]},
            ],
        },
    });
    f.db().read(|conn| Ok(conn.execute(
        "INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES('el_slots',1,1,?1)",
        [stored.to_string()],
    )?)).unwrap();
    let history = || {
        f.db()
            .history(HistoryFilter::default(), None, 1)
            .unwrap()
            .entries
            .pop()
            .unwrap()
    };
    let (mut agents, mut computers) = Default::default();
    history().collect_named(&mut agents, &mut computers);
    assert_eq!(agents, [fonso.to_owned()].into());
    assert_eq!(computers, [computer.to_owned()].into());

    let shown = history().show(&HistoryNames {
        agents: [(fonso.into(), "Cedar".into())].into(),
        ..HistoryNames::default()
    });
    assert!(shown.get("words").is_none(), "unknown computer");
    assert_eq!(
        shown["summary"],
        format!("Notes in {marker}: read. For Cedar, on Unknown computer ‹10000000›.")
    );
    assert_eq!(shown["details"][0]["value"], stored["details"][0]["value"]);
    assert_eq!(shown["details"][0]["label"], "Cedar");

    let shown = history().show(&HistoryNames {
        computers: [(computer.into(), "Study".into())].into(),
        ..HistoryNames::default()
    });
    assert_eq!(
        shown["summary"],
        format!("Notes in {marker}: read. For {fonso}, on Study.")
    );
    super::completeness::words_english::assert_entry(&shown, |_, _, _| None);
}
