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

/// The card's `warnings` stand before its `facts` in the entry, each with the words that
/// were filed for it. The digest of the code is left out, and the words of the rows after
/// it must not shift.
#[test]
fn history_shows_what_the_card_warned_of_first() {
    let f = Scratch::new();
    let mut body = sample("automation-file");
    body["facts"] = json!([
        {"label":"Code digest","value":"ab".repeat(32)}, {"label":"Site","value":"example.com"}
    ]);
    body["words"]["facts"] = json!([
        {"label":{"code":"code_digest"},"value":"as_written"},
        {"label":{"code":"site"},"value":"as_written"}
    ]);
    let id = f.file(body.clone());
    let choice = body["options"][0]["id"].as_str().unwrap();
    f.answer(&id, choice, 1001).unwrap();
    let shown = &f.shown()[0];
    assert_eq!(
        shown["facts"],
        json!([
            {"label":"Warning","value":body["warnings"][0]},
            {"label":"Site","value":"example.com"}
        ])
    );
    let words = &shown["words"]["facts"];
    assert_eq!(
        words[0]["label"],
        json!({"module":"cingulate","code":"warning"})
    );
    assert_eq!(
        words[0]["value"]["code"],
        body["words"]["warnings"][0]["code"]
    );
    assert_ne!(words[0]["value"]["module"], "cingulate");
    assert_eq!(words[1]["label"]["code"], "site");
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
    // A cleaned text can stand beside a filed value that wasn't cleaned.
    let mut hidden_value = base.clone();
    hidden_value["said"]["card"]["reason"] =
        json!({"code":"reason","values":{"path":"inv\u{202e}entory"}});
    let mut another_row = base.clone();
    another_row["said"]["facts"] = json!([{"l":{"c":"reason"}},{"l":{"c":"command"}}]);
    for (i, (reason, saved)) in [
        ("valid", base),
        ("older permission without filed reason", previous),
        ("hidden character", hidden),
        ("name exceeds phrase bounds", too_long),
        ("unknown computer", missing_name),
        ("hidden character in a value", hidden_value),
        ("facts for another row", another_row),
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

/// An app writes the name of one module or one computer itself. For several there is no
/// such value, so it gets the names as a text, or only the words.
#[test]
fn one_module_and_one_computer_are_values_and_several_are_not() {
    let f = Scratch::new();
    let shown = |i: i64, stored: Value| {
        f.db().read(|conn| Ok(conn.execute(
            "INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES(?1,?2,1,?3)",
            rusqlite::params![format!("el_case_{i}"), i, stored.to_string()],
        )?)).unwrap();
        f.db()
            .history(HistoryFilter::default(), None, 1)
            .unwrap()
            .entries
            .pop()
            .unwrap()
            .show(&HistoryNames {
                computers: [("1".into(), "Studio".into()), ("2".into(), "Laptop".into())].into(),
                ..HistoryNames::default()
            })["words"]
            .clone()
    };
    let (orchard, garden) = (
        json!({"id":"orchard","name":"Orchard"}),
        json!({"id":"garden","name":"Garden"}),
    );
    let settings = |english: &str, modules: Value| {
        json!({"v":1,"kind":"config_plan","choice":{"id":"approve","effect":"choose"},
            "answered_by":{"kind":"person"},"summary":english,
            "said":{"summary":{"c":"change_settings","v":{"modules":modules}}}})
    };
    let one = shown(1, settings("Change settings of Orchard", json!([orchard])));
    assert_eq!(one["summary"]["code"], "history_change_settings");
    assert_eq!(one["summary"]["values"], json!({"module":orchard}));
    let two = shown(
        2,
        settings(
            "Change settings of Orchard, Garden",
            json!([orchard, garden]),
        ),
    );
    assert_eq!(two["summary"]["code"], "history_change_settings_of_several");
    assert_eq!(
        two["summary"]["values"],
        json!({"modules":"Orchard, Garden"})
    );

    let grant = |ids: &[&str]| {
        let computers: Vec<_> = ids.iter().map(|id| json!({"id":id})).collect();
        let english: Vec<_> = ids.iter().map(|id| format!("{{computer:{id}}}")).collect();
        json!({"v":1,"kind":"grant","choice":{"id":"approve","effect":"grant"},
        "answered_by":{"kind":"person"},
        "summary":if ids.len() == 1 {
            format!("Notes. For the whole computer, on {}.", english[0])
        } else {
            format!("Notes. For the whole computer, on {} computers.", ids.len())
        },
        "details":[{"label":"This computer","value":"Notes"},
            {"label":"Computers","value":english.join(", ")}],
        "said":{"summary":{"c":"one_permission"},"details":[
            {"l":{"c":"holder_computer"},
                "p":[{"c":"subject","v":{"kind":"ability","subject":{"id":"notes","name":"Notes"}}}]},
            {"l":{"c":"computers"},"p":[{"c":"computers","v":{"computers":computers}}]},
        ]}})
    };
    let one = shown(3, grant(&["1"]));
    assert_eq!(
        one["details"][0]["label"]["values"],
        json!({"computer":{"id":"1","name":"Studio"}})
    );
    let two = shown(4, grant(&["1", "2"]));
    assert_eq!(
        two["details"][0]["label"],
        json!({"module":"cingulate","code":"holder_computer"})
    );
}

/// A Fonso's name is looked up when the history is read. One with a character that
/// nobody sees is shown as it is, but no phrase vouches for it.
#[test]
fn a_name_with_a_hidden_character_leaves_the_entry_english() {
    let f = Scratch::new();
    let stored = json!({"v":1,"kind":"grant","choice":{"id":"approve","effect":"grant"},
        "answered_by":{"kind":"person"},
        "summary":"2 permissions for 1 Fonso, on 2 computers.",
        "details":[{"label":"{agent:agent-cedar}","value":"Notes"}],
        "said":{"summary":{"c":"permissions","v":{"count":2,"fonsos":1,"computers":[{"id":"1"},{"id":"2"}]}},
            "details":[{"l":{"c":"holder_fonso","v":{"fonso":{"id":"agent-cedar"}}},
                "p":[{"c":"subject","v":{"kind":"ability","subject":{"id":"notes","name":"Notes"}}}]}]}});
    f.db().read(|conn| Ok(conn.execute(
        "INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES('el_case',1,1,?1)",
        [stored.to_string()],
    )?)).unwrap();
    for (name, translated) in [("Cedar", true), ("Ce\u{202e}dar", false)] {
        let shown = f
            .db()
            .history(HistoryFilter::default(), None, 1)
            .unwrap()
            .entries
            .pop()
            .unwrap()
            .show(&HistoryNames {
                agents: [("agent-cedar".into(), name.into())].into(),
                ..HistoryNames::default()
            });
        assert_eq!(shown["details"][0]["label"], name);
        assert_eq!(shown.get("words").is_some(), translated, "{shown:#}");
    }
}

/// Some texts were worded differently up to 0.90.0. Their entries keep the English that
/// they were stored with, and an app gets the same phrases for both.
#[test]
fn an_entry_with_the_older_english_keeps_it_and_has_the_same_words() {
    let f = Scratch::new();
    let file = json!({"file":"settings.json","folder":"/garden"});
    let settings = |rows: [&str; 4]| {
        let label = |i: usize| if i == 0 { "Setting" } else { "Settings file" };
        let details: Vec<_> = (rows.iter().enumerate())
            .map(|(i, english)| json!({"label":label(i),"value":english}))
            .collect();
        json!({"v":1,"kind":"config_plan","choice":{"id":"decline","effect":"decline"},
        "answered_by":{"kind":"person"},"summary":"Change settings of Orchard",
        "details":details,
        "said":{"summary":{"c":"change_settings","v":{"modules":[{"id":"orchard","name":"Orchard"}]}},
            "details":[
                {"l":{"c":"setting"},"p":[{"c":"reviewed_program","v":{"module":{"id":"orchard","name":"Orchard"}}}]},
                {"l":{"c":"settings_file"},"p":[{"c":"file_changes","v":file}]},
                {"l":{"c":"settings_file"},"p":[{"c":"file_accepted","v":file}]},
                {"l":{"c":"settings_file"},"p":[{"c":"file_deletion_accepted","v":file}]},
            ]}})
    };
    let files = |english: &str, folder: Value| {
        let mut values = json!({"operation":"change","count":3});
        if !folder.is_null() {
            values["folder"] = folder;
        }
        json!({"v":1,"kind":"tool_permission","requester":"reserved:aft","summary":english,
            "choice":{"id":"allow_once","effect":"grant"},"answered_by":{"kind":"person"},
            "facts":[{"label":"Reason","value":"Water the garden."}],
            "said":{"summary":{"c":"use_files","v":values},"facts":[{"l":{"c":"reason"}}],
                "card":{"reason":"as_written"}}})
    };
    let grant = |kind: &str, english: &str| {
        let code = format!("holder_{kind}");
        json!({"v":1,"kind":"grant","choice":{"id":"approve","effect":"grant"},
        "answered_by":{"kind":"person"},"summary":english,
        "details":[{"label":"garden","value":"Notes"},{"label":"Computers","value":"{computer:1}, {computer:2}"}],
        "said":{"summary":{"c":"one_permission"},"details":[
            {"l":{"c":code,"v":{kind:"garden"}},
                "p":[{"c":"subject","v":{"kind":"ability","subject":{"id":"notes","name":"Notes"}}}]},
            {"l":{"c":"computers"},"p":[{"c":"computers","v":{"computers":[{"id":"1"},{"id":"2"}]}}]},
        ]}})
    };
    let pairs = [
        (
            settings([
                "Orchard: the reviewed program",
                "Changes settings.json in /garden",
                "Accepts settings.json in /garden as it is now",
                "Accepts that settings.json in /garden was deleted",
            ]),
            settings([
                "Orchard: the approved program",
                "Change settings.json in /garden",
                "Accept settings.json in /garden as it was then",
                "Accept that settings.json in /garden was deleted",
            ]),
        ),
        (
            files("Change 3 files under /garden", json!("/garden")),
            files("Change 3 files or folders in /garden", json!("/garden")),
        ),
        (
            files("Change 3 files", Value::Null),
            files("Change 3 files or folders", Value::Null),
        ),
        (
            grant("project", "Notes. For garden, on 2 computers."),
            grant("project", "Notes. For the project garden, on 2 computers."),
        ),
        (
            grant("package", "Notes. For garden, on 2 computers."),
            grant("package", "Notes. For the package garden, on 2 computers."),
        ),
    ];
    for (i, (older, newer)) in pairs.into_iter().enumerate() {
        let shown = [older, newer].map(|stored| {
            f.db().read(|conn| Ok(conn.execute(
                "INSERT OR REPLACE INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES('el_case',?1,1,?2)",
                rusqlite::params![i as i64, stored.to_string()],
            )?)).unwrap();
            let page = f.db().history(HistoryFilter::default(), None, 1).unwrap();
            let shown = page.entries.into_iter().next().unwrap().show(&HistoryNames {
                computers: [("1".into(), "Studio".into()), ("2".into(), "Laptop".into())].into(),
                ..HistoryNames::default()
            });
            assert_eq!(shown["summary"], stored["summary"]);
            if stored["kind"] == "config_plan" {
                assert_eq!(shown["details"], stored["details"]);
            }
            shown
        });
        let [older, newer] = shown;
        assert!(older["words"].is_object(), "{older:#}");
        assert_eq!(older["words"], newer["words"]);
        super::completeness::words_english::assert_entry(&newer, |_, _, _| None);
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
