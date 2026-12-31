use super::*;

const GIVEN: &str = "permissions.report_given";

fn given() -> Value {
    json!({"id":"press-1","given_at_ms":120,"scope":"this_computer","pressed":"plugin_on",
        "rows":[row("perm-1", "agent-cedar", "Cedar may use Mail")]})
}

async fn give(f: &Fixture, params: Value) {
    assert_eq!(
        ok(&f.handler, &module(), GIVEN, params).await,
        json!({"recorded":true})
    );
}

#[test]
fn report_given_is_advertised_as_a_module_command_only() {
    let wire = serde_json::to_value(ck_cingulate::manifest()).unwrap();
    assert!(wire["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .contains(&json!("history-given/v1")));
    assert_eq!(wire["operation_titles"][GIVEN], "Report permissions given");
    assert!(ck_cingulate::OPERATIONS.contains(&(GIVEN, ManagementOperationKind::Mutate)));
    assert!(
        !wire["provider_declarations"]["callosum"]["phone_operations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["name"] == GIVEN)
    );
}

#[tokio::test]
async fn report_given_accepts_only_the_modules_own_route() {
    accepts_only_the_modules_own_route(GIVEN, given()).await;
}

#[tokio::test]
async fn report_given_uses_the_press_time_and_caps_a_future_time() {
    uses_the_press_time_and_caps_a_future_time(GIVEN, "given_at_ms", given()).await;
}

#[tokio::test]
async fn report_given_rejects_bad_members_including_too_many_rows_without_writing() {
    rejects_bad_members_without_writing(GIVEN, "given_at_ms", given()).await;
}

#[tokio::test]
async fn report_given_a_failed_write_has_causes_and_can_be_retried() {
    a_failed_write_has_causes_and_can_be_retried(GIVEN, given()).await;
}

#[tokio::test]
async fn one_permission_with_words_is_always_allowed_until_taken_back() {
    let f = Fixture::open(None).await;
    let mut params = given();
    params["rows"][0]["subject_label"] = json!("Mail");
    params["rows"][0]["words"] =
        json!({"scope_label":{"code":"may_use_mail"},"subject_label":"as_written"});
    give(&f, params).await;
    let all = entries(&f, json!({})).await;
    assert_eq!(all.len(), 1);
    let one = &all[0];
    assert_eq!(one["kind"], "permission_given");
    assert_eq!(one["id"], "gv_report_plexus:press-1");
    assert_eq!(one["summary"], "Allowed · Cedar may use Mail");
    assert_eq!(
        one["choice"],
        json!({"id":"allow","effect":"grant","answer":"Always allowed","standing":true})
    );
    assert_eq!(one["answeredBy"], json!({"kind":"person"}));
    assert_eq!(one["subject"]["agentId"], "agent-cedar");
    assert_eq!(
        one["details"],
        json!([
            {"label":"Allowed with","value":"Switching the plugin on"},
            {"label":"About","value":"Mail"},
            {"label":"Permission","value":"Cedar may use Mail"},
            {"label":"Kept by","value":"Service Connections"},
            {"label":"Counts on","value":"This computer"},
        ])
    );
    let words = &one["words"];
    assert_eq!(
        words["summary"]["of"][1],
        json!({"module":"plexus","code":"may_use_mail"})
    );
    assert_eq!(words["details"][2]["value"], words["summary"]["of"][1]);
    assert_eq!(words["choice"]["answer"]["code"], "answer_always");
    assert_eq!(entries(&f, json!({"agent_id":"agent-cedar"})).await, all);
    assert!(entries(&f, json!({"agent_id":"agent-alder"}))
        .await
        .is_empty());
}

#[tokio::test]
async fn several_rows_are_counted_once_each_and_the_agent_filter_finds_every_holder() {
    let f = Fixture::open(None).await;
    let mut params = given();
    params["rows"] = json!([
        row("cedar", "agent-cedar", "Cedar may use Mail"),
        row("duplicate", "agent-cedar", "Cedar may use Mail"),
        row("birch", "agent-birch", "Birch may read Notes"),
    ]);
    params["more"] = json!(3);
    give(&f, params).await;
    let all = entries(&f, json!({})).await;
    assert_eq!(all.len(), 1);
    let one = &all[0];
    assert_eq!(one["summary"], "Allowed · Cedar may use Mail · and 4 more");
    assert_eq!(one["about"], json!(["agent-cedar", "agent-birch"]));
    assert!(one.get("subject").is_none());
    assert!(one.get("words").is_none());
    assert_eq!(
        one["details"].as_array().unwrap()[1..4],
        [
            json!({"label":"Permission","value":"Cedar may use Mail"}),
            json!({"label":"Permission","value":"Birch may read Notes"}),
            json!({"label":"Permission","value":"and 3 more"}),
        ]
    );
    for who in ["agent-birch", "agent-cedar"] {
        assert_eq!(entries(&f, json!({"agent_id":who})).await, all);
    }
}

/// One command can end permissions of several programs. Then none of them stands for all.
#[tokio::test]
async fn several_rows_name_a_holder_only_if_it_held_them_all() {
    let f = Fixture::open(None).await;
    for (i, (second, subject)) in [("garden", Some("garden")), ("orchard", None)]
        .into_iter()
        .enumerate()
    {
        let mut params = given();
        params["id"] = json!(format!("holders-{i}"));
        params["rows"] = json!([("garden", "Can read Mail"), (second, "Can read Notes")].map(
            |(name, label)| json!({"id":label,"holder":{"kind":"enrolled","name":name},"scope_label":label})
        ));
        give(&f, params).await;
        let one = &entries(&f, json!({"limit":1})).await[0];
        assert_eq!(one["subject"]["label"].as_str(), subject);
    }
}

#[tokio::test]
async fn a_mixture_of_permissions_and_denials_is_refused_as_rows() {
    let f = Fixture::open(None).await;
    let mut params = given();
    let mut rule = params["rows"][0].clone();
    rule["effect"] = json!("deny");
    for rows in [
        json!([rule, params["rows"][0]]),
        json!([params["rows"][0], rule]),
    ] {
        params["rows"] = rows;
        let reply = outcome(&f.handler, &module(), GIVEN, params.clone()).await;
        match reply {
            HandlerOutcome::Error { code, message } => {
                assert_eq!(code, "invalid_params");
                assert_eq!(
                    serde_json::from_str::<Value>(&message).unwrap(),
                    json!({"field":"rows"})
                );
            }
            other => panic!("expected a refusal for rows: {other:?}"),
        }
    }
    assert!(entries(&f, json!({})).await.is_empty());
}

#[tokio::test]
async fn one_id_in_both_reports_adds_two_entries_but_retries_add_none() {
    let f = Fixture::open(None).await;
    give(&f, given()).await;
    send(&f, &module(), report()).await;
    let first = entries(&f, json!({})).await;
    assert_eq!(
        first
            .iter()
            .map(|one| one["id"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["rm_report_plexus:press-1", "gv_report_plexus:press-1",]
    );
    let mut retry = given();
    retry["rows"][0]["scope_label"] = json!("A changed retry");
    give(&f, retry.clone()).await;
    send(&f, &module(), report()).await;
    assert_eq!(entries(&f, json!({})).await, first);
    assert_eq!(
        ok(&f.handler, &stamp("reserved:cerebellum"), GIVEN, retry).await,
        json!({"recorded":true})
    );
    assert_eq!(entries(&f, json!({})).await.len(), 3);
}

#[tokio::test]
async fn expiry_or_the_holders_lifetime_means_allowed_not_always_allowed() {
    let f = Fixture::open(None).await;
    for (id, field, value, answer) in [
        ("ends", "expires_at_ms", json!(2000), "Allowed"),
        ("no-end", "expires_at_ms", Value::Null, "Always allowed"),
        ("worker", "ends_with_holder", json!(true), "Allowed"),
        ("fonso", "ends_with_holder", json!(false), "Always allowed"),
    ] {
        let mut params = given();
        params["id"] = json!(id);
        let mut limited = params["rows"][0].clone();
        limited["id"] = json!("duplicate");
        limited[field] = value;
        params["rows"].as_array_mut().unwrap().push(limited);
        give(&f, params).await;
        let all = entries(&f, json!({})).await;
        assert_eq!(
            all[0]["choice"],
            json!({"id":"allow","effect":"grant","answer":answer,"standing":true})
        );
        assert_eq!(all[0]["summary"], "Allowed · Cedar may use Mail");
    }
}

#[tokio::test]
async fn a_denial_has_its_own_standing_entry() {
    let f = Fixture::open(None).await;
    let mut params = given();
    params["scope"] = json!("all_computers");
    params["pressed"] = json!("rule_added");
    params["rows"][0]["effect"] = json!("deny");
    params["rows"][0]["scope_label"] = json!("Cedar cannot send Mail");
    give(&f, params).await;
    let all = entries(&f, json!({"agent_id":"agent-cedar"})).await;
    let one = &all[0];
    assert_eq!(one["kind"], "denial_given");
    assert_eq!(
        one["choice"],
        json!({"id":"deny","effect":"decline","answer":"Not allowed","standing":true})
    );
    assert_eq!(
        one["summary"],
        "Set a \"Don't allow\" · Cedar cannot send Mail"
    );
    assert_eq!(
        one["details"],
        json!([
            {"label":"Set with","value":"Adding the rule"},
            {"label":"Don't allow","value":"Cedar cannot send Mail"},
            {"label":"Kept by","value":"Service Connections"},
            {"label":"Counts on","value":"All computers"},
        ])
    );
    assert!(one.get("was").is_none());
}

#[tokio::test]
async fn an_unknown_press_and_unusable_words_keep_the_plain_english_entry() {
    let f = Fixture::open(None).await;
    let mut params = given();
    params["pressed"] = json!("plugin_installed");
    params["rows"][0]["words"] = json!({"scope_label":{"code":"may_use_mail"}});
    let mut bad = row("notes", "agent-cedar", "Cedar may use Notes");
    bad["words"] = json!({"scope_label":{"written":"Different English"}});
    params["rows"].as_array_mut().unwrap().push(bad);
    give(&f, params).await;
    let all = entries(&f, json!({})).await;
    assert!(all[0].get("words").is_none());
    assert_eq!(
        all[0]["summary"],
        "Allowed · Cedar may use Mail · and 1 more"
    );
    assert_eq!(all[0]["details"].as_array().unwrap().len(), 4);
    assert_eq!(all[0]["details"][0]["label"], "Permission");
    assert_eq!(all[0]["details"][1]["value"], "Cedar may use Notes");
}

#[tokio::test]
async fn a_press_that_only_takes_away_adds_no_line_to_a_permission_given() {
    let f = Fixture::open(None).await;
    let mut params = given();
    params["pressed"] = json!("plugin_off");
    give(&f, params).await;
    let all = entries(&f, json!({})).await;
    assert_eq!(all[0]["details"][0]["label"], "Permission");
}

#[tokio::test]
async fn what_looks_like_a_marker_for_a_name_stays_as_the_module_wrote_it() {
    let f = Fixture::open(None).await;
    let label = "Cedar may use {agent:agent-cedar} on {computer:oak}";
    let mut params = given();
    params["rows"][0]["scope_label"] = json!(label);
    give(&f, params.clone()).await;
    // With this many rows an entry keeps only its English.
    params["id"] = json!("press-2");
    params["rows"]
        .as_array_mut()
        .unwrap()
        .extend((1..64).map(|i| row("more", "agent-cedar", &format!("{i}: {}", "x".repeat(400)))));
    give(&f, params).await;
    let all = entries(&f, json!({})).await;
    assert_eq!(all[0]["shortened"], true);
    assert_eq!(
        all[0]["summary"],
        format!("Allowed · {label} · and 63 more")
    );
    assert_eq!(all[1]["summary"], format!("Allowed · {label}"));
    for one in all {
        assert_eq!(one["details"][1]["value"], label);
    }
}

#[tokio::test]
async fn both_reports_show_only_a_known_place_when_the_device_is_absent() {
    let f = Fixture::open(None).await;
    let device = "0123456789abcdef0123456789abcdef";
    let sender = Stamp {
        operator_app: Some("invented-app".into()),
        ..module()
    };
    for (i, (by, expected)) in [
        (
            json!({"place":"this_computer"}),
            json!({"kind":"person","place":"this_computer"}),
        ),
        (
            json!({"place":"paired_computer"}),
            json!({"kind":"person","place":"paired_computer"}),
        ),
        (
            json!({"place":"phone"}),
            json!({"kind":"person","place":"phone"}),
        ),
        (json!({"place":"future_place"}), json!({"kind":"person"})),
        (
            json!({"place":"phone","device":device,"verified":true}),
            json!({"kind":"person","device":device,"verified":true}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        for (method, mut params) in [(METHOD, report()), (GIVEN, given())] {
            params["id"] = json!(format!("place-{i}"));
            params["by"] = by.clone();
            assert_eq!(
                ok(&f.handler, &sender, method, params).await,
                json!({"recorded":true})
            );
        }
        let all = entries(&f, json!({"limit":2})).await;
        for one in all {
            assert_eq!(one["answeredBy"], expected);
        }
    }
}

#[tokio::test]
async fn a_full_page_preserves_the_count_and_leaves_room_for_the_next_page() {
    let f = Fixture::open(None).await;
    let rows = (0..64)
        .map(|i| {
            row(
                "permission",
                "agent-cedar",
                &format!("{i}: {}", "\"".repeat(400)),
            )
        })
        .collect::<Vec<_>>();
    for i in 0..50 {
        let mut params = given();
        params["id"] = json!(format!("many-{i}"));
        params["rows"] = json!(rows);
        params["more"] = json!(6);
        give(&f, params).await;
    }
    let mut params = json!({"limit":50});
    let mut count = 0;
    loop {
        let page = ok(&f.handler, &operator(), "consent.history", params.clone()).await;
        assert!(json!({"result":page}).to_string().len() <= 256 * 1024);
        let found = page["entries"].as_array().unwrap();
        assert!((1..50).contains(&found.len()));
        for one in found {
            assert_eq!(one["id"], format!("gv_report_plexus:many-{}", 49 - count));
            assert_eq!(one["shortened"], true);
            assert!(one.get("words").is_none());
            assert!(one["summary"].as_str().unwrap().ends_with(" · and 69 more"));
            let details = one["details"].as_array().unwrap();
            let shown = details.len() - 4;
            assert!((1..64).contains(&shown));
            assert_eq!(
                details[details.len() - 3]["value"],
                format!("and {} more", 70 - shown)
            );
            assert_eq!(details[details.len() - 2]["label"], "Kept by");
            assert_eq!(details[details.len() - 1]["label"], "Counts on");
            count += 1;
        }
        let Some(next) = page.get("next_before") else {
            break;
        };
        params["before"] = next.clone();
    }
    assert_eq!(count, 50);
}

#[tokio::test]
async fn recorded_presses_of_service_connections_show_what_was_given() {
    let f = Fixture::open(None).await;
    let reports = include_str!("../fixtures/service-given-reports-v1/reports.jsonl");
    let mut calls = Vec::new();
    for line in reports.lines() {
        let report: Value = serde_json::from_str(line).unwrap();
        assert_eq!(report["method"], GIVEN);
        give(&f, report["params"].clone()).await;
        calls.push(report);
    }
    let entries = entries(&f, json!({})).await;
    let read: Vec<_> = entries
        .iter()
        .rev()
        .zip(&calls)
        .map(|(entry, call)| {
            let by = &call["params"]["by"];
            let verified = by["verified"] == true;
            let kind = match call["params"]["pressed"].as_str() {
                Some("command_line") if !verified => "command",
                _ => "person",
            };
            let mut expected = json!({"kind":kind});
            if verified {
                expected["verified"] = json!(true);
            }
            let known = if by.get("device").is_some() {
                "device"
            } else {
                "place"
            };
            expected[known] = by[known].clone();
            assert_eq!(entry["answeredBy"], expected);
            // Without words for its own texts, a row keeps the whole entry in English.
            let worded = call["params"]["rows"][0].get("words").is_some();
            assert_eq!(entry.get("words").is_some(), worded);
            let details = entry["details"].as_array().unwrap();
            (
                entry["summary"].as_str().unwrap(),
                entry["choice"]["answer"].as_str().unwrap(),
                details[0]["value"].as_str().unwrap(),
                details.last().unwrap()["value"].as_str().unwrap(),
            )
        })
        .collect();
    let rule = "Adding the rule";
    assert_eq!(
        read,
        [
            ("Allowed · Can use Notes.", "Always allowed", "Switching the plugin on", "This computer"),
            ("Allowed · Can use Docs. · and 1 more", "Always allowed", "Adding the tool server", "This computer"),
            (
                "Allowed · Cedar may use all tools in Docs without asking",
                "Always allowed",
                rule,
                "This computer"
            ),
            (
                "Set a \"Don't allow\" · No Fonso may use any tool in Sites when the destination is news.example.com",
                "Not allowed",
                rule,
                "This computer"
            ),
            ("Set a \"Don't allow\" · Birch may not use Notes", "Not allowed", rule, "All computers"),
            ("Allowed · Can search the web.", "Always allowed", "A command (who ran it isn't known)", "This computer"),
            ("Allowed · Can search the web.", "Always allowed", "Using the command line", "This computer"),
        ]
    );
}

/// The entries for what Credential Vault really sends for commands in the terminal. It
/// sends a report again until it gets an answer, so each one comes twice here.
async fn terminal_entries(reports: [&str; 4]) -> Vec<Value> {
    let f = Fixture::open(None).await;
    let vault = stamp("reserved:claustrum");
    let mut read = Vec::new();
    for recorded in reports {
        let recorded: Value = serde_json::from_str(recorded).unwrap();
        assert_eq!(recorded["reporter"]["principal"], "reserved:claustrum");
        let [report] = recorded["reports"].as_array().unwrap().as_slice() else {
            panic!("{recorded}");
        };
        let call = &report["call"];
        let method = call["method"].as_str().unwrap();
        for _ in 0..2 {
            let reply = ok(&f.handler, &vault, method, call["params"].clone()).await;
            assert_eq!(reply, report["reply"]["result"]);
        }
        let entries = entries(&f, json!({})).await;
        assert_eq!(entries.len(), read.len() + 1);
        read.push(entries[0].clone());
    }
    read
}

fn details(entry: &Value) -> Vec<(String, String)> {
    (entry["details"].as_array().unwrap().iter())
        .map(|row| ["label", "value"].map(|key| row[key].as_str().unwrap().to_owned()))
        .map(|[label, value]| (label, value))
        .collect()
}

/// Up to 0.11, Credential Vault sends the text of its list, which says "this credential".
#[tokio::test]
async fn recorded_terminal_commands_of_the_vault_show_what_changed() {
    let read = terminal_entries([
        include_str!("../fixtures/service-terminal-history-v1/given-relaxed.json"),
        include_str!("../fixtures/service-terminal-history-v1/given-verified.json"),
        include_str!("../fixtures/service-terminal-history-v1/removed-unverified.json"),
        include_str!("../fixtures/service-terminal-history-v1/removed-overflow.json"),
    ])
    .await;
    let reads = "can read the secret of this credential";
    let one = |with: [&str; 2], about: &str, on: &str| -> Vec<(String, String)> {
        [
            (with[0], with[1]),
            ("About", about),
            ("Permission", reads),
            ("Kept by", "Credential Vault"),
            (on, "This computer"),
        ]
        .map(|(label, value)| (label.into(), value.into()))
        .into()
    };
    let unknown = "A command (who ran it isn't known)";
    for (entry, summary, holder, rows) in [
        (
            &read[0],
            format!("Allowed · {reads}"),
            "notes-reader",
            one(
                ["Allowed with", unknown],
                "apikey:openai:relaxed-notes",
                "Counts on",
            ),
        ),
        (
            &read[1],
            format!("Allowed · {reads}"),
            "notes-reader",
            one(
                ["Allowed with", "Using the command line"],
                "apikey:openai:checked-notes",
                "Counts on",
            ),
        ),
        (
            &read[2],
            format!("Revoked · {reads}"),
            "notes-reader",
            one(
                ["Revoked with", unknown],
                "apikey:openai:relaxed-notes",
                "Revoked on",
            ),
        ),
    ] {
        assert_eq!(entry["summary"], summary);
        assert_eq!(entry["subject"]["label"], holder);
        assert_eq!(details(entry), rows);
    }

    // One command ended the permissions of one plugin on 66 keys, and all have the
    // same text. Each line names its key, and none is taken for a repetition.
    let many = &read[3];
    assert_eq!(
        many["summary"],
        format!("Revoked · apikey:openai:sample-47: {reads} · and 65 more")
    );
    assert_eq!(many["subject"]["label"], "notes-plugin");
    let rows = details(many);
    let (keys, rest) = rows[1..].split_at(64);
    assert!(keys.iter().all(|(label, text)| {
        label == "Permission"
            && text.starts_with("apikey:openai:sample-")
            && text.ends_with(&format!(": {reads}"))
    }));
    assert_eq!(
        keys.iter().collect::<std::collections::BTreeSet<_>>().len(),
        64
    );
    assert_eq!(rest[0], ("Permission".into(), "and 2 more".into()));
}

/// From 0.12 on, each text names its key. Then the key isn't said twice in a line.
#[tokio::test]
async fn terminal_commands_whose_texts_name_the_key_are_shown_as_they_are() {
    let read = terminal_entries([
        include_str!("../fixtures/service-terminal-history-v1.1/given-relaxed.json"),
        include_str!("../fixtures/service-terminal-history-v1.1/given-verified.json"),
        include_str!("../fixtures/service-terminal-history-v1.1/removed-unverified.json"),
        include_str!("../fixtures/service-terminal-history-v1.1/removed-overflow.json"),
    ])
    .await;
    let reads = |key: &str| format!("can read the secret of apikey:openai:{key}");
    for (entry, did, key) in [
        (&read[0], "Allowed", "relaxed-notes"),
        (&read[1], "Allowed", "checked-notes"),
        (&read[2], "Revoked", "relaxed-notes"),
    ] {
        assert_eq!(entry["summary"], format!("{did} · {}", reads(key)));
        let permission = ("Permission".into(), reads(key));
        assert!(details(entry).contains(&permission), "{entry}");
    }

    let many = &read[3];
    assert_eq!(
        many["summary"],
        format!("Revoked · {} · and 65 more", reads("sample-47"))
    );
    let rows = details(many);
    let keys: std::collections::BTreeSet<_> = (rows.iter())
        .filter(|(label, _)| label == "Permission")
        .filter_map(|(_, text)| text.strip_prefix("can read the secret of apikey:openai:sample-"))
        .collect();
    assert_eq!(keys.len(), 64);
}
