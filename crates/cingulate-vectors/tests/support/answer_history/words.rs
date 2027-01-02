//! Invented saved answers, read through the real history endpoint. Using the
//! stored form also exercises the codes and value shapes of older releases.
use super::{completeness, for_cedars_worker, for_fonso, of_worker, permission, Scene, STUDIO};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const CORPUS: &str = "answer-history-words-v1";

const COMPUTER: &str = "{computer:10000000000000000000000000000000}";
const FONSO: &str = "{agent:agent-cedar}";

fn phrase(code: &str, values: Value) -> Value {
    if values.is_null() {
        json!({"c":code})
    } else {
        json!({"c":code,"v":values})
    }
}

fn fixed(code: &str) -> Value {
    phrase(code, Value::Null)
}

fn row(label: &str, english: &str, label_words: Value, value_words: Vec<Value>) -> (Value, Value) {
    let mut words = json!({});
    if !label_words.is_null() {
        words["l"] = label_words;
    }
    if !value_words.is_empty() {
        words["p"] = json!(value_words);
    }
    (json!({"label":label,"value":english}), words)
}

fn field(label: &str, code: &str, english: &str, words: Value) -> (Value, Value) {
    let parts = (!words.is_null()).then_some(words).into_iter().collect();
    row(label, english, fixed(code), parts)
}

fn entry(kind: &str, english: &str, words: Value) -> Value {
    json!({"v":1,"kind":kind,"summary":english,"requester":"garden",
        "choice":{"id":"allow","label":"Allow","effect":"grant"},
        "answered_by":{"kind":"person"},"said":{"summary":words}})
}

fn rows(entry: &mut Value, member: &str, rows: Vec<(Value, Value)>) {
    let (english, words): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
    entry[member] = json!(english);
    entry["said"][member] = json!(words);
}

fn secret_samples() -> Vec<Value> {
    let mut result = Vec::new();
    for (summary, facts, detail, spoken, duration, duration_code, duration_english) in [
        (
            "Use \"orchard\" for example.com",
            phrase(
                "use_secret",
                json!({"secret":"orchard","places":["example.com"]}),
            ),
            "Sent only to example.com",
            vec![phrase("sent_to", json!({"places":["example.com"]}))],
            "once",
            "once",
            "Once",
        ),
        (
            "Sign in to example.com with \"orchard\"",
            phrase(
                "sign_in_with",
                json!({"secret":"orchard","places":["example.com"]}),
            ),
            "Sign in with this login · Sent only to https://example.com",
            vec![
                fixed("sign_in"),
                phrase("sent_to", json!({"places":["https://example.com"]})),
            ],
            "hour",
            "hour",
            "For an hour",
        ),
        (
            "Use \"orchard\" for sudo",
            phrase("use_secret_for_sudo", json!({"secret":"orchard"})),
            concat!(
                "Used by sudo on ",
                "{computer:10000000000000000000000000000000}"
            ),
            vec![phrase("sudo_on", json!({"computer":{"id":STUDIO}}))],
            "session",
            "day",
            "For a day",
        ),
        (
            "Use \"orchard\" for SSH to cedar@example.com",
            phrase(
                "use_secret_for_ssh",
                json!({"secret":"orchard","user":"cedar","host":"example.com"}),
            ),
            "Used by SSH for cedar@example.com:2222",
            vec![phrase(
                "ssh_for",
                json!({"user":"cedar","host":"example.com","port":2222}),
            )],
            "permanent",
            "until_revoked",
            "Until you revoke it",
        ),
    ] {
        let mut sample = entry("secret_use", summary, facts);
        sample["choice"]["duration"] = json!(duration);
        rows(
            &mut sample,
            "details",
            vec![
                row("orchard", detail, Value::Null, spoken),
                field(
                    "How long",
                    "how_long",
                    duration_english,
                    fixed(duration_code),
                ),
            ],
        );
        result.push(sample);
    }
    let mut partial = entry(
        "secret_use",
        "Use 2 saved secrets",
        phrase("use_secrets", json!({"count":2})),
    );
    partial["choice"]["partial"] = json!(true);
    for (key, secret, name) in [
        ("details", "orchard", "example.com"),
        ("refused", "garden", "garden.example.com"),
    ] {
        rows(
            &mut partial,
            key,
            vec![row(
                secret,
                &format!("Sent only to {name}"),
                Value::Null,
                vec![phrase("sent_to", json!({"places":[name]}))],
            )],
        );
    }
    result.push(partial);
    result
}

fn settings_samples() -> Vec<Value> {
    let module = json!({"id":"orchard","name":"Orchard"});
    let mut settings = entry(
        "config_plan",
        "Change settings of Orchard",
        phrase("change_settings", json!({"modules":[module]})),
    );
    let mut details = vec![field(
        "Setting",
        "setting",
        "Safety level",
        fixed("safety_level"),
    )];
    for (code, english) in [
        ("all_settings", "all settings"),
        ("module_declares", "what the module declares"),
        ("reviewed_program", "the approved program"),
        (
            "settings_file_only",
            "settings file changed; no setting changed",
        ),
        ("program_changed", "its program changed"),
    ] {
        details.push(field(
            "Setting",
            "setting",
            &format!("Orchard: {english}"),
            phrase(code, json!({"module":module})),
        ));
    }
    details.extend([
        field(
            "Setting",
            "setting",
            "Orchard: Interval (project orchard)",
            phrase(
                "setting",
                json!({"module":module,"title":"Interval","path":"interval","project":"orchard"}),
            ),
        ),
        field(
            "Setting",
            "setting",
            "Orchard: program /orchard/bin/water",
            phrase(
                "program",
                json!({"module":module,"program":"/orchard/bin/water"}),
            ),
        ),
        field("Goes back to version", "back_to_version", "12", Value::Null),
    ]);
    for (code, english) in [
        ("file_changes", "Change settings.json in /orchard"),
        (
            "file_accepted",
            "Accept settings.json in /orchard as it was then",
        ),
        (
            "file_deletion_accepted",
            "Accept that settings.json in /orchard was deleted",
        ),
    ] {
        details.push(field(
            "Settings file",
            "settings_file",
            english,
            phrase(code, json!({"file":"settings.json","folder":"/orchard"})),
        ));
    }
    rows(&mut settings, "details", details);
    let mut service = entry(
        "config_plan",
        "Change settings of the CortexKit service",
        fixed("change_service_settings"),
    );
    rows(
        &mut service,
        "details",
        vec![field(
            "Setting",
            "setting",
            "the CortexKit service",
            fixed("service_settings"),
        )],
    );
    let garden = json!({"id":"garden","name":"Garden"});
    let several = entry(
        "config_plan",
        "Change settings of Orchard, Garden",
        phrase("change_settings", json!({"modules":[module,garden]})),
    );
    vec![settings, service, several]
}

fn permission_samples() -> Vec<Value> {
    let computers = || {
        field(
            "Computers",
            "computers",
            COMPUTER,
            phrase("computers", json!({"computers":[{"id":STUDIO}]})),
        )
    };
    let actions =
        |effect: &str, name: &str| phrase(effect, json!({"what":[{"id":"action","name":name}]}));
    let mut rows_for_many = Vec::new();
    for (label, holder, place, resource, effect, action, suffix, extra) in [
        (
            FONSO,
            phrase("holder_fonso", json!({"fonso":{"id":"agent-cedar"}})),
            "in",
            "orchard",
            "can_read",
            "Read notes",
            " · Covers the Fonso and all its workers",
            vec![fixed("covers_workers")],
        ),
        (
            "orchard",
            phrase("holder_project", json!({"project":"orchard"})),
            "on",
            "example.com",
            "can_change",
            "Change notes",
            "",
            vec![],
        ),
        (
            "garden",
            phrase("holder_automation", json!({"automation":"garden"})),
            "to",
            "cedar@example.com",
            "can_send",
            "Send notes",
            " · Version 2 on {computer:10000000000000000000000000000000}",
            vec![phrase(
                "automation_version",
                json!({"version":2,"computer":{"id":STUDIO}}),
            )],
        ),
        (
            "toolbox",
            phrase("holder_package", json!({"package":"toolbox"})),
            "in",
            "orchard",
            "can_read",
            "Read notes",
            "",
            vec![],
        ),
        (
            "This computer",
            fixed("holder_computer"),
            "in",
            "orchard",
            "can_change",
            "Change notes",
            "",
            vec![],
        ),
    ] {
        let verb = effect.split_once('_').unwrap().1;
        let subject = phrase(
            "subject",
            json!({"kind":"ability","subject":{"id":"notes","name":"Notes"},"place":place,"resource":{"id":resource,"name":resource}}),
        );
        let mut words = vec![subject, actions(effect, action)];
        words.extend(extra);
        rows_for_many.push(row(
            label,
            &format!("Notes {place} {resource} · Can {verb}: {action}{suffix}"),
            holder,
            words,
        ));
    }
    rows_for_many.push(computers());
    let mut many = entry(
        "grant",
        &format!("5 permissions, on {COMPUTER}."),
        phrase(
            "permissions",
            json!({"count":5,"computers":[{"id":STUDIO}]}),
        ),
    );
    rows(&mut many, "details", rows_for_many);
    many["facts"] = json!([{"label":"Can read","value":"Read notes"},{"label":"Can change","value":"Change notes"},{"label":"Can send","value":"Send notes"}]);
    let mut one = entry(
        "grant",
        &format!("Secret orchard, sent only to example.com. For {FONSO}, on {COMPUTER}."),
        fixed("one_permission"),
    );
    rows(&mut one,"details",vec![
        row(FONSO,"Secret orchard · Can send: Use this secret · Sent only to example.com · Covers only this Fonso, not its workers",
            phrase("holder_fonso",json!({"fonso":{"id":"agent-cedar"}})),vec![phrase("subject",json!({"kind":"secret","subject":{"id":"orchard","name":"orchard"}})),actions("can_send","Use this secret"),phrase("sent_to",json!({"places":["example.com"]})),fixed("covers_fonso_only")]),
        computers(),
    ]);
    vec![many, one]
}

fn other_samples() -> Vec<Value> {
    let mut sandbox = entry(
        "sandbox_escape",
        "Run a command outside the sandbox",
        fixed("run_outside_sandbox"),
    );
    sandbox["choice"] = json!({"id":"always_programs","label":"Always let these programs run outside the sandbox","effect":"grant"});
    rows(
        &mut sandbox,
        "details",
        vec![
            field("Command", "command", "printf 'Orchard\\n'", Value::Null),
            field("Folder", "folder", "/orchard", Value::Null),
            field("What for", "what_for", "Show the inventory.", Value::Null),
            field(
                "Always allowed programs",
                "always_programs",
                "/orchard/bin/inventory",
                Value::Null,
            ),
            field("Project", "project", "/orchard", Value::Null),
            field(
                "Also in its worktrees",
                "also_in_worktrees",
                "/orchard-spring",
                Value::Null,
            ),
        ],
    );
    let mut package = entry(
        "package",
        "Install orchard v2",
        phrase("install_package", json!({"package":"orchard","version":2})),
    );
    let mut automation = entry(
        "flow_install",
        "Install the automation \"garden v2\"",
        phrase("install_automation", json!({"automation":"garden v2"})),
    );
    for (sample, title) in [
        (&mut package, "Install Orchard?"),
        (&mut automation, "Install Garden?"),
    ] {
        sample["title"] = json!(title);
        sample["said"]["card"] = json!({"title":"as_written"});
    }
    let mut enroll = entry(
        "vault_access",
        "Let the new program orchard use the vault",
        phrase("let_program_use_vault", json!({"program":"orchard"})),
    );
    rows(
        &mut enroll,
        "details",
        vec![
            field(
                "New program",
                "new_program",
                "orchard (Orchard)",
                Value::Null,
            ),
            row(
                "orchard",
                "read garden",
                Value::Null,
                vec![phrase("may_read_entry", json!({"entry":"garden"}))],
            ),
            row(
                "orchard",
                "read every entry of inventory",
                Value::Null,
                vec![phrase("may_read_category", json!({"category":"inventory"}))],
            ),
            row(
                "orchard",
                "see that garden exists",
                Value::Null,
                vec![phrase("may_see_entry", json!({"entry":"garden"}))],
            ),
            row(
                "orchard",
                "see every entry of inventory",
                Value::Null,
                vec![phrase("may_see_category", json!({"category":"inventory"}))],
            ),
        ],
    );
    let mut access = entry(
        "vault_access",
        "Give orchard more access to the vault",
        phrase("give_program_more_access", json!({"program":"orchard"})),
    );
    access["choice"] = json!({"id":"decline","label":"Don't allow","effect":"decline"});
    rows(
        &mut access,
        "details",
        vec![row(
            "orchard",
            "read garden",
            Value::Null,
            vec![phrase("may_read_entry", json!({"entry":"garden"}))],
        )],
    );
    let recovery = entry(
        "vault_recovery_passkey",
        &format!("Make a recovery passkey file for {COMPUTER}"),
        phrase("recovery_file", json!({"computer":{"id":STUDIO}})),
    );
    // The filing route for this request is only available on macOS, but its
    // answers can be restored and read on any computer.
    let mut macos = entry(
        "macos_permission",
        "Let Garden access /orchard",
        phrase(
            "let_program_use_folder",
            json!({"program":"Garden","folder":"/orchard"}),
        ),
    );
    macos["title"] = json!("macOS permission");
    macos["prompt"] = json!("Garden needs macOS permission to access /orchard");
    macos["choice"] = json!({"id":"deny","label":"Don't allow","effect":"decline"});
    rows(
        &mut macos,
        "facts",
        vec![
            field("Folder", "folder", "/orchard", Value::Null),
            field(
                "Reason",
                "reason",
                "Choose Orchard in Settings.",
                Value::Null,
            ),
        ],
    );
    vec![
        sandbox, package, automation, enroll, access, recovery, macos,
    ]
}

async fn from_archive() -> Value {
    let mut scene = Scene::start().await;
    let samples: Vec<_> = other_samples()
        .into_iter()
        .chain(secret_samples())
        .chain(settings_samples())
        .chain(permission_samples())
        .collect();
    let db = scene.f.sql();
    for (i, sample) in samples.iter().enumerate() {
        db.execute("INSERT INTO answer_history(elicitation_id,answered_at_ms,by_person,entry_json) VALUES(?1,?2,1,?3)",
            rusqlite::params![format!("el_orchard_{i}"),super::DAY_1 + i as i64,sample.to_string()]).unwrap();
    }
    drop(db);
    scene.read("saved answers", "phone", json!({})).await;
    json!({"case":"saved-answers","steps":scene.steps})
}

async fn permission_requests() -> Value {
    let mut scene = Scene::start().await;
    let asker = for_fonso("aft", Some("agent-cedar"));
    let mut hour = 1;
    for (operation, paths, command) in [
        ("read", vec!["/orchard/inventory"], None),
        ("read", vec!["/orchard/inventory", "/orchard/plan"], None),
        (
            "read",
            vec![r"C:\orchard\inventory", r"D:\garden\plan"],
            None,
        ),
        ("read", vec![], None),
        ("write", vec!["/orchard/inventory"], None),
        ("write", vec!["/orchard/inventory", "/orchard/plan"], None),
        (
            "write",
            vec![r"C:\orchard\inventory", r"D:\garden\plan"],
            None,
        ),
        ("write", vec![], None),
        ("exec", vec!["/orchard"], Some("printf 'Orchard\\n'")),
        (
            "exec",
            vec!["/orchard"],
            Some("printf 'Orchard\\n'\nprintf 'Garden\\n'"),
        ),
    ] {
        let mut filing = permission(&format!("garden-{hour}"), operation, "/orchard", command);
        filing["paths"] = json!(paths);
        filing["words"] = json!({"reason":"as_written"});
        filing["reason"] = json!("Review {agent:agent-cedar} before the garden opens.");
        let id = scene.file(1, hour, &asker, filing).await;
        scene.answer("computer", &id, "allow_once", json!({})).await;
        hour += 1;
    }
    let mut worker = of_worker("worker-garden", "read", "/orchard/inventory");
    worker["words"] = json!({"reason":"as_written"});
    worker["pattern"] = json!("*");
    let id = scene.file(1, hour, &for_cedars_worker("aft"), worker).await;
    scene.cedar_answers(&id, "escalate").await;
    scene
        .answer("computer", &id, "allow_scope", json!({}))
        .await;

    for (offset, id, label) in [
        (1, "allow_run", "Allow the rest of this run"),
        (2, "allow_scope", "Allow for this task"),
    ] {
        let mut card = super::browser("Water the garden", "Use the saved plan?", "example.com");
        card["options"][0] = json!({"id":id,"label":label,"effect":"grant"});
        card["words"] = json!({"title":"as_written","prompt":"as_written","target":{"label":"as_written"},
            "facts":[{"label":"as_written","value":"as_written"}],"options":{(id):{"label":"as_written"},"deny":{"label":"as_written"}}});
        let filed = scene
            .file(
                1,
                hour + offset,
                &for_fonso("cerebellum", Some("agent-cedar")),
                card,
            )
            .await;
        scene.answer("computer", &filed, id, json!({})).await;
    }
    let reply = scene.read("permission requests", "phone", json!({})).await;
    assert!(reply
        .to_string()
        .contains("Review {agent:agent-cedar} before the garden opens."));
    scene.finish("permission-requests")
}

fn phrases(value: &Value, found: &mut BTreeSet<String>) {
    match value {
        Value::Array(values) => values.iter().for_each(|value| phrases(value, found)),
        Value::Object(object) => {
            if value["module"] == "cingulate" {
                found.insert(value["code"].as_str().unwrap().to_owned());
            } else {
                object.values().for_each(|value| phrases(value, found));
            }
        }
        _ => {}
    }
}

pub(super) fn filed_english(module: &str, code: &str, v: &Value) -> Option<String> {
    match (module, code) {
        ("orchard-tools", "read_notes") => Some("Read the orchard notes.".into()),
        ("cerebellum", "calendars") if v["count"] == 1 => Some("Calendar: 1 calendar".into()),
        ("cerebellum", "calendars") => Some(format!("Calendar: {} calendars", v["count"])),
        ("orchard-tools", "send_notes") => Some("Send the orchard notes.".into()),
        ("orchard-tools", "read_notes_in") => Some(read_notes_in(v["places"].as_str().unwrap())),
        ("plexus", "may_use_map") => Some(format!("{} may use Maps", v["fonso"]["name"].as_str()?)),
        ("cingulate-grant", _) => {
            let cortexkit_causes::Text::Phrase(phrase) =
                cortexkit_causes::Text::from_json(&json!({"module":module,"code":code,"values":v}))
                    .ok()?
            else {
                return None;
            };
            Some(deny_english::english(&phrase))
        }
        _ => None,
    }
}

#[path = "../deny_english.rs"]
mod deny_english;

fn read_notes_in(places: &str) -> String {
    format!("Read the orchard notes in {places}.")
}

async fn reported() -> Value {
    let mut scene = Scene::start().await;
    scene
        .remove(
            "remove a row without labels",
            json!({"module":"plexus","id":"unnamed"}),
            true,
        )
        .await;
    for (i, pressed) in [
        "plugin_off",
        "server_removed",
        "server_change_accepted",
        "ability_off",
        "ability_reduced",
        "command_line",
    ]
    .into_iter()
    .enumerate()
    {
        scene.f.clock.set(super::DAY_1 + (i + 1) as i64 * 1000);
        let project = json!({"kind":"project","project_root":"/orchard/garden"});
        let reader = json!({"id":"r","scope_label":"Read the orchard notes.","subject_label":"Orchard notes","holder":project,
            "words":{"scope_label":{"code":"read_notes"}, "subject_label":"as_written"}});
        let writer = json!({"id":"w","effect":"deny","scope_label":"Send the orchard notes.","holder":{"kind":"operator"},
            "words":{"scope_label":{"module":"orchard-tools","code":"send_notes"}}});
        let (rows, more) = if i == 2 {
            (vec![reader, writer], Some(2))
        } else if i % 2 == 0 {
            (vec![reader], None)
        } else {
            (vec![writer], None)
        };
        let mut params = json!({"id":format!("press-{i}"),"removed_at_ms":ck_cingulate::Clock::now_ms(&*scene.f.clock),
            "scope":if i == 4 { "all_computers" } else { "this_computer" },"pressed":pressed,"rows":rows});
        if let Some(more) = more {
            params["more"] = json!(more);
        }
        let reply = scene
            .call(pressed, "orchard", "permissions.report_removed", params)
            .await;
        assert_eq!(reply["result"]["recorded"], true, "{reply}");
    }
    // The English titles of these are cut to one line, and their words say all of it.
    let places = (1..=12)
        .map(|n| format!("garden-{n:02}"))
        .collect::<Vec<_>>()
        .join(", ");
    for (i, more) in [None, Some(3)].into_iter().enumerate() {
        scene.f.clock.set(super::DAY_1 + (i + 7) as i64 * 1000);
        let row = json!({"id":"long","scope_label":read_notes_in(&places),"holder":{"kind":"operator"},
            "words":{"scope_label":{"code":"read_notes_in","values":{"places":places}}}});
        let mut params = json!({"id":format!("long-{i}"),"removed_at_ms":ck_cingulate::Clock::now_ms(&*scene.f.clock),
            "scope":"this_computer","pressed":"plugin_off","rows":[row]});
        if let Some(more) = more {
            params["more"] = json!(more);
        }
        let reply = scene
            .call(
                "a long sentence",
                "orchard",
                "permissions.report_removed",
                params,
            )
            .await;
        assert_eq!(reply["result"]["recorded"], true, "{reply}");
    }
    let result = scene
        .read("the ended permissions", "phone", json!({}))
        .await;
    let entries = result["result"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 9);
    assert!(entries[0]["summary"]
        .as_str()
        .unwrap()
        .ends_with("… · and 3 more"));
    assert!(entries[1]["summary"].as_str().unwrap().ends_with('…'));
    assert!(
        entries.iter().all(|entry| entry["words"].is_object()),
        "{entries:#?}"
    );
    scene.finish("reported")
}

/// A card that warned the person before they answered.
async fn warned() -> Value {
    let mut scene = Scene::start().await;
    let mut card = super::browser("Update the watering plan?", "It runs again.", "example.com");
    card["kind"] = json!("package");
    card["package"] = json!({"package":"watering-plan","version":2,"code_hash":"ab".repeat(32),
        "script":"echo water","manifest_json":"{}"});
    card["warnings"] = json!(["You removed this plan before."]);
    let (allow, deny) = (
        card["options"][0]["id"].clone(),
        card["options"][1]["id"].clone(),
    );
    card["words"] = json!({"title":"as_written","prompt":"as_written","target":{"label":"as_written"},
        "facts":[{"label":"as_written","value":"as_written"}],"warnings":["as_written"],
        "options":{(allow.as_str().unwrap()):{"label":"as_written"},(deny.as_str().unwrap()):{"label":"as_written"}}});
    let asker = for_fonso("basal", Some("agent-cedar"));
    let id = scene.file(1, 1, &asker, card).await;
    let allow = allow.as_str().unwrap().to_owned();
    scene.answer("computer", &id, &allow, json!({})).await;
    scene
        .read("a card with a warning", "phone", json!({}))
        .await;
    scene.finish("warned")
}

/// Each published new code has to occur in an actual reply, not only in the
/// archived input. Rendering the replies checks the values as well as the codes.
pub async fn generate() -> Vec<(String, Vec<u8>)> {
    let deletion = {
        let mut scene = Scene::start().await;
        scene
            .call(
                "delete the history",
                "phone",
                "consent.history_delete",
                json!({"userPresence":"verified"}),
            )
            .await;
        scene.read("after deletion", "phone", json!({})).await;
        scene.finish("deletion")
    };
    let cases = [
        ("saved-answers.json", from_archive().await),
        ("permission-requests.json", permission_requests().await),
        ("removed.json", super::removed().await),
        ("reported.json", reported().await),
        ("lifted.json", super::given::case().await),
        ("deleted.json", deletion),
        ("warned.json", warned().await),
    ];
    let mut found = BTreeSet::new();
    for (name, case) in &cases {
        for entry in case["steps"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|step| step["reply"]["result"]["entries"].as_array())
            .flatten()
        {
            let english_only = match entry["kind"].as_str().unwrap() {
                "permission_removed" if *name == "removed.json" => {
                    Some("module didn't supply row words")
                }
                "macos_permission" => Some("macOS card, no longer answered here"),
                _ => None,
            };
            if let Some(reason) = english_only {
                assert!(
                    entry.get("words").is_none(),
                    "{reason} must stay in English"
                );
            } else {
                assert!(
                    entry["words"].is_object(),
                    "{}: {entry:#}",
                    entry["summary"]
                );
                completeness::words_english::assert_entry(entry, filed_english);
                phrases(&entry["words"], &mut found);
            }
        }
    }
    // The transfer corpus carries the real history projection with a named
    // reader and independently checks it against its generator.
    let transfer = crate::support::vector("vault-recovery-transfer-served-v1", "phone-wins.json");
    let entries = transfer["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case"] == "eligible-phone-history")
        .unwrap()["reply"]["result"]["entries"]
        .as_array()
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["kind"], "vault_recovery_transfer");
    phrases(&entries[0]["words"], &mut found);
    // The allowed card's history lists arguments; the declined card's history says "none".
    let program: Value = serde_json::from_slice(
        &std::fs::read(crate::support::corpus("secret-program-input-v1").join("routes.json"))
            .unwrap(),
    )
    .unwrap();
    for history in ["history", "declineHistory"] {
        let entries = program["paired-phone"][history]["reply"]["result"]["entries"]
            .as_array()
            .unwrap();
        assert_eq!(entries.len(), 1);
        completeness::words_english::assert_entry(&entries[0], filed_english);
        phrases(&entries[0]["words"], &mut found);
    }
    // The reports have their own corpus, checked against the real handler.
    for file in [
        "plugin-on.json",
        "server-added.json",
        "denial-here.json",
        "denial-everywhere-without-by.json",
        "ends-with-holder.json",
        "calendar-swap.json",
        "more-choices.json",
        "read-and-write.json",
    ] {
        let report: Value = serde_json::from_slice(
            &std::fs::read(crate::support::corpus("history-given-v1").join(file)).unwrap(),
        )
        .unwrap();
        let entries = report["history"]["reply"]["result"]["entries"]
            .as_array()
            .unwrap();
        for entry in entries
            .iter()
            .filter(|entry| entry["kind"] != "permission_removed")
        {
            completeness::words_english::assert_entry(entry, filed_english);
            phrases(&entry["words"], &mut found);
        }
    }
    let narrowed = crate::support::sample("history-removals-v1", "only-read.json");
    let entries = narrowed["history"]["reply"]["result"]["entries"]
        .as_array()
        .unwrap();
    assert_eq!(entries.len(), 1);
    completeness::words_english::assert_entry(&entries[0], filed_english);
    phrases(&entries[0]["words"], &mut found);
    let previous: Value = serde_json::from_str(include_str!(
        "../../../../ck-cingulate/tests/causes-last-release.json"
    ))
    .unwrap();
    let released: BTreeSet<_> = previous["phrases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["code"].as_str().unwrap())
        .collect();
    let published: Value = serde_json::from_str(&ck_cingulate::causes::list().to_json()).unwrap();
    let catalogue = published["phrases"].as_array().unwrap();
    let codes: BTreeSet<_> = catalogue
        .iter()
        .map(|phrase| phrase["code"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        found.difference(&codes).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "history samples use unpublished codes"
    );
    let new: BTreeSet<_> = catalogue
        .iter()
        // History uses titles for its summaries, values for answers and values
        // and labels for its rows. The live card questions and buttons are not
        // part of this set, even when they were added after the release.
        .filter(|phrase| {
            let code = phrase["code"].as_str().unwrap();
            code.starts_with("history_") || matches!(phrase["as"].as_str(), Some("label" | "value"))
        })
        .map(|p| p["code"].as_str().unwrap())
        .filter(|code| !released.contains(code))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        new.difference(&found).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "new codes without a history sample"
    );
    cases
        .into_iter()
        .map(|(name, case)| {
            let mut bytes = serde_json::to_vec_pretty(&case).unwrap();
            bytes.push(b'\n');
            (name.to_owned(), bytes)
        })
        .collect()
}
