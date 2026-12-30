use std::{fs, path::Path};

use ck_cingulate::Stamp;
use cortexkit_causes::Text;
use serde_json::{json, Value};
use subc_protocol::scope::ScopeKind;

use crate::{
    answer_history::completeness::permission_english as history,
    card_words::{exchange, get, permission, recorded, result, CORPUS},
    support::{corpus, operator, worker, Fixture},
};

pub(super) fn own_kind(card: &Value) -> bool {
    matches!(
        card["kind"].as_str(),
        Some("tool_permission" | "macos_permission" | "sandbox_escape")
    )
}

fn str_at<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("expected string {key}: {value}"))
}

/// English templates for the app's permission phrases, independent of the
/// card builder. A translator needs to say exactly what the original says.
fn english(phrase: &Value) -> String {
    assert_eq!(phrase["module"], "cingulate", "{phrase}");
    let listed = ck_cingulate::causes::list().allows_text(&Text::from_json(phrase).unwrap());
    assert!(listed.is_ok(), "{phrase}: {listed:?}");
    let values = &phrase["values"];
    let get = |key| str_at(values, key);
    let code = str_at(phrase, "code");
    if let Some(label) = history::label(code) {
        assert!(phrase.get("values").is_none(), "{phrase}");
        return label.into();
    }
    if let Some(value) = history::value(code, values) {
        return value;
    }
    let worker = code.strip_prefix("a_worker_");
    let code = worker.unwrap_or(code);
    let actor = || {
        if worker.is_some() {
            assert!(values.get("who").is_none() && values.get("asker").is_none());
            return format!("One of {}'s workers", get("lead"));
        }
        let who = get("who");
        assert_eq!(values.get("asker").is_some(), who == "named");
        assert!(values.get("lead").is_none());
        match who {
            "named" => get("asker").to_owned(),
            "unnamed" => "A Fonso".into(),
            "session" => "A quick session".into(),
            _ => panic!("bad who: {phrase}"),
        }
    };
    let fixed = match code {
        "fonso_permission" => "Fonso permission",
        "worker_permission" => "Worker permission",
        "session_permission" => "Session permission",
        "macos_permission" => "macOS permission",
        "fonso_note" => "Fonso's note",
        "allow_once" => "Allow once",
        "do_not_allow" => "Don't allow",
        "run_one_command_outside_sandbox" => "Run one command outside the sandbox?",
        "shell_command" => "Shell command",
        "run_once" => "Run once",
        "do_not_run" => "Don't run",
        "always_allow_programs" => "Always allow these programs for this project",
        "always_let_programs_run_outside" => "Always let these programs run outside the sandbox in this project",
        "command_not_read_in_full" => "AFT couldn't read every part of this command, so it may use files that aren't shown here.",
        _ => "",
    };
    if !fixed.is_empty() {
        assert!(phrase.get("values").is_none(), "{phrase}");
        return fixed.into();
    }
    match code {
        "program_needs_folder" => format!(
            "{} needs macOS permission to access {}",
            get("program"),
            get("folder")
        ),
        "runs_outside_sandbox_level" => format!(
            "Runs outside the “{}” sandbox, with full access to your logins and files.",
            match get("level") {
                "credentials" => "Credentials only",
                "standard" => "Standard",
                "strict" => "Strict",
                other => panic!("unknown level: {other}"),
            },
        ),
        "wants_to_run" => format!("{} wants to run: {}", actor(), get("command")),
        _ if code.starts_with("wants_to_") => {
            let code = code.strip_prefix("wants_to_").unwrap();
            let (verb, scope) = code.split_once('_').unwrap_or((code, ""));
            assert!(matches!(verb, "read" | "change"));
            let count = &values["count"];
            let what = match scope {
                "" => get("path").into(),
                "in" => format!("{count} files or folders in {}", get("folder")),
                "unnamed_file" => {
                    "a file, but didn't say which one. Only allow it if you expected this.".into()
                }
                "these" => {
                    let paths = values["paths"]["names"].as_array().unwrap();
                    assert_eq!(count.as_u64().unwrap() as usize, paths.len());
                    assert_eq!(*count, values["paths"]["total"]);
                    assert!(paths.len() <= 20);
                    let paths: Vec<_> = paths.iter().map(|path| path.as_str().unwrap()).collect();
                    let (last, first) = paths.split_last().unwrap();
                    format!("{count} files or folders: {} and {last}", first.join(", "))
                }
                _ => panic!("unknown prompt {phrase}"),
            };
            format!("{} wants to {verb} {what}", actor())
        }
        _ => {
            let lasting = code.strip_prefix("always_allow_");
            let scope = lasting
                .or_else(|| code.strip_prefix("until_worker_ends_"))
                .unwrap_or_else(|| panic!("unknown phrase {phrase}"));
            let what = match scope {
                "reading" => format!("reading {}", get("file")),
                "reading_everything_in" => format!("reading everything in {}", get("folder")),
                "changes" => format!("changes to {}", get("file")),
                "changes_to_everything_in" => format!("changes to everything in {}", get("folder")),
                "reading_covered" => "reading everything under “Covers”".into(),
                "changes_covered" => "changes to everything under “Covers”".into(),
                _ => panic!("unknown button {phrase}"),
            };
            if lasting.is_some() {
                format!("Always allow {what}")
            } else {
                format!("Until this worker ends, allow {what}")
            }
        }
    }
}

fn equal_text(words: &Value, text: &Value, source: &str) {
    assert_eq!(english(words), text.as_str().unwrap(), "{source}: {words}");
}

fn equal_filed_text(words: &Value, text: &Value, source: &str) {
    let english = filed_english(words, source);
    assert_eq!(english, text.as_str().unwrap(), "{source}: {words}");
}

fn filed_english(words: &Value, source: &str) -> String {
    if words["join"] == "sentences" {
        let sentences = words["of"].as_array().unwrap().iter();
        return sentences
            .map(|words| filed_english(words, source))
            .collect::<Vec<_>>()
            .join(" ");
    }
    match str_at(words, "code") {
        "read_inventory" => "Read the inventory.".to_owned(),
        "list_orchard" => "List the orchard folder.".to_owned(),
        "open_system_settings" => "Open System Settings.".to_owned(),
        "only_this_program_runs_outside" => {
            "Only this program runs outside the sandbox. The rest of the command stays inside."
                .to_owned()
        }
        "sandbox_escape_agent_writable" => {
            "You're asked each time, because a Fonso could change a program that this command may start."
                .to_owned()
        }
        "skip_report" => format!("Skip the {}.", str_at(&words["values"], "report")),
        code => panic!("unknown filed phrase {code}: {source}"),
    }
}

fn check_card(card: &Value, source: &str, can_have_filed_words: bool) {
    // Older permission samples did not file words. Two new file samples are
    // English-only as well: one has no filed words, one has a multiline path.
    if card["kind"] != "sandbox_escape"
        && (!can_have_filed_words
            || matches!(
                card["callKey"].as_str(),
                Some("unworded-file" | "line-break-path")
            ))
    {
        assert!(card.get("words").is_none(), "{source}: {card}");
        return;
    }
    // The filer sent a note without its facts, so the whole card is in English.
    if card.pointer("/sandboxEscape/call_key") == Some(&json!("sample-command-note-in-english")) {
        assert!(card.get("words").is_none(), "{source}: {card}");
        return;
    }
    let words = card
        .get("words")
        .unwrap_or_else(|| panic!("missing words: {source}: {card}"));
    let mut keys = 3;
    for field in ["title", "prompt"] {
        equal_text(&words[field], &card[field], source);
    }
    if let Some(facts) = card["facts"].as_array().filter(|facts| !facts.is_empty()) {
        keys += 1;
        let word_facts = words["facts"]
            .as_array()
            .unwrap_or_else(|| panic!("missing fact words: {source}"));
        assert_eq!(facts.len(), word_facts.len(), "{source}");
        for (fact, words) in facts.iter().zip(word_facts) {
            equal_text(&words["label"], &fact["label"], source);
            if fact["label"] == "Action"
                || (fact["label"] == "Covers"
                    && (fact["value"] == "Everything"
                        || str_at(fact, "value").ends_with(" and everything in it")))
            {
                equal_text(&words["value"], &fact["value"], source);
            } else if fact["label"] == "Reason" && card["callKey"] != "worker" {
                equal_filed_text(&words["value"], &fact["value"], source);
            } else {
                assert_eq!(words["value"], "as_written", "{source}");
            }
            assert_eq!(words.as_object().unwrap().len(), 2, "{source}");
        }
    }
    let options = card["options"].as_array().unwrap();
    let option_words = words["options"].as_object().unwrap();
    assert_eq!(options.len(), option_words.len(), "{source}");
    for option in options {
        let id = str_at(option, "id");
        assert_ne!(id, "escalate", "{source}");
        let description = &option_words[id];
        equal_text(&description["label"], &option["label"], source);
        assert_eq!(description.as_object().unwrap().len(), 1, "{source}");
    }
    for (field, word_field) in [
        ("target", "target"),
        ("commandNote", "command_note"),
        ("noAnswer", "no_answer"),
    ] {
        assert_eq!(
            card.get(field).is_some(),
            words.get(word_field).is_some(),
            "{source}: {field}"
        );
        if let Some(text) = card.get(field) {
            keys += 1;
            match field {
                "target" => equal_text(&words[word_field]["label"], &text["label"], source),
                "noAnswer" => equal_filed_text(&words[word_field], text, source),
                "commandNote" if words[word_field].get("module").is_none() => {
                    equal_filed_text(&words[word_field], text, source);
                }
                _ => equal_text(&words[word_field], text, source),
            }
        }
    }
    assert_eq!(keys, words.as_object().unwrap().len(), "{source}");
}

fn check_recorded(node: &Value, source: &str, can_have_filed_words: bool) -> usize {
    if own_kind(node) && node.get("subject").is_some() && node.get("elicitationId").is_some() {
        check_card(node, source, can_have_filed_words);
        1
    } else if let Some(object) = node.as_object() {
        object
            .values()
            .map(|value| check_recorded(value, source, can_have_filed_words))
            .sum()
    } else if let Some(array) = node.as_array() {
        array
            .iter()
            .map(|value| check_recorded(value, source, can_have_filed_words))
            .sum()
    } else {
        0
    }
}

#[test]
fn recorded_permission_words_recreate_every_english_text() {
    fn scan(path: &Path) -> usize {
        if path.file_name().unwrap() == "tool-permission-v1" {
            // Superseded by tool-permission-v1.1; the old wire is kept as filed.
            return 0;
        }
        if path.ends_with("sandbox-escape-v1/development.json") {
            // The generator keeps this older development-build reply unchanged.
            return 0;
        }
        if path.is_dir() {
            fs::read_dir(path)
                .unwrap()
                .map(|dir| scan(&dir.unwrap().path()))
                .sum()
        } else if path.extension().is_some_and(|ext| ext == "json") {
            let node: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            let can_have_filed_words = path
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|name| name == CORPUS || name == "folder-choice-v1");
            check_recorded(&node, &path.display().to_string(), can_have_filed_words)
        } else {
            0
        }
    }

    assert!(scan(corpus(CORPUS).parent().unwrap()) >= 50);
}

#[tokio::test]
async fn live_permission_words_recreate_every_english_text() {
    let cases = recorded().await;
    for (name, exchange) in &cases {
        if (name.ends_with("-app") || name.ends_with("-app-after-name"))
            && own_kind(result(exchange))
        {
            check_card(result(exchange), name, true);
        }
    }
}

#[tokio::test]
async fn short_cards_keep_paths_and_patterns_and_say_the_full_coverage() {
    let cases = recorded().await;
    let get = |name| result(&cases[name]);
    let file = get("home-file-app");
    let pattern =
        "/Users/alice/Work/Projects/Tools/orchard-with-the-long-folder-name/inventory.txt";
    assert_eq!(file["paths"], json!([pattern]));
    assert_eq!(file["pattern"], pattern);
    assert_eq!(file["home"], "/Users/alice");
    assert_eq!(file["prompt"], "ALF wants to read inventory.txt");
    assert_eq!(
        file["facts"][0],
        json!({"label":"Folder", "value":"~/Work/Projects/Tools/orchard-with-the-long-folder-name"})
    );
    assert_eq!(
        file["facts"][2],
        json!({"label":"Covers", "value":"~/Work/Projects/Tools/orchard-with-the-long-folder-name/inventory.txt"})
    );
    assert_eq!(
        file["options"][1]["label"],
        "Always allow reading ~/Work/…/inventory.txt"
    );

    let folder = get("home-folder-app");
    assert_eq!(
        folder["facts"].as_array().unwrap().len(),
        1,
        "A full button needs no Covers row, and a filed coverage reason only repeats it"
    );
    assert_eq!(
        folder["options"][1]["label"],
        "Always allow reading everything in ~/Work"
    );
    let folder = get("home-long-folder-app");
    assert_eq!(
        folder["options"][1]["label"],
        "Always allow reading everything in ~/Work/…/orchard-with-the-long-folder-name"
    );
    assert_eq!(
        folder["facts"][2]["value"],
        "~/Work/Projects/Tools/orchard-with-the-long-folder-name and everything in it"
    );

    let several = get("home-common-folder-app");
    assert_eq!(
        several["prompt"],
        "ALF wants to read 2 files or folders in ~/Work"
    );
    assert_eq!(
        several["facts"][0],
        json!({"label":"Files and folders", "value":"~/Work/Projects/Tools/orchard-with-the-long-folder-name/inventory.txt\n~/Work/plan.md"})
    );
    for (name, label) in [
        (
            "home-itself-app",
            "Always allow reading everything in /Users/alice",
        ),
        (
            "home-neighbor-app",
            "Always allow reading everything in /Users/alice-work",
        ),
        (
            "windows-file-app",
            r"Always allow reading everything in C:\Users\zoe\garden",
        ),
    ] {
        let card = get(name);
        assert!(card.get("home").is_none());
        assert_eq!(card["options"][1]["label"], label);
    }
}

#[tokio::test]
async fn permission_words_recreate_english_for_every_file_scope_and_actor() {
    let f = Fixture::open(None).await;
    f.handler
        .set_access_runtime(worker::Runtime::new(Ok(ck_cingulate::ScopeLife::Live(
            worker::head(),
        ))));
    let file = "/example/orchard/inventory.txt";
    let directory = "/example/orchard/**";
    for (kind, is_worker) in [(ScopeKind::Head, false), (ScopeKind::Worker, true)] {
        let filer = worker::stamp("aft", kind);
        for operation in ["read", "write", "exec"] {
            for (index, (paths, pattern)) in [
                (vec![], file),
                (vec![], directory),
                (vec![], "*"),
                (vec![file], file),
                (vec![file], directory),
                (vec![file], "**"),
                (vec![file, "/example/orchard/plan.md"], directory),
                (vec![r"C:\orchard\plan.md", r"D:\inventory.txt"], "*"),
            ]
            .into_iter()
            .enumerate()
            {
                let key = format!("{is_worker}-{operation}-{index}");
                let mut body = permission(&key, &paths, pattern);
                body["operation"] = json!(operation);
                if operation == "exec" {
                    body["command"] = json!("ls");
                }
                if is_worker {
                    body["head_policy"] = json!("not_held");
                }
                let filed = f.ok(&filer, "consent.request", body).await;
                let id = str_at(&filed, "elicitation_id");
                if is_worker {
                    let head = crate::support::stamp("reserved:prefrontal");
                    let answer = f
                        .ok(
                            &head,
                            "consent.answer",
                            json!({
                                "elicitation_id":id,"answer":"escalate","answered_by":worker::head()
                            }),
                        )
                        .await;
                    assert_eq!(answer["ok"], true);
                }
                let app = get(&f, id, json!([])).await;
                check_card(result(&app), &key, true);
                let covers = result(&app)["facts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|fact| fact["label"] == "Covers");
                if operation == "exec" || paths.is_empty() {
                    assert!(covers.is_none(), "{key}");
                } else if matches!(pattern, "*" | "**") {
                    assert_eq!(covers.unwrap()["value"], "Everything", "{key}");
                }
            }
        }
    }
}

#[tokio::test]
async fn changed_permission_labels_get_new_codes_and_unchanged_labels_keep_theirs() {
    let cases = recorded().await;
    for (name, text, code) in [
        (
            "folder-app",
            "Always allow reading everything in /example/orchard",
            "always_allow_reading_everything_in",
        ),
        (
            "worker-folder-app-after-name",
            "Until this worker ends, allow reading everything in /example/orchard",
            "until_worker_ends_reading_everything_in",
        ),
        (
            "file-app",
            "Always allow reading /example/orchard/inventory.txt",
            "always_allow_reading",
        ),
        (
            "separate-folders-app",
            "Always allow reading everything under “Covers”",
            "always_allow_reading_covered",
        ),
        (
            // Public desktop apps compare this label word for word.
            "sandbox-always-app",
            "Always allow these programs for this project",
            "always_allow_programs",
        ),
        (
            "sandbox-always-label-app",
            "Always let these programs run outside the sandbox in this project",
            "always_let_programs_run_outside",
        ),
    ] {
        let card = result(&cases[name]);
        let id = if name.starts_with("sandbox-always") {
            "always_programs"
        } else {
            "allow_scope"
        };
        let option = card["options"]
            .as_array()
            .unwrap()
            .iter()
            .find(|option| option["id"] == id)
            .unwrap();
        assert_eq!(option["label"], text, "{name}");
        assert_eq!(
            card["words"]["options"][id]["label"]["code"], code,
            "{name}"
        );
    }
}

#[tokio::test]
async fn permission_words_follow_worker_scope_and_late_names() {
    let cases = recorded().await;
    let worker = result(&cases["worker-app"]);
    assert_eq!(
        worker["words"]["options"]["allow_scope"]["label"]["code"],
        "until_worker_ends_reading"
    );
    assert_eq!(
        worker["words"]["options"]["allow_once"]["label"]["code"],
        "allow_once"
    );
    let before = result(&cases["file-app"]);
    let after = result(&cases["file-app-after-name"]);
    assert_eq!(before["elicitationId"], after["elicitationId"]);
    assert_eq!(before["words"]["prompt"]["values"]["who"], "unnamed");
    assert!(before["words"]["prompt"]["values"].get("asker").is_none());
    assert_eq!(after["words"]["prompt"]["values"]["who"], "named");
    assert_eq!(after["words"]["prompt"]["values"]["asker"], "Cedar");
    assert_eq!(worker["prompt"], "A Fonso wants to read inventory.txt");
    let named_lead = result(&cases["worker-app-after-name"]);
    assert_eq!(
        named_lead["prompt"],
        "One of Cedar's workers wants to read inventory.txt"
    );
    assert_eq!(
        named_lead["words"]["prompt"],
        json!({"module":"cingulate", "code":"a_worker_wants_to_read",
            "values":{"lead":"Cedar", "path":"inventory.txt"}})
    );
}

#[tokio::test]
async fn permission_words_are_clean_and_all_or_nothing() {
    let cases = recorded().await;
    let hidden = result(&cases["hidden-path-app"]);
    assert_eq!(hidden["words"]["prompt"]["values"]["path"], "a�.txt");
    assert_eq!(
        hidden["words"]["options"]["allow_scope"]["label"]["values"]["file"],
        "/example/orchard/a�.txt"
    );
    assert!(result(&cases["line-break-path-app"]).get("words").is_none());
    assert!(result(&cases["unworded-file-app"]).get("words").is_none());
    let file = result(&cases["file-app"]);
    assert_eq!(file["noAnswer"], "Skip the orchard� report.");
    assert_eq!(
        file["words"]["no_answer"]["values"]["report"],
        "orchard� report"
    );
    let macos = result(&cases["macos-app"]);
    assert_eq!(macos["words"]["facts"][1]["value"]["module"], "aft");
}

#[tokio::test]
async fn permission_words_backfill_only_matching_text_and_keep_the_first_words() {
    async fn file(f: &Fixture, filer: &Stamp, request: Value) -> String {
        let reply = f.ok(filer, "consent.request", request).await;
        str_at(&reply, "elicitation_id").to_owned()
    }

    let f = Fixture::open(None).await;
    let filer = worker::stamp("aft", ScopeKind::Head);
    let path = "/example/orchard/inventory.txt";
    let mut first = permission("replayed", &[path], path);
    first["no_answer"] = json!("Skip the orchard\u{202e} report.");
    first["words"]["no_answer"] =
        json!({"code":"skip_report","values":{"report":"orchard\u{202e} report"}});
    let mut unworded = first.clone();
    unworded.as_object_mut().unwrap().remove("words");
    let id = file(&f, &filer, unworded.clone()).await;
    let app = get(&f, &id, json!([])).await;
    assert!(result(&app).get("words").is_none());

    let mut different_text = first.clone();
    different_text["reason"] = json!("Review a different reason.");
    different_text["words"]["reason"]["code"] = json!("different_reason");
    assert_eq!(file(&f, &filer, different_text).await, id);
    assert!(result(&get(&f, &id, json!([])).await)
        .get("words")
        .is_none());

    let list = || async {
        let list = exchange(&f, &operator(), "consent.list_pending", json!({})).await;
        str_at(result(&list), "revision").to_owned()
    };
    let before = list().await;
    assert_eq!(file(&f, &filer, first.clone()).await, id);
    assert_ne!(
        list().await,
        before,
        "an app that shows the card has to hear of it"
    );
    let app = get(&f, &id, json!([])).await;
    check_card(result(&app), "replayed", true);
    let reason = &result(&app)["words"]["facts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["label"]["code"] == "reason")
        .unwrap()["value"];
    assert_eq!(reason, &first["words"]["reason"]);
    let mut other_words = first;
    other_words["words"]["reason"]["code"] = json!("other_words");
    for replay in [other_words, unworded] {
        assert_eq!(file(&f, &filer, replay).await, id);
        assert_eq!(get(&f, &id, json!([])).await, app);
    }
    let read = exchange(&f, &filer, "consent.get", json!({"elicitation_id":id})).await;
    assert!(result(&read).get("words").is_none());
    assert_eq!(
        result(&read)["no_answer"],
        "Skip the orchard\u{202e} report."
    );
}

#[tokio::test]
async fn sandbox_still_refuses_filed_words() {
    assert_eq!(
        recorded().await["refused-fixed-kind"]["reply"]["error"]["code"],
        "elicitation_invalid_request"
    );
}

#[tokio::test]
async fn own_permission_words_do_not_reach_requesters_or_heads() {
    let cases = recorded().await;
    for name in ["worker-requester-get", "sandbox-without-note-requester-get"] {
        assert!(result(&cases[name]).get("words").is_none(), "{name}");
    }
    let answer = result(&cases["worker-head-answer"]);
    assert!(answer["elicitation"].is_object());
    assert!(answer["elicitation"].get("words").is_none());
}

#[tokio::test]
async fn sandbox_words_include_the_note_exactly_when_it_is_shown() {
    let cases = recorded().await;
    let with = result(&cases["sandbox-app"]);
    let without = result(&cases["sandbox-without-note-app"]);
    equal_text(
        &with["words"]["command_note"],
        &with["commandNote"],
        "sandbox-app",
    );
    assert!(without.get("commandNote").is_none());
    assert!(without["words"].is_object());
    assert!(without["words"].get("command_note").is_none());
}
