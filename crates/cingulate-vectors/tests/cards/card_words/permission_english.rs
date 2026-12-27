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
    let actor = || match get("who") {
        "named" => get("asker"),
        "unnamed" => "A Fonso",
        "session" => "A quick session",
        _ => panic!("bad who: {phrase}"),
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
        "runs_outside_sandbox" => {
            let level = get("level");
            assert!(matches!(level, "credentials" | "standard" | "strict"));
            format!("Runs outside the {level} sandbox, with full access to your logins and files.")
        }
        "wants_to_run" => format!("{} wants to run: {}", actor(), get("command")),
        _ if code.starts_with("wants_to_") => {
            let code = code.strip_prefix("wants_to_").unwrap();
            let (verb, scope) = code.split_once('_').unwrap_or((code, ""));
            assert!(matches!(verb, "read" | "change"));
            assert_eq!(values.get("asker").is_some(), get("who") == "named");
            let count = &values["count"];
            let what = match scope {
                "" => get("path").into(),
                "in" => format!("{count} files or folders in {}", get("folder")),
                "unknown" => "a file, but didn't say which one".into(),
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
                .or_else(|| code.strip_prefix("allow_")?.strip_suffix("_for_worker"))
                .unwrap_or_else(|| panic!("unknown phrase {phrase}"));
            let what = match scope {
                "reading" => format!("reading {}", get("file")),
                "reading_in" => format!("reading in {}", get("folder")),
                "changes" => format!("changes to {}", get("file")),
                "changes_in" => format!("changes in {}", get("folder")),
                "every_command" => "every command".into(),
                "this_command" => "this command".into(),
                "commands_in" => format!("commands in {}", get("folder")),
                "commands_like" => format!("commands like {}", get("pattern")),
                "reading_covered" => "reading everything under “Covers”".into(),
                "changes_covered" => "changes to everything under “Covers”".into(),
                _ => panic!("unknown button {phrase}"),
            };
            if lasting.is_some() {
                format!("Always allow {what}")
            } else {
                format!("Allow {what} until this worker ends")
            }
        }
    }
}

fn equal_text(words: &Value, text: &Value, source: &str) {
    assert_eq!(english(words), text.as_str().unwrap(), "{source}: {words}");
}

fn equal_filed_text(words: &Value, text: &Value, source: &str) {
    let english = match str_at(words, "code") {
        "read_inventory" => "Read the inventory.".to_owned(),
        "list_orchard" => "List the orchard folder.".to_owned(),
        "open_system_settings" => "Open System Settings.".to_owned(),
        "skip_report" => format!("Skip the {}.", str_at(&words["values"], "report")),
        code => panic!("unknown filed phrase {code}: {source}"),
    };
    assert_eq!(english, text.as_str().unwrap(), "{source}: {words}");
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
                    && str_at(fact, "value").ends_with(" and everything in it"))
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
                .is_some_and(|name| name == CORPUS);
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
        if (name.ends_with("-app") || name == "file-app-after-name") && own_kind(result(exchange)) {
            check_card(result(exchange), name, true);
        }
    }
}

#[tokio::test]
async fn permission_words_follow_worker_scope_and_late_names() {
    let cases = recorded().await;
    let worker = result(&cases["worker-app"]);
    assert_eq!(
        worker["words"]["options"]["allow_scope"]["label"]["code"],
        "allow_reading_for_worker"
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
}

#[tokio::test]
async fn permission_words_are_clean_and_all_or_nothing() {
    let cases = recorded().await;
    let hidden = result(&cases["hidden-path-app"]);
    assert_eq!(
        hidden["words"]["prompt"]["values"]["path"],
        "/example/orchard/a�.txt"
    );
    assert_eq!(
        hidden["words"]["options"]["allow_scope"]["label"]["values"]["file"],
        "a�.txt"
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
    let reason = &result(&app)["words"]["facts"][2]["value"];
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
