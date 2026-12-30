//! Read a history entry as an app with an English phrase book would read it.
use serde_json::{json, Value};

use super::{label, summary, text, thing, value};

fn read(
    word: &Value,
    english: &Value,
    filed: &impl Fn(&str, &str, &Value) -> Option<String>,
) -> String {
    if word == "as_written" {
        return english.as_str().unwrap().to_owned();
    }
    if let Some(text) = word["written"].as_str() {
        return text.to_owned();
    }
    if let Some(join) = word["join"].as_str() {
        let separator = match join {
            "dots" => " · ",
            "commas" => ", ",
            "lines" => "\n",
            "sentences" => " ",
            "paragraphs" => "\n\n",
            "semicolons" => "; ",
            _ => panic!("unknown join {word}"),
        };
        return word["of"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| read(w, &Value::Null, filed))
            .collect::<Vec<_>>()
            .join(separator);
    }
    let module = text(word, "module");
    let code = text(word, "code");
    let v = &word["values"];
    if module != "cingulate" {
        return filed(module, code, v).unwrap_or_else(|| panic!("no English for {word}"));
    }
    if let Some(english) = super::permission_english::label(code) {
        return english.to_owned();
    }
    if let Some(english) = super::permission_english::value(code, v) {
        return english;
    }
    match code {
        "answer_not_allowed" => "Not allowed".into(),
        "answer_in_part" => "Allowed in part".into(),
        "answer_once" => "Allowed once".into(),
        "answer_for_an_hour" => "Allowed for an hour".into(),
        "answer_for_a_day" => "Allowed for a day".into(),
        "answer_for_this_run" => "Allowed for this run".into(),
        "answer_for_this_task" => "Allowed for this task".into(),
        "answer_for_this_worker" => "Allowed for this worker".into(),
        "answer_always" => "Always allowed".into(),
        "answer_allowed" => "Allowed".into(),
        "answer_deleted" => "Deleted".into(),
        "answer_revoked" => "Revoked".into(),
        "answer_removed" => "Removed".into(),
        "answer_allowed_again" => "Allowed again".into(),
        "history_revoked" => "Revoked".into(),
        "history_denial_removed" => "Removed a \"Don't allow\"".into(),
        "history_allowed" => "Allowed".into(),
        "history_denial_given" => "Set a \"Don't allow\"".into(),
        "history_denials_lifted" if v["count"] == 1 => "Took back a \"Don't allow\" on all computers".into(),
        "history_denials_lifted" => format!("Took back {} \"Don't allow\" rules on all computers", v["count"]),
        "a_permission_in" => format!("a permission in {}", thing(&v["module"])),
        "every_fonso" => "Every Fonso".into(),
        "you" => "You".into(),
        "warning" => "Warning".into(),
        "everyone_in" => format!("Everyone in {}", text(v, "project")),
        "about" | "permission" | "do_not_allow_rule" | "kept_by" | "revoked_on" | "removed_on"
        | "revoked_with" | "removed_with" | "no_longer_counts" | "allowed_with" | "set_with"
        | "counts_on" => label(&json!({"c":code})),
        "stopped_by_a_denial" => "Has no effect now: a \"Don't allow\" stops it.".into(),
        "revoke_only_here" => "This may also count on your other computers. This version of CortexKit can only revoke it on this computer.".into(),
        "history_permission" | "history_permissions" => permission(code, v),
        "history_use_secret" | "history_sign_in_with" => {
            summary(&json!({"c":code.strip_prefix("history_").unwrap(),"v": {
                "secret":v["secret"], "places":[text(v,"places")]
            }}))
            .unwrap()
        }
        "history_change_settings" => {
            format!("Change settings of {}", thing(&v["module"]))
        }
        "history_change_settings_of_several" => {
            format!("Change settings of {}", text(v, "modules"))
        }
        "history_run_command" | "history_run_command_more" => summary(
            &json!({"c":"run_command","v":{"command":v["command"],"more":code.ends_with("_more")}}),
        )
        .unwrap(),
        "history_deleted" => "History deleted".into(),
        "history_install_package" => {
            format!("Install {} v{}", text(v, "package"), text(v, "version"))
        }
        c if c.starts_with("history_read_")
            || c.starts_with("history_change_") && c != "history_change_service_settings" =>
        {
            let mut v = v.as_object().cloned().unwrap_or_default();
            v.insert(
                "operation".into(),
                json!(if c.starts_with("history_read_") {
                    "read"
                } else {
                    "change"
                }),
            );
            if c.ends_with("_unnamed_file") {
                v.insert("count".into(), json!(0));
            }
            summary(&json!({"c":"use_files","v":v})).unwrap()
        }
        c if c.starts_with("history_") => {
            summary(&json!({"c":c.strip_prefix("history_").unwrap(),"v":v})).unwrap()
        }
        "what_for" | "always_programs" | "project" | "also_in_worktrees" | "setting"
        | "settings_file" | "back_to_version" | "new_program" | "how_long" | "computers"
        | "holder_computer" | "program_path" | "program_file" | "arguments" => label(&json!({"c":code,"v":v})),
        "named_in" => format!("{} in {}", thing(&v["subject"]), thing(&v["resource"])),
        "named_to" => format!("{} to {}", thing(&v["subject"]), thing(&v["resource"])),
        "named_on" => format!("{} on {}", thing(&v["subject"]), thing(&v["resource"])),
        "named_secret" => format!("Secret {}", text(v, "secret")),
        "can_read" | "can_change" | "can_send" => {
            format!("Can {}: {}", &code[4..], text(v, "what"))
        }
        "can_read_label" => "Can read".into(),
        "can_change_label" => "Can change".into(),
        "can_send_label" => "Can send".into(),
        "sent_to" => format!("Sent only to {}", text(v, "places")),
        _ => {
            let mut v = v.clone();
            // The entry stores them as numbers.
            for number in ["port", "version"] {
                if let Some(digits) = v[number].as_str() {
                    v[number] = digits.parse::<u64>().unwrap().into();
                }
            }
            let stored = match code {
                "for_an_hour" => "hour",
                "for_a_day" => "day",
                "sign_in_with_this_login" => "sign_in",
                "used_by_sudo_on" => "sudo_on",
                "used_by_program_on" => "program_on",
                "used_by_ssh_for" => "ssh_for",
                "settings_file_changes" => "file_changes",
                "settings_file_accepted" => "file_accepted",
                "settings_file_deletion_accepted" => "file_deletion_accepted",
                "setting_name" => {
                    v["title"] = v["setting"].clone();
                    "setting"
                }
                code => code,
            };
            value(&json!({"c":stored,"v":v})).unwrap()
        }
    }
}

fn permission(code: &str, v: &Value) -> String {
    let on = if v["computers"] == 1 {
        format!("on {}", text(&v["computer"], "name"))
    } else {
        format!("on {} computers", v["computers"])
    };
    if code == "history_permissions" {
        let mut holders = Vec::new();
        for (field, noun) in [("fonsos", "Fonso"), ("automations", "automation")] {
            if let Some(count) = v[field].as_u64() {
                holders.push(format!(
                    "{count} {noun}{}",
                    if count == 1 { "" } else { "s" }
                ));
            }
        }
        let for_whom = if holders.is_empty() {
            String::new()
        } else {
            format!(" for {}", holders.join(" and "))
        };
        return format!("{} permissions{for_whom}, {on}.", v["count"]);
    }
    let subject = text(&v["subject"], "name");
    let secret = if v["is"] == "secret" { "Secret " } else { "" };
    let place = match text(v, "place") {
        "none" => String::new(),
        place @ ("on" | "in" | "to") => format!(" {place} {}", text(&v["resource"], "name")),
        _ => panic!("unknown place {v}"),
    };
    let use_clause = match text(v, "what") {
        "nothing" => String::new(),
        "named" => format!(": {}", text(v, "named")),
        "read" => ": read".into(),
        "change" => ": change".into(),
        "send" => ": send".into(),
        "read_change" => ": read and change".into(),
        "read_send" => ": read and send".into(),
        "change_send" => ": change and send".into(),
        "all_three" => ": read, change and send".into(),
        "sent_only_to" => format!(", sent only to {}", text(v, "places")),
        "sign_in_to" => format!(", to sign in to {}", text(v, "places")),
        "sudo_on" => format!(", used by sudo on {}", text(&v["sudo_computer"], "name")),
        _ => panic!("unknown use {v}"),
    };
    let holder = match text(v, "holder") {
        "fonso" => text(v, "who").into(),
        "fonso_and_workers" => format!("{} and its workers", text(v, "who")),
        kind @ ("project" | "package" | "automation") => format!("the {kind} {}", text(v, "who")),
        "computer" => "the whole computer".into(),
        _ => panic!("unknown holder {v}"),
    };
    format!("{secret}{subject}{place}{use_clause}. For {holder}, {on}.")
}

pub fn assert_entry(entry: &Value, filed: impl Fn(&str, &str, &Value) -> Option<String>) {
    let words = &entry["words"];
    let same = |word: &Value, english: &Value| {
        assert_eq!(
            read(word, english, &filed),
            english.as_str().unwrap(),
            "{entry:#}"
        );
    };
    let title = entry["summary"].as_str().unwrap();
    let whole = read(&words["summary"], &entry["summary"], &filed);
    if whole != title {
        // The English title is cut, and only there may the words say more.
        let (start, end) = title
            .rsplit_once('…')
            .unwrap_or_else(|| panic!("{entry:#}"));
        assert!(whole.chars().count() > 120, "{entry:#}");
        assert!(
            whole.starts_with(start) && whole.ends_with(end),
            "{entry:#}"
        );
    }
    same(&words["choice"]["answer"], &entry["choice"]["answer"]);
    for (word, english) in [
        (&words["title"], &entry["title"]),
        (&words["prompt"], &entry["prompt"]),
        (&words["target"]["label"], &entry["target"]["label"]),
        (&words["subject"]["label"], &entry["subject"]["label"]),
    ] {
        if !word.is_null() {
            same(word, english);
        }
    }
    for field in ["details", "refused", "facts", "picked"] {
        let rows = |v: &Value| v[field].as_array().cloned().unwrap_or_default();
        let (actual, english) = (rows(words), rows(entry));
        assert_eq!(actual.len(), english.len(), "{field}: {entry:#}");
        for (word, english) in actual.iter().zip(&english) {
            if field == "picked" {
                same(word, english);
            } else {
                same(&word["label"], &english["label"]);
                same(&word["value"], &english["value"]);
            }
        }
    }
}
