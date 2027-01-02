use serde_json::{json, Value};

use super::{
    agent, as_stored, computer_value, list, listed, named, named_thing, HistoryNames, Spelling,
    Spoken, EMPTY,
};

fn text<'a>(values: &'a Value, key: &str) -> Option<&'a str> {
    values[key].as_str()
}

pub(super) fn label(phrase: &Value, english: &str, known: &HistoryNames) -> Option<Spoken> {
    let code = phrase["c"].as_str()?;
    let v = &phrase["v"];
    let text = match code {
        "action" => "Action",
        "command" => "Command",
        "program_path" => "Program",
        "program_file" => "Actual program file",
        "arguments" => "Arguments",
        "folder" => "Folder",
        "reason" => "Reason",
        "covers" => "Covers",
        "files_and_folders" => "Files and folders",
        "fonso_note" => "Fonso's note",
        "what_for" => "What for",
        "always_programs" => "Always allowed programs",
        "project" => "Project",
        "also_in_worktrees" => "Also in its worktrees",
        "setting" => "Setting",
        "settings_file" => "Settings file",
        "back_to_version" => "Goes back to version",
        "new_program" => "New program",
        "how_long" => "How long",
        "computers" => "Computers",
        "about" => "About",
        "permission" => "Permission",
        "do_not_allow_rule" => "Don't allow",
        "kept_by" => "Kept by",
        "revoked_on" => "Revoked on",
        "removed_on" => "Removed on",
        "revoked_with" => "Revoked with",
        "removed_with" => "Removed with",
        "allowed_with" => "Allowed with",
        "set_with" => "Set with",
        "counts_on" => "Counts on",
        "no_longer_counts" => "No longer counts",
        "holder_computer" => "This computer",
        "holder_project" | "holder_automation" | "holder_package" => {
            let name = text(v, code.strip_prefix("holder_")?)?;
            return Some(Spoken::new(json!("as_written"), name));
        }
        "holder_fonso" => {
            let id = v["fonso"]["id"].as_str()?;
            let name = known.agents.get(id).map_or(id, String::as_str);
            return Some(Spoken {
                words: json!("as_written"),
                text: Spelling::slot(agent(id), name),
            });
        }
        _ => return None,
    };
    (english == text).then(|| Spoken::fixed(code, text))
}

/// `english` is the whole stored text: a few texts were worded differently up to
/// 0.90.0, and an entry keeps the words that it was stored with.
pub(super) fn value(phrase: &Value, english: &str, known: &HistoryNames) -> Option<Spoken> {
    let code = phrase["c"].as_str()?;
    let v = &phrase["v"];
    let (code, text) = match code {
        "reads_files" => (code, "Reads files"),
        "changes_files" => (code, "Changes files"),
        "runs_command" => (code, "Runs a command"),
        "everything" => (code, "Everything"),
        "once" => (code, "Once"),
        "no_arguments" => (code, "none"),
        "hour" => ("for_an_hour", "For an hour"),
        "day" => ("for_a_day", "For a day"),
        "until_revoked" => (code, "Until you revoke it"),
        "sign_in" => ("sign_in_with_this_login", "Sign in with this login"),
        "safety_level" => (code, "Safety level"),
        "covers_workers" => (code, "Covers the Fonso and all its workers"),
        "covers_fonso_only" => (code, "Covers only this Fonso, not its workers"),
        "this_computer" => (code, "This computer"),
        "all_computers" => (code, "All computers"),
        "by_plugin_off" => (code, "Switching the plugin off"),
        "by_server" => (code, "Removing the tool server"),
        "by_server_change" => (code, "Accepting a change to the tool server"),
        "by_ability_off" => (code, "Switching the ability off"),
        "by_ability_reduced" => (code, "Keeping fewer choices for the ability"),
        "by_plugin_only_read" => (code, "Choosing “Only read”"),
        "by_command_line" => (code, "Using the command line"),
        "by_command" => (code, "A command (who ran it isn't known)"),
        "by_plugin_on" => (code, "Switching the plugin on"),
        "by_plugin_read_and_write" => (code, "Choosing “Read and write”"),
        "by_server_added" => (code, "Adding the tool server"),
        "by_rule_added" => (code, "Adding the rule"),
        "by_ability_on" => (code, "Switching the ability on"),
        "by_ability_widened" => (code, "Keeping more choices for the ability"),
        "by_ability_changed" => (code, "Changing the choices for abilities"),
        "you" => (code, "You"),
        _ => return value_with_facts(code, v, english, known),
    };
    Some(Spoken::fixed(code, text))
}

fn value_with_facts(code: &str, v: &Value, stored: &str, known: &HistoryNames) -> Option<Spoken> {
    let (code, values, english) = match code {
        "module_name" => (code, v.clone(), named(&v["module"])?.to_owned()),
        "and_more" => (
            code,
            v.clone(),
            format!("and {} more", v["count"].as_u64()?),
        ),
        "everyone_in" => (
            code,
            v.clone(),
            format!("Everyone in {}", text(v, "project")?),
        ),
        "folder_and_everything" => (
            code,
            v.clone(),
            format!("{} and everything in it", text(v, "folder")?),
        ),
        "sent_to" => {
            let places = list(&v["places"])?;
            (
                code,
                json!({"places":listed(&places)}),
                format!("Sent only to {}", listed(&places)),
            )
        }
        "methods" => {
            // These are protocol method names, not a clause that we wrote.
            let english = listed(&list(&v["methods"])?);
            return Some(Spoken::new(json!({"written":english}), english));
        }
        "sudo_on" => {
            let (computer, original, name) = computer_value(&v["computer"], known)?;
            let text = Spelling::join(
                [
                    Spelling::plain("Used by sudo on "),
                    Spelling::slot(original, name),
                ],
                "",
            );
            return Some(Spoken::spelled(
                "used_by_sudo_on",
                json!({"computer":computer}),
                text,
            ));
        }
        "program_on" => {
            let program = text(v, "program")?;
            let computer = &v["computer"];
            let id = text(computer, "id")?;
            let captured = text(computer, "name")?;
            let name = known.computers.get(id).map_or(captured, String::as_str);
            let spelling = Spelling::join(
                [
                    Spelling::plain(format!("Used by {program} on ")),
                    Spelling::slot(captured.to_owned(), name),
                ],
                "",
            );
            return Some(Spoken::spelled(
                "used_by_program_on",
                json!({"program": program, "computer": {"id": id, "name": name}}),
                spelling,
            ));
        }
        "ssh_for" => {
            let (user, host, port) = (text(v, "user")?, text(v, "host")?, v["port"].as_u64()?);
            (
                // A number would be shown with the language's separators, as "2,222".
                "used_by_ssh_for",
                json!({"user":user, "host":host, "port":port.to_string()}),
                format!("Used by SSH for {user}@{host}:{port}"),
            )
        }
        "subject" => return subject(v),
        "can_read" | "can_change" | "can_send" => {
            let labels: Vec<_> = v["what"]
                .as_array()?
                .iter()
                .map(named)
                .collect::<Option<_>>()?;
            let verb = match code {
                "can_read" => "read",
                "can_change" => "change",
                _ => "send",
            };
            (
                code,
                json!({"what":listed(&labels)}),
                format!("Can {verb}: {}", listed(&labels)),
            )
        }
        "automation_version" => {
            let (computer, original, name) = computer_value(&v["computer"], known)?;
            let version = v["version"].as_u64()?;
            let text = Spelling::join(
                [
                    Spelling::plain(format!("Version {version} on ")),
                    Spelling::slot(original, name),
                ],
                "",
            );
            return Some(Spoken::spelled(
                code,
                json!({"version":version.to_string(), "computer":computer}),
                text,
            ));
        }
        "computers" => {
            let computers = v["computers"]
                .as_array()?
                .iter()
                .map(|computer| computer_value(computer, known))
                .collect::<Option<Vec<_>>>()?;
            let slots = computers
                .iter()
                .map(|(_, original, name)| Spelling::slot(original.clone(), name));
            return Some(Spoken {
                words: json!("as_written"),
                text: Spelling::join(slots, ", "),
            });
        }
        "may_read_entry" => (code, v.clone(), format!("read {}", text(v, "entry")?)),
        "may_read_category" => (
            code,
            v.clone(),
            format!("read every entry of {}", text(v, "category")?),
        ),
        "may_see_entry" => (
            code,
            v.clone(),
            format!("see that {} exists", text(v, "entry")?),
        ),
        "may_see_category" => (
            code,
            v.clone(),
            format!("see every entry of {}", text(v, "category")?),
        ),
        "file_changes" | "file_accepted" | "file_deletion_accepted" => {
            let (file, folder) = (text(v, "file")?, text(v, "folder")?);
            let (code, now, before) = match code {
                "file_changes" => (
                    "settings_file_changes",
                    format!("Change {file} in {folder}"),
                    format!("Changes {file} in {folder}"),
                ),
                "file_accepted" => (
                    "settings_file_accepted",
                    format!("Accept {file} in {folder} as it was then"),
                    format!("Accepts {file} in {folder} as it is now"),
                ),
                _ => (
                    "settings_file_deletion_accepted",
                    format!("Accept that {file} in {folder} was deleted"),
                    format!("Accepts that {file} in {folder} was deleted"),
                ),
            };
            (code, v.clone(), as_stored(stored, now, before))
        }
        _ => return setting(code, v, stored),
    };
    Some(Spoken::phrase(code, values, english))
}

fn setting(code: &str, v: &Value, stored: &str) -> Option<Spoken> {
    let (code, extra, text) = match code {
        "setting" => {
            let setting = v["title"].as_str().or_else(|| v["path"].as_str())?;
            let mut values = json!({"setting":setting});
            let text = if let Some(project) = v["project"].as_str() {
                values["project"] = json!(project);
                format!("{setting} (project {project})")
            } else {
                setting.to_owned()
            };
            ("setting_name", values, text)
        }
        "all_settings" => (code, EMPTY, "all settings".into()),
        "module_declares" => (code, EMPTY, "what the module declares".into()),
        "service_settings" => (code, EMPTY, "the CortexKit service".into()),
        "reviewed_program" => {
            let before = "the reviewed program";
            let now = "the approved program";
            let text = if stored.ends_with(before) {
                before
            } else {
                now
            };
            (code, EMPTY, text.into())
        }
        "settings_file_only" => (
            code,
            EMPTY,
            "settings file changed; no setting changed".into(),
        ),
        "program_changed" => (code, EMPTY, "its program changed".into()),
        "program" => (
            code,
            json!({"program":v["program"]}),
            format!("program {}", text(v, "program")?),
        ),
        _ => return None,
    };
    let (values, text) = if let Some(module) = v.get("module") {
        let mut values = extra.as_object().cloned().unwrap_or_default();
        values.insert("module".into(), named_thing(module)?);
        (Value::Object(values), format!("{}: {text}", named(module)?))
    } else {
        (extra, text)
    };
    Some(Spoken::phrase(code, values, text))
}

fn subject(v: &Value) -> Option<Spoken> {
    let subject = named(&v["subject"])?;
    if let Some(resource) = v.get("resource") {
        let place = v["place"].as_str()?;
        let resource_name = named(resource)?;
        let code = match place {
            "in" => "named_in",
            "to" => "named_to",
            "on" => "named_on",
            _ => return None,
        };
        return Some(Spoken::phrase(
            code,
            json!({"subject":named_thing(&v["subject"])?,"resource":named_thing(resource)?}),
            format!("{subject} {place} {resource_name}"),
        ));
    }
    if v["kind"] == "secret" {
        Some(Spoken::phrase(
            "named_secret",
            json!({"secret":subject}),
            format!("Secret {subject}"),
        ))
    } else {
        Some(Spoken::new(json!({"written":subject}), subject))
    }
}
