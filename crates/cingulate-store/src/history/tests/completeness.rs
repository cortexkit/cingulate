//! Whether the facts beside an entry say the same as its English. The English is
//! written a second time here from the facts alone, as an app will write it in another
//! language. So a wrong code, a missing value or an order that is off gives another text.
use serde_json::Value;

#[path = "../../../tests/support/permission_english.rs"]
pub(crate) mod permission_english;

#[path = "words_english.rs"]
pub mod words_english;

fn text<'a>(values: &'a Value, member: &str) -> &'a str {
    values[member]
        .as_str()
        .unwrap_or_else(|| panic!("no {member} in {values}"))
}

/// The name of a thing, or its id where no name is known.
fn thing(thing: &Value) -> &str {
    thing["name"].as_str().unwrap_or_else(|| text(thing, "id"))
}

fn computer(thing: &Value) -> String {
    match thing["name"].as_str() {
        Some(name) => name.to_owned(),
        None => format!("{{computer:{}}}", text(thing, "id")),
    }
}

fn list(values: &Value, member: &str, one: impl Fn(&Value) -> String) -> Vec<String> {
    let values = values[member]
        .as_array()
        .unwrap_or_else(|| panic!("no {member} in {values}"));
    values.iter().map(one).collect()
}

fn plain(value: &Value) -> String {
    value.as_str().unwrap().to_owned()
}

fn label(phrase: &Value) -> String {
    let values = &phrase["v"];
    let code = text(phrase, "c");
    if let Some(label) = permission_english::label(code) {
        return label.into();
    }
    match code {
        "program_path" => "Program",
        "program_file" => "Actual program file",
        "arguments" => "Arguments",
        "folders" => "Folders",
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
        "no_longer_counts" => "No longer counts",
        "about" => "About",
        "permission" => "Permission",
        "kept_by" => "Kept by",
        "removed_on" => "Removed on",
        "removed_with" => "Removed with",
        "revoked_on" => "Revoked on",
        "revoked_with" => "Revoked with",
        "allowed_with" => "Allowed with",
        "set_with" => "Set with",
        "counts_on" => "Counts on",
        "do_not_allow_rule" => "Don't allow",
        "holder_computer" => "This computer",
        "holder_project" => text(values, "project"),
        "holder_package" => text(values, "package"),
        "holder_automation" => text(values, "automation"),
        "holder_fonso" => return format!("{{agent:{}}}", text(&values["fonso"], "id")),
        code => panic!("no label for {code}"),
    }
    .to_owned()
}

/// `None` for a denial, whose sentence the shared library writes.
fn value(phrase: &Value) -> Option<String> {
    let v = &phrase["v"];
    let code = text(phrase, "c");
    if let Some(value) = permission_english::value(code, v) {
        return Some(value);
    }
    let named = |member: &str| thing(&v[member]).to_owned();
    let of_module = |what: &str| match v.get("module") {
        Some(module) => format!("{}: {what}", thing(module)),
        None => what.to_owned(),
    };
    let file = || (text(v, "file"), text(v, "folder"));
    Some(match code {
        "safety_level" => "Safety level".into(),
        "all_settings" => of_module("all settings"),
        "setting" => {
            let title = v["title"].as_str().unwrap_or_else(|| text(v, "path"));
            let project = (v["project"].as_str()).map(|name| format!(" (project {name})"));
            of_module(&format!("{title}{}", project.unwrap_or_default()))
        }
        "module_declares" => of_module("what the module declares"),
        "service_settings" => of_module("the CortexKit service"),
        "reviewed_program" => of_module("the approved program"),
        "settings_file_only" => of_module("settings file changed; no setting changed"),
        "program_changed" => of_module("its program changed"),
        "program" => of_module(&format!("program {}", text(v, "program"))),
        "file_changes" => format!("Change {} in {}", file().0, file().1),
        "file_accepted" => format!("Accept {} in {} as it was then", file().0, file().1),
        "file_deletion_accepted" => {
            format!("Accept that {} in {} was deleted", file().0, file().1)
        }
        "may_read_entry" => format!("read {}", text(v, "entry")),
        "may_read_category" => format!("read every entry of {}", text(v, "category")),
        "may_see_entry" => format!("see that {} exists", text(v, "entry")),
        "may_see_category" => format!("see every entry of {}", text(v, "category")),
        "once" => "Once".into(),
        "no_arguments" => "none".into(),
        "hour" => "For an hour".into(),
        "day" => "For a day".into(),
        "until_revoked" => "Until you revoke it".into(),
        "sudo_on" => format!("Used by sudo on {}", computer(&v["computer"])),
        "program_on" => format!(
            "Used by {} on {}",
            text(v, "program"),
            computer(&v["computer"])
        ),
        "ssh_for" => format!(
            "Used by SSH for {}@{}:{}",
            text(v, "user"),
            text(v, "host"),
            v["port"]
        ),
        "sign_in" => "Sign in with this login".into(),
        "sent_to" => format!("Sent only to {}", list(v, "places", plain).join(", ")),
        "methods" => list(v, "methods", plain).join(", "),
        "subject" => {
            let kind = match text(v, "kind") {
                "secret" => "Secret ",
                _ => "",
            };
            let subject = format!("{kind}{}", thing(&v["subject"]));
            match v.get("resource") {
                Some(resource) => {
                    format!("{subject} {} {}", text(v, "place"), text(resource, "name"))
                }
                None => subject,
            }
        }
        code @ ("can_read" | "can_change" | "can_send") => {
            let what = list(v, "what", |action| text(action, "name").to_owned()).join(", ");
            format!("Can {}: {what}", &code["can_".len()..])
        }
        "automation_version" => format!("Version {} on {}", v["version"], computer(&v["computer"])),
        "covers_workers" => "Covers the Fonso and all its workers".into(),
        "covers_fonso_only" => "Covers only this Fonso, not its workers".into(),
        "computers" => list(v, "computers", computer).join(", "),
        "module" | "module_name" => named("module"),
        "this_computer" => "This computer".into(),
        "all_computers" => "All computers".into(),
        "computer" => computer(&v["computer"]),
        "by_plugin_off" => "Switching the plugin off".into(),
        "by_server" => "Removing the tool server".into(),
        "by_server_change" => "Accepting a change to the tool server".into(),
        "by_ability_off" => "Switching the ability off".into(),
        "by_ability_reduced" => "Keeping fewer choices for the ability".into(),
        "by_command_line" => "Using the command line".into(),
        "by_command" => "A command (who ran it isn't known)".into(),
        "by_plugin_on" => "Switching the plugin on".into(),
        "by_server_added" => "Adding the tool server".into(),
        "by_rule_added" => "Adding the rule".into(),
        "by_ability_on" => "Switching the ability on".into(),
        "by_ability_widened" => "Keeping more choices for the ability".into(),
        "by_ability_changed" => "Changing the choices for abilities".into(),
        "and_more" => format!("and {} more", v["count"]),
        "denial" => return None,
        code => panic!("no value for {code}"),
    })
}

/// `None` where the details say it all, and the summary only repeats them.
fn summary(phrase: &Value) -> Option<String> {
    let v = &phrase["v"];
    let secret = || text(v, "secret");
    let places = || list(v, "places", plain).join(", ");
    Some(match text(phrase, "c") {
        "run_outside_sandbox" => "Run a command outside the sandbox".into(),
        "use_secret" => format!("Use \"{}\" for {}", secret(), places()),
        "sign_in_with" => format!("Sign in to {} with \"{}\"", places(), secret()),
        "use_secret_for_sudo" => format!("Use \"{}\" for sudo", secret()),
        "use_secret_for_program" => format!("Use \"{}\" for {}", secret(), text(v, "program")),
        "use_secret_for_ssh" => {
            let (user, host) = (text(v, "user"), text(v, "host"));
            format!("Use \"{}\" for SSH to {user}@{host}", secret())
        }
        "use_secrets" => format!("Use {} saved secrets", v["count"]),
        "install_package" => format!("Install {} v{}", text(v, "package"), v["version"]),
        "install_automation" => format!("Install the automation \"{}\"", text(v, "automation")),
        "let_program_use_vault" => {
            format!("Let the new program {} use the vault", text(v, "program"))
        }
        "give_program_more_access" => {
            format!("Give {} more access to the vault", text(v, "program"))
        }
        "recovery_file" => {
            let computer = computer(&v["computer"]);
            format!("Make a recovery passkey file for {computer}")
        }
        "change_settings" => {
            let mut names = list(v, "modules", |module| thing(module).to_owned());
            names.dedup();
            format!("Change settings of {}", names.join(", "))
        }
        "change_service_settings" => "Change settings of the CortexKit service".into(),
        "run_command" => {
            let more = if v["more"] == true { "…" } else { "" };
            format!("Run: {}{more}", text(v, "command"))
        }
        "use_files" => {
            let action = match text(v, "operation") {
                "read" => "Read",
                "change" => "Change",
                "run" => "Run",
                other => panic!("no operation {other}"),
            };
            match (v["path"].as_str(), &v["count"], v["folder"].as_str()) {
                (Some(path), _, _) => format!("{action} {path}"),
                (None, count, _) if count == 0 => format!("{action} a file"),
                (None, count, Some(folder)) => {
                    format!("{action} {count} files or folders in {folder}")
                }
                (None, count, None) => format!("{action} {count} files or folders"),
            }
        }
        "let_program_use_folder" => {
            format!("Let {} access {}", text(v, "program"), text(v, "folder"))
        }
        "permissions" => {
            let holders: Vec<_> = [("fonsos", "Fonso"), ("automations", "automation")]
                .into_iter()
                .filter_map(|(member, one)| match v.get(member)?.as_u64()? {
                    1 => Some(format!("1 {one}")),
                    many => Some(format!("{many} {one}s")),
                })
                .collect();
            let whose = match holders.is_empty() {
                true => String::new(),
                false => format!(" for {}", holders.join(" and ")),
            };
            let place = match list(v, "computers", computer).as_slice() {
                [one] => one.clone(),
                many => format!("{} computers", many.len()),
            };
            format!("{} permissions{whose}, on {place}.", v["count"])
        }
        "history_deleted" => "History deleted".into(),
        code @ ("permission_revoked" | "denial_removed") if v["label"].is_string() => {
            let done = match code {
                "permission_revoked" => "Revoked",
                _ => "Removed a \"Don't allow\"",
            };
            let more = v.get("more").map(|more| format!(", and {more} more"));
            format!("{done}: {}{}", text(v, "label"), more.unwrap_or_default())
        }
        "one_permission"
        | "gave_permission"
        | "allowed_again"
        | "permission_revoked"
        | "history_revoked"
        | "history_denial_removed"
        | "history_denials_lifted" => return None,
        code => panic!("no summary for {code}"),
    })
}

/// A shortened text ends with "…" and says the beginning of the whole one.
fn same(english: &str, whole: &str) -> bool {
    english == whole
        || (english.strip_suffix('…')).is_some_and(|start| whole.starts_with(start.trim_end()))
}

fn assert_same_words(entry: &Value) {
    let said = &entry["said"];
    if let Some(whole) = (said.get("summary")).and_then(summary) {
        let actual = text(entry, "summary");
        let agrees = if let Some(more) = said["summary"]["v"]["more"].as_u64() {
            let suffix = format!(", and {more} more");
            actual
                .strip_suffix(&suffix)
                .is_some_and(|first| same(first, whole.strip_suffix(&suffix).unwrap()))
        } else {
            same(actual, &whole)
        };
        assert!(agrees, "{whole}\n{entry:#}");
    }
    for member in ["details", "refused", "facts"] {
        for (i, phrases) in said[member].as_array().into_iter().flatten().enumerate() {
            let row = &entry[member][i];
            let of_label = phrases.get("l").map(label);
            if let Some(label) = &of_label {
                assert_eq!(text(row, "label"), label, "{member}[{i}]: {entry:#}");
            }
            let Some(phrases) = phrases["p"].as_array() else {
                continue;
            };
            let holder = (row["label"].as_str() == of_label.as_deref())
                && phrases.iter().any(|phrase| phrase["c"] == "subject");
            let said: Option<Vec<_>> = (phrases.iter())
                // Among a permission's rights the English calls it "Can send: Sign in …".
                .filter(|phrase| !(holder && phrase["c"] == "sign_in"))
                .map(value)
                .collect();
            let english = text(row, "value");
            match said {
                Some(said) => {
                    assert_eq!(english, said.join(" · "), "{member}[{i}]: {entry:#}");
                }
                None => assert_denial(english, &phrases[0]["v"]),
            }
        }
    }
}

fn assert_denial(english: &str, v: &Value) {
    let start = match text(&v["holder"], "c") {
        "every_fonso" => "No Fonso may ".into(),
        "holder_project" => format!("No Fonso in {} may ", label(&v["holder"])),
        _ => format!("{} may not ", label(&v["holder"])),
    };
    assert!(english.starts_with(&start), "{english}: {v:#}");
    assert!(english.contains(thing(&v["subject"])), "{english}: {v:#}");
    let what = v["what"].as_array();
    for action in what.into_iter().flatten() {
        let label = text(action, "name").to_lowercase();
        assert!(
            english.to_lowercase().contains(&label),
            "{english}: {label}"
        );
    }
    if let (Some(resource), Some(_)) = (v.get("resource"), what) {
        let place = format!(" {} {}", text(v, "place"), text(resource, "name"));
        assert!(english.contains(&place), "{english}: {place}");
    }
}

/// Check the English and the stored phrases, including which side of each line is
/// ours. A phrase on just one side can't cover the other side.
pub fn assert_complete(entry: &Value, capability_rows: usize) {
    let said = &entry["said"];
    if entry["shortened"] == true {
        assert!(entry.get("said").is_none());
        return;
    }
    assert_same_words(entry);
    let kind = entry["kind"].as_str().unwrap();
    let summary = &entry["summary"];
    let action = entry["facts"][0]["value"].as_str().unwrap_or_default();
    let known_action = matches!(action, "Reads files" | "Changes files" | "Runs a command");
    let summary_is_ours = summary != &entry["title"]
        // A generic saved-secret summary is only a fallback for an unrecognized statement.
        && !(kind == "secret_use" && summary == "Use a saved secret")
        // Requests retained from a version that knew another operation show its token.
        && !(kind == "tool_permission" && !known_action);
    assert_eq!(
        said["summary"]["c"].is_string(),
        summary_is_ours,
        "{entry:#}"
    );

    for list in ["details", "refused", "facts"] {
        let rows = entry[list].as_array().map_or(&[][..], Vec::as_slice);
        let phrases = said[list].as_array().map_or(&[][..], Vec::as_slice);
        if !phrases.is_empty() {
            assert_eq!(rows.len(), phrases.len(), "{list}: {entry:#}");
        }
        for (i, row) in rows.iter().enumerate() {
            let label = row["label"].as_str().unwrap();
            let value = row["value"].as_str().unwrap();
            let (label_is_ours, value_phrases) = match label {
                // The requester supplies the card's facts and the automation's capability rows.
                _ if list == "facts" && !matches!(kind, "tool_permission" | "macos_permission") => {
                    (false, 0)
                }
                _ if list == "details" && i < capability_rows => (false, 0),
                "Permission" if value.starts_with("and ") && value.ends_with(" more") => (true, 1),
                // These values are names, paths, a revision, a command, or somebody else's words.
                "Command"
                | "Folder"
                | "Folders"
                | "Paths"
                | "Files and folders"
                | "What for"
                | "Always allowed programs"
                | "Project"
                | "Also in its worktrees"
                | "Goes back to version"
                | "New program"
                | "About"
                | "Permission"
                | "Don't allow"
                | "Reason" => (true, 0),
                "Action" => (true, usize::from(known_action)),
                // A raw pattern isn't a sentence either.
                "Covers" => (
                    true,
                    usize::from(value == "Everything" || value.ends_with(" and everything in it")),
                ),
                "Setting" | "Settings file" | "How long" | "Computers" | "No longer counts"
                | "Kept by" | "Removed on" | "Removed with" | "Revoked on" | "Revoked with" => {
                    (true, 1)
                }
                // Vault access uses the program's name for the label.
                _ if kind == "vault_access" => (false, 1),
                // The label of a saved secret line is the secret's name.
                _ if kind == "secret_use"
                    || (kind == "flow_install" && value.starts_with("Sent only to ")) =>
                {
                    (false, value.split(" · ").count())
                }
                // A permission row starts with its subject, followed by its rights and scope.
                // Sign-in also gets its own phrase even though it doesn't have a separate clause.
                _ => (
                    true,
                    value.split(" · ").count()
                        + usize::from(value.contains(" · Can send: Sign in with this login")),
                ),
            };
            let phrase = phrases.get(i).unwrap_or(&Value::Null);
            assert_eq!(
                phrase["l"]["c"].is_string(),
                label_is_ours,
                "{list}[{i}]: {entry:#}"
            );
            assert_eq!(
                phrase["p"].as_array().map_or(0, Vec::len),
                value_phrases,
                "{list}[{i}]: {entry:#}"
            );
            for value in phrase["p"].as_array().into_iter().flatten() {
                assert!(value["c"].is_string(), "{list}[{i}]: {entry:#}");
            }
        }
    }
}
