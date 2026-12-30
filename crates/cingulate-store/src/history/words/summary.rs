use serde_json::{json, Value};

use super::{
    agent, as_stored, computer_value, list, listed, named, named_thing, HistoryNames, Spelling,
    Spoken, EMPTY,
};

pub(super) fn of(
    phrase: &Value,
    said: &Value,
    english: &str,
    known: &HistoryNames,
) -> Option<Spoken> {
    let code = phrase["c"].as_str()?;
    let v = &phrase["v"];
    let field = |key| v[key].as_str();
    let (code, values, text) = match code {
        "run_outside_sandbox" => (
            "history_run_outside_sandbox",
            EMPTY,
            "Run a command outside the sandbox".into(),
        ),
        "use_secret" | "sign_in_with" => {
            let secret = field("secret")?;
            let places = list(&v["places"])?;
            let destination = listed(&places);
            let (code, text) = if code == "use_secret" {
                (
                    "history_use_secret",
                    format!("Use \"{secret}\" for {destination}"),
                )
            } else {
                (
                    "history_sign_in_with",
                    format!("Sign in to {destination} with \"{secret}\""),
                )
            };
            (code, json!({"secret":secret,"places":destination}), text)
        }
        "use_secret_for_sudo" => (
            "history_use_secret_for_sudo",
            v.clone(),
            format!("Use \"{}\" for sudo", field("secret")?),
        ),
        "use_secret_for_program" => (
            "history_use_secret_for_program",
            v.clone(),
            format!("Use \"{}\" for {}", field("secret")?, field("program")?),
        ),
        "use_secret_for_ssh" => (
            "history_use_secret_for_ssh",
            v.clone(),
            format!(
                "Use \"{}\" for SSH to {}@{}",
                field("secret")?,
                field("user")?,
                field("host")?
            ),
        ),
        "use_secrets" => (
            "history_use_secrets",
            v.clone(),
            format!("Use {} saved secrets", v["count"].as_u64()?),
        ),
        "install_package" => {
            let package = field("package")?;
            let version = v["version"].as_number()?.to_string();
            (
                "history_install_package",
                json!({"package":package,"version":version}),
                format!("Install {package} v{version}"),
            )
        }
        "install_automation" => (
            "history_install_automation",
            v.clone(),
            format!("Install the automation \"{}\"", field("automation")?),
        ),
        "let_program_use_vault" => (
            "history_let_program_use_vault",
            v.clone(),
            format!("Let the new program {} use the vault", field("program")?),
        ),
        "give_program_more_access" => (
            "history_give_program_more_access",
            v.clone(),
            format!("Give {} more access to the vault", field("program")?),
        ),
        "recovery_file" => {
            let (value, original, name) = computer_value(&v["computer"], known)?;
            let text = Spelling::join(
                [
                    Spelling::plain("Make a recovery passkey file for "),
                    Spelling::slot(original, name),
                ],
                "",
            );
            return Some(Spoken::spelled(
                "history_recovery_file",
                json!({"computer":value}),
                text,
            ));
        }
        "change_settings" => {
            let modules = v["modules"].as_array()?;
            // An app knows a module's name in the person's language, by its id.
            if let [module] = modules.as_slice() {
                return Some(Spoken::phrase(
                    "history_change_settings",
                    json!({"module":named_thing(module)?}),
                    format!("Change settings of {}", named(module)?),
                ));
            }
            let mut shown = Vec::new();
            for name in modules.iter().map(named) {
                let name = name?;
                if !shown.contains(&name) {
                    shown.push(name);
                }
            }
            (
                "history_change_settings_of_several",
                json!({"modules":listed(&shown)}),
                format!("Change settings of {}", listed(&shown)),
            )
        }
        "change_service_settings" => (
            "history_change_service_settings",
            EMPTY,
            "Change settings of the CortexKit service".into(),
        ),
        "run_command" => {
            let command = field("command")?;
            if v["more"] == true {
                (
                    "history_run_command_more",
                    json!({"command":command}),
                    format!("Run: {command}…"),
                )
            } else {
                (
                    "history_run_command",
                    json!({"command":command}),
                    format!("Run: {command}"),
                )
            }
        }
        "use_files" => return files(v, english),
        "one_permission" => return one_permission(said, english, known),
        "permissions" => return many_permissions(v, known),
        "history_deleted" => (code, EMPTY, "History deleted".into()),
        _ => return None,
    };
    Some(Spoken::phrase(code, values, text))
}

fn files(v: &Value, english: &str) -> Option<Spoken> {
    let (action, path_code, files_in, files, unnamed) = match v["operation"].as_str()? {
        "read" => (
            "Read",
            "history_read_path",
            "history_read_files_in",
            "history_read_files",
            "history_read_unnamed_file",
        ),
        "change" => (
            "Change",
            "history_change_path",
            "history_change_files_in",
            "history_change_files",
            "history_change_unnamed_file",
        ),
        _ => return None,
    };
    let (code, values, text) = if let Some(path) = v["path"].as_str() {
        (path_code, json!({"path":path}), format!("{action} {path}"))
    } else {
        let count = v["count"].as_u64()?;
        match v["folder"].as_str() {
            Some(folder) => (
                files_in,
                json!({"count":count,"folder":folder}),
                as_stored(
                    english,
                    format!("{action} {count} files or folders in {folder}"),
                    format!("{action} {count} files under {folder}"),
                ),
            ),
            None if count != 0 => (
                files,
                json!({"count":count}),
                as_stored(
                    english,
                    format!("{action} {count} files or folders"),
                    format!("{action} {count} files"),
                ),
            ),
            None => (unnamed, EMPTY, format!("{action} a file")),
        }
    };
    Some(Spoken::phrase(code, values, text))
}

fn place(values: &mut Value, computers: &[Value], known: &HistoryNames) -> Option<Spelling> {
    values["computers"] = json!(computers.len());
    if let [computer] = computers {
        let (value, original, named) = computer_value(computer, known)?;
        values["computer"] = value;
        Some(Spelling::join(
            [Spelling::plain(", on "), Spelling::slot(original, named)],
            "",
        ))
    } else {
        Some(Spelling::plain(format!(
            ", on {} computers",
            computers.len()
        )))
    }
}

fn many_permissions(v: &Value, known: &HistoryNames) -> Option<Spoken> {
    let count = v["count"].as_u64()?;
    let mut values = json!({"count":count});
    let mut holders = Vec::new();
    for (key, one) in [("fonsos", "Fonso"), ("automations", "automation")] {
        if let Some(count) = v[key].as_u64() {
            values[key] = json!(count);
            holders.push(if count == 1 {
                format!("1 {one}")
            } else {
                format!("{count} {one}s")
            });
        }
    }
    let whose = if holders.is_empty() {
        String::new()
    } else {
        format!(" for {}", holders.join(" and "))
    };
    let place = place(&mut values, v["computers"].as_array()?, known)?;
    let text = Spelling::join(
        [
            Spelling::plain(format!("{count} permissions{whose}")),
            place,
            Spelling::plain("."),
        ],
        "",
    );
    Some(Spoken::spelled("history_permissions", values, text))
}

fn one_permission(said: &Value, english: &str, known: &HistoryNames) -> Option<Spoken> {
    let rows = said["details"].as_array()?;
    let parts_of = |code: &str| {
        rows.iter()
            .filter_map(|row| row["p"].as_array())
            .flatten()
            .find(|phrase| phrase["c"] == code)
    };
    let row = rows.iter().find(|row| {
        row["p"]
            .as_array()
            .is_some_and(|p| p.iter().any(|phrase| phrase["c"] == "subject"))
    })?;
    let subject = &parts_of("subject")?["v"];
    let subject_name = named(&subject["subject"])?;
    let secret = subject["kind"] == "secret";
    let mut prefix = if secret {
        format!("Secret {subject_name}")
    } else {
        subject_name.to_owned()
    };
    let mut values = json!({"subject":named_thing(&subject["subject"])?,"is":if secret { "secret" } else { "named" }, "place":"none"});
    if let Some(resource) = subject.get("resource") {
        let preposition = subject["place"].as_str()?;
        values["place"] = json!(preposition);
        values["resource"] = named_thing(resource)?;
        prefix.push_str(&format!(" {preposition} {}", named(resource)?));
    }
    let usage = if let Some(rule) = parts_of("sent_to") {
        let targets = list(&rule["v"]["places"])?;
        let sign_in = parts_of("sign_in").is_some();
        let (what, verb) = if sign_in {
            ("sign_in_to", "to sign in to")
        } else {
            ("sent_only_to", "sent only to")
        };
        values["what"] = json!(what);
        values["places"] = json!(listed(&targets));
        Spelling::plain(format!(", {verb} {}", listed(&targets)))
    } else if let Some(rule) = parts_of("sudo_on") {
        let (computer, original, name) = computer_value(&rule["v"]["computer"], known)?;
        values["what"] = json!("sudo_on");
        values["sudo_computer"] = computer;
        Spelling::join(
            [
                Spelling::plain(", used by sudo on "),
                Spelling::slot(original, name),
            ],
            "",
        )
    } else {
        let actions = |effect| -> Option<Vec<&str>> {
            match parts_of(effect) {
                Some(part) => part["v"]["what"].as_array()?.iter().map(named).collect(),
                None => Some(Vec::new()),
            }
        };
        let (reads, changes, sends) = (
            actions("can_read")?,
            actions("can_change")?,
            actions("can_send")?,
        );
        let named_actions = changes.iter().chain(&sends).copied().collect::<Vec<_>>();
        let (what, text) = if reads.is_empty() && (1..=2).contains(&named_actions.len()) {
            values["named"] = json!(listed(&named_actions));
            ("named", format!(": {}", listed(&named_actions)))
        } else {
            let (what, text) = match (!reads.is_empty(), !changes.is_empty(), !sends.is_empty()) {
                (false, false, false) => ("nothing", ""),
                (true, false, false) => ("read", ": read"),
                (false, true, false) => ("change", ": change"),
                (false, false, true) => ("send", ": send"),
                (true, true, false) => ("read_change", ": read and change"),
                (true, false, true) => ("read_send", ": read and send"),
                (false, true, true) => ("change_send", ": change and send"),
                (true, true, true) => ("all_three", ": read, change and send"),
            };
            (what, text.to_owned())
        };
        values["what"] = json!(what);
        Spelling::plain(text)
    };
    let place = place(
        &mut values,
        parts_of("computers")?["v"]["computers"].as_array()?,
        known,
    )?;
    let holder = &row["l"];
    let holder = match holder["c"].as_str()? {
        "holder_fonso" => {
            let id = holder["v"]["fonso"]["id"].as_str()?;
            let token = agent(id);
            let name = known.agents.get(id).map_or(id, String::as_str);
            // Alternatives can show the Fonso-only summary while the rows retain
            // the first offer. Compare only the two forms we actually wrote.
            let with_workers = format!(
                "{prefix}{}. For {token} and its workers{}.",
                usage.original, place.original
            );
            let workers =
                english == with_workers || english == super::super::summary::short(&with_workers);
            let extra = if workers { " and its workers" } else { "" };
            values["holder"] = json!(if workers {
                "fonso_and_workers"
            } else {
                "fonso"
            });
            values["who"] = json!(name);
            Spelling::join([Spelling::slot(token, name), Spelling::plain(extra)], "")
        }
        "holder_computer" => {
            values["holder"] = json!("computer");
            Spelling::plain("the whole computer")
        }
        code @ ("holder_project" | "holder_automation" | "holder_package") => {
            let kind = code.strip_prefix("holder_")?;
            let name = holder["v"][kind].as_str()?;
            // Up to 0.90.0, only an automation was called one.
            let bare = format!("{prefix}{}. For {name}{}.", usage.original, place.original);
            let text = if kind != "automation"
                && (english == bare || english == super::super::summary::short(&bare))
            {
                name.to_owned()
            } else {
                format!("the {kind} {name}")
            };
            values["holder"] = json!(kind);
            values["who"] = json!(name);
            Spelling::plain(text)
        }
        _ => return None,
    };
    let text = Spelling::join(
        [
            Spelling::plain(prefix),
            usage,
            Spelling::plain(". For "),
            holder,
            place,
            Spelling::plain("."),
        ],
        "",
    );
    Some(Spoken::spelled("history_permission", values, text))
}
