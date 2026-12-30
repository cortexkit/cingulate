//! The one line of an entry that says what was asked. A list of the history shows
//! it alone, and many cards have the same title and prompt.
use std::collections::{BTreeMap, BTreeSet};

use cingulate_decode::{
    grant_prompt,
    hidden_characters::{is_sentence_hidden, is_strict_name_hidden},
    AccessRequest, ConfigFieldText, ConfigPlan, ConsentRequest, SecretUse,
};
use cingulate_grant::{render, rule_text, GrantPayload, Holder};
use cingulate_statements::{AccessChange, Body, Destination, LocalProgram, Statement};
use serde_json::json;

use super::{
    computer,
    details::{
        placeholders, signed_options, signed_payloads, statement, Named, Result, Unreadable,
    },
    line,
    phrase::{thing, Phrase, Summary},
    PLACEHOLDERS,
};
use crate::{access::common_folder, ElicitationRecord};

const MAX_CHARS: usize = 120;
/// What a name takes, counted for the id that stands in its place.
const NAME_CHARS: usize = 20;

pub(super) fn of_card(record: &ElicitationRecord, choice: &str) -> Result<Summary> {
    let request = &record.request;
    let signed = signed_options(record, choice)?;
    let mut summary = if !signed.is_empty() {
        // The title only says what was asked, for this computer.
        permissions(signed_payloads(&signed)?, false)
    } else if let Some(body) = &request.secret_use {
        secret_use(body)?
    } else if request.sandbox_escape.is_some() {
        Summary::new(
            "Run a command outside the sandbox",
            Phrase::new("run_outside_sandbox"),
        )
    } else if let Some(grant) = &request.grant {
        let mut payloads = grant.payloads()?;
        if grant.alternatives() {
            // They can differ in whether they cover the workers. The one that was
            // chosen counts, or else one that promises no more than was allowed.
            let covers_workers = |payload: &GrantPayload| {
                payload.rows().iter().any(|row| {
                    matches!(
                        row.holder(),
                        Holder::Agent {
                            workers: Some(true),
                            ..
                        }
                    )
                })
            };
            let chosen = grant.shown_alternative(choice);
            let place = payloads
                .iter()
                .position(|payload| Some(payload.grant_id()) == chosen)
                .or_else(|| payloads.iter().position(|payload| !covers_workers(payload)))
                .unwrap_or(0);
            payloads.swap(0, place);
        }
        let names = grant.subject_names();
        let named = payloads.into_iter().map(|one| (one, names)).collect();
        permissions(named, grant.alternatives())
    } else if let Some(plan) = &request.config_plan {
        config_plan(plan, request.field_texts.as_deref().unwrap_or_default())
    } else if let Some(package) = &request.package {
        Summary::new(
            format!("Install {} v{}", package.package, package.version),
            Phrase::with(
                "install_package",
                json!({"package": package.package, "version": package.version}),
            ),
        )
    } else if request.kind == "flow_install" && request.target.kind == "flow" {
        // The version is part of the label, and an update has the same card.
        Summary::new(
            format!("Install the automation \"{}\"", request.target.label),
            Phrase::with(
                "install_automation",
                json!({"automation": request.target.label}),
            ),
        )
    } else if let Some(body) = &request.vault_access {
        match statement(&body.statement_b64url)?.body() {
            Body::VaultAccess(access) => match &access.change {
                AccessChange::Enroll { final_name, .. } => Summary::new(
                    format!("Let the new program {final_name} use the vault"),
                    Phrase::with("let_program_use_vault", json!({"program": final_name})),
                ),
                AccessChange::Grant(_) => Summary::new(
                    format!("Give {} more access to the vault", access.principal),
                    Phrase::with(
                        "give_program_more_access",
                        json!({"program": access.principal}),
                    ),
                ),
            },
            _ => return Err(Unreadable),
        }
    } else if let Some(body) = &request.vault_recovery_passkey {
        let id = body.member_id()?;
        Summary::new(
            format!("Make a recovery passkey file for {}", computer(&id)),
            Phrase::with("recovery_file", json!({"computer": thing(&id, None)})),
        )
    } else {
        Summary::new(request.title.clone(), None)
    };
    summary.text = short(&summary.text);
    Ok(summary)
}

/// What was asked, for the chat that asked it. It can have several cards open and
/// has to tell them apart when one is answered late. `None` if the card's statement
/// can't be read. Only cards whose call can end before the answer have such a line.
pub(crate) fn asked(request: &ConsentRequest) -> Option<String> {
    let text = if let Some(body) = &request.secret_use {
        secret_use(body).ok()?.text
    } else if let Some(grant) = &request.grant {
        one_secret(&grant.asking_statement()?).text
    } else {
        let (title, target) = (&request.title, &request.target.label);
        if title.contains(target.as_str()) {
            title.clone()
        } else {
            format!("{title}: {target}")
        }
    };
    Some(short(&text))
}

/// The line of a permission card, with the forms that names replace later.
pub(super) fn permissions(named: Vec<Named<'_>>, alternatives: bool) -> Summary {
    let cards: Vec<_> = named
        .into_iter()
        .map(|(payload, names)| {
            let card = render(&payload, &placeholders(&payload, names));
            (payload, card)
        })
        .collect();
    let (text, scope) = grant_prompt::line_with_scope(&cards, alternatives, |c| {
        is_strict_name_hidden(c) || is_sentence_hidden(c)
    });
    let phrase = match scope {
        grant_prompt::Scope::One => Phrase::new("one_permission"),
        grant_prompt::Scope::Many {
            count,
            fonsos,
            automations,
            computers,
        } => {
            let computers: Vec<_> = computers.into_iter().map(|id| thing(id, None)).collect();
            let mut values = json!({"count": count, "computers": computers});
            if fonsos != 0 {
                values["fonsos"] = json!(fonsos);
            }
            if automations != 0 {
                values["automations"] = json!(automations);
            }
            Phrase::with("permissions", values)
        }
    };
    Summary::new(text, phrase)
}

pub(super) fn of_request(record: &crate::AccessRecord) -> Summary {
    let mut summary = match &record.request {
        AccessRequest::ToolPermission {
            command: Some(command),
            ..
        } => {
            // Only the first line is shown, and the "…" says that there are more.
            let command = command.trim();
            let (text, first, more) = match command.split_once('\n') {
                Some((first, _)) => (
                    format!("Run: {}…", first.trim_end()),
                    first.trim_end(),
                    true,
                ),
                None => (format!("Run: {command}"), command, false),
            };
            Summary::new(
                text,
                Phrase::with(
                    "run_command",
                    json!({
                        "command": first.chars().take(400).collect::<String>(), "more": more,
                    }),
                ),
            )
        }
        AccessRequest::ToolPermission {
            operation, paths, ..
        } => {
            let (action, operation) = match operation.as_str() {
                "read" => ("Read", Some("read")),
                "write" => ("Change", Some("change")),
                "exec" => ("Run", Some("run")),
                other => (other, None),
            };
            let (text, mut values) = match paths.as_slice() {
                [] => (format!("{action} a file"), json!({"count": 0})),
                [path] => {
                    let path = record.display_path(path);
                    (format!("{action} {path}"), json!({"path": path}))
                }
                _ => match common_folder(paths) {
                    Some(folder) => {
                        let folder = record.display_path(&folder);
                        (
                            format!("{action} {} files or folders in {folder}", paths.len()),
                            json!({"count": paths.len(), "folder": folder}),
                        )
                    }
                    None => (
                        format!("{action} {} files or folders", paths.len()),
                        json!({"count": paths.len()}),
                    ),
                },
            };
            Summary::new(
                text,
                operation.map(|operation| {
                    values["operation"] = json!(operation);
                    Phrase::with("use_files", values)
                }),
            )
        }
        AccessRequest::MacosPermission {
            folder, program, ..
        } => {
            let folder = record.display_folders(folder);
            Summary::new(
                format!("Let {program} access {folder}"),
                Phrase::with(
                    "let_program_use_folder",
                    json!({"program": program, "folder": folder}),
                ),
            )
        }
    };
    summary.text = short(&summary.text);
    summary
}

fn secret_use(body: &SecretUse) -> Result<Summary> {
    match body.items.as_slice() {
        [item] => Ok(one_secret(&statement(&item.statement_b64url)?)),
        items => Ok(Summary::new(
            format!("Use {} saved secrets", items.len()),
            Phrase::with("use_secrets", json!({"count": items.len()})),
        )),
    }
}

fn one_secret(statement: &Statement) -> Summary {
    match statement.body() {
        Body::AgentSecret(body) => {
            // Another port is another place, so the summary names it, too.
            let places: Vec<_> = match &body.destination {
                Destination::ApiKey { rules, .. } => (rules.iter())
                    .map(|rule| rule_text(&rule.host, rule.port, ""))
                    .collect(),
                Destination::Login { origins } => (origins.iter())
                    .map(|origin| origin.strip_prefix("https://").unwrap_or(origin).to_owned())
                    .collect(),
            };
            let places = distinct(places.iter().map(String::as_str));
            let where_to = places.join(", ");
            let (text, code) = if body.sign_in {
                (
                    format!("Sign in to {where_to} with \"{}\"", body.secret.name),
                    "sign_in_with",
                )
            } else {
                (
                    format!("Use \"{}\" for {where_to}", body.secret.name),
                    "use_secret",
                )
            };
            Summary::new(
                text,
                Phrase::with(code, json!({"secret": body.secret.name, "places": places})),
            )
        }
        Body::LocalProgram(body) => match &body.program {
            LocalProgram::Sudo { secret, .. } => Summary::new(
                format!("Use \"{}\" for sudo", secret.name),
                Phrase::with("use_secret_for_sudo", json!({"secret": secret.name})),
            ),
            LocalProgram::Ssh {
                key, user, host, ..
            } => Summary::new(
                format!("Use \"{}\" for SSH to {user}@{host}", key.credential_id),
                Phrase::with(
                    "use_secret_for_ssh",
                    json!({"secret": key.credential_id, "user": user, "host": host}),
                ),
            ),
            LocalProgram::File { secret, run, .. } => Summary::new(
                format!("Use \"{}\" for {}", secret.name, run.name()),
                Phrase::with(
                    "use_secret_for_program",
                    json!({"secret":secret.name, "program":run.name()}),
                ),
            ),
        },
        // No other statement can be on a card of this kind.
        _ => Summary::new("Use a saved secret", None),
    }
}

fn config_plan(plan: &ConfigPlan, texts: &[ConfigFieldText]) -> Summary {
    let names: BTreeMap<&str, &str> = (texts.iter())
        .map(|text| (text.module_id.as_str(), text.module_name.as_str()))
        .collect();
    let modules: Vec<_> = (plan.changes.iter().map(|row| &row.module_id))
        .chain(plan.files.iter().flatten().map(|row| &row.module_id))
        .chain(
            (plan.policy_changes.iter().flatten()).filter_map(|change| change.module_id.as_ref()),
        )
        .chain((plan.launch_manifests.iter().flatten()).map(|row| &row.module_id))
        .chain((plan.replaces_unreadable_settings.iter()).map(|settings| &settings.module_id))
        .map(String::as_str)
        .collect();
    if modules.is_empty() {
        // Only the CortexKit service's own settings belong to no module.
        Summary::new(
            "Change settings of the CortexKit service",
            Phrase::new("change_service_settings"),
        )
    } else {
        let name = |id: &str| names.get(id).copied();
        let shown = distinct(modules.iter().map(|&id| name(id).unwrap_or(id))).join(", ");
        let modules: Vec<_> = distinct(modules)
            .into_iter()
            .map(|id| thing(id, name(id)))
            .collect();
        Summary::new(
            format!("Change settings of {shown}"),
            Phrase::with("change_settings", json!({"modules": modules})),
        )
    }
}

/// Each name once, in the order in which they come.
fn distinct<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<&'a str> {
    let mut seen = BTreeSet::new();
    names
        .into_iter()
        .filter(|name| seen.insert(*name))
        .collect()
}

/// One line of at most `MAX_CHARS`, with a name's length for each id that a name
/// will replace.
pub(super) fn short(text: &str) -> String {
    short_to(text, MAX_CHARS)
}

/// A count at the end of a summary still has to be visible when its text is cut.
pub(super) fn short_with_suffix(text: &str, suffix: &str) -> String {
    format!(
        "{}{suffix}",
        short_to(text, MAX_CHARS - suffix.chars().count())
    )
}

fn short_to(text: &str, limit: usize) -> String {
    let text = line(text.trim());
    let mut taken = 0;
    // Where the text can be cut so that there is still room for the "…".
    let mut end = 0;
    let mut rest = text.as_str();
    while let Some(first) = rest.chars().next() {
        let id = PLACEHOLDERS
            .iter()
            .any(|form| rest.starts_with(form))
            .then(|| rest.find('}'))
            .flatten();
        let (bytes, chars) = match id {
            Some(close) => (close + 1, NAME_CHARS),
            None => (first.len_utf8(), 1),
        };
        taken += chars;
        if taken > limit {
            return format!("{}…", text[..end].trim_end());
        }
        rest = &rest[bytes..];
        if taken < limit {
            end = text.len() - rest.len();
        }
    }
    text
}
