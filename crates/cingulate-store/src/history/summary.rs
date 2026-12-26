//! The one line of an entry that says what was asked. A list of the history shows
//! it alone, and many cards have the same title and prompt.
use std::collections::{BTreeMap, BTreeSet};

use cingulate_decode::{
    grant_prompt,
    hidden_characters::{is_sentence_hidden, is_strict_name_hidden},
    option_grant_payloads, AccessRequest, ConfigFieldText, ConfigPlan, ConsentRequest, SecretUse,
};
use cingulate_grant::{render, rule_text, GrantPayload, Holder};
use cingulate_statements::{AccessChange, Body, Destination, LocalProgram, Statement};

use super::{
    computer,
    details::{placeholders, signed_options, statement, Result, Unreadable},
    line, PLACEHOLDERS,
};
use crate::{access::common_folder, ElicitationRecord};

const MAX_CHARS: usize = 120;
/// What a name takes, counted for the id that stands in its place.
const NAME_CHARS: usize = 20;

pub(super) fn of_card(record: &ElicitationRecord, choice: &str) -> Result<String> {
    let request = &record.request;
    let signed = signed_options(record, choice)?;
    let text = if !signed.is_empty() {
        // The title only says what was asked, for this computer.
        let names = signed
            .iter()
            .filter_map(|grant| grant.body.subject_names.as_ref());
        permissions(option_grant_payloads(&signed)?, names, false)
    } else if let Some(body) = &request.secret_use {
        secret_use(body)?
    } else if request.sandbox_escape.is_some() {
        "Run a command outside the sandbox".into()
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
            let chosen = choice.strip_prefix("grant:");
            let place = payloads
                .iter()
                .position(|payload| Some(payload.grant_id()) == chosen)
                .or_else(|| payloads.iter().position(|payload| !covers_workers(payload)))
                .unwrap_or(0);
            payloads.swap(0, place);
        }
        permissions(payloads, grant.subject_names(), grant.alternatives())
    } else if let Some(plan) = &request.config_plan {
        config_plan(plan, request.field_texts.as_deref().unwrap_or_default())
    } else if let Some(package) = &request.package {
        format!("Install {} v{}", package.package, package.version)
    } else if request.kind == "flow_install" && request.target.kind == "flow" {
        // The version is part of the label, and an update has the same card.
        format!("Install the automation \"{}\"", request.target.label)
    } else if let Some(body) = &request.vault_access {
        match statement(&body.statement_b64url)?.body() {
            Body::VaultAccess(access) => match &access.change {
                AccessChange::Enroll { final_name, .. } => {
                    format!("Let the new program {final_name} use the vault")
                }
                AccessChange::Grant(_) => {
                    format!("Give {} more access to the vault", access.principal)
                }
            },
            _ => return Err(Unreadable),
        }
    } else if let Some(body) = &request.vault_recovery_passkey {
        format!(
            "Make a recovery passkey file for {}",
            computer(&body.member_id()?)
        )
    } else {
        request.title.clone()
    };
    Ok(short(&text))
}

/// What was asked, for the chat that asked it. It can have several cards open and
/// has to tell them apart when one is answered late. `None` if the card's statement
/// can't be read. Only cards whose call can end before the answer have such a line.
pub(crate) fn asked(request: &ConsentRequest) -> Option<String> {
    let text = if let Some(body) = &request.secret_use {
        secret_use(body).ok()?
    } else if let Some(grant) = &request.grant {
        one_secret(&grant.asking_statement()?)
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
pub(super) fn permissions<'a>(
    payloads: Vec<GrantPayload>,
    filed: impl IntoIterator<Item = &'a BTreeMap<String, String>>,
    alternatives: bool,
) -> String {
    let names = placeholders(&payloads, filed);
    let cards: Vec<_> = payloads
        .into_iter()
        .map(|payload| {
            let card = render(&payload, &names);
            (payload, card)
        })
        .collect();
    grant_prompt::line(&cards, alternatives, |c| {
        is_strict_name_hidden(c) || is_sentence_hidden(c)
    })
}

pub(super) fn of_request(request: &AccessRequest) -> String {
    let text = match request {
        AccessRequest::ToolPermission {
            command: Some(command),
            ..
        } => {
            // Only the first line is shown, and the "…" says that there are more.
            let command = command.trim();
            match command.split_once('\n') {
                Some((first, _)) => format!("Run: {}…", first.trim_end()),
                None => format!("Run: {command}"),
            }
        }
        AccessRequest::ToolPermission {
            operation, paths, ..
        } => {
            let action = match operation.as_str() {
                "read" => "Read",
                "write" => "Change",
                "exec" => "Run",
                other => other,
            };
            match paths.as_slice() {
                [] => format!("{action} a file"),
                [path] => format!("{action} {path}"),
                _ => match common_folder(paths) {
                    Some(folder) => format!("{action} {} files under {folder}", paths.len()),
                    None => format!("{action} {} files", paths.len()),
                },
            }
        }
        AccessRequest::MacosPermission {
            folder, program, ..
        } => format!("Let {program} access {folder}"),
    };
    short(&text)
}

fn secret_use(body: &SecretUse) -> Result<String> {
    match body.items.as_slice() {
        [item] => Ok(one_secret(&statement(&item.statement_b64url)?)),
        items => Ok(format!("Use {} saved secrets", items.len())),
    }
}

fn one_secret(statement: &Statement) -> String {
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
            let places = distinct(places.iter().map(String::as_str).collect());
            if body.sign_in {
                format!("Sign in to {places} with \"{}\"", body.secret.name)
            } else {
                format!("Use \"{}\" for {places}", body.secret.name)
            }
        }
        Body::LocalProgram(body) => match &body.program {
            LocalProgram::Sudo { secret, .. } => format!("Use \"{}\" for sudo", secret.name),
            LocalProgram::Ssh {
                key, user, host, ..
            } => format!("Use \"{}\" for SSH to {user}@{host}", key.credential_id),
        },
        // No other statement can be on a card of this kind.
        _ => "Use a saved secret".into(),
    }
}

fn config_plan(plan: &ConfigPlan, texts: &[ConfigFieldText]) -> String {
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
        .map(|id| names.get(id.as_str()).copied().unwrap_or(id))
        .collect();
    if modules.is_empty() {
        // Only the CortexKit service's own settings belong to no module.
        "Change settings of the CortexKit service".into()
    } else {
        format!("Change settings of {}", distinct(modules))
    }
}

/// Each name once, in the order in which they come.
fn distinct(names: Vec<&str>) -> String {
    let mut seen = BTreeSet::new();
    let names: Vec<_> = names
        .into_iter()
        .filter(|name| seen.insert(*name))
        .collect();
    names.join(", ")
}

/// One line of at most `MAX_CHARS`, with a name's length for each id that a name
/// will replace.
pub(super) fn short(text: &str) -> String {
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
        if taken > MAX_CHARS {
            return format!("{}…", text[..end].trim_end());
        }
        rest = &rest[bytes..];
        if taken < MAX_CHARS {
            end = text.len() - rest.len();
        }
    }
    text
}
