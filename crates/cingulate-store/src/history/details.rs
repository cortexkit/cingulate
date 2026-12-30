//! The pairs of an entry that say what exactly a card asked for, where its title,
//! prompt and facts don't. Grant cards and secrets get the words their cards use.
use std::collections::BTreeMap;

use cingulate_decode::hidden_characters::grant_name_fits;
use cingulate_decode::{
    ConfigFieldText, ConfigFileOperation, ConfigOperation, ConfigPlan, ConfigPolicyKind,
    ConsentRequest, GrantDuration, GrantRequest, OptionGrant, Refusal, SandboxEscape, SecretUse,
    SecretUseAnswer,
};
use cingulate_grant::{
    render, rule_text, CardRow, Effect, GrantPayload, Holder, Name, NamedId, Names, Resource,
    ResourceKind, Row as GrantRow, SecretDestination, SecretKind, SubjectKind,
};
use cingulate_statements::{
    AccessChange, AccessGrant, Body, Destination, LocalProgram, Operation, Selector, Statement,
    VaultAccess,
};
use serde_json::{json, Value};

use super::{
    agent, computer, line, lines,
    phrase::{thing, Line, Phrase},
    sentence, Pair,
};
use crate::ElicitationRecord;

/// The statement or the permission of a card can't be read.
pub(super) struct Unreadable;

impl From<Refusal> for Unreadable {
    fn from(_: Refusal) -> Self {
        Self
    }
}

pub(super) type Result<T> = std::result::Result<T, Unreadable>;

#[derive(Default)]
pub(super) struct Asked {
    pub details: Vec<Pair>,
    pub refused: Vec<Pair>,
}

fn command(command: &str) -> Pair {
    Pair {
        code: true,
        ..Pair::labeled("Command", "command", lines(command))
    }
}

/// Why, in the Fonso's own words, as the card shows them.
fn what_for(words: &str) -> Option<Pair> {
    (!words.trim().is_empty()).then(|| Pair::labeled("What for", "what_for", lines(words)))
}

pub(super) fn of_card(
    record: &ElicitationRecord,
    choice: &str,
    program_computer: Option<&str>,
) -> Result<Asked> {
    let request = &record.request;
    let mut asked = Asked::default();
    let details = &mut asked.details;
    // What an automation or a package may do. Its card shows these rows beside
    // the facts.
    if let Some(capabilities) = &request.capabilities {
        details.extend(
            capabilities
                .rows
                .iter()
                .map(|row| Pair::new(sentence(&row.label), sentence(&row.value), Line::default())),
        );
    }
    if let Some(body) = &request.sandbox_escape {
        let worktrees = record.include_worktrees == Some(true);
        sandbox_escape(body, choice, worktrees, details);
    }
    if let Some(plan) = &request.config_plan {
        let texts = request.field_texts.as_deref().unwrap_or_default();
        config_plan(plan, texts, details);
    }
    if let Some(body) = &request.vault_access {
        match statement(&body.statement_b64url)?.body() {
            Body::VaultAccess(access) => vault_access(access, details),
            _ => return Err(Unreadable),
        }
    }
    if let Some(grant) = &request.grant {
        grant_card(grant, choice, details)?;
    }
    if let Some(flow) = request.retained_flow_install_secrets()? {
        for item in &flow.approvals.items {
            secret(&statement(&item.statement_b64url)?, details, None);
        }
        for grant in &flow.grants {
            let payload = grant.body.payload()?;
            let card = render(&payload, &placeholders(&payload, None));
            details.extend(rows(&payload, &card.rows, None));
        }
    }
    if let Some(body) = &request.secret_use {
        secret_use(
            body,
            record.secret_use_answer.as_ref(),
            &mut asked,
            program_computer,
        )?;
    }
    let signed = signed_options(record, choice)?;
    permissions(&signed_payloads(&signed)?, None, &mut asked.details);
    Ok(asked)
}

/// The permissions that an ordinary card's answer signed. An answer without a
/// signature was a choice for this computer, which the card's texts describe.
pub(super) fn signed_options(record: &ElicitationRecord, choice: &str) -> Result<Vec<OptionGrant>> {
    if record.option_grant_containers.is_none() {
        return Ok(Vec::new());
    }
    Ok(record
        .request
        .taken_option_grants(choice, record.selections.as_ref())?)
}

/// A permission and the names that were filed with it. Two permissions on one card
/// can name the same subject differently, and the card shows each with its own.
pub(super) type Named<'a> = (GrantPayload, Option<&'a FiledNames>);
type FiledNames = BTreeMap<String, String>;

pub(super) fn signed_payloads(signed: &[OptionGrant]) -> Result<Vec<Named<'_>>> {
    signed
        .iter()
        .map(|grant| Ok((grant.body.payload()?, grant.body.subject_names.as_ref())))
        .collect()
}

/// How long the choice allows something, where the card or the answer says so.
pub(super) fn duration<'a>(record: &'a ElicitationRecord, choice: &str) -> Option<&'a str> {
    let answer = record.secret_use_answer.as_ref();
    if let Some(answer) = answer.filter(|answer| answer.decision == "allow") {
        return answer.duration.as_deref();
    }
    let grant = record.request.grant.as_ref()?;
    match choice {
        // The choices of a grant card that the vault remembers itself.
        "once" if grant.alternatives() => Some("once"),
        "session" if grant.alternatives() => Some("session"),
        _ => {
            let mut options = record.request.options.iter();
            match options.find(|option| option.id == choice)?.duration? {
                GrantDuration::Hour => Some("hour"),
                GrantDuration::Lasting => Some("lasting"),
            }
        }
    }
}

/// Whether approving with this choice takes a signature for a permission record.
pub(super) fn signed(request: &ConsentRequest, choice: &str) -> bool {
    match &request.grant {
        // The signature of such a card is checked by itself.
        Some(GrantRequest::Single(_)) => true,
        Some(grant) => {
            grant.chosen_hour(choice).is_some()
                || grant
                    .signed_things(choice)
                    .is_ok_and(|things| !things.records.is_empty())
        }
        None => request
            .retained_flow_install_secrets()
            .is_ok_and(|flow| flow.is_some_and(|flow| !flow.grants.is_empty())),
    }
}

/// The labels of the entries that the person selected, in the card's order.
pub(super) fn picked(record: &ElicitationRecord) -> Vec<String> {
    let (Some(picks), Some(selections)) = (&record.request.card_picks, &record.selections) else {
        return Vec::new();
    };
    let list = |value: &Value| value.as_array().cloned().unwrap_or_default();
    let mut labels = Vec::new();
    for section in list(&picks["sections"]) {
        let selected = section["key"]
            .as_str()
            .map(|key| list(&selections[key]))
            .unwrap_or_default();
        for option in list(&section["options"]) {
            if selected.contains(&option["id"]) {
                labels.extend(option["label"].as_str().map(sentence));
            }
        }
    }
    labels
}

fn sandbox_escape(
    body: &SandboxEscape,
    choice: &str,
    include_worktrees: bool,
    details: &mut Vec<Pair>,
) {
    details.push(command(&body.command));
    details.push(Pair::labeled("Folder", "folder", line(&body.cwd)));
    details.extend(what_for(&body.reason));
    let always = body.always_programs.as_ref();
    if let Some(always) = always.filter(|_| choice == "always_programs") {
        details.push(Pair::labeled(
            "Always allowed programs",
            "always_programs",
            paths(&always.programs),
        ));
        details.push(Pair::labeled(
            "Project",
            "project",
            line(&always.project_root),
        ));
        if let Some(worktrees) = always.worktrees.as_ref().filter(|_| include_worktrees) {
            details.push(Pair::labeled(
                "Also in its worktrees",
                "also_in_worktrees",
                paths(worktrees),
            ));
        }
    }
}

/// One path on each line, as in the facts of a permission request.
fn paths(paths: &[String]) -> String {
    let paths: Vec<_> = paths.iter().map(|path| line(path)).collect();
    paths.join("\n")
}

/// The names of the changed settings, never their values.
fn config_plan(plan: &ConfigPlan, texts: &[ConfigFieldText], details: &mut Vec<Pair>) {
    // The texts of the changed settings name their modules. Other rows of the same
    // module use that name too, so that one entry doesn't call it by two names.
    let text_for = |id: &str| texts.iter().find(|text| text.module_id == id);
    let module_name = |id: &str| line(text_for(id).map_or(id, |text| &text.module_name));
    let module = |id: &str| thing(id, text_for(id).map(|text| text.module_name.as_str()));
    let mut setting = |name: String, phrase| {
        details.push(Pair::labeled("Setting", "setting", name).with_value(phrase))
    };
    if plan.safety_level.is_some() {
        setting("Safety level".into(), Phrase::new("safety_level"));
    }
    if let Some(settings) = &plan.replaces_unreadable_settings {
        setting(
            format!("{}: all settings", module_name(&settings.module_id)),
            Phrase::with(
                "all_settings",
                json!({"module": module(&settings.module_id)}),
            ),
        );
    }
    for (index, change) in plan.changes.iter().enumerate() {
        // When the card was filed, each text was checked to stand at the place of its
        // change.
        let text = texts.get(index);
        let name = text.map_or(&change.path, |text| &text.title);
        let name = format!("{}: {}", module_name(&change.module_id), line(name));
        let mut values = json!({"module": module(&change.module_id), "path": change.path});
        if let Some(text) = text {
            values["title"] = json!(text.title);
        }
        if let Some(project) = &change.project_id {
            values["project"] = json!(project);
        }
        setting(
            match &change.project_id {
                Some(project) => format!("{name} (project {})", line(project)),
                None => name,
            },
            Phrase::with("setting", values),
        );
    }
    for change in plan.policy_changes.iter().flatten() {
        let (what, code) = match change.kind {
            ConfigPolicyKind::Declaration => ("what the module declares", "module_declares"),
            ConfigPolicyKind::SubcJsonc => ("the CortexKit service", "service_settings"),
            ConfigPolicyKind::ReviewedProgram => ("the approved program", "reviewed_program"),
            ConfigPolicyKind::LayerFile => (
                "settings file changed; no setting changed",
                "settings_file_only",
            ),
        };
        setting(
            match &change.module_id {
                Some(module) => format!("{}: {what}", module_name(module)),
                None => what.into(),
            },
            change.module_id.as_deref().map_or_else(
                || Phrase::new(code),
                |id| Phrase::with(code, json!({"module": module(id)})),
            ),
        );
    }
    for manifest in plan.launch_manifests.iter().flatten() {
        let name = module_name(&manifest.module_id);
        let module = module(&manifest.module_id);
        if manifest.programs.is_empty() {
            setting(
                format!("{name}: its program changed"),
                Phrase::with("program_changed", json!({"module": module})),
            );
        }
        for program in &manifest.programs {
            setting(
                format!("{name}: program {}", line(&program.input)),
                Phrase::with(
                    "program",
                    json!({"module": module, "program": program.input}),
                ),
            );
        }
    }
    // As what is asked for, because the line also stands beside a no.
    for file in plan.files.iter().flatten() {
        let (name, folder) = (line(&file.file), line(&file.folder));
        let (text, code) = match file.operation {
            ConfigFileOperation::Write => (format!("Change {name} in {folder}"), "file_changes"),
            ConfigFileOperation::Adopt => (
                format!("Accept {name} in {folder} as it was then"),
                "file_accepted",
            ),
            ConfigFileOperation::Removed => (
                format!("Accept that {name} in {folder} was deleted"),
                "file_deletion_accepted",
            ),
        };
        details.push(
            Pair::labeled("Settings file", "settings_file", text)
                .with_value(Phrase::with(code, json!({"file": name, "folder": folder}))),
        );
    }
    if let Some(apply) = &plan.apply {
        if let (ConfigOperation::Rollback, Some(revision)) = (apply.operation, &apply.rollback_to) {
            details.push(Pair::labeled(
                "Goes back to version",
                "back_to_version",
                line(revision),
            ));
        }
    }
}

fn vault_access(access: &VaultAccess, details: &mut Vec<Pair>) {
    let grants = match &access.change {
        AccessChange::Enroll {
            final_name,
            display_name,
            grants,
            ..
        } => {
            details.push(Pair::labeled(
                "New program",
                "new_program",
                match display_name {
                    Some(name) => format!("{} ({})", line(final_name), line(name)),
                    None => line(final_name),
                },
            ));
            grants.as_slice()
        }
        AccessChange::Grant(grant) => std::slice::from_ref(grant),
    };
    for AccessGrant {
        selector,
        operation,
        ..
    } in grants
    {
        let (what, phrase) = match (operation, selector) {
            (Operation::Read, Selector::Exact(entry)) => (
                format!("read {}", line(entry)),
                Phrase::with("may_read_entry", json!({"entry": entry})),
            ),
            (Operation::Read, Selector::Category(category)) => (
                format!("read every entry of {}", line(category)),
                Phrase::with("may_read_category", json!({"category": category})),
            ),
            (Operation::List, Selector::Exact(entry)) => (
                format!("see that {} exists", line(entry)),
                Phrase::with("may_see_entry", json!({"entry": entry})),
            ),
            (Operation::List, Selector::Category(category)) => (
                format!("see every entry of {}", line(category)),
                Phrase::with("may_see_category", json!({"category": category})),
            ),
        };
        details.push(Pair::new(
            line(&access.principal),
            what,
            Line {
                l: None,
                p: vec![phrase],
                ..Line::default()
            },
        ));
    }
}

/// Read a statement by the rules for a stored card, as answering it does.
pub(super) fn statement(encoded: &str) -> Result<Statement> {
    Statement::decode_retained(encoded)
        .map(|retained| retained.statement)
        .map_err(|_| Unreadable)
}

fn secret_use(
    body: &SecretUse,
    answer: Option<&SecretUseAnswer>,
    asked: &mut Asked,
    program_computer: Option<&str>,
) -> Result<()> {
    // An answer on the vault's own computer goes to the vault first, and
    // Approvals learns neither the items nor the duration.
    let allowed = answer.filter(|answer| answer.decision == "allow");
    for item in &body.items {
        let left_out = allowed.is_some_and(|answer| {
            !answer
                .items
                .iter()
                .any(|row| row.request_id == item.request_id && row.decision == "allow")
        });
        let list = if left_out {
            &mut asked.refused
        } else {
            &mut asked.details
        };
        secret(&statement(&item.statement_b64url)?, list, program_computer);
    }
    // The words that apps show for the durations of a secret card.
    let (duration, code) = match allowed.and_then(|answer| answer.duration.as_deref()) {
        Some("once") => ("Once", "once"),
        Some("hour") => ("For an hour", "hour"),
        Some("session") => ("For a day", "day"),
        Some("permanent") => ("Until you revoke it", "until_revoked"),
        _ => return Ok(()),
    };
    asked
        .details
        .push(Pair::labeled("How long", "how_long", duration).with_value(Phrase::new(code)));
    Ok(())
}

fn secret(statement: &Statement, list: &mut Vec<Pair>, program_computer: Option<&str>) {
    let (name, destination) = match statement.body() {
        Body::AgentSecret(body) => (&body.secret.name, &body.destination),
        Body::FlowSecret(body) => (&body.secret.name, &body.destination),
        Body::FlowCredential(body) => (&body.credential.name, &body.destination),
        Body::FlowConnection(body) => (&body.connection.name, &body.destination),
        Body::LocalProgram(body) => {
            let place = body.asking_member_id.as_ref().unwrap_or(&body.member_id);
            let why = match &body.program {
                LocalProgram::Sudo {
                    secret,
                    purpose,
                    command: text,
                    ..
                } => {
                    list.push(
                        Pair::new(
                            line(&secret.name),
                            format!("Used by sudo on {}", computer(place)),
                            Line::default(),
                        )
                        .with_value(sudo_on(place)),
                    );
                    list.push(command(text));
                    what_for(purpose)
                }
                LocalProgram::Ssh {
                    key,
                    user,
                    host,
                    port,
                    command: text,
                } => {
                    list.push(
                        Pair::new(
                            line(&key.credential_id),
                            format!("Used by SSH for {}@{}:{port}", line(user), line(host)),
                            Line::default(),
                        )
                        .with_value(Phrase::with(
                            "ssh_for",
                            json!({"user": user, "host": host, "port": port}),
                        )),
                    );
                    list.push(command(text));
                    None
                }
                LocalProgram::File {
                    secret,
                    run,
                    purpose,
                    ..
                } => {
                    // Store a full sentence for readers that don't know this phrase.
                    let name = match program_computer {
                        Some(name) => line(name),
                        None => {
                            let id = place.strip_prefix("fed-computer:").unwrap_or(place);
                            format!(
                                "Unknown computer ‹{}›",
                                line(cingulate_grant::short_id(id, &[]))
                            )
                        }
                    };
                    let program = run.name();
                    list.push(
                        Pair::new(
                            line(&secret.name),
                            format!("Used by {program} on {name}"),
                            Line::default(),
                        )
                        .with_value(Phrase::with(
                            "program_on",
                            json!({"program":program, "computer":thing(place, Some(&name))}),
                        )),
                    );
                    list.push(Pair::labeled("Program", "program_path", run.path.clone()));
                    if let Some(file) = &run.file {
                        list.push(Pair::labeled(
                            "Actual program file",
                            "program_file",
                            file.clone(),
                        ));
                    }
                    let args = run.argument_lines();
                    list.push(if args.is_empty() {
                        Pair::labeled("Arguments", "arguments", "none")
                            .with_value(Phrase::new("no_arguments"))
                    } else {
                        Pair::labeled("Arguments", "arguments", args.join("\n"))
                    });
                    what_for(purpose)
                }
            };
            list.push(Pair::labeled("Folder", "folder", line(&body.workdir)));
            list.extend(why);
            return;
        }
        // Every other statement is for a card without secrets.
        _ => return,
    };
    let (targets, methods) = match destination {
        Destination::ApiKey { rules, methods, .. } => (
            rules.iter().map(|rule| rule.text()).collect::<Vec<_>>(),
            methods.as_ref(),
        ),
        Destination::Login { origins } => (origins.clone(), None),
    };
    let mut value = format!("Sent only to {}", line(&targets.join(", ")));
    let mut phrases = vec![sent_to(targets)];
    if let Some(methods) = methods {
        value = format!("{value} · {}", line(&methods.join(", ")));
        phrases.push(Phrase::with("methods", json!({"methods": methods})));
    }
    // The words of a permission's row for the same right.
    if matches!(statement.body(), Body::AgentSecret(body) if body.sign_in) {
        value = format!("Sign in with this login · {value}");
        phrases.insert(0, Phrase::new("sign_in"));
    }
    list.push(Pair::new(
        line(name),
        value,
        Line {
            l: None,
            p: phrases,
            ..Line::default()
        },
    ));
}

fn sent_to(places: Vec<String>) -> Phrase {
    Phrase::with("sent_to", json!({"places": places}))
}

fn sudo_on(id: &str) -> Phrase {
    Phrase::with("sudo_on", json!({"computer": thing(id, None)}))
}

fn grant_card(grant: &GrantRequest, choice: &str, details: &mut Vec<Pair>) -> Result<()> {
    let mut payloads = grant.payloads()?;
    let mut coverage = None;
    if grant.alternatives() {
        // They differ only in how long they last, which the choice says, and in
        // whether they cover the workers.
        let chosen = grant
            .shown_alternative(choice)
            .and_then(|id| payloads.iter().position(|payload| payload.grant_id() == id));
        if chosen.is_none() {
            coverage = Some(match choice {
                "once" | "session" => Coverage::FonsoAlone,
                _ => Coverage::NotChosen,
            });
        }
        payloads = payloads.drain(chosen.unwrap_or(0)..).take(1).collect();
    }
    let names = grant.subject_names();
    let named: Vec<_> = payloads.into_iter().map(|one| (one, names)).collect();
    permissions(&named, coverage, details);
    Ok(())
}

/// The rows of permissions, and the computers on which they count.
pub(super) fn permissions(
    named: &[Named<'_>],
    coverage: Option<Coverage>,
    details: &mut Vec<Pair>,
) {
    // Keep filing order. A single combined list would lose which permission
    // counts on which computer when the records have different destinations.
    for group in named.chunk_by(|(a, _), (b, _)| a.computers() == b.computers()) {
        for (payload, names) in group {
            let card = render(payload, &placeholders(payload, *names));
            details.extend(rows(payload, &card.rows, coverage));
        }
        let computers = group[0].0.computers();
        let shown: Vec<_> = computers.iter().map(|id| computer(id)).collect();
        let computers: Vec<_> = computers.iter().map(|id| thing(id, None)).collect();
        details.push(
            Pair::labeled("Computers", "computers", shown.join(", "))
                .with_value(Phrase::with("computers", json!({"computers": computers}))),
        );
    }
}

/// Whether a permission covers the workers of its Fonso, where the row doesn't
/// say what was chosen.
#[derive(Clone, Copy)]
pub(super) enum Coverage {
    FonsoAlone,
    NotChosen,
}

/// Names for `render`: the ones that the filing brought along, and for computers
/// and Fonsos the forms that are replaced when the history is read.
pub(super) fn placeholders(payload: &GrantPayload, filed: Option<&FiledNames>) -> Names {
    let name = |name: String| Name {
        name,
        source: "history".into(),
    };
    let mut names = Names::default();
    let mut machines = payload.computers().to_vec();
    for row in payload.rows() {
        match row.holder() {
            Holder::Agent { agent_id, .. } => {
                names.agents.insert(agent_id.clone(), name(agent(agent_id)));
            }
            Holder::Flow { machine_id, .. } => machines.push(machine_id.clone()),
            _ => {}
        }
        let destination = row.subject().destination.as_ref();
        machines.extend(destination.and_then(|place| place.machine_id.clone()));
    }
    for id in machines {
        let shown = name(computer(&id));
        names.computers.insert(id, shown);
    }
    for (id, filed) in filed.into_iter().flatten() {
        if grant_name_fits(filed) {
            names.subjects.insert(id.clone(), name(filed.clone()));
        }
    }
    names
}

/// The rows of a permission card, which are in the order of the payload's.
fn rows<'a>(
    payload: &'a GrantPayload,
    rows: &'a [CardRow],
    coverage: Option<Coverage>,
) -> impl Iterator<Item = Pair> + 'a {
    (payload.rows().iter().zip(rows)).map(move |(signed, row)| permission(signed, row, coverage))
}

/// One row of a permission card: who holds it, and what it's for.
fn permission(signed: &GrantRow, row: &CardRow, coverage: Option<Coverage>) -> Pair {
    let place = signed
        .resource()
        .map_or("in", |resource| preposition(resource.kind));
    let mut parts = vec![match &row.resource {
        Some(resource) => format!("{} {place} {}", row.subject.name, resource.label),
        None => row.subject.name.clone(),
    }];
    let subject = signed.subject();
    let mut phrases = vec![Phrase::with(
        "subject",
        subject_values(subject.kind, &subject.id, &row.subject, signed.resource()),
    )];
    for (what, labels, effect, code) in [
        ("Can read", &row.reads, Effect::Read, "can_read"),
        ("Can change", &row.changes, Effect::Change, "can_change"),
        ("Can send", &row.sends, Effect::Send, "can_send"),
    ] {
        if !labels.is_empty() {
            parts.push(format!("{what}: {}", labels.join(", ")));
            // The card lists groups before single actions within each effect.
            let what: Vec<_> = signed
                .groups()
                .iter()
                .map(|group| (group.effect, &group.id, &group.label))
                .chain(
                    signed
                        .actions()
                        .iter()
                        .map(|action| (action.effect, &action.id, &action.label)),
                )
                .filter(|(signed_effect, _, _)| *signed_effect == effect)
                .map(|(_, id, label)| thing(id, Some(label)))
                .collect();
            phrases.push(Phrase::with(code, json!({"what": what})));
        }
    }
    parts.extend(row.subject.destination_line.clone());
    // The English row leaves sign-in to the summary. Keep it with the signed row
    // here so it still belongs to the right login when there are several rows.
    if subject.kind == SubjectKind::Secret
        && signed.actions().iter().any(|action| action.id == "sign_in")
    {
        phrases.push(Phrase::new("sign_in"));
    }
    phrases.extend(subject.destination.as_ref().map(destination_phrase));
    parts.extend(row.methods.as_ref().map(|methods| methods.join(", ")));
    phrases.extend(
        signed
            .methods()
            .map(|methods| Phrase::with("methods", json!({"methods": methods}))),
    );
    if let Some(flow) = &row.holder.flow {
        parts.push(format!(
            "Version {} on {}",
            flow.version, flow.computer.name
        ));
    }
    if let Holder::Flow {
        version,
        machine_id,
        ..
    } = signed.holder()
    {
        phrases.push(Phrase::with(
            "automation_version",
            json!({"version": version, "computer": thing(machine_id, None)}),
        ));
    }
    let workers = match coverage {
        None => row.holder.workers,
        Some(Coverage::FonsoAlone) => Some(false),
        Some(Coverage::NotChosen) => None,
    };
    parts.extend(workers.map(|workers| {
        phrases.push(Phrase::new(if workers {
            "covers_workers"
        } else {
            "covers_fonso_only"
        }));
        if workers {
            "Covers the Fonso and all its workers".to_owned()
        } else {
            "Covers only this Fonso, not its workers".to_owned()
        }
    }));
    let holder = match signed.holder() {
        Holder::Agent { agent_id, .. } => fonso_holder(agent_id),
        Holder::Computer => Phrase::new("holder_computer"),
        Holder::Project { project_root } => project_holder(project_root),
        Holder::Package { name } => Phrase::with("holder_package", json!({"package": name})),
        Holder::Flow { flow_id, .. } => {
            Phrase::with("holder_automation", json!({"automation": flow_id}))
        }
    };
    Pair::new(
        line(&row.holder.name),
        line(&parts.join(" · ")),
        Line {
            l: Some(holder),
            p: phrases,
            ..Line::default()
        },
    )
}

pub(super) fn fonso_holder(id: &str) -> Phrase {
    Phrase::with("holder_fonso", json!({"fonso": thing(id, None)}))
}

pub(super) fn project_holder(name: &str) -> Phrase {
    Phrase::with("holder_project", json!({"project": name}))
}

fn preposition(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Email => "to",
        ResourceKind::Website => "on",
        _ => "in",
    }
}

pub(super) fn subject_values(
    kind: SubjectKind,
    id: &str,
    shown: &NamedId,
    resource: Option<&Resource>,
) -> Value {
    // "Secret" is part of the sentence, not part of the secret's name.
    let name = match kind {
        SubjectKind::Secret => Some(id),
        _ if shown.name_source == "unknown" => None,
        _ => Some(shown.name.as_str()),
    };
    let mut values = json!({"kind": kind, "subject": thing(id, name)});
    if let Some(resource) = resource {
        values["resource"] =
            json!({"kind": resource.kind, "id": resource.key, "name": resource.label});
        values["place"] = json!(preposition(resource.kind));
    }
    values
}

fn destination_phrase(destination: &SecretDestination) -> Phrase {
    let value = &destination.r#use;
    // Signed destinations have already passed the payload's checks for these fields.
    match destination.kind {
        SecretKind::AgentApiKey => {
            let rule = |value: &Value| {
                rule_text(
                    value["host"].as_str().unwrap(),
                    value["port"].as_u64().map(|port| port as u16),
                    value["path_prefix"].as_str().unwrap(),
                )
            };
            sent_to(value["rules"].as_array().map_or_else(
                || vec![rule(value)],
                |rules| rules.iter().map(rule).collect(),
            ))
        }
        SecretKind::SiteLogin => {
            let origin = |value: &Value| value.as_str().unwrap().to_owned();
            sent_to(value["origins"].as_array().map_or_else(
                || vec![origin(&value["origin"])],
                |origins| origins.iter().map(origin).collect(),
            ))
        }
        SecretKind::LocalProgram => sudo_on(destination.machine_id.as_deref().unwrap()),
    }
}
