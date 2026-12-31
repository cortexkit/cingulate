//! Permission asks use separate, durable rows: the ordinary card expiry and
//! retention sweep must never settle or erase a held tool call.
use std::path::Path;

use cingulate_decode::{
    folder_choice::{invalid_field, FolderChoices},
    hidden_characters::replace_sentence_hidden,
    paths::common_windows_folder,
    words::{self, CardText},
    AccessRequest,
};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    history::{phrase::Phrase, Pair},
    CardAnswerRefusal, ConsentStore, PersonCheck, Result, PREFRONTAL_PRINCIPAL,
};

mod display_paths;
mod folder_choice;
use display_paths::{absolute_covered_folder, button_path, parent_and_name, LONGEST_ON_BUTTON};

/// What people read in place of a name when a session without an agent asks.
pub const QUICK_SESSION: &str = "Quick session";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ScopeIdentity {
    pub scope_ref: String,
    pub scope_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
}
impl ScopeIdentity {
    pub fn target(&self) -> Value {
        json!({"scope_ref":self.scope_ref,"scope_epoch":self.scope_epoch})
    }
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AccessIdentity {
    pub principal: String,
    pub asker: ScopeIdentity,
    /// The daemon-stamped asker scope owner; absent on older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_owner: Option<String>,
    pub scope_kind: String,
    pub harness: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<ScopeIdentity>,
    /// The project of the asking session, as people read it: its name when the
    /// ask was filed, or its id. Absent without a project and on older records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// What the asking worker was started for, as its title says. Absent for
    /// other sessions, on older records, and when the title couldn't be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_title: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AnswerAttempt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params_bytes: Option<usize>,
    pub surface: String,
    pub principal: String,
    pub at_ms: i64,
    pub answer: String,
    pub note: Option<String>,
    pub answered_by: Option<ScopeIdentity>,
    pub result: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AccessRecord {
    pub elicitation_id: String,
    pub request: AccessRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<String>,
    #[serde(flatten)]
    pub folder_choices: FolderChoices,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub granted_pattern: Option<String>,
    pub identity: AccessIdentity,
    pub created_at_ms: i64,
    pub state: String,
    pub surfaces: Vec<Value>,
    pub attempts: Vec<AnswerAttempt>,
    #[serde(default, skip_serializing_if = "zero_drops")]
    pub attempts_dropped: u64,
    pub escalation_note: Option<String>,
    pub outcome: Option<String>,
    pub note: Option<String>,
    pub answered_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence: Option<String>,
    /// Principal that withdrew the ask, stored for audit but omitted from wire projections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn_by: Option<String>,
    /// As on a card: `person_stopped`, when the person stopped the Fonso that asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn_reason: Option<String>,
    pub settled_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_uptime_ms: Option<u64>,
    pub unclaimed: bool,
    /// As on a card: the person's setting asks for "Verify it's you" on this
    /// everyday permission.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub everyday_check: bool,
}
fn zero_drops(value: &u64) -> bool {
    *value == 0
}
impl AccessRecord {
    /// What `phone_description` calls the line that holds the command.
    pub(crate) const COMMAND_LABEL: &str = "Command";

    fn push_attempt(&mut self, mut attempt: AnswerAttempt) {
        if attempt.result != "accepted" {
            attempt.answer.clear();
            attempt.note = None;
            attempt.answered_by = None;
        }
        self.attempts.push(attempt);
        while self.attempts.len() > 32 {
            // Accepted escalation identifies the head allowed to deny later.
            // Retain accepted attempts while discarding the oldest rejection.
            let index = self
                .attempts
                .iter()
                .position(|a| a.result != "accepted")
                .unwrap_or(0);
            self.attempts.remove(index);
            self.attempts_dropped = self.attempts_dropped.saturating_add(1);
        }
    }
    pub fn can_withdraw(&self, principal: &str) -> bool {
        principal == self.identity.principal
            || (principal == PREFRONTAL_PRINCIPAL
                && self.identity.scope_owner.as_deref() == Some(PREFRONTAL_PRINCIPAL)
                && matches!(self.request, AccessRequest::ToolPermission { .. }))
    }
    /// Whether allowing this needs "Verify it's you", because the filing asks for it
    /// or because the person's setting does.
    pub fn requires_presence(&self) -> bool {
        self.request.requires_presence() || self.everyday_check
    }

    /// Take over the person's setting. Returns whether that changed the record.
    pub(crate) fn follow_everyday_check(&mut self, check: bool) -> bool {
        let check = check && self.request.is_everyday();
        std::mem::replace(&mut self.everyday_check, check) != check
    }

    pub fn pending(&self) -> bool {
        self.state.starts_with("pending:")
    }
    pub fn reached_user(&self) -> bool {
        self.surfaces
            .iter()
            .any(|surface| surface["surface"] == "user")
    }
    fn escalating_head(&self) -> Option<&ScopeIdentity> {
        // The accepted escalation attempt durably records the verified head.
        // A user-leg ask without that identity must not authorize a head answer.
        self.attempts.iter().find_map(|attempt| {
            (attempt.surface == "head"
                && attempt.principal == PREFRONTAL_PRINCIPAL
                && attempt.answer == "escalate"
                && attempt.result == "accepted")
                .then_some(attempt.answered_by.as_ref())
                .flatten()
        })
    }
    pub fn quick_session(&self) -> bool {
        self.identity.scope_kind == "head" && self.identity.asker.agent_id.is_none()
    }

    /// Whom the card is about: the lead Fonso by `name`, or by id when the name
    /// is unknown, and the project its session works in.
    pub fn subject_label(&self, name: Option<&str>) -> String {
        let lead = self.identity.head.as_ref().unwrap_or(&self.identity.asker);
        let who = if self.quick_session() {
            QUICK_SESSION
        } else {
            name.or(lead.agent_id.as_deref()).unwrap_or_default()
        };
        match &self.identity.project {
            Some(project) if who.is_empty() => format!("A Fonso in project {project}"),
            Some(project) => format!("{who} in project {project}"),
            None => who.to_owned(),
        }
    }

    /// Nobody remembers an answer to a command, neither Approvals nor the module that
    /// asks. So "allow in this scope" covers just this one run of it.
    pub(crate) fn command(&self) -> Option<&str> {
        match &self.request {
            AccessRequest::ToolPermission { command, .. } => command.as_deref(),
            AccessRequest::MacosPermission { .. } => None,
        }
    }

    pub fn user_choice_not_offered(&self, choice: &str, folder_choice: bool) -> bool {
        // Without a file, nobody could say what a lasting answer allows.
        let no_file = || matches!(&self.request, AccessRequest::ToolPermission { paths, .. } if paths.is_empty());
        (choice == "allow_scope" && (self.quick_session() || self.command().is_some() || no_file()))
            || (Self::numbered_scope(choice) && self.scope_option(choice, folder_choice).is_none())
    }

    fn user_answers(&self) -> Vec<&'static str> {
        if self.user_choice_not_offered("allow_scope", false) {
            vec!["allow_once", "deny"]
        } else {
            vec!["allow_once", "allow_scope", "deny"]
        }
    }

    pub fn answers(&self) -> Vec<&'static str> {
        if self.request.informational() || !self.pending() {
            return vec![];
        }
        if self.state == "pending:head" {
            if self.request.head_policy() == Some("allow") && !self.requires_presence() {
                vec!["allow_once", "allow_scope", "deny", "escalate"]
            } else {
                vec!["deny", "escalate"]
            }
        } else {
            self.user_answers()
        }
    }
    pub fn wire(&self, phone: bool, block: Option<i64>) -> Value {
        self.wire_with_names(phone, block, None, None, false)
    }

    pub fn requester_read_wire(&self, block: Option<i64>) -> Value {
        let mut value = self.wire(false, block);
        if self.state == "settled" {
            if let Some(uptime) = self.answered_uptime_ms {
                value["answered_uptime_ms"] = json!(uptime);
            }
        }
        value
    }

    pub fn phone_wire(
        &self,
        block: Option<i64>,
        asker_name: Option<&str>,
        subject_name: Option<&str>,
    ) -> Value {
        self.phone_wire_with_features(block, asker_name, subject_name, false)
    }

    pub fn phone_wire_with_features(
        &self,
        block: Option<i64>,
        asker_name: Option<&str>,
        subject_name: Option<&str>,
        folder_choice: bool,
    ) -> Value {
        self.wire_with_names(true, block, asker_name, subject_name, folder_choice)
    }

    fn wire_with_names(
        &self,
        phone: bool,
        block: Option<i64>,
        asker_name: Option<&str>,
        subject_name: Option<&str>,
        folder_choice: bool,
    ) -> Value {
        let mut value = serde_json::to_value(&self.request).expect("access request serialization");
        let object = value.as_object_mut().expect("access request object");
        object.remove("words");
        object.insert("elicitation_id".into(), json!(self.elicitation_id));
        object.insert("created_at_ms".into(), json!(self.created_at_ms));
        object.insert("state".into(), json!(self.state));
        if let Some(outcome) = &self.outcome {
            if outcome == "deny" {
                object.insert("code".into(), json!("access_declined"));
            } else if outcome.starts_with("access_") {
                object.insert("code".into(), json!(outcome));
            }
        }
        object.insert("requester_label".into(), json!(self.identity.principal));
        object.insert(
            "asker".into(),
            serde_json::to_value(&self.identity.asker).unwrap(),
        );
        if let Some(head) = &self.identity.head {
            object.insert("head".into(), serde_json::to_value(head).unwrap());
        }
        object.insert("options".into(), json!(self.answers().iter().map(|id| json!({"id":id,"label":id,"effect":match *id { "allow_once" | "allow_scope" => "grant", "escalate" => "escalate", _ => "decline" }})).collect::<Vec<_>>()));
        if !self.request.informational() {
            object.insert("default".into(), json!("deny"));
        }
        for (key, field) in [
            ("outcome", &self.outcome),
            ("note", &self.note),
            ("escalation_note", &self.escalation_note),
            ("answered_by", &self.answered_by),
            ("presence", &self.presence),
            ("withdrawn_reason", &self.withdrawn_reason),
        ] {
            if let Some(field) = field {
                object.insert(key.into(), json!(field));
            }
        }
        if let Some(at) = self.settled_at_ms {
            object.insert("answered_at_ms".into(), json!(at));
        }
        if self.pending() {
            if let Some(block) = block {
                object.insert("block_until_ms".into(), json!(block));
            }
        }
        if phone {
            if let Some(home) = &self.home {
                object.insert("home".into(), json!(home));
            }
            if folder_choice {
                if let Some(suggested) = self.folder_choices.suggested_is {
                    object.insert("suggested_is".into(), json!(suggested));
                }
            }
            if let Some(Value::String(text)) = object.get_mut("no_answer") {
                *text = replace_sentence_hidden(text);
            }
            // Apps learn only whether the check is needed now.
            object.remove("everyday");
            if self.requires_presence() {
                object.insert("require_presence".into(), json!(true));
            } else {
                object.remove("require_presence");
            }
            let head = self.identity.head.as_ref().unwrap_or(&self.identity.asker);
            let agent_id = head.agent_id.as_deref().unwrap_or_default();
            let mut subject = json!({
                "agentId": agent_id,
                "headAgentId": agent_id,
                "label": self.subject_label(subject_name),
            });
            if self.identity.scope_kind == "worker" {
                subject["viaWorker"] = json!(true);
                if let Some(title) = &self.identity.worker_title {
                    subject["workerTitle"] = json!(title);
                }
            }
            object.insert("subject".into(), subject);
            // Shipped phones list and answer only cards whose state is exactly
            // "pending"; every card a phone sees waits on its user, so the leg
            // suffix tells it nothing and would hide the card.
            if self.state == "pending:user" {
                object.insert("state".into(), json!("pending"));
            } else if !self.pending() && self.reached_user() {
                // Only a user answer selects a phone choice. A head denial or
                // withdrawal closes the card without attributing a choice to the user.
                let state = if self.answered_by.as_deref() == Some("user") {
                    if let Some(id) = self.answered_choice_id() {
                        object.insert("answered_choice_id".into(), json!(id));
                    }
                    "answered"
                } else {
                    "withdrawn"
                };
                object.insert("state".into(), json!(state));
            }
            let (title, prompt, mut facts) =
                self.phone_description(asker_name, subject_name, folder_choice);
            if let Some(note) = &self.escalation_note {
                facts.push(Pair::labeled("Fonso's note", "fonso_note", note));
            }
            // Stored request fields stay untouched because they are compared
            // and matched later; only the composed display text is cleaned.
            object.insert("title".into(), json!(replace_sentence_hidden(&title.text)));
            object.insert(
                "prompt".into(),
                json!(replace_sentence_hidden(&prompt.text)),
            );
            object.insert(
                "facts".into(),
                json!(facts
                    .iter()
                    .map(|fact| json!({
                        "label": replace_sentence_hidden(&fact.label),
                        "value": replace_sentence_hidden(&fact.value),
                    }))
                    .collect::<Vec<_>>()),
            );
            let mut choice_words = serde_json::Map::new();
            let options: Vec<_> = self.phone_answers(folder_choice)
                .into_iter()
                .filter(|&id| id != "escalate")
                .map(|id| {
                    let (label, effect) = self.shown_choice(id);
                    choice_words.insert(id.into(), json!({"label":label.phrase}));
                    let mut option = json!({"id": id, "label": replace_sentence_hidden(&label.text), "effect": effect});
                    if folder_choice {
                        if let Some(scope) = self.scope_option(id, true) {
                            option["folder"] = json!(scope.folder);
                        }
                    }
                    option
                })
                .collect();
            object.insert("options".into(), json!(options));
            let mut card = Value::Object(
                object
                    .iter()
                    .map(|(key, val)| {
                        let mut parts = key.split('_');
                        let mut camel = parts.next().unwrap_or_default().to_owned();
                        for part in parts {
                            let mut chars = part.chars();
                            if let Some(c) = chars.next() {
                                camel.extend(c.to_uppercase());
                                camel.extend(chars);
                            }
                        }
                        (camel, val.clone())
                    })
                    .collect(),
            );
            let mut card_words = json!({
                "title": title.phrase, "prompt": prompt.phrase, "options": choice_words,
                "facts": facts.iter().map(|fact| self.fact_words(fact)).collect::<Vec<_>>()
            });
            if let Some(words) = self
                .request
                .words()
                .and_then(|words| words.get("no_answer"))
            {
                card_words["no_answer"] = words.clone();
            }
            crate::card_size::project_own_words(&mut card, card_words);
            card
        } else {
            if let Some(pattern) = &self.granted_pattern {
                value["granted_pattern"] = json!(pattern);
            }
            value
        }
    }

    fn phone_answers(&self, folder_choice: bool) -> Vec<&str> {
        if !self.reached_user() || self.request.informational() {
            return self.answers();
        }
        if !self.folder_choices.scopes.is_empty() {
            if self.state == "settled" && self.answered_by.as_deref() == Some("user") {
                return self.answered_choice_id().into_iter().collect();
            }
            if self.pending() && folder_choice {
                return std::iter::once("allow_once")
                    .chain(self.scope_options().map(|option| option.id))
                    .chain(std::iter::once("deny"))
                    .collect();
            }
        }
        // Older cards keep their choices after settlement so apps can name the answer.
        self.user_answers()
    }

    fn fact_words(&self, fact: &Pair) -> Value {
        let mut words = fact.card_words();
        if words["label"]["code"] == "reason" && !fact.value.is_empty() {
            let ((field, _), _) = self.request.filed_texts();
            // A missing filed phrase must not make the filer's prose look like
            // somebody's own words. The missing value makes the card English.
            words["value"] = self
                .request
                .words()
                .and_then(|words| words.get(field))
                .cloned()
                .unwrap_or(Value::Null);
        }
        words
    }
    /// The label and the effect of an answer, as apps show it.
    pub(crate) fn shown_choice(&self, id: &str) -> (CardText, &'static str) {
        if let Some(scope) = self.scope_option(id, true) {
            return (self.lasting_choice(Some(scope.pattern)), "grant");
        }
        match id {
            // A lead can answer a command of its worker with `allow_scope`.
            "allow_scope" if self.command().is_none() => (self.lasting_choice(None), "grant"),
            "allow_scope" | "allow_once" => (CardText::fixed("Allow once", "allow_once"), "grant"),
            _ => (CardText::fixed("Don't allow", "do_not_allow"), "decline"),
        }
    }

    /// What the answer allows beyond this one call, and until when. A main agent's session
    /// has no end, so the permission stays until the person removes it. A worker's ends
    /// with the worker. A Covers row spells out any path that won't fit on the button.
    fn lasting_choice(&self, chosen_pattern: Option<&str>) -> CardText {
        let AccessRequest::ToolPermission {
            operation,
            paths,
            pattern,
            ..
        } = &self.request
        else {
            return CardText::new("Allow", None);
        };
        let pattern = chosen_pattern.unwrap_or(pattern);
        let folder = absolute_covered_folder(pattern).map(|p| button_path(self.display_path(p)));
        let file = paths
            .iter()
            .any(|path| path == pattern)
            .then(|| button_path(self.display_path(pattern)));
        let worker = self.identity.scope_kind == "worker";
        let label = |what: &str| {
            if worker {
                format!("Until this worker ends, allow {what}")
            } else {
                format!("Always allow {what}")
            }
        };
        // The lasting answer and the worker's allow different things, so each has a phrase
        // of its own that no translator can shorten into the other.
        let (what, codes, values): (String, _, _) = match (operation.as_str(), folder, file) {
            ("read", Some(folder), _) => (
                format!("reading everything in {folder}"),
                [
                    "always_allow_reading_everything_in",
                    "until_worker_ends_reading_everything_in",
                ],
                Some(json!({"folder":folder})),
            ),
            ("read", _, Some(file)) => (
                format!("reading {file}"),
                ["always_allow_reading", "until_worker_ends_reading"],
                Some(json!({"file":file})),
            ),
            ("write", Some(folder), _) => (
                format!("changes to everything in {folder}"),
                [
                    "always_allow_changes_to_everything_in",
                    "until_worker_ends_changes_to_everything_in",
                ],
                Some(json!({"folder":folder})),
            ),
            ("write", _, Some(file)) => (
                format!("changes to {file}"),
                ["always_allow_changes", "until_worker_ends_changes"],
                Some(json!({"file":file})),
            ),
            // Any other pattern stands in the facts, under this name.
            ("read", ..) => (
                "reading everything under “Covers”".into(),
                [
                    "always_allow_reading_covered",
                    "until_worker_ends_reading_covered",
                ],
                None,
            ),
            ("write", ..) => (
                "changes to everything under “Covers”".into(),
                [
                    "always_allow_changes_covered",
                    "until_worker_ends_changes_covered",
                ],
                None,
            ),
            _ => {
                return CardText::new(
                    if worker {
                        "Allow everything under “Covers” until this worker ends"
                    } else {
                        "Always allow everything under “Covers”"
                    },
                    None,
                )
            }
        };
        CardText::new(
            label(&what),
            words::card_phrase(codes[usize::from(worker)], values),
        )
    }

    /// Whether the button of a lasting answer names all that this pattern covers.
    fn button_says_all(&self, pattern: &str, paths: &[String]) -> bool {
        let named = paths.iter().find(|path| *path == pattern);
        absolute_covered_folder(pattern)
            .or(named.map(String::as_str))
            .is_some_and(|path| self.display_path(path).chars().count() <= LONGEST_ON_BUTTON)
    }

    fn covers_fact(&self, pattern: &str, paths: &[String]) -> Pair {
        if let Some(dir) = absolute_covered_folder(pattern) {
            let dir = self.display_path(dir);
            Pair::labeled("Covers", "covers", format!("{dir} and everything in it")).with_value(
                Phrase::with("folder_and_everything", json!({"folder": dir})),
            )
        } else if paths.iter().any(|path| path == pattern) {
            Pair::labeled("Covers", "covers", self.display_path(pattern))
        } else if matches!(pattern, "*" | "**") {
            Pair::labeled("Covers", "covers", "Everything").with_value(Phrase::new("everything"))
        } else {
            Pair::labeled("Covers", "covers", pattern)
        }
    }

    /// As `phone_description`, for the history. There, a lasting answer always has the row
    /// "Covers": not every app shows in its history which button was pressed.
    pub(crate) fn history_description(&self) -> (CardText, CardText, Vec<Pair>) {
        let (title, prompt, mut facts) = self.phone_description(None, None, true);
        if let AccessRequest::ToolPermission { pattern, paths, .. } = &self.request {
            let lasting = self.outcome.as_deref() == Some("allow_scope")
                && !self.user_choice_not_offered("allow_scope", false);
            if let Some(pattern) = self.covered_pattern(pattern, true).filter(|_| lasting) {
                if self.button_says_all(pattern, paths) {
                    facts.push(self.covers_fact(pattern, paths));
                }
            }
        }
        (title, prompt, facts)
    }

    /// Title, prompt and facts as apps show them, before hidden characters are
    /// replaced.
    pub(crate) fn phone_description(
        &self,
        asker_name: Option<&str>,
        lead_name: Option<&str>,
        folder_choice: bool,
    ) -> (CardText, CardText, Vec<Pair>) {
        match &self.request {
            AccessRequest::ToolPermission {
                operation,
                paths,
                command,
                reason,
                pattern,
                ..
            } => {
                let title = if self.identity.scope_kind == "worker" {
                    CardText::fixed("Worker permission", "worker_permission")
                } else if self.quick_session() {
                    CardText::fixed("Session permission", "session_permission")
                } else {
                    CardText::fixed("Fonso permission", "fonso_permission")
                };
                let prompt =
                    self.tool_prompt(asker_name, lead_name, operation, paths, command.as_deref());
                let mut facts = Vec::new();
                match paths.as_slice() {
                    [] => {}
                    [path] => {
                        let folder = if command.is_some() {
                            Some(path.as_str())
                        } else {
                            parent_and_name(path).map(|(parent, _)| parent)
                        };
                        if let Some(folder) = folder {
                            facts.push(Pair::labeled(
                                "Folder",
                                "folder",
                                self.display_path(folder),
                            ));
                        }
                    }
                    paths => {
                        let paths = paths
                            .iter()
                            .map(|p| self.display_path(p))
                            .collect::<Vec<_>>();
                        facts.push(Pair::labeled(
                            "Files and folders",
                            "files_and_folders",
                            paths.join("\n"),
                        ));
                    }
                }
                if let Some(command) = command {
                    facts.push(Pair {
                        code: true,
                        ..Pair::labeled(Self::COMMAND_LABEL, "command", command)
                    });
                }
                if !matches!(
                    self.request
                        .words()
                        .and_then(|words| words["reason"]["code"].as_str()),
                    Some(
                        "permission_read_tree"
                            | "permission_read_file"
                            | "permission_write_tree"
                            | "permission_write_file"
                    )
                ) {
                    facts.push(Pair::labeled("Reason", "reason", reason));
                }
                if !self.user_choice_not_offered("allow_scope", false) {
                    if let Some(covers) = self
                        .covered_pattern(pattern, folder_choice)
                        .filter(|pattern| !self.button_says_all(pattern, paths))
                    {
                        facts.push(self.covers_fact(covers, paths));
                    }
                }
                (title, prompt, facts)
            }
            AccessRequest::MacosPermission {
                folder,
                program,
                steps,
                ..
            } => {
                let folder = self.display_folders(folder);
                // The card names one folder; a joined value would name several.
                let (label, code) = if folder.lines().count() == 1 {
                    ("Folder", "folder")
                } else {
                    ("Folders", "folders")
                };
                (
                    CardText::fixed("macOS permission", "macos_permission"),
                    CardText::with(
                        format!("{program} needs macOS permission to access {folder}"),
                        "program_needs_folder",
                        json!({"program":program,"folder":folder}),
                    ),
                    vec![
                        Pair::labeled(label, code, folder),
                        Pair::labeled("Reason", "reason", steps),
                    ],
                )
            }
        }
    }

    fn tool_prompt(
        &self,
        asker: Option<&str>,
        lead: Option<&str>,
        operation: &str,
        paths: &[String],
        command: Option<&str>,
    ) -> CardText {
        let lead =
            lead.filter(|name| self.identity.scope_kind == "worker" && !name.trim().is_empty());
        let (actor, mut values) = match (asker.filter(|name| !name.trim().is_empty()), lead) {
            (Some(name), _) => (name.into(), json!({"who":"named","asker":name})),
            (None, Some(name)) => (worker_of(name), json!({"lead":name})),
            (None, None) if self.quick_session() => {
                ("A quick session".into(), json!({"who":"session"}))
            }
            (None, None) => ("A Fonso".into(), json!({"who":"unnamed"})),
        };
        let verb = if operation == "write" {
            "change"
        } else {
            operation
        };
        let (text, code) = if let Some(command) = command {
            values["command"] = json!(command);
            (format!("{actor} wants to run: {command}"), "wants_to_run")
        } else {
            let (target, read, change) = match paths {
                [] if matches!(operation, "read" | "write") => (
                    "a file, but didn't say which one. Only allow it if you expected this.".into(),
                    "wants_to_read_unnamed_file",
                    "wants_to_change_unnamed_file",
                ),
                [] => ("a file, but didn't say which one".into(), "", ""),
                [path] => {
                    let name = parent_and_name(path).map_or(path.as_str(), |(_, name)| name);
                    values["path"] = json!(name);
                    (name.into(), "wants_to_read", "wants_to_change")
                }
                [first @ .., last] => {
                    let count = paths.len();
                    values["count"] = json!(count);
                    match common_folder(paths) {
                        Some(folder) => {
                            let folder = self.display_path(&folder);
                            values["folder"] = json!(folder);
                            (
                                format!("{count} files or folders in {folder}"),
                                "wants_to_read_in",
                                "wants_to_change_in",
                            )
                        }
                        None => {
                            let names = paths
                                .iter()
                                .map(|p| self.display_path(p))
                                .collect::<Vec<_>>();
                            let first = first
                                .iter()
                                .map(|p| self.display_path(p))
                                .collect::<Vec<_>>();
                            let last = self.display_path(last);
                            values["paths"] = json!({"names":names,"total":count});
                            (
                                format!(
                                    "{count} files or folders: {} and {last}",
                                    first.join(", ")
                                ),
                                "wants_to_read_these",
                                "wants_to_change_these",
                            )
                        }
                    }
                }
            };
            (
                format!("{actor} wants to {verb} {target}"),
                if operation == "write" { change } else { read },
            )
        };
        if matches!(
            (operation, command),
            ("read" | "write", None) | ("exec", Some(_))
        ) {
            // A public code can't get another choice, so a question that names the lead has a
            // code of its own.
            let code = match code {
                _ if values.get("lead").is_none() => code,
                "wants_to_read" => "a_worker_wants_to_read",
                "wants_to_read_in" => "a_worker_wants_to_read_in",
                "wants_to_read_these" => "a_worker_wants_to_read_these",
                "wants_to_read_unnamed_file" => "a_worker_wants_to_read_unnamed_file",
                "wants_to_change" => "a_worker_wants_to_change",
                "wants_to_change_in" => "a_worker_wants_to_change_in",
                "wants_to_change_these" => "a_worker_wants_to_change_these",
                "wants_to_change_unnamed_file" => "a_worker_wants_to_change_unnamed_file",
                _ => "a_worker_wants_to_run",
            };
            CardText::with(text, code, values)
        } else {
            CardText::new(text, None)
        }
    }
    fn notice(&self, purpose: &str) -> Value {
        let mut fields = json!({});
        if matches!(purpose, "head_ask" | "user_ask") {
            if let AccessRequest::ToolPermission {
                tool,
                operation,
                paths,
                command,
                reason,
                head_policy,
                ..
            } = &self.request
            {
                fields = json!({"tool":tool,"operation":operation,"paths":paths,"reason":reason,"answers":self.answers()});
                if let Some(command) = command {
                    fields["command"] = json!(command);
                }
                if let Some(policy) = head_policy {
                    fields["head_policy"] = json!(policy);
                }
            }
        }
        if purpose == "settled" {
            fields["outcome"] = json!(self.outcome);
            if let Some(pattern) = &self.granted_pattern {
                fields["granted_pattern"] = json!(pattern);
            }
            if let Some(by) = &self.answered_by {
                fields["answered_by"] = json!(by);
            }
            if let Some(note) = &self.note {
                fields["note"] = json!(note);
            }
        }
        if purpose == "escalated" {
            if let Some(note) = &self.escalation_note {
                fields["note"] = json!(note);
            }
        }
        let mut body = json!({"elicitation_id":self.elicitation_id,"purpose":purpose,"asker":self.identity.asker.target(),"fields":fields});
        if let Some(head) = &self.identity.head {
            body["head"] = head.target();
        }
        body
    }
}

pub(crate) fn worker_of(lead: &str) -> String {
    format!("One of {lead}'s workers")
}

/// The deepest folder that holds every path, if there is one.
pub(crate) fn common_folder(paths: &[String]) -> Option<String> {
    if !paths[0].starts_with('/') {
        // `std::path` splits a Windows path only on Windows, but this text is
        // the same wherever the card is served.
        return common_windows_folder(paths);
    }
    let mut common = Path::new(&paths[0]).parent();
    while common.is_some_and(|folder| {
        paths
            .iter()
            .any(|path| !Path::new(path).starts_with(folder))
    }) {
        common = common.and_then(Path::parent);
    }
    common.map(|folder| folder.display().to_string())
}

pub(super) fn normalize_audit(raw: &str) -> serde_json::Result<String> {
    let mut record: AccessRecord = serde_json::from_str(raw)?;
    let attempts = std::mem::take(&mut record.attempts);
    for attempt in attempts {
        record.push_attempt(attempt);
    }
    serde_json::to_string(&record)
}

#[derive(Debug, Clone)]
pub struct AccessAnswer {
    pub via: Option<String>,
    pub surface: String,
    pub principal: String,
    pub answer: String,
    pub note: Option<String>,
    pub answered_by: Option<ScopeIdentity>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct AccessAnswerSurface {
    pub operator: bool,
    pub folder_choice: bool,
}
#[derive(Debug, Clone)]
pub struct AccessMutation {
    pub record: AccessRecord,
    pub changed: bool,
    pub code: Option<String>,
}
#[derive(Debug, Clone)]
pub struct Notice {
    pub elicitation_id: String,
    pub purpose: String,
    pub attempts: i64,
    pub round: u64,
    /// Core answered this notice with an error the last time.
    pub failed_before: bool,
}

pub(crate) const OPEN_REQUESTS: &str = "SELECT elicitation_id,record_json FROM access_asks \
     WHERE state>='pending:' AND state<'pending;' ORDER BY elicitation_id";
pub(crate) const OPEN_REQUESTS_PAGE: &str = "SELECT elicitation_id,record_json FROM access_asks \
     WHERE state>='pending:' AND state<'pending;' AND elicitation_id>COALESCE(?1,'') \
     AND (NOT ?3 OR state='pending:head') \
     ORDER BY elicitation_id LIMIT ?2";
pub(crate) const DUE_NOTICES: &str =
    "SELECT elicitation_id,purpose,attempts,round,last_error IS 'failed' \
     FROM access_notices AS current \
     WHERE status='pending' AND retry_at_ms<=?1 AND NOT EXISTS \
     (SELECT 1 FROM access_notices AS earlier WHERE earlier.elicitation_id=current.elicitation_id \
      AND earlier.round<current.round AND earlier.status='pending') ORDER BY rowid";

pub struct AccessPage {
    pub records: Vec<AccessRecord>,
    /// Continue after the last row examined, even if none was readable.
    /// A short page reached the end and starts the next pass at the beginning.
    pub after: Option<String>,
}

fn load(conn: &Connection, id: &str) -> Result<Option<AccessRecord>> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT record_json FROM access_asks WHERE elicitation_id=?1",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(raw.and_then(|raw| crate::unreadable::decode(id, &raw)))
}
pub(crate) fn save(conn: &Connection, record: &AccessRecord) -> Result<()> {
    conn.execute(
        "UPDATE access_asks SET record_json=?2,state=?3 WHERE elicitation_id=?1",
        params![
            record.elicitation_id,
            serde_json::to_string(record)?,
            record.state
        ],
    )?;
    Ok(())
}
fn enqueue(conn: &Connection, record: &AccessRecord, purpose: &str) -> Result<()> {
    if !record.request.informational() {
        conn.execute("INSERT OR IGNORE INTO access_notices(elicitation_id,purpose,body_json) VALUES (?1,?2,?3)", params![record.elicitation_id, purpose, serde_json::to_string(&record.notice(purpose))?])?;
    }
    Ok(())
}
fn settle(conn: &Connection, record: &mut AccessRecord, outcome: &str, now: i64) -> Result<()> {
    record.state = if outcome.starts_with("access_") {
        format!("refused:{outcome}")
    } else {
        "settled".into()
    };
    record.outcome = Some(outcome.into());
    record.settled_at_ms = Some(now);
    crate::supersede_notices(
        conn,
        &record.elicitation_id,
        &["head_ask", "user_ask", "escalated"],
    )?;
    save(conn, record)?;
    if record.state == "settled" {
        crate::history::record_request(conn, record)?;
    }
    enqueue(
        conn,
        record,
        if outcome == "access_withdrawn" {
            "withdrawn"
        } else {
            "settled"
        },
    )?;
    crate::close_notices(conn, &record.elicitation_id, now)
}

impl ConsentStore {
    pub fn access_create(
        &self,
        identity: AccessIdentity,
        request: AccessRequest,
        home: Option<&str>,
        folder_choices: FolderChoices,
        now: i64,
    ) -> Result<AccessMutation> {
        self.transaction(|tx| {
            let matched: Option<String> = match &request {
                AccessRequest::ToolPermission { call_key, .. } => tx.query_row("SELECT elicitation_id FROM access_asks WHERE principal=?1 AND call_key=?2", params![identity.principal, call_key], |r| r.get(0)).optional()?,
                AccessRequest::MacosPermission { folder, program, .. } => tx.query_row("SELECT elicitation_id FROM access_asks WHERE folder=?1 AND program=?2 AND state='pending:user'", params![folder, program], |r| r.get(0)).optional()?,
            };
            if let Some(id) = matched {
                let mut record = load(tx, &id)?.ok_or_else(|| {
                    crate::refuse("elicitation_store_error", "this permission request was filed by a newer version")
                })?;
                record.check_folder_replay(&request, &folder_choices)?;
                // Several sessions can wait for the same folder on one card, and
                // the card closes when its asker ends. The session that asked
                // last is the one that still needs it.
                let new_asker = record.request.informational() && record.identity != identity;
                if new_asker {
                    record.identity = identity;
                    tx.execute("UPDATE access_asks SET owner=?2 WHERE elicitation_id=?1", params![id, serde_json::to_string(&record.identity.asker)?])?;
                }
                let words_added = record.request.backfill_words(&request);
                if new_asker || words_added {
                    save(tx, &record)?;
                }
                return Ok(AccessMutation { record, changed: words_added, code: None });
            }
            crate::open_cards::check_room(
                tx,
                "SELECT COUNT(*) FROM access_asks \
                 WHERE state>='pending:' AND state<'pending;' AND principal=?1 AND owner=?2",
                params![identity.principal, serde_json::to_string(&identity.asker)?],
            )?;
            let seq = crate::numbers::next_id(tx)?;
            let home = AccessRecord::filing_home(&request, &folder_choices.scopes, home);
            let mut record = AccessRecord { elicitation_id: format!("acc_{seq}"), state: if identity.scope_kind == "worker" && !request.informational() { "pending:head" } else { "pending:user" }.into(), request, home, folder_choices, granted_pattern: None, identity, created_at_ms: now, surfaces: vec![], attempts: vec![], attempts_dropped: 0, escalation_note: None, outcome: None, note: None, answered_by: None, presence: None, withdrawn_by: None, withdrawn_reason: None, settled_at_ms: None, answered_uptime_ms: None, unclaimed: false, everyday_check: false };
            record.follow_everyday_check(self.everyday_check());
            record.surfaces.push(json!({"surface":if record.state == "pending:head" { "head" } else { "user" },"at_ms":now,"answers":record.answers()}));
            let folder_card = (!record.folder_choices.scopes.is_empty())
                .then(|| record.phone_wire_with_features(None, None, None, true));
            crate::card_size::check([record.phone_wire(None, None, None), record.requester_read_wire(None)].into_iter().chain(folder_card), 0)?;
            let (folder, program) = match &record.request { AccessRequest::MacosPermission { folder, program, .. } => (Some(folder), Some(program)), _ => (None, None) };
            tx.execute("INSERT INTO access_asks(elicitation_id,principal,owner,call_key,folder,program,state,record_json) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)", params![record.elicitation_id,record.identity.principal,serde_json::to_string(&record.identity.asker)?,record.request.call_key(),folder,program,record.state,serde_json::to_string(&record)?])?;
            enqueue(tx, &record, if record.state == "pending:head" { "head_ask" } else { "user_ask" })?;
            Ok(AccessMutation { record, changed: true, code: None })
        })
    }
    pub fn access_get(&self, id: &str) -> Result<Option<AccessRecord>> {
        self.read(|conn| load(conn, id))
    }
    pub fn access_pending(&self) -> Result<Vec<AccessRecord>> {
        self.read(|conn| crate::readable(conn, OPEN_REQUESTS, []))
    }
    pub fn access_pending_page(
        &self,
        after: Option<&str>,
        limit: usize,
        heads_only: bool,
    ) -> Result<AccessPage> {
        self.read(|conn| {
            let mut query = conn.prepare(OPEN_REQUESTS_PAGE)?;
            let mut rows = query.query(params![after, limit as i64, heads_only])?;
            let mut records = Vec::new();
            let mut last = None;
            let mut count = 0;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let raw: String = row.get(1)?;
                records.extend(crate::unreadable::decode::<AccessRecord>(&id, &raw));
                last = Some(id);
                count += 1;
            }
            Ok(AccessPage {
                records,
                after: last.filter(|_| count == limit),
            })
        })
    }
    pub fn access_answer(
        &self,
        id: &str,
        answer: AccessAnswer,
        now: i64,
    ) -> Result<Option<AccessMutation>> {
        self.access_answer_with_presence(
            id,
            answer,
            None,
            AccessAnswerSurface::default(),
            PersonCheck::NotAsked,
            now,
        )
    }

    /// Operator authority and verified presence come from the serving module,
    /// not the answer body. Operator authority does not authorize answers from a head agent
    /// and does not change the recorded principal or device.
    pub fn access_answer_with_presence(
        &self,
        id: &str,
        answer: AccessAnswer,
        device: Option<&str>,
        surface: AccessAnswerSurface,
        check: PersonCheck,
        now: i64,
    ) -> Result<Option<AccessMutation>> {
        self.transaction(|tx| {
            let Some(mut record) = load(tx, id)? else {
                return Ok(None);
            };
            let chosen = record.scope_option(&answer.answer, surface.folder_choice);
            let grant =
                chosen.is_some() || matches!(answer.answer.as_str(), "allow_once" | "allow_scope");
            let requires_presence = grant && record.requires_presence();
            let code = if !record.pending() {
                Some("conflict")
            } else if record.request.informational() {
                Some("elicitation_invalid_choice")
            } else if answer.surface == "head" {
                if answer.principal != PREFRONTAL_PRINCIPAL {
                    Some("access_wrong_leg")
                } else if record.state == "pending:user"
                    && answer.answer == "deny"
                    && matches!(record.request, AccessRequest::ToolPermission { .. })
                {
                    match record.escalating_head() {
                        Some(head) if answer.answered_by.as_ref() == Some(head) => None,
                        Some(_) => Some("access_wrong_head"),
                        None => Some("access_wrong_leg"),
                    }
                } else if record.state != "pending:head" {
                    Some("access_wrong_leg")
                } else if answer.answered_by.as_ref() != record.identity.head.as_ref() {
                    Some("access_wrong_head")
                } else if requires_presence {
                    Some("elicitation_presence_required")
                } else if grant && record.request.head_policy() != Some("allow") {
                    Some("access_head_not_held")
                } else if !record.answers().contains(&answer.answer.as_str()) {
                    Some("elicitation_invalid_choice")
                } else {
                    None
                }
            } else if answer.surface != "user"
                || (answer.principal != "reserved:callosum" && !surface.operator)
                || record.state != "pending:user"
            {
                Some("access_wrong_leg")
            } else if record.user_choice_not_offered(&answer.answer, surface.folder_choice) {
                Some(CardAnswerRefusal::ChoiceNotOffered.code())
            } else if chosen.is_none() && !record.answers().contains(&answer.answer.as_str()) {
                Some("elicitation_invalid_choice")
            } else if grant && !check.allows(requires_presence) {
                Some("elicitation_presence_required")
            } else {
                None
            };
            let chosen_pattern = chosen.map(|scope| scope.pattern.to_owned());
            record.push_attempt(AnswerAttempt {
                via: answer.via,
                device: device.map(str::to_owned),
                params_bytes: None,
                surface: answer.surface.clone(),
                principal: answer.principal,
                at_ms: now,
                answer: answer.answer.clone(),
                note: answer.note.clone(),
                answered_by: answer.answered_by,
                result: code.unwrap_or("accepted").into(),
            });
            if code.is_none() {
                if answer.answer == "escalate" {
                    record.state = "pending:user".into();
                    record.escalation_note = answer.note;
                    crate::supersede_notices(tx, &record.elicitation_id, &["head_ask"])?;
                    record
                        .surfaces
                        .push(json!({"surface":"user","at_ms":now,"answers":record.answers()}));
                    save(tx, &record)?;
                    enqueue(tx, &record, "escalated")?;
                } else {
                    record.answered_by = Some(answer.surface);
                    record.note = answer.note;
                    record.presence = requires_presence.then(|| "verified".to_owned());
                    record.answered_uptime_ms = Some(self.answer_uptime_ms());
                    let outcome = if chosen_pattern.is_some() {
                        "allow_scope"
                    } else {
                        &answer.answer
                    };
                    record.granted_pattern = chosen_pattern;
                    settle(tx, &mut record, outcome, now)?;
                }
            } else {
                save(tx, &record)?;
            }
            Ok(Some(AccessMutation {
                record,
                changed: code.is_none(),
                code: code.map(str::to_owned),
            }))
        })
    }
    pub fn access_withdraw(&self, principal: &str, id: &str, now: i64) -> Result<AccessMutation> {
        self.access_withdraw_with_reason(principal, id, None, now)
    }

    /// As for a card: only this call's own withdrawal records the reason.
    pub fn access_withdraw_with_reason(
        &self,
        principal: &str,
        id: &str,
        reason: Option<&str>,
        now: i64,
    ) -> Result<AccessMutation> {
        self.transaction(|tx| {
            let mut record = load(tx, id)?.ok_or_else(|| {
                crate::refuse("elicitation_not_owner", "ask has no matching principal")
            })?;
            if !record.can_withdraw(principal) {
                return Err(crate::refuse(
                    "elicitation_not_owner",
                    "ask has no matching principal",
                ));
            }
            crate::record::check_withdrawal_reason(reason, false)?;
            let changed = record.pending();
            if changed {
                record.withdrawn_by = Some(principal.into());
                record.withdrawn_reason = reason.map(str::to_owned);
                settle(tx, &mut record, "access_withdrawn", now)?;
            }
            Ok(AccessMutation {
                record,
                changed,
                code: None,
            })
        })
    }
    pub fn access_rejected_attempt(&self, id: &str, attempt: AnswerAttempt) -> Result<()> {
        self.transaction(|tx| {
            if let Some(mut record) = load(tx, id)? {
                record.push_attempt(attempt);
                save(tx, &record)?;
            }
            Ok(())
        })
    }
    pub fn access_head_gone(&self, id: &str, now: i64) -> Result<Option<AccessRecord>> {
        self.transaction(|tx| {
            let Some(mut record) = load(tx, id)? else {
                return Ok(None);
            };
            if record.state != "pending:head" {
                return Ok(None);
            }
            settle(tx, &mut record, "access_head_gone", now)?;
            Ok(Some(record))
        })
    }
    pub fn access_asker_gone(
        &self,
        id: &str,
        asker: &ScopeIdentity,
        now: i64,
    ) -> Result<Option<AccessMutation>> {
        self.transaction(|tx| {
            let Some(mut record) = load(tx, id)? else {
                return Ok(None);
            };
            // A shared folder card may have passed to another session during the lookup.
            if !record.pending() || &record.identity.asker != asker {
                return Ok(None);
            }
            settle(tx, &mut record, "access_asker_gone", now)?;
            Ok(Some(AccessMutation {
                record,
                changed: true,
                code: None,
            }))
        })
    }
}

impl ConsentStore {
    /// Fetch the exact bytes just before sending. The card may have been refreshed
    /// or closed while the notices ahead of it were sent.
    pub fn access_notice_body(&self, notice: &Notice) -> Result<Option<String>> {
        self.read(|conn| {
            Ok(conn
                .query_row(
                    "SELECT body_json FROM access_notices WHERE elicitation_id=?1 AND purpose=?2 \
                     AND round=?3 AND status='pending'",
                    params![notice.elicitation_id, notice.purpose, notice.round],
                    |r| r.get(0),
                )
                .optional()?)
        })
    }
    /// Whether any notice is due, without reading it.
    pub fn access_notice_due(&self, now: i64) -> Result<bool> {
        self.read(|conn| {
            Ok(conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM access_notices WHERE status='pending' AND retry_at_ms<=?1)",
                [now],
                |row| row.get(0),
            )?)
        })
    }
    pub fn access_notices(&self, now: i64) -> Result<Vec<Notice>> {
        self.read(|conn| {
            let mut stmt = conn.prepare(DUE_NOTICES)?;
            let rows = stmt.query_map([now], |r| {
                Ok(Notice {
                    elicitation_id: r.get(0)?,
                    purpose: r.get(1)?,
                    attempts: r.get(2)?,
                    round: r.get(3)?,
                    failed_before: r.get(4)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }
    /// Persist delivery results independently of the ask. `transport` (nobody
    /// answered) and `failed` (core answered this notice with an error) leave
    /// the notice waiting; everything else finishes it. A definitive refusal
    /// saying the worker's supervising session ended settles its head-only
    /// question; an unreachable server is not evidence that session ended.
    /// A late answer on a generic consent card whose session is gone is kept
    /// as `unclaimed` on its outbox row; the card itself is already settled.
    pub fn access_notice_result(
        &self,
        notice: &Notice,
        sent_body: &str,
        result: &str,
        now: i64,
    ) -> Result<Option<AccessRecord>> {
        self.transaction(|tx| {
            let retry = matches!(result, "transport" | "failed");
            let missing = matches!(result, "unknown_session" | "session_not_live");
            let status = if retry { "pending" } else if result == "ok" { "delivered" } else if missing && matches!(notice.purpose.as_str(), "settled" | crate::LATE_ANSWER_PURPOSE) { "unclaimed" } else { "refused" };
            let backoff = crate::maintenance_backoff_ms(notice.attempts.clamp(0, 8) as u32);
            // A reply to an earlier deadline must not consume the renewed notice.
            let changed = tx.execute(
                "UPDATE access_notices SET status=?3,body_json=CASE ?3 WHEN 'pending' THEN body_json ELSE '' END, \
                 attempts=attempts+1,retry_at_ms=?4,last_error=?5 WHERE elicitation_id=?1 AND purpose=?2 \
                 AND status='pending' AND round=?6 AND body_json=?7",
                params![notice.elicitation_id,notice.purpose,status,now.saturating_add(backoff),if result == "ok" { None } else { Some(result) }, notice.round, sent_body],
            )?;
            if changed == 0 {
                return Ok(None);
            }
            let Some(mut record) = load(tx, &notice.elicitation_id)? else { return Ok(None); };
            if missing && notice.purpose == "head_ask" && record.state == "pending:head" {
                settle(tx, &mut record, "access_head_gone", now)?;
                return Ok(Some(record));
            }
            if status == "unclaimed" { record.unclaimed = true; save(tx, &record)?; }
            Ok(None)
        })
    }
}

impl ConsentStore {
    /// Find the original tool request even if the worker's head has ended.
    pub fn access_replay(
        &self,
        principal: &str,
        request: &AccessRequest,
        folder_choices: &FolderChoices,
    ) -> Result<Option<AccessMutation>> {
        let Some(key) = request.call_key() else {
            return Ok(None);
        };
        if request.words().is_none() {
            return self
                .access_by_call_key(principal, key)?
                .map(|record| {
                    record.check_folder_replay(request, folder_choices)?;
                    Ok(AccessMutation {
                        record,
                        changed: false,
                        code: None,
                    })
                })
                .transpose();
        }
        self.transaction(|tx| {
            let Some(mut record) = by_call_key(tx, principal, key)? else {
                return Ok(None);
            };
            record.check_folder_replay(request, folder_choices)?;
            let changed = record.request.backfill_words(request);
            if changed {
                save(tx, &record)?;
            }
            Ok(Some(AccessMutation {
                record,
                changed,
                code: None,
            }))
        })
    }

    pub fn access_by_call_key(
        &self,
        principal: &str,
        call_key: &str,
    ) -> Result<Option<AccessRecord>> {
        self.read(|conn| by_call_key(conn, principal, call_key))
    }
}

fn by_call_key(conn: &Connection, principal: &str, call_key: &str) -> Result<Option<AccessRecord>> {
    let id: Option<String> = conn
        .query_row(
            "SELECT elicitation_id FROM access_asks WHERE principal=?1 AND call_key=?2",
            params![principal, call_key],
            |r| r.get(0),
        )
        .optional()?;
    id.map(|id| load(conn, &id))
        .transpose()
        .map(Option::flatten)
}

#[cfg(test)]
mod phone_tests {
    use super::*;

    fn record(request: Value) -> AccessRecord {
        AccessRecord {
            elicitation_id: "acc_test".into(),
            request: AccessRequest::decode(request).unwrap(),
            home: None,
            folder_choices: FolderChoices::default(),
            granted_pattern: None,
            identity: AccessIdentity {
                principal: "reserved:aft".into(),
                scope_owner: Some("reserved:prefrontal".into()),
                asker: ScopeIdentity {
                    scope_ref: "worker".into(),
                    scope_epoch: 1,
                    agent_id: None,
                },
                scope_kind: "worker".into(),
                harness: "test".into(),
                head: Some(ScopeIdentity {
                    scope_ref: "head".into(),
                    scope_epoch: 2,
                    agent_id: Some("agent".into()),
                }),
                project: None,
                worker_title: None,
            },
            created_at_ms: 1,
            state: "pending:head".into(),
            surfaces: vec![],
            attempts: vec![],
            attempts_dropped: 0,
            escalation_note: None,
            outcome: None,
            note: None,
            answered_by: None,
            presence: None,
            withdrawn_by: None,
            withdrawn_reason: None,
            settled_at_ms: None,
            answered_uptime_ms: None,
            unclaimed: false,
            everyday_check: false,
        }
    }

    fn tool(operation: &str, paths: Value, command: Option<&str>) -> AccessRecord {
        record(
            json!({"kind":"tool_permission", "call_key":"test", "tool":"test", "operation":operation, "paths":paths, "command":command, "reason":"Test permission", "args_hash":"hash", "pattern":"test", "head_policy":"allow", "words":{"reason":"as_written"}}),
        )
    }

    #[test]
    fn only_a_workers_question_names_the_lead() {
        let mut case = tool("read", json!(["/test"]), None);
        let prompt =
            |case: &AccessRecord| case.phone_wire(None, None, Some("Cedar"))["prompt"].clone();
        assert_eq!(prompt(&case), "One of Cedar's workers wants to read test");
        case.identity.scope_kind = "head".into();
        case.identity.asker.agent_id = Some("agent-cedar".into());
        assert_eq!(prompt(&case), "A Fonso wants to read test");
    }

    #[test]
    fn a_single_path_has_an_uncut_name_and_parent_but_roots_stand_alone() {
        for (path, name, parent) in [
            (
                "/long/abcdefghijklmnopqrstuvwxyz-abcdefghijklmnopqrstuvwxyz.txt",
                "abcdefghijklmnopqrstuvwxyz-abcdefghijklmnopqrstuvwxyz.txt",
                Some("/long"),
            ),
            (r"C:\Users\zoe\plan.md", "plan.md", Some(r"C:\Users\zoe")),
            (r"C:\plan.md", "plan.md", Some(r"C:\")),
            (
                r"\\server\share\plan.md",
                "plan.md",
                Some(r"\\server\share"),
            ),
            ("/", "/", None),
            (r"C:\", r"C:\", None),
            (r"\\server\share", r"\\server\share", None),
        ] {
            let card = tool("read", json!([path]), None).wire(true, None);
            assert_eq!(card["prompt"], format!("A Fonso wants to read {name}"));
            let facts = card["facts"].as_array().unwrap();
            assert_eq!(
                facts
                    .iter()
                    .find(|f| f["label"] == "Folder")
                    .and_then(|f| f["value"].as_str()),
                parent
            );
            assert!(facts
                .iter()
                .all(|f| !matches!(f["label"].as_str(), Some("Action" | "Files and folders"))));
        }
    }

    #[test]
    fn only_a_filed_coverage_reason_is_omitted() {
        let mut record = tool("read", json!(["/one/tree/plan.md"]), None);
        let visible = |record: &AccessRecord| {
            record.wire(true, None)["facts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["label"] == "Reason")
        };
        for (code, expected) in [
            ("permission_read_tree", false),
            ("permission_write_tree", false),
            ("permission_read_file", false),
            ("permission_write_file", false),
            ("read_inventory", true),
        ] {
            let AccessRequest::ToolPermission { words, .. } = &mut record.request else {
                unreachable!()
            };
            *words = Some(json!({"reason":{"module":"aft", "code":code}}));
            assert_eq!(visible(&record), expected, "{code}");
        }
    }

    #[test]
    fn a_replayed_request_keeps_the_home_it_was_filed_with() {
        let scratch = crate::test_support::scratch_dir("cingulate-file-home");
        let descriptor = crate::storage_descriptor(None, scratch.path().to_str().unwrap());
        let store = ConsentStore::open(&descriptor, 1).unwrap().0;
        let case = tool("read", json!(["/home/zoe/garden/plan.md"]), None);
        let filed = store
            .access_create(
                case.identity.clone(),
                case.request.clone(),
                Some("/home/zoe"),
                Default::default(),
                1,
            )
            .unwrap();
        let id = filed.record.elicitation_id;
        drop(store);
        let store = ConsentStore::open(&descriptor, 2).unwrap().0;
        let replay = store
            .access_create(
                case.identity,
                case.request.clone(),
                Some("/home/new"),
                Default::default(),
                2,
            )
            .unwrap();
        assert_eq!(replay.record.elicitation_id, id);
        assert_eq!(replay.record.wire(true, None)["home"], "/home/zoe");
        assert_eq!(
            replay.record.wire(true, None)["facts"][0]["value"],
            "~/garden"
        );
        assert!(replay.record.wire(false, None).get("home").is_none());
        for home in [Some("/"), Some("home/zoe"), None] {
            assert!(AccessRecord::filing_home(&case.request, &[], home).is_none());
        }
    }

    #[test]
    fn a_path_that_goes_up_again_is_shown_whole() {
        for (path, prompt, folder) in [
            (
                "/Users/zoe/../anna/plan.md",
                "A Fonso wants to read plan.md",
                Some("/Users/zoe/../anna"),
            ),
            (
                "/Users/zoe/garden/..",
                "A Fonso wants to read /Users/zoe/garden/..",
                None,
            ),
        ] {
            let mut card = tool("read", json!([path]), None);
            // Another path of the card can lie in the home folder.
            card.home = Some("/Users/zoe".into());
            let shown = card.wire(true, None);
            assert_eq!(shown["prompt"], prompt);
            let facts = shown["facts"].as_array().unwrap();
            let row = facts.iter().find(|fact| fact["label"] == "Folder");
            assert_eq!(row.and_then(|row| row["value"].as_str()), folder);
        }
    }

    #[test]
    fn a_macos_card_shortens_each_of_its_folders() {
        let mut card = record(json!({"kind":"macos_permission", "program":"Cedar Sync",
            "folder":"/Volumes/Garden\n/Users/zoe/Documents\n/Users/zoe/Desktop",
            "steps":"Open System Settings."}));
        card.home = AccessRecord::filing_home(&card.request, &[], Some("/Users/zoe"));
        let shown = card.wire(true, None);
        assert_eq!(shown["home"], "/Users/zoe");
        assert_eq!(
            shown["facts"][0],
            json!({"label":"Folders", "value":"/Volumes/Garden\n~/Documents\n~/Desktop"})
        );
    }

    #[test]
    fn out_of_range_phrase_values_leave_the_entire_card_in_english() {
        let cases = [
            tool("read", json!([format!("/{}", "a".repeat(401))]), None),
            tool("exec", json!([]), Some("one\ntwo")),
            tool("read", json!(["/one\u{2028}two"]), None),
            record(json!({"kind":"macos_permission","folder":"/one\ntwo",
                "program":"Example","steps":"Open System Settings","words":{"steps":"as_written"}})),
        ];
        for case in cases {
            let card = case.phone_wire(None, None, None);
            assert!(card["prompt"].is_string());
            assert!(card.get("words").is_none(), "{card}");
        }

        // Current filers cannot send unknown operations or this many paths,
        // but stored requests can outlive the bounds used to file them.
        let mut case = tool("read", json!(["/test"]), None);
        let AccessRequest::ToolPermission {
            operation, paths, ..
        } = &mut case.request
        else {
            unreachable!()
        };
        *operation = "unknown".into();
        paths.clear();
        assert!(case.phone_wire(None, None, None).get("words").is_none());

        let mut case = tool("read", json!(["/test"]), None);
        let AccessRequest::ToolPermission { paths, .. } = &mut case.request else {
            unreachable!()
        };
        *paths = ('A'..='U').map(|drive| format!("{drive}:\\test")).collect();
        assert!(case.phone_wire(None, None, None).get("words").is_none());
    }

    #[test]
    fn schema14_scrubs_legacy_raw_attempts_atomically_and_counts_drops() {
        for corrupt in [false, true] {
            let root = crate::test_support::scratch_dir("cingulate-audit-migration");
            let descriptor = crate::storage_descriptor(None, root.path().to_str().unwrap());
            let old = cortexkit_store::open_sqlite(&descriptor).unwrap();
            old.migrate(crate::MIGRATION_NAMESPACE, &crate::MIGRATIONS[..13])
                .unwrap();
            let mut legacy = serde_json::to_value(tool("read", json!([]), None)).unwrap();
            legacy["attempts"] =
                json!((0..40).map(|_| json!({
                "surface":"head","principal":"reserved:prefrontal","at_ms":1,
                "answer":"private-choice","note":"private-note","answered_by":null,
                "result":"elicitation_invalid_request","malformed_params":{"private":"raw-body"}
            })).collect::<Vec<_>>());
            legacy.as_object_mut().unwrap().remove("attempts_dropped");
            let before = legacy.to_string();
            old.with_conn(|conn| {
                conn.execute("INSERT INTO access_asks(elicitation_id,principal,owner,state,record_json) VALUES('acc_test','reserved:aft','owner','pending:head',?1)", [&before])?;
                if corrupt {
                    conn.execute("INSERT INTO access_asks(elicitation_id,principal,owner,state,record_json) VALUES('acc_bad','reserved:aft','owner','pending:head','{}')", [])?;
                }
                Ok(())
            }).unwrap();
            drop(old);
            let result = ConsentStore::open(&descriptor, 1);
            let crate::StorageBackend::Sqlite { path } = &descriptor.backend else {
                unreachable!()
            };
            let db = Connection::open(path).unwrap();
            let raw: String = db
                .query_row(
                    "SELECT record_json FROM access_asks WHERE elicitation_id='acc_test'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            if corrupt {
                assert!(result.is_err());
                assert_eq!(raw, before);
                assert_eq!(db.query_row("SELECT MAX(version) FROM cortexkit_schema_version WHERE namespace='cingulate'", [], |r| r.get::<_, i64>(0)).unwrap(), 13);
            } else {
                let (store, _) = result.unwrap();
                let clean: Value = serde_json::from_str(&raw).unwrap();
                assert_eq!(clean["attempts"].as_array().unwrap().len(), 32);
                assert_eq!(clean["attempts_dropped"], 8);
                assert!(!raw.contains("malformed_params"));
                assert!(!raw.contains("private-"));
                drop(store);
                let reopened = ConsentStore::open(&descriptor, 1).unwrap().0;
                assert_eq!(
                    reopened
                        .access_get("acc_test")
                        .unwrap()
                        .unwrap()
                        .attempts_dropped,
                    8
                );
                drop(reopened);
            }
            drop(db);
            root.close().unwrap();
        }
    }

    #[test]
    fn phone_write_prompt_uses_common_path_components_and_keeps_all_paths() {
        let record = tool(
            "write",
            json!(["/common/prefix/a", "/common/prefix/b", "/common/prefix/c"]),
            None,
        );
        let phone = record.wire(true, None);
        assert_eq!(
            phone["prompt"],
            "A Fonso wants to change 3 files or folders in /common/prefix"
        );
        assert_eq!(
            phone["facts"][0]["value"],
            "/common/prefix/a\n/common/prefix/b\n/common/prefix/c"
        );
        let disjoint = tool(
            "read",
            json!(["/common/abc/file", "/common/abd/file"]),
            None,
        );
        assert_eq!(
            disjoint.wire(true, None)["prompt"],
            "A Fonso wants to read 2 files or folders in /common"
        );
    }

    #[test]
    fn phone_prompt_names_the_common_folder_of_windows_paths_on_every_system() {
        for (paths, target) in [
            (
                json!([r"C:\Users\zoe\a.txt", r"C:\Users\zoe\notes\b.txt"]),
                r"2 files or folders in C:\Users\zoe",
            ),
            (
                json!([r"\\server\share\a.txt", r"\\server\share\b.txt"]),
                r"2 files or folders in \\server\share",
            ),
            (
                json!([r"C:\a.txt", r"D:\a.txt"]),
                r"2 files or folders: C:\a.txt and D:\a.txt",
            ),
            (
                json!(["/a/b.txt", r"C:\a.txt", r"D:\a.txt"]),
                r"3 files or folders: /a/b.txt, C:\a.txt and D:\a.txt",
            ),
        ] {
            let phone = tool("read", paths, None).wire(true, None);
            assert_eq!(phone["prompt"], format!("A Fonso wants to read {target}"));
        }
    }

    #[test]
    fn phone_exec_prompt_and_fact_preserve_the_entire_command() {
        let command = format!("printf {}", "x".repeat(580));
        let record = tool("exec", json!([]), Some(&command));
        let phone = record.wire(true, None);
        assert_eq!(phone["prompt"], format!("A Fonso wants to run: {command}"));
        assert_eq!(
            phone["facts"][0],
            json!({"label":"Command", "value":command})
        );
        assert!(phone["facts"]
            .as_array()
            .unwrap()
            .iter()
            .all(|fact| fact["value"].is_string()));
        assert!(!phone["facts"]
            .as_array()
            .unwrap()
            .iter()
            .any(|fact| fact["label"] == "Files and folders"));
    }

    #[test]
    fn a_command_card_says_in_which_folder_it_runs() {
        let facts = |operation, paths, command| {
            tool(operation, paths, command).wire(true, None)["facts"].clone()
        };
        assert_eq!(
            facts("exec", json!(["/home/anna/garden"]), Some("rm -rf build"))[0],
            json!({"label":"Folder", "value":"/home/anna/garden"})
        );
        assert_eq!(
            facts("exec", json!(["/a", "/b"]), Some("ls"))[0]["label"],
            "Files and folders"
        );
        assert_eq!(
            facts("read", json!(["/home/anna/garden/plan.md"]), None)[0],
            json!({"label":"Folder", "value":"/home/anna/garden"})
        );
    }

    #[test]
    fn a_request_for_a_file_without_a_path_says_so() {
        for (operation, verb) in [("read", "read"), ("write", "change")] {
            let card = tool(operation, json!([]), None).wire(true, None);
            assert_eq!(
                card["prompt"],
                format!("A Fonso wants to {verb} a file, but didn't say which one. Only allow it if you expected this.")
            );
            assert_eq!(
                card["facts"],
                json!([{"label":"Reason","value":"Test permission"}])
            );
        }
    }

    #[test]
    fn the_subject_names_the_project_and_a_record_without_one_still_loads() {
        let mut record = tool("exec", json!(["/home/anna/garden"]), Some("make"));
        assert_eq!(record.wire(true, None)["subject"]["label"], "agent");
        let stored = serde_json::to_value(&record).unwrap();
        assert!(stored["identity"].get("project").is_none());
        assert_eq!(
            serde_json::from_value::<AccessRecord>(stored).unwrap(),
            record
        );

        record.identity.project = Some("Garden".into());
        let core = record.wire(false, None);
        assert_eq!(
            record.wire(true, None)["subject"]["label"],
            "agent in project Garden"
        );
        assert_eq!(
            record.subject_label(Some("Cedar")),
            "Cedar in project Garden"
        );
        // Only the card names it; the asking module and core already know it.
        assert!(!core.to_string().contains("Garden"));
        record.identity.head = None;
        assert_eq!(record.subject_label(None), "A Fonso in project Garden");
    }

    #[test]
    fn phone_projection_does_not_change_core_choices_or_fields() {
        let record = tool("read", json!(["/x/y"]), None);
        let core = record.wire(false, Some(123));
        assert_eq!(
            core["options"],
            json!([
                {"id":"allow_once","label":"allow_once","effect":"grant"},
                {"id":"allow_scope","label":"allow_scope","effect":"grant"},
                {"id":"deny","label":"deny","effect":"decline"},
                {"id":"escalate","label":"escalate","effect":"escalate"}
            ])
        );
        let phone = record.wire(true, Some(123));
        assert_eq!(phone["options"].as_array().unwrap().len(), 3);
        assert_eq!(phone["blockUntilMs"], 123);
        for key in ["prompt", "title", "subject", "facts"] {
            assert!(core.get(key).is_none());
        }
        assert_eq!(core, record.wire(false, Some(123)));
    }

    #[test]
    fn macos_phone_card_describes_its_request_without_grant_choices() {
        let record = record(
            json!({"kind":"macos_permission", "folder":"/protected", "program":"Terminal", "steps":"Open System Settings"}),
        );
        let phone = record.wire(true, None);
        assert_eq!(
            phone["prompt"],
            "Terminal needs macOS permission to access /protected"
        );
        assert_eq!(phone["title"], "macOS permission");
        assert_eq!(phone["subject"]["headAgentId"], "agent");
        assert_eq!(phone["options"], json!([]));
        assert!(phone.get("default").is_none());
        assert_eq!(
            phone["facts"],
            json!([
                {"label":"Folder","value":"/protected"},
                {"label":"Reason","value":"Open System Settings"}
            ])
        );
    }

    #[test]
    fn tool_permission_composed_text_is_cleaned_but_stored_fields_stay_raw() {
        use cingulate_decode::hidden_characters::is_sentence_hidden;

        let command = "printf \u{202e}gpj.exe\u{200b}\n\tls";
        let reason = "Read \u{202e}files\u{00ad}";
        let mut tool_record = record(
            json!({"kind":"tool_permission", "call_key":"call-hidden", "tool":"bash",
                "operation":"exec", "paths":["/tmp/a\u{202e}gpj", "/tmp/b\u{200b}"],
                "command":command, "reason":reason, "args_hash":"hash",
                "pattern":"/tmp/**\u{2060}", "head_policy":"allow"}),
        );
        tool_record.escalation_note = Some("Check \u{202e}this".into());

        let core = tool_record.wire(false, None);
        assert_eq!(core["command"], json!(command));
        assert_eq!(core["reason"], json!(reason));
        assert_eq!(core["paths"][0], json!("/tmp/a\u{202e}gpj"));

        let phone = tool_record.wire(true, None);
        assert_eq!(phone["command"], json!(command));
        assert_eq!(phone["reason"], json!(reason));
        let prompt = phone["prompt"].as_str().unwrap();
        assert_eq!(
            prompt,
            "A Fonso wants to run: printf \u{fffd}gpj.exe\u{fffd}\n\tls"
        );
        let facts = phone["facts"].as_array().unwrap();
        for fact in facts {
            for key in ["label", "value"] {
                let text = fact[key].as_str().unwrap();
                assert!(!text.chars().any(is_sentence_hidden), "{key}: {text:?}");
            }
        }
        assert!(facts.iter().any(|f| f["label"] == "Files and folders"
            && f["value"] == "/tmp/a\u{fffd}gpj\n/tmp/b\u{fffd}"));
        assert!(facts
            .iter()
            .any(|f| f["label"] == "Reason" && f["value"] == "Read \u{fffd}files\u{fffd}"));
        assert!(facts.iter().all(|f| f["label"] != "Covers"));
        assert!(facts
            .iter()
            .any(|f| f["label"] == "Fonso's note" && f["value"] == "Check \u{fffd}this"));

        let AccessRequest::ToolPermission {
            operation, command, ..
        } = &mut tool_record.request
        else {
            unreachable!()
        };
        *operation = "read".into();
        *command = None;
        let phone = tool_record.wire(true, None);
        let facts = phone["facts"].as_array().unwrap();
        let covers = facts.iter().find(|f| f["label"] == "Covers").unwrap();
        let covers = covers["value"].as_str().unwrap();
        assert!(covers.contains('\u{fffd}') && !covers.chars().any(is_sentence_hidden));

        let mac = record(json!({"kind":"macos_permission", "folder":"/tmp/x\u{202e}",
                "program":"Ter\u{200b}minal", "steps":"Open \u{202e}Settings"}));
        let mac_phone = mac.wire(true, None);
        assert_eq!(
            mac_phone["prompt"],
            "Ter\u{fffd}minal needs macOS permission to access /tmp/x\u{fffd}"
        );
        let mac_core = mac.wire(false, None);
        assert_eq!(mac_core["folder"], json!("/tmp/x\u{202e}"));
        assert_eq!(mac_core["program"], json!("Ter\u{200b}minal"));
    }
}
