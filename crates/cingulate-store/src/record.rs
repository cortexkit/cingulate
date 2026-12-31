use cingulate_decode::{
    hidden_characters::replace_line_hidden, words::CardText, ConsentOption, ConsentRequest,
    SandboxEscape,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::{principal::VAULT, refuse, Result, ScopeIdentity};

/// The `session.notice` purpose for an answer that arrives after the requester
/// stopped holding the agent's call.
pub const LATE_ANSWER_PURPOSE: &str = "consent_answered";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Pending,
    Answered,
    Expired,
    Withdrawn,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Answered => "answered",
            Self::Expired => "expired",
            Self::Withdrawn => "withdrawn",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Subject {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub head_agent_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub via_worker: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_title: Option<String>,
    /// Daemon-attested remote facts, never a local agent identity. Nested keys
    /// retain their protocol spelling on both phone and requester projections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federated: Option<Value>,
}

/// The label of a card in which an automation asks what to do next.
pub const OPERATOR_DECISION: &str = "operator decision";

/// The requester's reason for closing a card with a sign-in button: the person
/// gave the service more access.
pub const ACCESS_ADDED: &str = "access_added";

/// The requester's reason for closing a card or a permission question whose call
/// ended because the person stopped the Fonso.
pub const PERSON_STOPPED: &str = "person_stopped";

/// Whether an app may show why a card was withdrawn. This names the reasons that
/// are meant for people. Any other one, such as `preview_unavailable`, says what
/// went wrong inside Approvals; a person sees an ordinary withdrawal then.
fn withdrawn_reason_is_for_people(reason: &str) -> bool {
    matches!(reason, ACCESS_ADDED | PERSON_STOPPED)
}

/// Refuse a reason that a requester can't give for this card. An unknown one is
/// refused and not dropped, so that a typo doesn't close a card in silence.
pub(crate) fn check_withdrawal_reason(reason: Option<&str>, has_sign_in: bool) -> Result<()> {
    let message = match reason {
        None | Some(PERSON_STOPPED) => return Ok(()),
        Some(ACCESS_ADDED) if has_sign_in => return Ok(()),
        Some(ACCESS_ADDED) => "reason access_added requires a card with sign_in",
        Some(_) => "reason must be access_added, person_stopped or omitted",
    };
    Err(refuse("elicitation_invalid_request", message))
}

/// One signed grant container of an approved automation install card, keyed
/// by the vault's request id for the entry that carried it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FlowGrantContainer {
    pub request_id: String,
    pub grant_id: String,
    pub container_b64url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BatchGrantContainer {
    pub grant_id: String,
    pub container_b64url: String,
}

/// One signed permission that an answer took on an ordinary card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionGrantContainer {
    pub grant_id: String,
    /// The section whose ticks it is for; `None` for the chosen option's.
    pub section: Option<String>,
    pub container: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ElicitationRecord {
    #[serde(
        default,
        rename = "input_supplied",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub input_supplied: bool,
    #[serde(skip)]
    pub sealed_inputs: Option<Vec<cingulate_decode::SealedTextAnswer>>,
    #[serde(skip)]
    pub grant_container_b64url: Option<String>,
    /// Signed containers of an approved automation install card's grant
    /// entries, loaded for requester reads only.
    #[serde(skip)]
    pub grant_containers: Option<Vec<FlowGrantContainer>>,
    #[serde(skip)]
    pub batch_grant_containers: Option<Vec<BatchGrantContainer>>,
    /// What the answer to an ordinary card signed. Set while recording the
    /// answer and on requester reads, never loaded for an app.
    #[serde(skip)]
    pub option_grant_containers: Option<Vec<OptionGrantContainer>>,
    /// Set only on app reads, instead of loading the containers for a label.
    #[serde(skip)]
    pub signed_option_label: bool,
    /// Only the module that filed the card can read the signed local decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_local_answer: Option<cingulate_decode::GrantLocalAnswer>,
    /// How a recovery transfer was answered. On the wire the vault gets its parts under
    /// their own names, and apps only the digest of the envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_transfer_answer: Option<crate::StoredRecoveryTransferAnswer>,
    pub elicitation_id: String,
    pub request: ConsentRequest,
    pub created_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    pub subject: Subject,
    pub state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answered_choice_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answered_at_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_uptime_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_device: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answered_surface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selections: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_use_answer: Option<cingulate_decode::SecretUseAnswer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_worktrees: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_b64url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unverified: Option<Value>,
    #[serde(default, skip_serializing_if = "zero")]
    pub notice_round: u64,
    /// The settings cards that this one took the place of, newest first. An app
    /// that still shows one of them goes on with this card, and a phone that rang
    /// for one of them doesn't have to ring again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replaces: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_reason: Option<String>,
    /// Why the card was withdrawn, when a reason is known.
    /// `preview_unavailable`: Approvals closed the card itself, because its
    /// temporary preview text was lost when Approvals restarted. Requester
    /// reads only.
    /// `access_added`: the requester closed a card with a sign-in button,
    /// because the person gave more access. `person_stopped`: the person stopped
    /// the Fonso that asked. Apps show these two to people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn_reason: Option<String>,
    pub requester: String,
    /// Set once the requester stops holding the agent's call. Requester-private:
    /// no phone or feed projection shows it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub detached: bool,
    /// The requester said with that that the agent's session has ended, so nobody waits
    /// for a late answer either. Then the next session that asks the same can have the
    /// card. Requester-private like `detached`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub session_ended: bool,
    /// The project of the session that asked, as the daemon stamped it. A person may
    /// have read its name on the card. No projection shows the id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// Persist whether the card settled after its requester detached so later
    /// outcome reads do not infer that timing from a clock or old request history.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub late: bool,
    /// The session stamped on the requesting route, used for late-answer notices
    /// and the session-ended execution backstop. No projection shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asker: Option<ScopeIdentity>,
    /// Parent scope attested when the card was filed; older cards have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<ScopeIdentity>,
    /// The person's setting asks for "Verify it's you" on this everyday card. It
    /// follows the setting while the card is open and stays as it is afterwards.
    /// It is stored, because the triggers on the row then make a new setting a
    /// change of the card like any other. Never set on a card that isn't everyday.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub everyday_check: bool,
    /// The person's setting lets a tap sign an everyday permission of this card, and
    /// the card doesn't ask for the check itself. Follows the setting and is stored
    /// for the same reasons as `everyday_check`. It doesn't say that the card has such
    /// a permission, because that can depend on the ticks.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tap_signs: bool,
    /// The filing route was a daemon-stamped head without an agent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub quick_session: bool,
}

impl ElicitationRecord {
    /// Whether allowing this card needs "Verify it's you", because the filing asks
    /// for it or because the person's setting does.
    pub fn requires_presence(&self) -> bool {
        self.request.require_presence == Some(true) || self.everyday_check
    }

    /// Take over the person's setting. Returns whether that changed the card.
    pub(crate) fn follow_everyday_check(&mut self, check: bool) -> bool {
        let tap_signs = !check
            && self.request.require_presence != Some(true)
            && self.request.has_option_grants();
        let check = check && self.request.is_everyday();
        let was = (self.everyday_check, self.tap_signs);
        (self.everyday_check, self.tap_signs) = (check, tap_signs);
        was != (check, tap_signs)
    }

    pub fn session_choice_not_offered(&self, choice: &str) -> bool {
        self.quick_session && self.request.sandbox_escape.is_some() && choice == "always_programs"
    }

    pub fn requester_inputs_wire(&self, block_until: Option<i64>) -> Value {
        let mut value = self.requester_read_wire(block_until);
        if self.input_supplied {
            value
                .as_object_mut()
                .expect("card object")
                .remove("input_supplied");
            if let Some(inputs) = &self.sealed_inputs {
                value["answer_inputs"] = json!(inputs);
            } else {
                value["input_released"] = json!(true);
            }
        }
        value
    }
    /// Build the flat camelCase card JSON. Hide the requester principal,
    /// `binding`, `requester_ref`, and `single_use`; these values are not card text.
    /// Only nested card-pick sections change key spelling.
    pub fn phone(&self, block_until: Option<i64>) -> Value {
        self.card_wire(block_until, true)
    }

    fn card_wire(&self, block_until: Option<i64>, phone: bool) -> Value {
        let mut value = serde_json::to_value(self).expect("record serialization");
        let object = value.as_object_mut().expect("record object");
        object.remove("request");
        object.remove("requester");
        object.remove("grantLocalAnswer");
        object.remove("recoveryTransferAnswer");
        object.remove("answeredUptimeMs");
        object.remove("detached");
        object.remove("sessionEnded");
        object.remove("projectId");
        object.remove("asker");
        object.remove("head");
        object.remove("quickSession");
        object.remove("everydayCheck");
        object.remove("tapSigns");
        object.remove("late");
        object.remove("noticeRound");
        if phone {
            // Operator reads carry the preview's marker instead (added by the
            // module while the text is held), and only a withdrawal reason that
            // is meant for people.
            if !self
                .withdrawn_reason
                .as_deref()
                .is_some_and(withdrawn_reason_is_for_people)
            {
                object.remove("withdrawnReason");
            }
        } else {
            object.remove("replaces");
        }
        if self.notice_round > 0 {
            object.insert("round".into(), json!(self.notice_round));
        }
        for (key, value) in serde_json::to_value(&self.request)
            .expect("request serialization")
            .as_object()
            .expect("request object")
        {
            match key.as_str() {
                "binding" | "requester_ref" | "single_use" | "preview_complete" | "words" => {}
                // Apps read who asks from `subject`, as on every card.
                "asked_by" if phone => {}
                "preview_digest" if phone => {}
                "vault_recovery_transfer" if phone => {
                    let mut transfer = json!({"statement_b64url": value["statement_b64url"]});
                    if let Some(digest) = self.recovery_transfer_envelope_sha256() {
                        transfer["envelope_sha256"] = json!(digest);
                    }
                    object.insert("vaultRecoveryTransfer".into(), transfer);
                }
                "answer_words" => {
                    object.insert("answerNote".into(), value["note"].clone());
                }
                "options" => {
                    // Only feature-aware operator reads add the send-once marker.
                    // A settled card asks nobody for a check any more, so its
                    // options look the same to every app.
                    let mut options = value.clone();
                    let served = options.as_array_mut().expect("card options");
                    for (option, filed) in served.iter_mut().zip(&self.request.options) {
                        let option = option.as_object_mut().expect("card option");
                        option.remove("once");
                        if let Some(label) = self.config_answer_label(filed) {
                            option.insert("label".into(), json!(label));
                        }
                        if phone {
                            // What an app gets that can't sign. The module adds the
                            // permission for one that can.
                            option.remove("grant");
                            if let Some(local) = option.remove("local_label") {
                                let label = if self.took(filed) {
                                    json!(self.taken_label(filed))
                                } else {
                                    local
                                };
                                option.insert("label".into(), label);
                            }
                        }
                        if phone && self.state != State::Pending {
                            option.remove("require_presence");
                        }
                    }
                    object.insert("options".into(), options);
                }
                // Apps learn only whether the check is needed now.
                "require_presence" | "everyday" if phone => {}
                "card_picks" if phone => {
                    object.insert("cardPicks".into(), crate::card_picks::phone_picks(value));
                }
                _ => {
                    object.insert(camel(key), value.clone());
                }
            }
        }
        if phone && self.requires_presence() {
            object.insert("requirePresence".into(), json!(true));
        }
        if let Some(until) = self.awaits_execution_until().filter(|_| phone) {
            object.insert("awaitsExecutionUntilMs".into(), json!(until));
        }
        if self.session_choice_not_offered("always_programs") {
            if let Some(body) = object
                .get_mut("sandboxEscape")
                .and_then(Value::as_object_mut)
            {
                body.remove("always_programs");
            }
            if let Some(options) = object.get_mut("options").and_then(Value::as_array_mut) {
                options.retain(|option| option["id"] != "always_programs");
            }
            object.remove("includeWorktrees");
        }
        if phone {
            if let Some(body) = object.get_mut("sandboxEscape") {
                show_hidden_in_sandbox_escape(body);
                if let Some(body) = body.as_object_mut() {
                    body.remove("partly_read");
                    body.remove("command_note");
                }
                if let Some(note) = self.request.sandbox_escape.as_ref().and_then(command_note) {
                    object.insert("commandNote".into(), json!(note.text));
                }
            }
        }
        // Historical cards without a restart summary cannot show the full
        // change, so their only available decision is to decline.
        if self
            .request
            .config_plan
            .as_ref()
            .is_some_and(|plan| plan.apply.is_none())
        {
            if let Some(options) = object.get_mut("options").and_then(Value::as_array_mut) {
                options.retain(|option| option["id"] == "decline");
            }
        }
        object.insert("requesterLabel".into(), json!(self.requester));
        if self.state == State::Pending {
            if let Some(until) = block_until {
                object.insert(
                    "blockUntilMs".into(),
                    json!(self.expires_at_ms.map_or(until, |expiry| until.min(expiry))),
                );
            }
        }
        if phone {
            self.project_phone_words(&mut value, false);
        }
        value
    }

    /// Call after the app's options and temporary preview marker have been set.
    /// Options that weren't offered must not leave their words on the card.
    pub fn project_phone_words(&self, card: &mut Value, can_sign: bool) {
        if let Some(body) = &self.request.sandbox_escape {
            let Some(mut words) = body.card_words(&self.request) else {
                card.as_object_mut().expect("card object").remove("words");
                return;
            };
            if let Some(note) = command_note(body) {
                // Without facts for the note, the whole card stays in English.
                words["command_note"] = json!(note.phrase);
            }
            crate::card_size::project_own_words(card, words);
            return;
        }
        if let Some(words) = &self.request.words {
            cingulate_decode::words::project(card, words, |id| {
                self.request
                    .options
                    .iter()
                    .find(|option| option.id == id)
                    .is_some_and(|option| {
                        option.local_label.is_some()
                            && if self.took(option) {
                                self.took_local_label()
                            } else {
                                !can_sign
                            }
                    })
            });
        }
    }

    /// Only record and subject keys change spelling; scope, preview, bindings
    /// and typed card payloads are not recursively renamed.
    pub fn requester_wire(&self, block_until: Option<i64>) -> Value {
        let mut value = self.requester_base_wire(block_until, true);
        if let Some(container) = &self.grant_container_b64url {
            value["grant_container_b64url"] = json!(container);
        }
        if let Some(containers) = &self.grant_containers {
            value["grant_containers"] = json!(containers);
        }
        if let Some(containers) = &self.batch_grant_containers {
            value["grant_containers"] = json!(containers);
        }
        if let Some(containers) = &self.option_grant_containers {
            value["grant_containers"] = containers.iter().map(OptionGrantContainer::wire).collect();
        }
        if let Some(answer) = &self.grant_local_answer {
            value["secret_use_envelope_b64url"] = json!(answer.envelope_b64url);
            value["secret_use_signature_b64url"] = json!(answer.signature_b64url);
        }
        if let Some(single_use) = self.request.single_use {
            value["single_use"] = json!(single_use);
        }
        if let Some(binding) = &self.request.binding {
            value["binding"] = binding.clone();
        }
        crate::recovery_transfer::requester_answer(self, &mut value);
        value
    }

    /// Build a `consent.outcomes` record for Agent Coordination. Include
    /// `requester_ref` unchanged and expose `single_use` and `late` only when true.
    pub fn outcome_wire(&self) -> Value {
        let mut value = self.requester_base_wire(None, false);
        self.add_answer_uptime(&mut value);
        if let Some(reference) = &self.request.requester_ref {
            value["requester_ref"] = json!(reference);
        }
        if self.request.single_use == Some(true) {
            value["single_use"] = json!(true);
        }
        if self.late {
            value["late"] = json!(true);
        }
        value
    }

    /// The requester projection with `answered_uptime_ms` added when the card
    /// is answered: what `consent.get`, `consent.await`, `consent.answers` and
    /// `consent.withdraw` return to the requester.
    pub fn requester_read_wire(&self, block_until: Option<i64>) -> Value {
        let mut value = self.requester_wire(block_until);
        self.add_answer_uptime(&mut value);
        value
    }

    fn add_answer_uptime(&self, value: &mut Value) {
        if self.state == State::Answered {
            if let Some(uptime) = self.answered_uptime_ms {
                value["answered_uptime_ms"] = json!(uptime);
            }
        }
    }

    fn requester_base_wire(&self, block_until: Option<i64>, include_requester_ref: bool) -> Value {
        let mut value = self.card_wire(block_until, false);
        value["subject"] = snake_object(value["subject"].take());
        let mut value = snake_object(value);
        if let Some(answer) = value
            .get_mut("secret_use_answer")
            .and_then(Value::as_object_mut)
        {
            answer.remove("envelope_b64url");
            answer.remove("signature_b64url");
        }
        if let Some(answer) = &self.secret_use_answer {
            if let Some(envelope) = &answer.envelope_b64url {
                value["secret_use_envelope_b64url"] = json!(envelope);
            }
            if let Some(signature) = &answer.signature_b64url {
                value["secret_use_signature_b64url"] = json!(signature);
            }
        }
        if include_requester_ref {
            if let Some(reference) = &self.request.requester_ref {
                value["requester_ref"] = json!(reference);
            }
        }
        value
    }
}

/// Do not reorder these fields: serde emits them in declaration order, and the
/// notice bytes must match the files in test-vectors/consent-late-answer-v1/.
#[derive(Serialize)]
struct LateAnswerNotice<'a> {
    elicitation_id: &'a str,
    purpose: &'static str,
    asker: NoticeTarget<'a>,
    fields: LateAnswerFields<'a>,
}

#[derive(Serialize)]
struct NoticeTarget<'a> {
    scope_ref: &'a str,
    scope_epoch: u64,
}

#[derive(Serialize)]
struct LateAnswerFields<'a> {
    requester: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    asked: Option<String>,
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    withdrawn_reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    choice_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    choice_label: Option<&'a str>,
    settled_at_ms: u64,
}

impl ElicitationRecord {
    /// The chat that a late answer goes to: the one that the daemon stamped on the
    /// requester's route. The vault files on a route of its own, which belongs to
    /// no chat, and names the one that asked in its statement.
    pub(crate) fn late_answer_chat(&self) -> Option<ScopeIdentity> {
        if self.request.vault_recovery_transfer.is_some() {
            return None;
        }
        if self.asker.is_some() {
            return self.asker.clone();
        }
        if self.requester != VAULT {
            return None;
        }
        let scope = self.request.asking_scope()?;
        Some(ScopeIdentity {
            scope_ref: scope.reference,
            scope_epoch: scope.epoch,
            agent_id: None,
        })
    }

    /// Whether the person answered with this option.
    pub fn took(&self, option: &ConsentOption) -> bool {
        self.answered_choice_id.as_deref() == Some(option.id.as_str())
    }

    /// What the person took with this option. Without a signature that is the
    /// choice for this computer. Only valid while the answer is recorded and on a
    /// record that was read for its requester or for an app.
    pub(crate) fn taken_label<'a>(&'a self, option: &'a ConsentOption) -> &'a str {
        if let Some(label) = self.config_answer_label(option) {
            return label;
        }
        match &option.local_label {
            Some(label) if self.took_local_label() => label,
            _ => &option.label,
        }
    }

    pub(crate) fn took_local_label(&self) -> bool {
        !self.signed_option_label && self.option_grant_containers.is_none()
    }

    fn config_answer_label(&self, option: &ConsentOption) -> Option<&str> {
        self.request.answer_words.as_ref()?.label(&option.id)
    }

    /// The exact `session.notice` body for a settled detached card, or `None`
    /// for a pending card or one with no chat to tell. A card that was closed
    /// because the person stopped the Fonso has none either: the notice wakes the
    /// Fonso, so it would start again what the person has just stopped.
    /// Beside the outcome it says in one line what was asked. It goes only to the
    /// chat that asked, which can have several cards open. It never carries
    /// `requester_ref`, the prompt, facts or any other request content.
    pub fn late_answer_notice(&self) -> Option<String> {
        if self.withdrawn_reason.as_deref() == Some(PERSON_STOPPED) {
            return None;
        }
        let asker = self.late_answer_chat()?;
        let settled_at_ms = self.answered_at_ms?;
        let outcome = match self.state {
            State::Pending => return None,
            State::Answered => "answered",
            State::Expired => "expired",
            State::Withdrawn => "withdrawn",
        };
        // Only an operator's answer names a choice; expiry and withdrawal do not.
        let choice = (self.state == State::Answered)
            .then_some(self.answered_choice_id.as_deref())
            .flatten()
            .and_then(|id| self.request.options.iter().find(|option| option.id == id));
        let notice = LateAnswerNotice {
            elicitation_id: &self.elicitation_id,
            purpose: LATE_ANSWER_PURPOSE,
            asker: NoticeTarget {
                scope_ref: &asker.scope_ref,
                scope_epoch: asker.scope_epoch,
            },
            fields: LateAnswerFields {
                // The module id of the raising principal, without `reserved:`.
                requester: self
                    .requester
                    .strip_prefix("reserved:")
                    .unwrap_or(&self.requester),
                asked: crate::history::summary::asked(&self.request),
                outcome,
                withdrawn_reason: self.withdrawn_reason.as_deref(),
                choice_id: choice.map(|option| option.id.as_str()),
                choice_label: choice.map(|option| self.taken_label(option)),
                settled_at_ms: settled_at_ms.max(0) as u64,
            },
        };
        Some(serde_json::to_string(&notice).expect("notice serialization"))
    }
}

/// Shown under a command that its filer couldn't read in full.
const PARTLY_READ_NOTE: &str = "AFT couldn't read every part of this command, so it may use files \
                                that aren't shown here.";

/// The text that apps show under the command.
fn command_note(body: &SandboxEscape) -> Option<CardText> {
    if body.partly_read == Some(true) {
        return Some(CardText::fixed(
            PARTLY_READ_NOTE,
            "command_not_read_in_full",
        ));
    }
    let note = body.command_note.as_ref()?;
    Some(CardText::new(note.text.clone(), note.words.clone()))
}

/// A folder can have a name that draws as another one, or on two lines. The
/// person has to see that something is odd before allowing its programs. The
/// command needs nothing here: filing refuses such characters in it. The filer
/// compares what it reads with what it sent, so only apps get this text.
fn show_hidden_in_sandbox_escape(body: &mut Value) {
    fn show(value: Option<&mut Value>) {
        match value {
            Some(Value::String(text)) => *text = replace_line_hidden(text),
            Some(Value::Array(items)) => items.iter_mut().for_each(|item| show(Some(item))),
            _ => {}
        }
    }
    for field in ["reason", "cwd", "shell"] {
        show(body.get_mut(field));
    }
    if let Some(always) = body.get_mut("always_programs") {
        for field in ["project_root", "programs", "worktrees"] {
            show(always.get_mut(field));
        }
    }
}

pub(crate) fn camel(key: &str) -> String {
    let mut parts = key.split('_');
    let mut result = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            result.extend(first.to_uppercase());
            result.extend(chars);
        }
    }
    result
}

fn zero(value: &u64) -> bool {
    *value == 0
}

fn snake_object(value: Value) -> Value {
    let fields: Map<String, Value> = value
        .as_object()
        .expect("record object")
        .iter()
        .map(|(key, value)| {
            let mut snake = String::new();
            for ch in key.chars() {
                if ch.is_ascii_uppercase() {
                    snake.push('_');
                    snake.push(ch.to_ascii_lowercase());
                } else {
                    snake.push(ch);
                }
            }
            (snake, value.clone())
        })
        .collect();
    Value::Object(fields)
}

/// Compare the words with the same exceptions as their English. Even if every
/// entry is ignored, the presence of `words` itself is still card content.
pub(super) fn omit_refreshable_words(
    request: &mut ConsentRequest,
    changed_digest: bool,
    both_sign_in: bool,
) {
    if let Some(words) = request.words.as_mut().and_then(Value::as_object_mut) {
        words.remove("no_answer");
        if changed_digest {
            words.remove("picks");
        }
        if both_sign_in {
            for key in ["title", "prompt", "facts", "sign_in"] {
                words.remove(key);
            }
        }
    }
}
