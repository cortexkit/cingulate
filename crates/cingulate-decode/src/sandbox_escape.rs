use std::collections::BTreeSet;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    hidden_characters::{is_bidi_format, is_sentence_hidden, is_strict_name_hidden},
    paths,
    words::{self, CardText},
    ConsentRequest, Refusal,
};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SandboxLevel {
    Credentials,
    Standard,
    Strict,
}

impl SandboxLevel {
    fn choice(self) -> &'static str {
        match self {
            Self::Credentials => "credentials",
            Self::Standard => "standard",
            Self::Strict => "strict",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Credentials => "Credentials only",
            Self::Standard => "Standard",
            Self::Strict => "Strict",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SandboxEscape {
    pub call_key: String,
    pub command: String,
    pub cwd: String,
    pub shell: String,
    pub escapes_level: SandboxLevel,
    pub background: bool,
    pub reason: String,
    pub expires_in_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub always_programs: Option<AlwaysPrograms>,
    /// The filer couldn't read every part of the command, so the person is told that
    /// it may use files that the card doesn't show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partly_read: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_note: Option<CommandNote>,
}

/// What the filer wants the person to know about the command. It stands under the
/// command, apart from `reason`, which the apps show as the agent's words.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommandNote {
    pub text: String,
    /// The facts of `text`, for apps in another language.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub words: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AlwaysPrograms {
    pub project_root: String,
    pub programs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktrees: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filing {
    #[serde(rename = "kind")]
    _kind: String,
    sandbox_escape: SandboxEscape,
}

fn invalid(field: &str) -> Refusal {
    Refusal::invalid(format!("invalid sandbox_escape {field}"))
}

/// Bound the authority's worker title to one line of display text.
pub fn bound_worker_title(title: &str) -> Option<String> {
    const LIMIT: usize = 120;
    let clean: String = title
        .chars()
        .filter(|&c| !is_strict_name_hidden(c))
        .collect();
    let title = clean.trim();
    if title.is_empty() {
        None
    } else if title.chars().count() > LIMIT {
        Some(title.chars().take(LIMIT - 1).chain(['…']).collect())
    } else {
        Some(title.to_owned())
    }
}

impl AlwaysPrograms {
    fn decode(value: Value) -> Result<Self, Refusal> {
        fn field<T: DeserializeOwned>(value: Value, name: &str) -> Result<T, Refusal> {
            serde_json::from_value(value).map_err(|_| invalid(name))
        }

        let Value::Object(mut object) = value else {
            return Err(invalid("always_programs"));
        };
        let project_root = field(
            object.remove("project_root").unwrap_or(Value::Null),
            "always_programs.project_root",
        )?;
        let programs = field(
            object.remove("programs").unwrap_or(Value::Null),
            "always_programs.programs",
        )?;
        let worktrees = object
            .remove("worktrees")
            .map(|value| field(value, "always_programs.worktrees"))
            .transpose()?;
        if !object.is_empty() {
            return Err(invalid("always_programs fields"));
        }
        Ok(Self {
            project_root,
            programs,
            worktrees,
        })
    }

    fn validate(&self) -> Result<(), Refusal> {
        if !paths::is_absolute(&self.project_root) {
            return Err(invalid("always_programs.project_root"));
        }
        if !(1..=32).contains(&self.programs.len())
            || self
                .programs
                .iter()
                .any(|path| !paths::is_absolute(path) || path.len() > 1024)
            || self.programs.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(invalid("always_programs.programs"));
        }
        if let Some(worktrees) = &self.worktrees {
            if !(1..=32).contains(&worktrees.len())
                || worktrees.iter().any(|path| {
                    !paths::is_absolute(path) || paths::same_place(path, &self.project_root)
                })
                || worktrees.iter().collect::<BTreeSet<_>>().len() != worktrees.len()
            {
                return Err(invalid("always_programs.worktrees"));
            }
        }
        Ok(())
    }
}

impl SandboxEscape {
    fn texts(&self) -> SandboxTexts {
        let level = self.escapes_level.label();
        let mut options = vec![
            ("run_once", CardText::fixed("Run once", "run_once"), "grant"),
            (
                "decline",
                CardText::fixed("Don't run", "do_not_run"),
                "decline",
            ),
        ];
        if self.always_programs.is_some() {
            options.push((
                "always_programs",
                CardText::fixed(
                    "Always allow these programs for this project",
                    "always_allow_programs",
                ),
                "grant",
            ));
        }
        SandboxTexts {
            title: CardText::fixed(
                "Run one command outside the sandbox?",
                "run_one_command_outside_sandbox",
            ),
            prompt: CardText::with(
                format!(
                    "Runs outside the “{level}” sandbox, with full access to your logins and files."
                ),
                "runs_outside_sandbox_level",
                json!({"level":self.escapes_level.choice()}),
            ),
            target: CardText::fixed("Shell command", "shell_command"),
            options,
        }
    }

    /// Give a served card the clearer label of its lasting answer. Public desktop apps
    /// compare the older one and take a card with another label for one that they
    /// don't know, so only an app that asks for it may get this one.
    pub fn use_clear_label(card: &mut Value) {
        let label = CardText::fixed(
            "Always let these programs run outside the sandbox in this project",
            "always_let_programs_run_outside",
        );
        let options = card.get_mut("options").and_then(Value::as_array_mut);
        for option in options.into_iter().flatten() {
            if option["id"] == "always_programs" {
                option["label"] = json!(label.text);
            }
        }
        if let Some(words) = card.pointer_mut("/words/options/always_programs/label") {
            *words = json!(label.phrase);
        }
    }

    /// Only the surrounding question uses phrases. The app already has the
    /// original command and its scope in the typed payload.
    pub fn card_words(&self, saved: &ConsentRequest) -> Option<Value> {
        let texts = self.texts();
        // A retained card may have been filed before the current wording.
        // Keep its English rather than translating a different question.
        if texts.title.text != saved.title
            || texts.prompt.text != saved.prompt
            || texts.target.text != saved.target.label
            || texts.options.len() != saved.options.len()
            || saved.options.iter().any(|option| {
                !texts
                    .options
                    .iter()
                    .any(|(id, label, _)| *id == option.id && label.text == option.label)
            })
        {
            return None;
        }
        let options: serde_json::Map<_, _> = texts
            .options
            .into_iter()
            .map(|(id, label, _)| (id.into(), json!({"label":label.phrase})))
            .collect();
        Some(
            json!({"title":texts.title.phrase,"prompt":texts.prompt.phrase,
            "target":{"label":texts.target.phrase},"options":options}),
        )
    }

    pub fn approves(&self, choice: &str) -> bool {
        choice == "run_once" || (choice == "always_programs" && self.always_programs.is_some())
    }

    pub(super) fn validate(&self) -> Result<(), Refusal> {
        if self.call_key.trim().is_empty() {
            return Err(invalid("call_key"));
        }
        if self.command.trim().is_empty() || self.command.chars().count() > 2_000 {
            return Err(invalid("command length"));
        }
        // Do not let nonprinting controls rearrange the command the person sees.
        if self
            .command
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(invalid("command control character"));
        }
        if self.command.chars().any(is_bidi_format) {
            return Err(invalid("command text direction"));
        }
        for (field, path) in [("cwd", &self.cwd), ("shell", &self.shell)] {
            if !paths::is_absolute(path) {
                return Err(invalid(field));
            }
        }
        if self.reason.chars().count() > 160
            || self.reason.chars().any(|c| {
                matches!(
                    c,
                    '\n' | '\r' | '\x0b' | '\x0c' | '\u{0085}' | '\u{2028}' | '\u{2029}'
                )
            })
        {
            return Err(invalid("reason"));
        }
        if !(1..=600_000).contains(&self.expires_in_ms) {
            return Err(invalid("expires_in_ms"));
        }
        if let Some(note) = &self.command_note {
            let hidden = |c| is_strict_name_hidden(c) || is_sentence_hidden(c);
            if note.text.trim().is_empty()
                || note.text.chars().count() > 500
                || note.text.chars().any(hidden)
            {
                return Err(invalid("command_note.text"));
            }
            // Both are shown in the same place.
            if self.partly_read == Some(true) {
                return Err(Refusal::invalid(
                    "sandbox_escape command_note cannot be combined with partly_read",
                ));
            }
        }
        if let Some(always_programs) = &self.always_programs {
            always_programs.validate()?;
            // The list would lack the programs in the part that nobody could read.
            if self.partly_read == Some(true) {
                return Err(Refusal::invalid(
                    "sandbox_escape always_programs cannot be combined with partly_read",
                ));
            }
        }
        Ok(())
    }
}

struct SandboxTexts {
    title: CardText,
    prompt: CardText,
    target: CardText,
    options: Vec<(&'static str, CardText, &'static str)>,
}

impl crate::ConsentRequest {
    pub fn answer_include_worktrees(
        &self,
        choice: &str,
        value: Option<&Value>,
    ) -> Result<Option<bool>, Refusal> {
        let required = choice == "always_programs"
            && self
                .sandbox_escape
                .as_ref()
                .and_then(|body| body.always_programs.as_ref())
                .is_some_and(|always| always.worktrees.is_some());
        match (required, value) {
            (true, Some(Value::Bool(include))) => Ok(Some(*include)),
            (false, None) => Ok(None),
            _ => Err(Refusal::new(
                "elicitation_invalid_choice",
                if required {
                    "includeWorktrees must be a boolean for this choice"
                } else {
                    "includeWorktrees is not allowed for this choice"
                },
            )),
        }
    }
}

pub(super) fn normalize(mut body: Value) -> Result<Value, Refusal> {
    let always_programs = body
        .get_mut("sandbox_escape")
        .and_then(Value::as_object_mut)
        .and_then(|fields| fields.remove("always_programs"))
        .map(AlwaysPrograms::decode)
        .transpose()?;
    // Serde would take `null` for an absent member.
    if (body.pointer("/sandbox_escape/partly_read")).is_some_and(|value| !value.is_boolean()) {
        return Err(invalid("partly_read"));
    }
    if let Some(note) = body.pointer_mut("/sandbox_escape/command_note") {
        if !note.is_object() {
            return Err(invalid("command_note"));
        }
        if let Some(facts) = note.get_mut("words") {
            words::text(facts, "sandbox_escape command_note.words")?;
        }
    }
    let Filing {
        mut sandbox_escape, ..
    } = serde_json::from_value(body).map_err(|_| invalid("fields"))?;
    sandbox_escape.always_programs = always_programs;
    let texts = sandbox_escape.texts();
    let options: Vec<_> = texts
        .options
        .into_iter()
        .map(|(id, label, effect)| json!({"id":id,"label":label.text,"effect":effect}))
        .collect();
    Ok(json!({
        "kind": "sandbox_escape",
        "title": texts.title.text,
        "prompt": texts.prompt.text,
        "options": options,
        "default": "decline", "on_expiry": "deny", "urgency": "normal", "material_damage": false,
        "late_execution": "notify_only", "scope": {}, "target": {"kind": "sandbox_escape", "label": texts.target.text},
        "sandbox_escape": sandbox_escape
    }))
}
