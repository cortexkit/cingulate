//! Tool asks have no lifetime or caller-supplied identity. The fixed answer set
//! prevents a requester from offering a grant as the decline default.
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{paths, words, Refusal};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccessRequest {
    ToolPermission {
        call_key: String,
        tool: String,
        operation: String,
        paths: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<String>,
        reason: String,
        args_hash: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        schema_pin: Option<String>,
        pattern: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        head_policy: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_presence: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        everyday: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        no_answer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        applies_to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        words: Option<Value>,
    },
    MacosPermission {
        folder: String,
        program: String,
        steps: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        require_presence: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        everyday: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        no_answer: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        applies_to: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        words: Option<Value>,
    },
}

impl AccessRequest {
    pub fn decode(mut value: Value) -> Result<Self, Refusal> {
        crate::card_picks::validate_fields(&value)?;
        crate::validate_no_answer(value.get("no_answer"))?;
        crate::validate_applies_to(value.get("applies_to"))?;
        let filed_words = words::take_permission(&mut value)?;
        let mut request: Self = serde_json::from_value(value)
            .map_err(|_| Refusal::invalid("permission request fields are invalid"))?;
        request.validate()?;
        if let Some(words) = filed_words {
            let (detail, no_answer) = request.filed_texts();
            *request.words_mut() = Some(words::decode_permission(detail, no_answer, words)?);
        }
        Ok(request)
    }

    pub fn filed_texts(&self) -> ((&'static str, &str), Option<&str>) {
        match self {
            Self::ToolPermission {
                reason, no_answer, ..
            } => (("reason", reason), no_answer.as_deref()),
            Self::MacosPermission {
                steps, no_answer, ..
            } => (("steps", steps), no_answer.as_deref()),
        }
    }

    pub fn words(&self) -> Option<&Value> {
        match self {
            Self::ToolPermission { words, .. } | Self::MacosPermission { words, .. } => {
                words.as_ref()
            }
        }
    }

    fn words_mut(&mut self) -> &mut Option<Value> {
        match self {
            Self::ToolPermission { words, .. } | Self::MacosPermission { words, .. } => words,
        }
    }

    /// Keep the first words for the saved text, even when a replay files others.
    pub fn backfill_words(&mut self, filing: &Self) -> bool {
        if self.words().is_some() || self.filed_texts() != filing.filed_texts() {
            return false;
        }
        let Some(words) = filing.words() else {
            return false;
        };
        *self.words_mut() = Some(words.clone());
        true
    }

    pub fn validate(&self) -> Result<(), Refusal> {
        let invalid = Refusal::invalid;
        match self {
            Self::ToolPermission {
                call_key,
                tool,
                operation,
                paths,
                command,
                reason,
                args_hash,
                schema_pin,
                pattern,
                head_policy,
                ..
            } => {
                if tool.chars().count() > 64
                    || [call_key, tool, args_hash, pattern]
                        .iter()
                        .any(|s| s.trim().is_empty())
                    || schema_pin.as_ref().is_some_and(|s| s.trim().is_empty())
                {
                    return Err(invalid(
                        "call_key, tool, args_hash, pattern and any schema_pin must be nonblank",
                    ));
                }
                if !matches!(operation.as_str(), "read" | "write" | "exec") {
                    return Err(invalid("operation must be read, write or exec"));
                }
                if paths.len() > 16 || !paths.iter().all(|path| paths::is_absolute(path)) {
                    return Err(invalid("paths must contain at most 16 absolute paths"));
                }
                if (operation == "exec") != command.is_some()
                    || command
                        .as_ref()
                        .is_some_and(|c| c.trim().is_empty() || c.chars().count() > 600)
                {
                    return Err(invalid(
                        "command is required for exec only and limited to 600 characters",
                    ));
                }
                validate_note(reason, false)?;
                if head_policy
                    .as_ref()
                    .is_some_and(|p| !matches!(p.as_str(), "allow" | "not_held"))
                {
                    return Err(invalid("head_policy must be allow or not_held"));
                }
            }
            Self::MacosPermission {
                folder,
                program,
                steps,
                ..
            } => {
                if !paths::is_absolute(folder)
                    || program.trim().is_empty()
                    || steps.trim().is_empty()
                {
                    return Err(invalid(
                        "folder must be absolute; program and steps must be nonblank",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn call_key(&self) -> Option<&str> {
        match self {
            Self::ToolPermission { call_key, .. } => Some(call_key),
            _ => None,
        }
    }
    pub fn head_policy(&self) -> Option<&str> {
        match self {
            Self::ToolPermission { head_policy, .. } => head_policy.as_deref(),
            _ => None,
        }
    }
    pub fn informational(&self) -> bool {
        matches!(self, Self::MacosPermission { .. })
    }

    /// Whether the filing itself asks for "Verify it's you".
    pub fn requires_presence(&self) -> bool {
        match self {
            Self::ToolPermission {
                require_presence, ..
            }
            | Self::MacosPermission {
                require_presence, ..
            } => *require_presence == Some(true),
        }
    }

    /// Whether the person's setting decides about "Verify it's you".
    pub fn is_everyday(&self) -> bool {
        match self {
            Self::ToolPermission { everyday, .. } | Self::MacosPermission { everyday, .. } => {
                *everyday == Some(true)
            }
        }
    }
}

pub fn validate_note(note: &str, optional: bool) -> Result<(), Refusal> {
    if (!optional && note.trim().is_empty())
        || note.chars().count() > 160
        || note.contains(['\r', '\n', '\0'])
    {
        Err(Refusal::new(
            "elicitation_invalid_request",
            "reason or note must be one line, at most 160 characters",
        )
        .reason("note_invalid"))
    } else {
        Ok(())
    }
}
