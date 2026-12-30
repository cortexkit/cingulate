use super::{absolute_covered_folder, invalid_field, AccessRecord, AccessRequest, FolderChoices};
use crate::{Error, Result};

const NUMBERED_IDS: [&str; 8] = [
    "allow_scope_1",
    "allow_scope_2",
    "allow_scope_3",
    "allow_scope_4",
    "allow_scope_5",
    "allow_scope_6",
    "allow_scope_7",
    "allow_scope_8",
];

pub(super) struct ScopeOption<'a> {
    pub id: &'static str,
    pub pattern: &'a str,
    pub folder: &'a str,
}

impl AccessRecord {
    pub(super) fn check_folder_replay(
        &self,
        request: &AccessRequest,
        choices: &FolderChoices,
    ) -> Result<()> {
        // A question from before an update of Approvals has no folders, but its requester
        // files them now. The question goes on as it was: without `granted_pattern`,
        // a lasting answer to it saves nothing.
        if self.folder_choices.scopes.is_empty() {
            return Ok(());
        }
        self.folder_choices
            .check_replay(choices)
            .map_err(Error::Refused)?;
        if let (
            AccessRequest::ToolPermission { pattern: saved, .. },
            AccessRequest::ToolPermission { pattern: filed, .. },
        ) = (&self.request, request)
        {
            if saved != filed {
                return Err(Error::Refused(invalid_field("pattern")));
            }
        }
        Ok(())
    }

    pub(super) fn covered_pattern<'a>(
        &'a self,
        suggested: &'a str,
        feature: bool,
    ) -> Option<&'a str> {
        if self.folder_choices.scopes.is_empty() {
            Some(suggested)
        } else if self.state == "settled" {
            self.granted_pattern.as_deref()
        } else if feature && self.pending() {
            None
        } else {
            Some(suggested)
        }
    }

    pub(super) fn scope_options(&self) -> impl Iterator<Item = ScopeOption<'_>> {
        let suggested = match &self.request {
            AccessRequest::ToolPermission { pattern, .. } => Some(pattern),
            _ => None,
        };
        self.folder_choices
            .scopes
            .iter()
            .zip(NUMBERED_IDS)
            .filter_map(move |(pattern, id)| {
                let folder = absolute_covered_folder(pattern)?;
                let id = if Some(pattern) == suggested {
                    "allow_scope"
                } else {
                    id
                };
                Some(ScopeOption {
                    id,
                    pattern,
                    folder,
                })
            })
    }

    pub(super) fn scope_option(&self, id: &str, feature: bool) -> Option<ScopeOption<'_>> {
        if !feature && id != "allow_scope" {
            return None;
        }
        self.scope_options().find(|option| option.id == id)
    }

    pub(super) fn numbered_scope(id: &str) -> bool {
        id.strip_prefix("allow_scope_")
            .is_some_and(|number| !number.is_empty() && number.bytes().all(|c| c.is_ascii_digit()))
    }

    /// An id that may grant if the pending card offers it and the person verifies as required.
    pub fn grant_choice_id(id: &str) -> bool {
        matches!(id, "allow_once" | "allow_scope") || Self::numbered_scope(id)
    }

    pub(crate) fn answered_choice_id(&self) -> Option<&str> {
        let outcome = self.outcome.as_deref()?;
        if outcome != "allow_scope" {
            return Some(outcome);
        }
        let Some(pattern) = self.granted_pattern.as_deref() else {
            return Some(outcome);
        };
        self.scope_options()
            .find(|option| option.pattern == pattern)
            .map(|option| option.id)
    }
}
