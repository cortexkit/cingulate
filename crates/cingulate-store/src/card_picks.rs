use std::collections::HashSet;

use cingulate_decode::{ConsentRequest, Refusal};
use serde_json::Value;

use crate::ElicitationRecord;

#[derive(Clone, Copy, Default)]
pub struct CardPicksAnswer<'a> {
    pub selections: Option<&'a Value>,
    pub digest: Option<&'a Value>,
    pub include_worktrees: Option<&'a Value>,
    pub hide_always_programs: bool,
    /// The reader can't ask for the check of a single option, so it wasn't
    /// offered such an option.
    pub hide_option_presence: bool,
    pub presence: PresenceProof<'a>,
}

/// Proof supplied by the serving module, never deserialized from answer params.
#[derive(Clone, Copy, Default)]
pub enum PresenceProof<'a> {
    #[default]
    None,
    ProductionPhone,
    Desktop {
        card: &'a ElicitationRecord,
        confirmed: bool,
    },
}

impl<'a> PresenceProof<'a> {
    pub(super) fn confirmed_card(self) -> Option<&'a ElicitationRecord> {
        match self {
            Self::Desktop {
                card,
                confirmed: true,
            } => Some(card),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardAnswerRefusal {
    InvalidChoice,
    ChoiceNotOffered,
    CardChanged,
    PickInvalid {
        section: String,
    },
    PresenceRequired,
    /// An approving answer on a card with a temporary preview sent no
    /// `previewChallenge`.
    PreviewRequired,
}

impl CardAnswerRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidChoice => "elicitation_invalid_choice",
            Self::ChoiceNotOffered => "elicitation_choice_not_offered",
            Self::CardChanged => "elicitation_card_changed",
            Self::PickInvalid { .. } => "elicitation_pick_invalid",
            Self::PresenceRequired => "elicitation_presence_required",
            Self::PreviewRequired => "elicitation_preview_required",
        }
    }
}

/// Whether this choice asks for "Verify it's you" by itself.
pub fn option_requires_presence(request: &ConsentRequest, choice: &str) -> bool {
    request
        .options
        .iter()
        .any(|option| option.id == choice && option.require_presence)
}

impl CardPicksAnswer<'_> {
    pub fn choice_visible(&self, request: &ConsentRequest, choice: &str) -> bool {
        !(self.hide_always_programs
            && request.sandbox_escape.is_some()
            && choice == "always_programs")
            && !(self.hide_option_presence && option_requires_presence(request, choice))
    }

    pub fn include_worktrees(
        &self,
        request: &ConsentRequest,
        choice: &str,
    ) -> Result<Option<bool>, Refusal> {
        if self.choice_visible(request, choice) {
            request.answer_include_worktrees(choice, self.include_worktrees)
        } else {
            // Treat a hidden choice as unknown, without inspecting its checkbox.
            Ok(None)
        }
    }

    /// Validate the picks before running a presence check; return whether that check is needed.
    pub fn check(&self, card: &ElicitationRecord, choice: &str) -> Result<bool, CardAnswerRefusal> {
        use CardAnswerRefusal::{CardChanged, InvalidChoice, PickInvalid};

        let request = &card.request;
        let has_fields = self.selections.is_some() || self.digest.is_some();
        let requires_presence =
            card.requires_presence() || option_requires_presence(request, choice);
        if request.card_picks.is_none() && !requires_presence {
            return if has_fields {
                Err(InvalidChoice)
            } else {
                Ok(false)
            };
        }
        let option = request
            .options
            .iter()
            .find(|option| option.id == choice && self.choice_visible(request, choice))
            .ok_or(InvalidChoice)?;
        let approving = option.effect != "decline";
        if let Some(picks) = request.card_picks.as_ref().filter(|_| approving) {
            let (Some(selections), Some(digest)) = (self.selections, self.digest) else {
                return Err(InvalidChoice);
            };
            if digest
                .as_str()
                .zip(request.picks_digest.as_deref())
                .is_none_or(|(echoed, stored)| echoed != stored)
            {
                return Err(CardChanged);
            }
            let sections = picks["sections"].as_array().expect("validated card picks");
            let selections = selections.as_object();
            let mut keys = HashSet::new();
            for section in sections {
                let key = section["key"].as_str().expect("validated section key");
                keys.insert(key);
                let valid = selections
                    .and_then(|object| object.get(key))
                    .and_then(Value::as_array)
                    .is_some_and(|ids| valid_section_answer(section, ids));
                if !valid {
                    return Err(PickInvalid {
                        section: key.to_owned(),
                    });
                }
            }
            if let Some(key) = selections
                .into_iter()
                .flat_map(|object| object.keys())
                .filter(|key| !keys.contains(key.as_str()))
                .min()
            {
                return Err(PickInvalid {
                    section: key.clone(),
                });
            }
        } else if has_fields {
            return Err(InvalidChoice);
        }
        Ok(approving && requires_presence)
    }

    pub(super) fn verified(&self, required: bool) -> Result<bool, CardAnswerRefusal> {
        if (required && matches!(self.presence, PresenceProof::None))
            || matches!(
                self.presence,
                PresenceProof::Desktop {
                    confirmed: false,
                    ..
                }
            )
        {
            return Err(CardAnswerRefusal::PresenceRequired);
        }
        Ok(required)
    }
}

fn valid_section_answer(section: &Value, ids: &[Value]) -> bool {
    let min = section["min"].as_u64().expect("validated section minimum");
    let max = section["max"].as_u64().expect("validated section maximum");
    if !(min..=max).contains(&(ids.len() as u64)) {
        return false;
    }
    let allowed: HashSet<_> = section["options"]
        .as_array()
        .expect("validated section options")
        .iter()
        .filter_map(|option| option["id"].as_str())
        .collect();
    let mut seen = HashSet::new();
    ids.iter().all(|id| {
        id.as_str()
            .is_some_and(|id| allowed.contains(id) && seen.insert(id))
    })
}

/// Whether two cards offer the same picks. The noun is only a word in a hint,
/// and the filer leaves it out of the digest.
pub(super) fn same_picks(a: &ConsentRequest, b: &ConsentRequest) -> bool {
    let without_nouns = |request: &ConsentRequest| {
        let mut picks = request.card_picks.clone();
        let sections = picks
            .as_mut()
            .and_then(|picks| picks["sections"].as_array_mut());
        for section in sections
            .into_iter()
            .flatten()
            .filter_map(Value::as_object_mut)
        {
            section.remove("item_noun");
        }
        picks
    };
    without_nouns(a) == without_nouns(b)
}

pub(super) fn phone_picks(picks: &Value) -> Value {
    let mut picks = picks.clone();
    if let Some(sections) = picks["sections"].as_array_mut() {
        for section in sections.iter_mut().filter_map(Value::as_object_mut) {
            for (filed, operator) in [
                ("provider_module", "providerModule"),
                ("item_noun", "itemNoun"),
            ] {
                if let Some(value) = section.remove(filed) {
                    section.insert(operator.into(), value);
                }
            }
        }
    }
    picks
}
