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

/// What came of asking the person to "Verify it's you".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonCheck {
    NotAsked,
    Passed,
    Failed,
}

impl PersonCheck {
    pub fn of(confirmed: bool) -> Self {
        if confirmed {
            Self::Passed
        } else {
            Self::Failed
        }
    }

    /// Somebody who cancels the check says no. That holds even if no check is needed any
    /// more, because the setting has changed meanwhile.
    pub(crate) fn allows(self, required: bool) -> bool {
        match self {
            Self::NotAsked => !required,
            Self::Passed => true,
            Self::Failed => false,
        }
    }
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
    /// The answer's signature, compared with a device key that only signs after
    /// "Verify it's you". It takes the place of a question to the person.
    Signature {
        card: &'a ElicitationRecord,
        verified: bool,
    },
}

impl<'a> PresenceProof<'a> {
    pub(super) fn confirmed_card(self) -> Option<&'a ElicitationRecord> {
        match self {
            Self::Desktop {
                card,
                confirmed: true,
            }
            | Self::Signature {
                card,
                verified: true,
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
    /// The time of the yes to an hour lies before the record it is built from.
    SignedBeforeCard,
    /// That time is more than two minutes ahead of this computer's clock.
    SignedAhead,
    /// The hour has already ended.
    HourOver,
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
            Self::SignedBeforeCard => "signed_before_card",
            Self::SignedAhead => "signed_ahead",
            Self::HourOver => "hour_over",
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

    /// Check the ticks of an approving answer, or of a question what they would
    /// sign. A card without sections takes none.
    pub fn check_picks(&self, request: &ConsentRequest) -> Result<(), CardAnswerRefusal> {
        use CardAnswerRefusal::{CardChanged, InvalidChoice, PickInvalid};

        let Some(picks) = &request.card_picks else {
            return if self.selections.is_some() || self.digest.is_some() {
                Err(InvalidChoice)
            } else {
                Ok(())
            };
        };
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
        Ok(())
    }

    /// Validate the picks before running a presence check; return whether that check is needed.
    pub fn check(&self, card: &ElicitationRecord, choice: &str) -> Result<bool, CardAnswerRefusal> {
        use CardAnswerRefusal::InvalidChoice;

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
        if approving {
            self.check_picks(request)?;
        } else if has_fields {
            return Err(InvalidChoice);
        }
        Ok(approving && requires_presence)
    }

    /// Whether to record that the person was verified. A signed answer proves that
    /// by its signature or not at all, whatever else came with it.
    pub(super) fn verified(&self, required: bool, signed: bool) -> Result<bool, CardAnswerRefusal> {
        let proven = match self.presence {
            PresenceProof::None => false,
            PresenceProof::ProductionPhone => !signed,
            // Somebody was asked, or a signature was checked, and it didn't hold.
            PresenceProof::Desktop {
                confirmed: false, ..
            }
            | PresenceProof::Signature {
                verified: false, ..
            } => return Err(CardAnswerRefusal::PresenceRequired),
            PresenceProof::Desktop { .. } => !signed,
            PresenceProof::Signature { .. } => signed,
        };
        if required && !proven {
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
/// and the filer leaves it out of the digest. Permissions are compared by
/// themselves, because a filer mints new ids for them every time.
pub(super) fn same_picks(a: &ConsentRequest, b: &ConsentRequest) -> bool {
    let compared = |request: &ConsentRequest| {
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
            section.remove("grant");
        }
        picks
    };
    compared(a) == compared(b)
}

pub(super) fn phone_picks(picks: &Value) -> Value {
    let mut picks = picks.clone();
    if let Some(sections) = picks["sections"].as_array_mut() {
        for section in sections.iter_mut().filter_map(Value::as_object_mut) {
            // For an app that can sign, the module says that the section has one.
            section.remove("grant");
            for (filed, operator) in [
                ("provider_module", "providerModule"),
                ("item_noun", "itemNoun"),
            ] {
                if let Some(value) = section.remove(filed) {
                    section.insert(operator.into(), value);
                }
            }
            let options = section.get_mut("options").and_then(Value::as_array_mut);
            for option in options.into_iter().flatten() {
                if let Some(option) = option.as_object_mut() {
                    if let Some(value) = option.remove("stays_out") {
                        option.insert("staysOut".into(), value);
                    }
                }
            }
        }
    }
    picks
}
