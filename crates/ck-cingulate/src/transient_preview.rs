//! Temporary previews held in this process's memory only.
//!
//! A card filed with `transient_preview` stores the digest, not the label or
//! text, which stay here, keyed by card id, until the card settles. Each
//! device that opens the text with `consent.preview_open` gets its own one-off
//! challenge, which an approving answer from that device must echo. Nothing
//! here is written to the store, logged or sent in a notice.

use std::{collections::HashMap, fmt, sync::Arc};

use cingulate_decode::{Refusal, TransientPreview};
use cingulate_store::{CardAnswerRefusal, ElicitationRecord, State};
use serde_json::{json, Value};

use crate::{
    feature_declared, invalid, operator, option_group_declared, store_error, text, Handler, Reply,
    Stamp,
};

/// The client feature a reader declares to see cards with a temporary preview.
pub(crate) const FEATURE: &str = "transient-preview";
/// Adds completeness and send-once markings to the operator's preview card.
pub(crate) const ONCE_FEATURE: &str = "transient-preview-once";
/// The operator query that returns the text and a fresh challenge.
pub(crate) const OPEN: &str = "consent.preview_open";
/// The answer member that carries the challenge.
pub(crate) const CHALLENGE_MEMBER: &str = "previewChallenge";

pub(crate) fn once_declared(params: &Value) -> bool {
    feature_declared(params, FEATURE) && feature_declared(params, ONCE_FEATURE)
}

/// Produces the 32 challenge bytes for one open, and the bytes for the id of a record.
pub type ChallengeSource = Arc<dyn Fn() -> [u8; 32] + Send + Sync>;

/// The production source: the operating system's CSPRNG.
fn os_challenge() -> [u8; 32] {
    let mut bytes = [0; 32];
    getrandom::getrandom(&mut bytes).expect("the operating system's random source is available");
    bytes
}

struct Held {
    digest: String,
    preview: TransientPreview,
    /// The live challenge for each device that opened the text, as lowercase hex.
    challenges: HashMap<String, String>,
}

pub(crate) struct Previews {
    cards: HashMap<String, Held>,
    source: ChallengeSource,
}

impl Default for Previews {
    fn default() -> Self {
        Self {
            cards: HashMap::new(),
            source: Arc::new(os_challenge),
        }
    }
}

impl fmt::Debug for Previews {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Previews")
            .field("cards", &self.cards.len())
            .finish_non_exhaustive()
    }
}

/// Why an approving answer's challenge is not accepted.
pub(crate) enum ChallengeRefusal {
    Missing,
    NotLive,
}

impl Previews {
    /// Random bytes that nobody can guess.
    pub(crate) fn random(&self) -> [u8; 32] {
        (self.source)()
    }

    #[cfg_attr(not(any(test, feature = "test-seams")), allow(dead_code))]
    pub(crate) fn set_source(&mut self, source: ChallengeSource) {
        self.source = source;
    }

    /// Keep the text for a card that was just filed or refreshed with the same
    /// digest. A refresh keeps the existing entry and its challenges.
    pub(crate) fn hold(&mut self, id: &str, digest: &str, preview: TransientPreview) {
        match self.cards.get(id) {
            Some(held) if held.digest == digest => {}
            _ => {
                self.cards.insert(
                    id.to_owned(),
                    Held {
                        digest: digest.to_owned(),
                        preview,
                        challenges: HashMap::new(),
                    },
                );
            }
        }
    }

    pub(crate) fn holds(&self, id: &str) -> bool {
        self.cards.contains_key(id)
    }

    pub(crate) fn ids(&self) -> Vec<String> {
        self.cards.keys().cloned().collect()
    }

    /// Drop the text and every challenge of a card.
    pub(crate) fn forget(&mut self, id: &str) {
        self.cards.remove(id);
    }

    /// Drop the text and challenges of every settled card in `records`.
    pub(crate) fn forget_settled(&mut self, records: &[ElicitationRecord]) {
        for record in records.iter().filter(|r| r.state != State::Pending) {
            self.forget(&record.elicitation_id);
        }
    }

    fn current(&self, record: &ElicitationRecord) -> Option<&Held> {
        let digest = record.request.preview_digest.as_deref()?;
        (record.state == State::Pending)
            .then(|| self.cards.get(&record.elicitation_id))
            .flatten()
            .filter(|held| held.digest == digest)
    }

    /// The operator projection's marker: the label and the text's size, never
    /// the text. Only a pending card whose text is held has one.
    pub(crate) fn mark(&self, record: &ElicitationRecord, value: &mut Value, once_feature: bool) {
        let Some(held) = self.current(record) else {
            return;
        };
        value["transientPreview"] =
            json!({"label": held.preview.label, "bytes": held.preview.bytes()});
        if once_feature && record.request.preview_complete {
            value["transientPreview"]["complete"] = json!(true);
            if let Some(once) = record.request.options.iter().find(|option| option.once) {
                if let Some(option) = value["options"]
                    .as_array_mut()
                    .and_then(|options| options.iter_mut().find(|option| option["id"] == once.id))
                {
                    option["once"] = json!(true);
                }
            }
        }
    }

    /// Issue a fresh challenge to `device`, replacing its earlier one, and
    /// return `{label, text, challenge}`. `None` when the text is not held.
    pub(crate) fn open(&mut self, record: &ElicitationRecord, device: &str) -> Option<Value> {
        self.current(record)?;
        let challenge = hex(self.random());
        let held = self.cards.get_mut(&record.elicitation_id)?;
        held.challenges.insert(device.to_owned(), challenge.clone());
        Some(json!({
            "label": held.preview.label,
            "text": held.preview.text,
            "challenge": challenge,
        }))
    }

    /// Check an approving answer's challenge against the one issued to
    /// `device` for this card and its current preview.
    pub(crate) fn check(
        &self,
        record: &ElicitationRecord,
        device: Option<&str>,
        challenge: Option<&str>,
    ) -> Result<(), ChallengeRefusal> {
        let challenge = challenge.ok_or(ChallengeRefusal::Missing)?;
        let live = device
            .and_then(|device| self.current(record)?.challenges.get(device))
            .ok_or(ChallengeRefusal::NotLive)?;
        if constant_time_eq(live.as_bytes(), challenge.as_bytes()) {
            Ok(())
        } else {
            Err(ChallengeRefusal::NotLive)
        }
    }
}

/// Whether `choice` approves. A newer filer may send an effect that isn't known
/// here, so only a decline doesn't.
fn approves(record: &ElicitationRecord, choice: &str) -> bool {
    record
        .request
        .options
        .iter()
        .any(|option| option.id == choice && option.effect != "decline")
}

/// Refuse a `previewChallenge` member where it has no meaning: on a card
/// without a temporary preview, or with a choice that doesn't approve. The
/// refusal names the member and never its value.
pub(crate) fn challenge_member(
    record: &ElicitationRecord,
    choice: &str,
    params: &Value,
) -> Result<(), Refusal> {
    let Some(member) = params.get(CHALLENGE_MEMBER) else {
        return Ok(());
    };
    let refuse = |message| Refusal::new("elicitation_invalid_answer", message);
    if record.request.preview_digest.is_none() {
        return Err(refuse(
            "previewChallenge requires a card with a temporary preview",
        ));
    }
    if !approves(record, choice) {
        return Err(refuse(
            "previewChallenge is only valid with an approving choice",
        ));
    }
    if !member.is_string() {
        return Err(refuse("previewChallenge must be a string"));
    }
    Ok(())
}

impl Handler {
    /// `consent.preview_open`: the text of a pending card's temporary preview
    /// and a fresh challenge for the opening device.
    pub(crate) async fn preview_open(&self, stamp: &Stamp, params: &Value) -> Reply {
        operator(stamp)?;
        let fields = params.as_object().ok_or_else(|| {
            invalid("consent.preview_open params must be an object").reason("param_type")
        })?;
        if fields
            .keys()
            .any(|key| !matches!(key.as_str(), "elicitationId" | "clientFeatures"))
        {
            return Err(invalid(
                "consent.preview_open takes only elicitationId and clientFeatures",
            ));
        }
        option_group_declared(params)?;
        let id = text(params, "elicitationId")?;
        if !feature_declared(params, FEATURE) {
            return Err(Refusal::new(
                "elicitation_transient_preview_required",
                "consent.preview_open requires clientFeatures transient-preview",
            ));
        }
        let device = stamp.preview_device().ok_or_else(|| {
            Refusal::new("elicitation_operator_required", "operator surface required")
        })?;
        let now = self.inner.options.clock.now_ms();
        let guard = self.inner.store.lock().await;
        let store = guard
            .as_ref()
            .ok_or_else(|| Refusal::new("consent_unavailable", "consent store is not open"))?;
        let events = match store.sweep(now) {
            Ok(events) => events,
            Err(error) => {
                self.note_writes(store);
                return Err(store_error(error));
            }
        };
        self.previews().forget_settled(&events);
        let result = (|| {
            let record = store
                .get_phone(id, now)
                .map_err(store_error)?
                .filter(|record| stamp.card_visible(record, params))
                .ok_or_else(|| Refusal::new("elicitation_not_found", "elicitation not found"))?;
            if record.request.preview_digest.is_none() {
                return Err(
                    invalid("the card has no temporary preview").reason("no_transient_preview")
                );
            }
            let not_pending = || {
                Refusal::new(
                    "elicitation_not_pending",
                    "the card is no longer pending, so its preview is gone",
                )
            };
            if record.state != State::Pending {
                return Err(not_pending());
            }
            self.previews()
                .open(&record, &device)
                .ok_or_else(not_pending)
        })();
        self.note_writes(store);
        drop(guard);
        self.settlements(&events).await;
        result
    }

    /// The refusal for an approving answer on a pending card with a temporary
    /// preview whose `previewChallenge` is missing or not the live challenge
    /// this device was issued for the card's current preview. `None` lets the
    /// answer proceed, including on a settled card, where a repeat of the
    /// recorded choice returns that record and needs no challenge.
    pub(crate) fn preview_challenge_refusal(
        &self,
        stamp: &Stamp,
        record: &ElicitationRecord,
        choice: &str,
        params: &Value,
    ) -> Option<CardAnswerRefusal> {
        if record.request.preview_digest.is_none()
            || record.state != State::Pending
            || !approves(record, choice)
        {
            return None;
        }
        let device = stamp.preview_device();
        let challenge = params.get(CHALLENGE_MEMBER).and_then(Value::as_str);
        match self.previews().check(record, device.as_deref(), challenge) {
            Ok(()) => None,
            Err(ChallengeRefusal::Missing) => Some(CardAnswerRefusal::PreviewRequired),
            Err(ChallengeRefusal::NotLive) => Some(CardAnswerRefusal::CardChanged),
        }
    }
}

fn hex(bytes: [u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Compare without stopping at the first differing byte, so the time taken
/// does not reveal how much of a guessed challenge was right.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_challenges_are_32_random_bytes_as_lowercase_hex() {
        let first = hex(os_challenge());
        let second = hex(os_challenge());
        assert_eq!(first.len(), 64);
        assert!(cingulate_decode::lowercase_hex(&first, 64));
        assert_ne!(first, second);
    }

    #[test]
    fn constant_time_eq_matches_equality() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn debug_never_prints_held_text() {
        let mut previews = Previews::default();
        previews.hold(
            "el_1",
            "d",
            TransientPreview {
                label: "Draft".into(),
                text: "MARKER-debug".into(),
                complete: false,
            },
        );
        assert!(!format!("{previews:?}").contains("MARKER-debug"));
    }
}
