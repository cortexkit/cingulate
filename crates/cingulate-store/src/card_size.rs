//! How large a card may be when it is read.
//!
//! A filing is limited to 1.25 MiB, but the card can be larger: a permission ask
//! repeats its paths in the sentence and in the facts, and U+FFFD takes three
//! bytes where the hidden character it replaces took one. A page of a list or
//! feed holds 3 MiB. The rest is room for what an answer adds.

use crate::*;

/// The largest card in bytes of JSON, as an app or its requester reads it.
pub const MAX_SERVED_CARD_BYTES: usize = 2 * 1024 * 1024;

pub(crate) fn check_record(record: &ElicitationRecord) -> Result<()> {
    let phone = record.phone(None);
    let mut requester = record.requester_read_wire(None);
    let mut added = option_grants::served_bytes(&record.request)?;
    if let (Some(words), Some(_)) = (&record.request.words, &record.request.preview_digest) {
        // The requester doesn't see the temporary preview. Allow for all its
        // words and its marker when an app can open it.
        requester["words"] = words.clone();
        added += cingulate_decode::transient_preview::LABEL_MAX_CHARS * 4 + 128;
    }
    check([phone, requester], added)
}

/// Refuse a card that would be too large in one of its served forms. `signing` is
/// what permissions add to a form that these don't show.
pub(crate) fn check(served: [Value; 2], signing: usize) -> Result<()> {
    for card in &served {
        if serde_json::to_vec(card)?.len() + signing > MAX_SERVED_CARD_BYTES {
            return Err(refuse(
                "elicitation_request_too_large",
                "the card would be larger than 2 MiB when it is read",
            ));
        }
    }
    Ok(())
}

/// What a feed says about a card that doesn't fit a page: everything about its
/// outcome and nothing of what was asked. An older version accepted such cards.
/// Refusing the page would hold up every later outcome.
pub(crate) fn without_content(mut card: Value) -> Value {
    const KEPT: [&str; 19] = [
        "elicitation_id",
        "kind",
        "state",
        "created_at_ms",
        "expires_at_ms",
        "answered_at_ms",
        "answered_uptime_ms",
        "answered_choice_id",
        "answered_device",
        "answered_surface",
        "presence",
        "include_worktrees",
        "execution",
        "execution_reason",
        "requester_label",
        "requester_ref",
        "single_use",
        "late",
        "withdrawn_reason",
    ];
    if let Some(card) = card.as_object_mut() {
        card.retain(|key, _| KEPT.contains(&key.as_str()));
        card.insert("content_omitted".into(), json!(true));
    }
    card
}
