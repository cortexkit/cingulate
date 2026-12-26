//! One page of `consent.list_pending`.

use std::{collections::HashSet, sync::Mutex};

use cingulate_decode::Refusal;
use cingulate_store::{AccessRecord, ConsentStore, ElicitationRecord, PAGE_RECORD_BYTES};
use serde_json::{json, Value};

use crate::store_error;

/// A card or permission ask that is about to be shown.
pub(crate) enum Listed {
    Card(Box<ElicitationRecord>),
    Ask(Box<AccessRecord>),
}

/// The ids of cards that were too large to list, so that each is logged once
/// and not at every read of the list.
#[derive(Default)]
pub(crate) struct Unlisted(Mutex<HashSet<String>>);

impl Unlisted {
    fn report(&self, id: &str, bytes: usize) {
        if self.0.lock().expect("unlisted lock").insert(id.to_owned()) {
            tracing::warn!(elicitation_id=%id, bytes, "card is too large to list, so apps don't show it");
        }
    }
}

/// The cards of a page and, if more follow, where the next one starts.
pub(crate) struct Page {
    pub(crate) records: Vec<Value>,
    pub(crate) continuation: Option<Value>,
}

/// Fill a page with the cards that come after `after` in the list's order.
///
/// Only their ids and times are read for all of them. A card is loaded and
/// projected when its turn comes, and none after the first that no longer fits,
/// because the store stays locked meanwhile. `project` returns `None` for a card that
/// this reader may not see.
///
/// A card that would fill a page by itself is left out. Filing refuses such
/// cards, but an older version stored them, and the cards behind one must stay
/// within reach.
pub(crate) fn page(
    store: &ConsentStore,
    after: Option<&(i64, String)>,
    now_ms: i64,
    revision: &str,
    unlisted: &Unlisted,
    mut project: impl FnMut(Listed) -> Result<Option<Value>, Refusal>,
) -> Result<Page, Refusal> {
    let mut page = Page {
        records: Vec::new(),
        continuation: None,
    };
    // PAGE_RECORD_BYTES already leaves room for the reply and continuation.
    // The revision grows with the reader's features and the modules on the cards.
    let revision_bytes = serde_json::to_vec(revision)
        .expect("revision serialization")
        .len();
    let budget = PAGE_RECORD_BYTES.saturating_sub(revision_bytes);
    let mut bytes = 0;
    let mut last = None;
    for open in store.open_cards().map_err(store_error)? {
        let position = (open.created_at_ms, open.elicitation_id);
        if after.is_some_and(|after| position <= *after) {
            continue;
        }
        let id = &position.1;
        let listed = if open.permission_ask {
            store
                .access_get(id)
                .map(|ask| ask.map(|ask| Listed::Ask(Box::new(ask))))
        } else {
            store
                .get_phone(id, now_ms)
                .map(|card| card.map(|card| Listed::Card(Box::new(card))))
        };
        let Some(listed) = listed.map_err(store_error)? else {
            continue;
        };
        let Some(value) = project(listed)? else {
            continue;
        };
        let size = serde_json::to_vec(&value)
            .expect("projection serialization")
            .len()
            + 1;
        if size > budget {
            unlisted.report(id, size);
            continue;
        }
        if bytes + size > budget {
            page.continuation = last;
            break;
        }
        bytes += size;
        page.records.push(value);
        last = Some(json!({"created_at_ms": position.0, "elicitation_id": position.1}));
    }
    Ok(page)
}
