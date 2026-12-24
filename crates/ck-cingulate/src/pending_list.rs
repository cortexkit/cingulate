//! One page of `consent.list_pending`.

use cingulate_decode::Refusal;
use cingulate_store::{AccessRecord, ConsentStore, ElicitationRecord, PAGE_RECORD_BYTES};
use serde_json::{json, Value};

use crate::{invalid, store_error};

/// A card or permission ask that is about to be shown.
pub(crate) enum Listed {
    Card(Box<ElicitationRecord>),
    Ask(Box<AccessRecord>),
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
pub(crate) fn page(
    store: &ConsentStore,
    after: Option<&(i64, String)>,
    now_ms: i64,
    mut project: impl FnMut(Listed) -> Result<Option<Value>, Refusal>,
) -> Result<Page, Refusal> {
    let mut page = Page {
        records: Vec::new(),
        continuation: None,
    };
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
        if bytes + size > PAGE_RECORD_BYTES {
            if page.records.is_empty() {
                return Err(invalid("card projection exceeds page budget").reason("page_budget"));
            }
            page.continuation = last;
            break;
        }
        bytes += size;
        page.records.push(value);
        last = Some(json!({"created_at_ms": position.0, "elicitation_id": position.1}));
    }
    Ok(page)
}
