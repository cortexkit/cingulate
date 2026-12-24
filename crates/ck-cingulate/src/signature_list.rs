//! `signatureList` on a served card: whether one signature for the whole card
//! works on this computer. An app on another device sees neither the modules here
//! nor their versions, so the card has to say it before the person verifies who
//! they are.

use std::{collections::BTreeSet, time::Duration};

use cingulate_store::{ElicitationRecord, State};
use serde_json::{json, Value};

use crate::{grant_card, Handler, Shown};

pub(super) const CAPABILITY: &str = "signature-list/v1";
/// Connected Devices checks every shared record before it hands it on, on the
/// computer where it was approved, too.
const CONNECTED_DEVICES: &str = "callosum";
/// A card is worth more than the answer to this question, so it waits only as
/// long as it waits for the names on it.
const TIMEOUT: Duration = Duration::from_millis(500);

/// The modules here that have to read the card's signed list, or `None` if no
/// open choice of the card takes one. `option_grants` says whether the app knows
/// that an ordinary card can have something to sign.
pub(super) fn readers(record: &ElicitationRecord, option_grants: bool) -> Option<BTreeSet<String>> {
    if record.state != State::Pending {
        return None;
    }
    let mut readers = grant_card::list_guards(record, option_grants)?;
    readers.insert(CONNECTED_DEVICES.into());
    Some(readers)
}

/// Add the member to an operator's read of a card. `capable` are the modules
/// that `signature_list_modules` found.
pub(super) fn mark(
    value: &mut Value,
    record: &ElicitationRecord,
    capable: &BTreeSet<String>,
    shown: Shown,
) {
    if let Some(readers) = readers(record, shown.option_grants) {
        value["signatureList"] = json!(readers.is_subset(capable));
    }
}

impl Handler {
    /// Those of `needed` that declare in the service's module list that they
    /// read signed lists. The module list is not read when nobody is needed.
    /// A stopped module counts by what it is listed with, because it checks the
    /// record when it runs again. A module that isn't listed doesn't count, also
    /// when the list is incomplete, and neither does any if there is no list.
    pub(super) async fn signature_list_modules(
        &self,
        needed: BTreeSet<String>,
    ) -> BTreeSet<String> {
        if needed.is_empty() {
            return needed;
        }
        let runtime = self.permissions_runtime();
        let Ok(Ok(catalog)) = tokio::time::timeout(TIMEOUT, runtime.catalog()).await else {
            return BTreeSet::new();
        };
        catalog
            .list
            .modules
            .into_iter()
            .filter(|entry| {
                needed.contains(&entry.module_id)
                    && entry.capabilities.as_ref().is_some_and(|capabilities| {
                        capabilities.provides.iter().any(|cap| cap == CAPABILITY)
                    })
            })
            .map(|entry| entry.module_id)
            .collect()
    }
}
