//! Stored cards that this version can't decode. That happens when a person goes
//! back to an older version while a card with a newer member is open. Such a card
//! is left out everywhere, so that all others stay usable, and its row is kept as
//! it is for the newer version. Only its deadline still counts here.
use std::{collections::BTreeSet, sync::Mutex};

use rusqlite::{params, Connection};
use serde::de::DeserializeOwned;

use crate::{card_settled, close_notices, record_settlement, supersede_notices, Result, State};

/// Say once per card that it was left out. Neither the content nor the decoder's
/// message is logged, because the message can quote the content.
fn first_report(id: &str) -> bool {
    static REPORTED: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    REPORTED
        .lock()
        .is_ok_and(|mut reported| reported.insert(id.to_owned()))
}

pub fn report_unreadable(id: &str) {
    if first_report(id) {
        tracing::warn!(
            card = id,
            "a stored card can't be read by this version and is left out; a newer version can show it"
        );
    }
}

/// A requester can poll the same page many times. Log the card id once,
/// never the signed permission or a decoder error that could quote it.
pub(crate) fn report_missing_permission(id: &str) {
    if first_report(id) {
        tracing::error!(
            card = id,
            "a signed permission is missing or unreadable; serving the answer without content"
        );
    }
}

pub(crate) fn decode<T: DeserializeOwned>(id: &str, raw: &str) -> Option<T> {
    match serde_json::from_str(raw) {
        Ok(record) => Some(record),
        Err(_) => {
            report_unreadable(id);
            None
        }
    }
}

/// Close a card without decoding it: at its deadline, or because something else
/// takes its place. Its requester finds a tombstone in its feed, which allows
/// nothing. The notices to its session and phone need the content and are left
/// out.
pub(crate) fn settle(conn: &Connection, id: &str, state: State, now_ms: i64) -> Result<()> {
    supersede_notices(conn, id, &["escalated"])?;
    conn.execute(
        "UPDATE elicitation_records SET state=?2,record_json=CASE WHEN json_valid(record_json) \
         THEN json_set(record_json,'$.state',?2,'$.answeredAtMs', \
              CASE ?2 WHEN 'expired' THEN min(?3,COALESCE(expires_at_ms,?3)) ELSE ?3 END) \
         ELSE record_json END WHERE elicitation_id=?1",
        params![id, state.as_str(), now_ms],
    )?;
    record_settlement(conn, id, now_ms)?;
    let requester: Option<String> = conn.query_row(
        "SELECT CASE WHEN json_valid(record_json) THEN json_extract(record_json,'$.requester') END \
         FROM elicitation_records WHERE elicitation_id=?1",
        [id],
        |row| row.get(0),
    )?;
    card_settled::enqueue(conn, id, requester.as_deref().unwrap_or_default(), state)?;
    close_notices(conn, id, now_ms)
}
