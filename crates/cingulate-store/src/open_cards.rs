//! The cards that wait for the person: how many one filer may leave open, and
//! their order in the list.

use rusqlite::ToSql;

use crate::*;

/// How many cards one filer may have open. It is far above what a person could
/// answer; it stops a filer that repeats itself from burying everybody else's
/// cards and from making every list read slower.
pub const MAX_OPEN_CARDS: i64 = 500;

/// A card's place in the pending list, without its content.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OpenCard {
    pub created_at_ms: i64,
    pub elicitation_id: String,
    /// Whether the id names a permission ask instead of a card.
    pub permission_ask: bool,
}

/// SQLite uses the index on open permission asks only for a statement that repeats
/// the index's own condition, so it stands here beside the one state that is meant.
pub(crate) const OPEN_CARDS: &str =
    "SELECT json_extract(record_json,'$.createdAtMs'),elicitation_id,0 \
     FROM elicitation_records WHERE state='pending' \
     UNION ALL \
     SELECT json_extract(record_json,'$.created_at_ms'),elicitation_id,1 \
     FROM access_asks WHERE state='pending:user' AND state>='pending:' AND state<'pending;' \
     ORDER BY 1,2";

/// Refuse another card if `count` says that its filer has too many open ones.
pub(crate) fn check_room(tx: &Transaction<'_>, count: &str, params: &[&dyn ToSql]) -> Result<()> {
    let open: i64 = tx.query_row(count, params, |row| row.get(0))?;
    if open < MAX_OPEN_CARDS {
        return Ok(());
    }
    Err(refuse(
        "elicitation_too_many_open",
        "500 cards of this requester are open; try again when some of them are closed, and use a dedup_key for repeats",
    ))
}

impl ConsentStore {
    /// Every card and permission ask that waits for the person, oldest first
    /// and then by id. A page of the list loads only the cards it shows.
    pub fn open_cards(&self) -> Result<Vec<OpenCard>> {
        self.read(|conn| {
            let mut query = conn.prepare(OPEN_CARDS)?;
            let rows = query.query_map([], |row| {
                Ok(OpenCard {
                    created_at_ms: row.get(0)?,
                    elicitation_id: row.get(1)?,
                    permission_ask: row.get(2)?,
                })
            })?;
            Ok(rows.collect::<std::result::Result<_, _>>()?)
        })
    }
}
