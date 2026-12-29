//! Deleting the history: its entries, and the content of what they are about.
use rusqlite::{params, Connection};

use super::{
    insert,
    phrase::{Phrase, Summary},
    removal::own_id,
    write, Choice, Entry, HistoryPerson, Row,
};
use crate::{ConsentStore, Result, RETENTION_MS};

impl ConsentStore {
    /// Delete every entry, and the content of settled cards and permission requests
    /// that no requester needs any more. Returns the number of entries.
    ///
    /// A requester that acknowledged an answer doesn't need the card. Any other
    /// answer stays readable for a day after it was given, as always, and is
    /// deleted then. One entry says that the history was deleted, so that nobody
    /// can do it unnoticed.
    pub fn delete_history(&self, by: HistoryPerson<'_>, now_ms: i64) -> Result<usize> {
        self.delete_history_for(by, now_ms, None)
    }

    pub fn delete_history_for(
        &self,
        by: HistoryPerson<'_>,
        now_ms: i64,
        route: Option<&crate::RecoveryTransferRoute>,
    ) -> Result<usize> {
        let deleted = self.transaction(|tx| {
            // Deleting history still erases the whole store's history. The reply
            // counts only entries this route could have seen before the deletion.
            let deleted = {
                let mut query = tx.prepare("SELECT entry_json FROM answer_history")?;
                let mut rows = query.query([])?;
                let mut visible = 0;
                while let Some(row) = rows.next()? {
                    if row.get_ref(0)?.as_str().ok()
                        .and_then(|raw| serde_json::from_str(raw).ok())
                        .is_some_and(|entry| super::visible_to(&entry, route)) {
                        visible += 1;
                    }
                }
                visible
            };
            tx.execute("DELETE FROM answer_history", [])?;
            tx.execute("DELETE FROM answer_history_agents", [])?;
            tx.execute("DELETE FROM device_names", [])?;
            // The outcomes feed still needs the settlement position and id for
            // a day. Keep no card text, requester-supplied key or inputs with it.
            tx.execute(
                "UPDATE elicitation_records SET record_json=NULL, dedup_key=NULL \
                 WHERE acknowledged=1 AND state<>'pending' AND (record_json IS NOT NULL OR dedup_key IS NOT NULL)",
                [],
            )?;
            tx.execute(
                "UPDATE elicitation_answers SET sealed_inputs_json=NULL, sealed_answer_sha256=NULL \
                 WHERE elicitation_id IN (SELECT elicitation_id FROM elicitation_records \
                       WHERE acknowledged=1 AND record_json IS NULL) \
                 AND (sealed_inputs_json IS NOT NULL OR sealed_answer_sha256 IS NOT NULL)",
                [],
            )?;
            // Every open state starts with 'pending:', and ';' comes after ':'.
            tx.execute(
                "UPDATE access_asks SET forget_at_ms=?2+min(?1,COALESCE( \
                     CASE WHEN json_valid(record_json) THEN json_extract(record_json,'$.settled_at_ms') END,0)) \
                 WHERE NOT (state>='pending:' AND state<'pending;')",
                params![now_ms, RETENTION_MS],
            )?;
            forget_requests(tx, now_ms)?;
            crate::prune(tx, now_ms, self.change_log_rows)?;

            let entry = Entry {
                v: 1,
                kind: "history_deleted".into(),
                summary: Summary::new("History deleted", Phrase::new("history_deleted")),
                choice: Choice {
                    id: "delete".into(),
                    label: Some("Deleted".into()),
                    effect: Some("delete".into()),
                    ..Choice::default()
                },
                answered_by: by.answered_by(),
                ..Entry::default()
            };
            let id = own_id(tx, "hd", now_ms)?;
            let row = Row {
                answered_at_ms: now_ms,
                agent_id: None,
                by_person: true,
                entry_json: write(&id, Some(entry.clone()), entry),
                about: Vec::new(),
            };
            insert(tx, &id, Some(row))?;
            Ok(deleted)
        })?;
        // Older copies of a row can lie in unused parts of the file, from when it was
        // changed or moved. Only writing the file anew removes those.
        let rewritten = self.read(|conn| Ok(conn.execute_batch("VACUUM")?));
        if let Err(error) = rewritten {
            tracing::warn!(%error, "the history was deleted, but its text may still be in unused parts of the store's file");
        }
        self.empty_write_ahead_log();
        Ok(deleted)
    }

    /// What was deleted stays in the write-ahead log until that is written over.
    pub(crate) fn empty_write_ahead_log(&self) {
        let busy = self.read(|conn| {
            let busy: bool =
                conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
            Ok(busy)
        });
        if !matches!(busy, Ok(false)) {
            tracing::warn!(
                "deleted text may stay in the store's write-ahead log until it is written over"
            );
        }
    }
}

/// Delete the permission requests whose time has come since the history was
/// deleted. Returns how many.
pub(crate) fn forget_requests(conn: &Connection, now_ms: i64) -> Result<usize> {
    Ok(conn.execute("DELETE FROM access_asks WHERE forget_at_ms<=?1", [now_ms])?)
}
