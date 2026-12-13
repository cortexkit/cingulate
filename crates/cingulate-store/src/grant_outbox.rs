use super::{params, ConsentStore, OptionalExtension, Result};

pub struct PendingGrant {
    pub id: String,
    pub container: Vec<u8>,
    pub retry_at_ms: i64,
    pub failed_attempts: u32,
}

pub enum GrantOutboxResult {
    Published { at_ms: i64 },
    Conflict,
    Retry { at_ms: i64 },
}

impl ConsentStore {
    /// Oldest eligible row first; a deferred row cannot block a new approval.
    pub fn next_pending_grant(&self) -> Result<Option<PendingGrant>> {
        self.read(|conn| {
            Ok(conn.query_row(
                "SELECT grant_id, container, retry_at_ms, failed_attempts FROM grant_card_outbox \
                 WHERE state='unpublished' ORDER BY retry_at_ms, grant_id LIMIT 1",
                [],
                |row| Ok(PendingGrant { id: row.get(0)?, container: row.get(1)?, retry_at_ms: row.get(2)?, failed_attempts: row.get(3)? }),
            ).optional()?)
        })
    }

    pub fn finish_grant_attempt(&self, id: &str, result: GrantOutboxResult) -> Result<()> {
        self.transaction(|tx| {
            match result {
                GrantOutboxResult::Published { at_ms } => tx.execute(
                    "UPDATE grant_card_outbox SET state='published', published_at_ms=?2 \
                     WHERE grant_id=?1 AND state='unpublished'", params![id, at_ms],
                )?,
                GrantOutboxResult::Conflict => tx.execute(
                    "UPDATE grant_card_outbox SET state='conflict' WHERE grant_id=?1 AND state='unpublished'",
                    [id],
                )?,
                GrantOutboxResult::Retry { at_ms } => tx.execute(
                    "UPDATE grant_card_outbox SET retry_at_ms=?2, failed_attempts=min(failed_attempts+1, 7) \
                     WHERE grant_id=?1 AND state='unpublished'", params![id, at_ms],
                )?,
            };
            Ok(())
        })
    }
}
