use cingulate_decode::SignedGrant;

use super::{params, refuse, Connection, ConsentStore, OptionalExtension, Result};

pub struct PendingGrant {
    pub id: String,
    pub container: Vec<u8>,
    pub retry_at_ms: i64,
    pub failed_attempts: u32,
}

pub enum GrantOutboxResult {
    Published {
        at_ms: i64,
    },
    /// The hub already has this permission from another computer or another
    /// moment. Its container is the one that counts everywhere, so it takes the
    /// place of ours.
    AlreadyThere {
        at_ms: i64,
        container: Vec<u8>,
    },
    Conflict,
    Retry {
        at_ms: i64,
    },
}

/// What became of one container that somebody handed over to be published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordPublish {
    pub grant_id: String,
    /// The digest of the record that is published under this id.
    pub record_digest: String,
    pub published: bool,
    /// The container that stays, if it isn't the one that was handed over.
    pub stays: Option<Vec<u8>>,
}

/// Take records out of the queue whose delivery deadline has passed: every
/// receiver would refuse them. Doctor tells the person about them.
pub(crate) fn expire(conn: &Connection, now_ms: i64) -> Result<()> {
    conn.execute(
        "UPDATE grant_card_outbox SET state='expired' \
         WHERE state='unpublished' AND deliver_until_ms<?1",
        [now_ms],
    )?;
    Ok(())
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

    /// Queue containers that were signed without a card, all of them or none. A
    /// permission that is already queued or published stays as it is.
    ///
    /// A refusal names the container by its index in `field`.
    pub fn publish_records(
        &self,
        grants: &[SignedGrant],
        field: &str,
        now_ms: i64,
    ) -> Result<Vec<RecordPublish>> {
        self.transaction(|tx| {
            let mut results: Vec<RecordPublish> = Vec::new();
            for (index, grant) in grants.iter().enumerate() {
                let refusal = |code, detail: &str| refuse(code, &format!("{field}[{index}]: {detail}"));
                if results.iter().any(|earlier| earlier.grant_id == grant.grant_id) {
                    return Err(refusal("elicitation_invalid_request", "repeats the id of an earlier container"));
                }
                let row: Option<(Vec<u8>, String)> = tx
                    .query_row(
                        "SELECT container, state FROM grant_card_outbox WHERE grant_id=?1",
                        [&grant.grant_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                if let Some((container, state)) = row {
                    let earlier = SignedGrant::decode(&container)
                        .ok()
                        .filter(|earlier| state != "conflict" && earlier.same_permission(grant))
                        .ok_or_else(|| {
                            refusal(
                                "elicitation_request_conflict",
                                "another permission was already sent under this id",
                            )
                        })?;
                    // A container that missed its deadline reached nobody, so a new
                    // signature for the same permission takes its place.
                    if state != "expired" {
                        results.push(RecordPublish {
                            grant_id: earlier.grant_id,
                            record_digest: earlier.record_digest,
                            published: state == "published",
                            stays: (container != grant.container).then_some(container),
                        });
                        continue;
                    }
                }
                grant.check_time(now_ms).map_err(|error| refusal(error.code, &error.message))?;
                tx.execute(
                    // No card belongs to it.
                    "INSERT OR REPLACE INTO grant_card_outbox (grant_id, elicitation_id, container, deliver_until_ms) \
                     VALUES (?1, '', ?2, json_extract(CAST(?2 AS TEXT), '$.record.deliver_until_ms'))",
                    params![grant.grant_id, grant.container],
                )?;
                results.push(RecordPublish {
                    grant_id: grant.grant_id.clone(),
                    record_digest: grant.record_digest.clone(),
                    published: false,
                    stays: None,
                });
            }
            Ok(results)
        })
    }

    pub fn finish_grant_attempt(&self, id: &str, result: GrantOutboxResult) -> Result<()> {
        self.transaction(|tx| {
            match result {
                GrantOutboxResult::Published { at_ms } => tx.execute(
                    // Its deadline can pass while the hub is storing it.
                    "UPDATE grant_card_outbox SET state='published', published_at_ms=?2 \
                     WHERE grant_id=?1 AND state IN ('unpublished','expired')", params![id, at_ms],
                )?,
                GrantOutboxResult::AlreadyThere { at_ms, container } => tx.execute(
                    "UPDATE grant_card_outbox SET state='published', published_at_ms=?2, container=?3, \
                     deliver_until_ms=json_extract(CAST(?3 AS TEXT), '$.record.deliver_until_ms') \
                     WHERE grant_id=?1 AND state IN ('unpublished','expired')", params![id, at_ms, container],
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
