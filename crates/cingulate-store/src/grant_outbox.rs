use cingulate_decode::SignedRecord;

use super::history::{given, HistoryPerson};
use super::{params, refuse, Connection, ConsentStore, OptionalExtension, Result};
use crate::HistoryDenial;

/// A permission, or the lift of shared denials, that waits for the hub.
pub struct PendingGrant {
    pub id: String,
    pub container: Vec<u8>,
    pub retry_at_ms: i64,
    pub failed_attempts: u32,
    pub deliver_until_ms: Option<i64>,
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
    pub id: String,
    /// The digest of the record that is published under this id.
    pub record_digest: String,
    pub published: bool,
    /// The container that stays, if it isn't the one that was handed over.
    pub stays: Option<Vec<u8>>,
}

/// Take records out of the queue whose delivery deadline has passed: every
/// receiver would refuse them. Doctor tells the person about them. A lift has no
/// deadline, so its `deliver_until_ms` is NULL and it waits for as long as it takes.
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
    /// Whatever is past its deadline leaves the queue here too, because the next
    /// sweep can come later than the next attempt.
    pub fn next_pending_grant(&self, now_ms: i64) -> Result<Option<PendingGrant>> {
        self.transaction(|tx| {
            expire(tx, now_ms)?;
            Ok(tx.query_row(
                "SELECT grant_id, container, retry_at_ms, failed_attempts, deliver_until_ms FROM grant_card_outbox \
                 WHERE state='unpublished' ORDER BY retry_at_ms, grant_id LIMIT 1",
                [],
                |row| Ok(PendingGrant { id: row.get(0)?, container: row.get(1)?, retry_at_ms: row.get(2)?, failed_attempts: row.get(3)?, deliver_until_ms: row.get(4)? }),
            ).optional()?)
        })
    }

    /// Queue containers that were signed without a card and record the person's
    /// choices in the same transaction. A record already queued or published
    /// stays as it is and adds nothing to the history.
    ///
    /// A refusal names the container by its index in `field`.
    pub fn publish_records<'a>(
        &self,
        records: &[SignedRecord],
        field: &str,
        now_ms: i64,
        by: HistoryPerson<'_>,
        subject_name: impl Fn(&str) -> Option<&'a str>,
        denial: impl Fn(&str, &str) -> Option<HistoryDenial<'a>>,
    ) -> Result<Vec<RecordPublish>> {
        self.transaction(|tx| {
            // A renewal can arrive after the deadline but before the next sweep.
            expire(tx, now_ms)?;
            let mut results: Vec<RecordPublish> = Vec::new();
            let (mut grants, mut lifts) = (Vec::new(), Vec::new());
            for (index, record) in records.iter().enumerate() {
                let refusal = |code, detail: &str| refuse(code, &format!("{field}[{index}]: {detail}"));
                let (id, container) = (record.id(), record.container());
                if results.iter().any(|earlier| earlier.id == id) {
                    return Err(refusal("elicitation_invalid_request", "repeats the id of an earlier container"));
                }
                let row: Option<(Vec<u8>, String)> = tx
                    .query_row(
                        "SELECT container, state FROM grant_card_outbox WHERE grant_id=?1",
                        [id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .optional()?;
                if let Some((stored, state)) = row {
                    let earlier = SignedRecord::decode(&stored)
                        .ok()
                        .filter(|earlier| state != "conflict" && earlier.same_effect(record))
                        .ok_or_else(|| {
                            refusal(
                                "elicitation_request_conflict",
                                match record {
                                    SignedRecord::Grant(_) => "another permission was already sent under this id",
                                    SignedRecord::Lift(_) => "another record was already sent under this id",
                                },
                            )
                        })?;
                    // A container that missed its deadline reached nobody, so a new
                    // signature for the same permission takes its place.
                    if state != "expired" {
                        results.push(RecordPublish {
                            id: id.to_owned(),
                            record_digest: earlier.record_digest().to_owned(),
                            published: state == "published",
                            stays: (stored != container).then_some(stored),
                        });
                        continue;
                    }
                }
                record.check_time(now_ms).map_err(|error| refusal(error.code, &error.message))?;
                tx.execute(
                    // Usually no card belongs to it. If the late one was signed on a card, the
                    // card's requester still reads its answer from this row.
                    "INSERT INTO grant_card_outbox (grant_id, elicitation_id, container, deliver_until_ms) \
                     VALUES (?1, '', ?2, json_extract(CAST(?2 AS TEXT), '$.record.deliver_until_ms')) \
                     ON CONFLICT(grant_id) DO UPDATE SET container=excluded.container, \
                     deliver_until_ms=excluded.deliver_until_ms, state='unpublished', \
                     published_at_ms=NULL, retry_at_ms=0, failed_attempts=0",
                    params![id, container],
                )?;
                match record {
                    SignedRecord::Grant(grant) => grants.push(grant),
                    SignedRecord::Lift(lift) => lifts.push(lift),
                }
                results.push(RecordPublish {
                    id: id.to_owned(),
                    record_digest: record.record_digest().to_owned(),
                    published: false,
                    stays: None,
                });
            }
            if !grants.is_empty() {
                given::permissions(tx, &grants, by, now_ms, &subject_name)?;
            }
            if !lifts.is_empty() {
                given::lifts(tx, &lifts, by, now_ms, &subject_name, denial)?;
            }
            Ok(results)
        })
    }

    /// A permission may have been signed again while the old delivery was in
    /// flight. Its result belongs only to the container we actually sent.
    pub fn finish_grant_attempt(
        &self,
        id: &str,
        tried: &[u8],
        result: GrantOutboxResult,
    ) -> Result<()> {
        self.transaction(|tx| {
            match result {
                GrantOutboxResult::Published { at_ms } => tx.execute(
                    // Its deadline can pass while the hub is storing it.
                    "UPDATE grant_card_outbox SET state='published', published_at_ms=?3 \
                     WHERE grant_id=?1 AND container=?2 AND state IN ('unpublished','expired')", params![id, tried, at_ms],
                )?,
                GrantOutboxResult::AlreadyThere { at_ms, container } => tx.execute(
                    "UPDATE grant_card_outbox SET state='published', published_at_ms=?3, container=?4, \
                     deliver_until_ms=json_extract(CAST(?4 AS TEXT), '$.record.deliver_until_ms') \
                     WHERE grant_id=?1 AND container=?2 AND state IN ('unpublished','expired')", params![id, tried, at_ms, container],
                )?,
                GrantOutboxResult::Conflict => tx.execute(
                    "UPDATE grant_card_outbox SET state='conflict' WHERE grant_id=?1 AND container=?2 AND state='unpublished'",
                    params![id, tried],
                )?,
                GrantOutboxResult::Retry { at_ms } => tx.execute(
                    "UPDATE grant_card_outbox SET retry_at_ms=?3, failed_attempts=min(failed_attempts+1, 7) \
                     WHERE grant_id=?1 AND container=?2 AND state='unpublished'", params![id, tried, at_ms],
                )?,
            };
            Ok(())
        })
    }
}
