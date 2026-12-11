use std::collections::BTreeMap;

use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};

use crate::{ConsentStore, Result};

const CONFIRMED_RETENTION_MS: i64 = 30 * crate::RETENTION_MS;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantRevoke {
    pub revoke_id: String,
    pub module: String,
    pub grant_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub granted_at_ms: Option<i64>,
    pub requested_at_ms: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PendingRevoke {
    pub event: GrantRevoke,
    pub last_published_at_ms: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct RevokeConfirmation {
    pub revoke_id: String,
    pub grant_id: String,
    pub outcome: String,
    pub applied_at_ms: i64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Confirmation {
    Recorded,
    AlreadyConfirmed,
    UnknownRevoke,
    WrongModule,
    WrongGrant,
}

fn read_pending(row: &Row<'_>) -> rusqlite::Result<PendingRevoke> {
    Ok(PendingRevoke {
        event: GrantRevoke {
            revoke_id: row.get(0)?,
            module: row.get(1)?,
            grant_id: row.get(2)?,
            granted_at_ms: row.get(3)?,
            requested_at_ms: row.get(4)?,
        },
        last_published_at_ms: row.get(5)?,
    })
}

impl ConsentStore {
    /// Reuse an unconfirmed request, including its original timestamps.
    pub fn enqueue_grant_revoke(
        &self,
        module: &str,
        grant_id: &str,
        granted_at_ms: Option<i64>,
        requested_at_ms: i64,
    ) -> Result<PendingRevoke> {
        self.transaction(|tx| {
            if let Some(row) = tx.query_row(
                "SELECT revoke_id,module,grant_id,granted_at_ms,requested_at_ms,last_published_at_ms \
                 FROM grant_revokes WHERE module=?1 AND grant_id=?2 AND confirmed_at_ms IS NULL",
                params![module, grant_id],
                read_pending,
            ).optional()? {
                return Ok(row);
            }
            let seq: i64 = tx.query_row(
                "UPDATE cingulate_id_seq SET value=value+1 \
                 WHERE singleton=1 AND value<9223372036854775807 RETURNING value",
                [],
                |row| row.get(0),
            )?;
            let revoke_id = format!("rvk_{seq}");
            tx.query_row(
                "INSERT INTO grant_revokes(revoke_id,module,grant_id,granted_at_ms,requested_at_ms) \
                 VALUES (?1,?2,?3,?4,?5) RETURNING revoke_id,module,grant_id,granted_at_ms,requested_at_ms,last_published_at_ms",
                params![revoke_id, module, grant_id, granted_at_ms, requested_at_ms],
                read_pending,
            ).map_err(Into::into)
        })
    }

    pub fn grant_revokes_due(&self, cutoff_ms: i64) -> Result<Vec<PendingRevoke>> {
        self.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT revoke_id,module,grant_id,granted_at_ms,requested_at_ms,last_published_at_ms \
                 FROM grant_revokes WHERE confirmed_at_ms IS NULL \
                 AND (last_published_at_ms IS NULL OR last_published_at_ms<=?1) \
                 ORDER BY last_published_at_ms,requested_at_ms,revoke_id",
            )?;
            let rows = stmt.query_map([cutoff_ms], read_pending)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Call only after JetStream acknowledges storing the event.
    pub fn grant_revoke_published(&self, revoke_id: &str, now_ms: i64) -> Result<()> {
        self.transaction(|tx| {
            tx.execute(
                "UPDATE grant_revokes SET last_published_at_ms=?2 WHERE revoke_id=?1 \
                 AND (last_published_at_ms IS NULL OR last_published_at_ms<?2)",
                params![revoke_id, now_ms],
            )?;
            Ok(())
        })
    }

    pub fn confirm_grant_revoke(
        &self,
        module: &str,
        event: &RevokeConfirmation,
        now_ms: i64,
    ) -> Result<Confirmation> {
        self.transaction(|tx| {
            let row = tx.query_row(
                "SELECT module,grant_id,confirmed_at_ms FROM grant_revokes WHERE revoke_id=?1",
                [&event.revoke_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, Option<i64>>(2)?)),
            ).optional()?;
            match row {
                None => Ok(Confirmation::UnknownRevoke),
                Some((expected, _, _)) if expected != module => Ok(Confirmation::WrongModule),
                Some((_, grant_id, _)) if grant_id != event.grant_id => Ok(Confirmation::WrongGrant),
                Some((_, _, Some(_))) => Ok(Confirmation::AlreadyConfirmed),
                Some(_) => {
                    tx.execute(
                        "UPDATE grant_revokes SET confirmed_at_ms=?2,confirmed_outcome=?3,applied_at_ms=?4 WHERE revoke_id=?1",
                        params![event.revoke_id, now_ms, event.outcome, event.applied_at_ms],
                    )?;
                    Ok(Confirmation::Recorded)
                }
            }
        })
    }

    pub fn pending_grant_revokes(&self) -> Result<BTreeMap<String, BTreeMap<String, i64>>> {
        self.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT module,grant_id,requested_at_ms FROM grant_revokes WHERE confirmed_at_ms IS NULL",
            )?;
            let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
            let mut pending = BTreeMap::<_, BTreeMap<_, _>>::new();
            for row in rows {
                let (module, grant_id, requested_at_ms) = row?;
                pending.entry(module).or_default().insert(grant_id, requested_at_ms);
            }
            Ok(pending)
        })
    }
}

pub(crate) fn prune_confirmed(conn: &Connection, now_ms: i64) -> Result<()> {
    conn.execute(
        "DELETE FROM grant_revokes WHERE confirmed_at_ms<=?1",
        [now_ms.saturating_sub(CONFIRMED_RETENTION_MS)],
    )?;
    Ok(())
}
