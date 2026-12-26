//! The numbers that others keep: card ids, positions in the answer feeds, and
//! versions of the change log and of the pending list.
//!
//! None of them may be given out twice. Counting up in the database isn't enough
//! for that: a store restored from a backup counts on from the older state, while
//! modules and apps still hold the numbers from after the backup. Nothing marks a
//! restored store. So the next number is the current time in milliseconds, or one
//! more than the last number if that is larger. After a restore it then lies above
//! everything given out before. A clock that is set back does no harm, because the
//! counter never goes down. Only both together can repeat a number. Answer feeds
//! therefore also remember what was served to each reader, and go on above a reader
//! that is ahead of them.
use std::sync::Arc;

use rusqlite::{functions::FunctionFlags, params, Connection};

use crate::Result;

/// The smallest number that may be given out next.
pub type NumberFloor = Arc<dyn Fn() -> i64 + Send + Sync>;

pub(crate) fn wall_clock() -> NumberFloor {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(i64::MAX as u128) as i64
    })
}

/// Make the floor available to this connection's statements. Triggers must not
/// use it, because other connections to the file don't have the function.
pub(crate) fn register(conn: &Connection, floor: NumberFloor) -> rusqlite::Result<()> {
    conn.create_scalar_function(
        "cingulate_number_floor",
        0,
        FunctionFlags::SQLITE_UTF8,
        move |_| Ok(floor()),
    )
}

/// The number for a new card, permission request or removal.
pub(crate) fn next_id(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(
        "UPDATE cingulate_id_seq SET value=max(value+1,cingulate_number_floor()) \
         WHERE singleton=1 AND value<9223372036854775807 RETURNING value",
        [],
        |row| row.get(0),
    )
}

/// The newest change-log and pending-list versions at the start of a
/// transaction. Triggers count both up by one, so that no change can be
/// forgotten; `raise` then lifts what the transaction has added to the floor.
pub(crate) struct Versions {
    change: i64,
    pending: i64,
}

impl Versions {
    pub(crate) fn read(conn: &Connection) -> rusqlite::Result<Self> {
        conn.query_row(
            "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='cingulate_changes'),0), \
             value FROM cingulate_pending_revision WHERE singleton=1",
            [],
            |row| {
                Ok(Self {
                    change: row.get(0)?,
                    pending: row.get(1)?,
                })
            },
        )
    }

    pub(crate) fn raise(self, conn: &Connection) -> Result<()> {
        let now = Self::read(conn)?;
        if now.change == self.change && now.pending == self.pending {
            return Ok(());
        }
        let floor: i64 = conn.query_row("SELECT cingulate_number_floor()", [], |row| row.get(0))?;
        if now.change > self.change && floor > self.change + 1 {
            // Move them past each other, so that no two rows meet on the way.
            let by = (floor - self.change - 1).max(now.change - self.change);
            conn.execute(
                "UPDATE cingulate_changes SET version=version+?1 WHERE version>?2",
                params![by, self.change],
            )?;
            conn.execute(
                "UPDATE sqlite_sequence SET seq=seq+?1 WHERE name='cingulate_changes'",
                [by],
            )?;
            conn.execute(
                "UPDATE cingulate_change_log SET pruned_through=pruned_through+?1 \
                 WHERE pruned_through>?2",
                params![by, self.change],
            )?;
        }
        if now.pending > self.pending {
            conn.execute(
                "UPDATE cingulate_pending_revision SET value=?1 WHERE singleton=1 AND value<?1",
                [floor],
            )?;
        }
        Ok(())
    }
}
