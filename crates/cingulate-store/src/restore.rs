//! Read and merge backup data that is safe to bring back without replaying answers.
use cortexkit_store::{SqliteOpenOptions, StoreLease};
use rusqlite::{params, Connection, TransactionBehavior};
use sha2::{Digest, Sha256};

use crate::{
    can_use_newer, history::restore as history, numbers, ConsentStore, Error, Result, MIGRATIONS,
    MIGRATION_NAMESPACE,
};

pub enum Origin<'a> {
    Here {
        read_at_ms: i64,
    },
    Elsewhere {
        /// Missing if the backup doesn't say it.
        machine_id: Option<&'a str>,
        name: &'a str,
        read_at_ms: i64,
    },
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub answers: u64,
    pub answers_here: u64,
    /// Only removals whose IDs were not yet here. Existing ones can be sent again too.
    pub removals: u64,
    pub changes: bool,
}

pub struct Backup<'a> {
    conn: &'a Connection,
    step: u32,
}

impl<'a> Backup<'a> {
    /// The caller opens the backup read-only, without applying migrations.
    pub fn read(conn: &'a Connection) -> Result<Self> {
        whole(conn)?;
        let step = readable_step(conn)?;
        Ok(Self { conn, step })
    }

    /// Count without taking a write lease or migrating either store.
    pub fn count(&self, live: Option<&Connection>, origin: &Origin<'_>) -> Result<Counts> {
        self.visit(live, origin, None)
    }

    fn visit(
        &self,
        live: Option<&Connection>,
        origin: &Origin<'_>,
        put_at: Option<i64>,
    ) -> Result<Counts> {
        let live_step = live.map(readable_step).transpose()?.unwrap_or(0);
        let live_history = live.filter(|_| live_step >= 38);
        let digest = |text: String| format!("{:x}", Sha256::digest(text))[..32].to_owned();
        let computer = match origin {
            Origin::Here { .. } => None,
            Origin::Elsewhere {
                machine_id, name, ..
            } => {
                // Without an id, computers of different names must still differ, or the
                // second one restored would rename the first.
                let id = machine_id.map_or_else(
                    || digest(format!("unidentified-computer:{name}")),
                    str::to_owned,
                );
                Some(history::OldComputer {
                    // The history knows other devices by a fingerprint of 32 digits.
                    device: digest(format!("restored-computer:{id}")),
                    id,
                    name,
                })
            }
        };
        let put = put_at.is_some();
        let answers_here = match live_history {
            Some(conn) => history::visit(conn, live_step, None, false, None)?.count,
            None => 0,
        };
        let imported = history::visit(self.conn, self.step, live_history, put, computer.as_ref())?;
        let answers = imported.count;
        let device_names = self.names(live.filter(|_| live_step >= 40), put)?;
        let mut counts = Counts {
            answers,
            answers_here,
            changes: answers > 0 || device_names || imported.private_changes,
            ..Counts::default()
        };
        match origin {
            Origin::Elsewhere { read_at_ms, .. } => {
                if let (Some(live), Some(computer)) =
                    (live.filter(|_| imported.named_computer), computer)
                {
                    history::insert_name(
                        live,
                        &computer.device,
                        computer.name,
                        Some("computer"),
                        *read_at_ms,
                    )?;
                }
            }
            Origin::Here { read_at_ms } => {
                counts.removals = revokes::replay(self, live, live_step, put)?;
                counts.changes = true;
                if let (Some(live), Some(now_ms)) = (live, put_at) {
                    live.execute(
                        "UPDATE went_back SET to_ms=?1, noticed_at_ms=?2 WHERE singleton=1 \
                         AND to_ms IS NOT ?1",
                        params![read_at_ms, now_ms],
                    )?;
                }
            }
        }
        Ok(counts)
    }

    fn names(&self, live: Option<&Connection>, put: bool) -> Result<bool> {
        if self.step < 40 {
            return Ok(false);
        }
        let mut stmt = self
            .conn
            .prepare("SELECT fingerprint,name,class,seen_at_ms FROM device_names")?;
        let mut rows = stmt.query([])?;
        let mut changed = false;
        while let Some(row) = rows.next()? {
            let fingerprint: String = row.get(0)?;
            let name: String = row.get(1)?;
            let class: Option<String> = row.get(2)?;
            let at: i64 = row.get(3)?;
            if let Some(live) = live {
                if history::newest_name(live, &fingerprint)?.is_some_and(|known| known >= at) {
                    continue;
                }
                if put {
                    history::insert_name(live, &fingerprint, &name, class.as_deref(), at)?;
                }
            }
            changed = true;
        }
        Ok(changed)
    }
}

impl ConsentStore {
    /// Keep the lease taken before copying the live files. Do not settle cards
    /// or queue notices the way startup does; the service will do that itself.
    pub fn open_for_restore(lease: StoreLease) -> Result<Self> {
        Self::prepare(
            lease.open_live(SqliteOpenOptions::default())?,
            numbers::wall_clock(),
        )
    }

    /// How many answers the history has here.
    pub fn kept_answers(&self) -> Result<u64> {
        self.read(answers)
    }

    pub fn restore_backup(
        &self,
        backup: &Backup<'_>,
        origin: &Origin<'_>,
        now_ms: i64,
    ) -> Result<Counts> {
        self.read(|conn| {
            let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
            let counts = backup.visit(Some(&tx), origin, Some(now_ms))?;
            tx.commit()?;
            Ok(counts)
        })
    }
}

/// Fails if SQLite finds damage anywhere in the store.
pub fn whole(conn: &Connection) -> Result<()> {
    let check: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
    if check == "ok" {
        return Ok(());
    }
    let corrupt = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT);
    Err(rusqlite::Error::SqliteFailure(corrupt, None).into())
}

/// How many answers the history of this store has.
pub fn answers(conn: &Connection) -> Result<u64> {
    let step = readable_step(conn)?;
    Ok(history::visit(conn, step, None, false, None)?.count)
}

fn readable_step(conn: &Connection) -> Result<u32> {
    let step = conn.query_row(
        "SELECT COALESCE(MAX(version),0) FROM cortexkit_schema_version WHERE namespace=?1",
        [MIGRATION_NAMESPACE],
        |row| row.get(0),
    )?;
    if step == 0 {
        return Err(rusqlite::Error::InvalidQuery.into());
    }
    let known = MIGRATIONS.last().expect("migration chain").version;
    if step > known && !can_use_newer(conn, known) {
        return Err(Error::Newer {
            stored: step,
            known,
        });
    }
    Ok(step)
}

mod revokes;
