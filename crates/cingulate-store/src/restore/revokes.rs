use std::collections::BTreeMap;

use rusqlite::{params, Connection};

use super::Backup;
use crate::{FleetRevoke, Result};

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct Permission {
    module: String,
    row_id: String,
    fleet: Option<String>,
}

struct Revoke {
    id: String,
    granted: Option<i64>,
    requested: i64,
    renewed: Option<i64>,
    checked: bool,
}

impl Revoke {
    fn order(&self) -> (i64, i64, &str) {
        (
            self.requested.max(self.renewed.unwrap_or(self.requested)),
            self.requested,
            &self.id,
        )
    }
}

fn collect(conn: &Connection, step: u32, mut add: impl FnMut(Permission, Revoke)) -> Result<()> {
    if step < 21 {
        return Ok(());
    }
    let fleet = if step >= 24 { "fleet" } else { "NULL" };
    let checked = if step >= 33 { "device_check" } else { "0" };
    let renewed = if step >= 36 { "renewed_at_ms" } else { "NULL" };
    let mut stmt = conn.prepare(&format!(
        "SELECT module,grant_id,{fleet},revoke_id,granted_at_ms,requested_at_ms,{renewed},{checked} FROM grant_revokes"
    ))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let fleet: Option<String> = row.get(2)?;
        if let Some(value) = &fleet {
            let _: FleetRevoke = serde_json::from_str(value)?;
        }
        add(
            Permission {
                module: row.get(0)?,
                row_id: row.get(1)?,
                fleet,
            },
            Revoke {
                id: row.get(3)?,
                granted: row.get(4)?,
                requested: row.get(5)?,
                renewed: row.get(6)?,
                checked: row.get(7)?,
            },
        );
    }
    Ok(())
}

pub(super) fn replay(
    backup: &Backup<'_>,
    live: Option<&Connection>,
    live_step: u32,
    put: bool,
) -> Result<u64> {
    let mut newest = BTreeMap::<Permission, Revoke>::new();
    let mut add = |permission, revoke: Revoke| {
        use std::collections::btree_map::Entry;
        match newest.entry(permission) {
            Entry::Occupied(mut entry) if revoke.order() > entry.get().order() => {
                entry.insert(revoke);
            }
            Entry::Vacant(entry) => {
                entry.insert(revoke);
            }
            _ => {}
        }
    };
    // At equal times prefer the live copy of the same event, which may have
    // been renewed or marked as checked since the backup read it.
    if let Some(live) = live {
        collect(live, live_step, &mut add)?;
    }
    collect(backup.conn, backup.step, &mut add)?;
    let mut added = 0;
    for (permission, revoke) in newest {
        if let Some(live) = live.filter(|_| live_step >= 21) {
            let mut query =
                live.prepare_cached("SELECT 1 FROM grant_revokes WHERE revoke_id=?1")?;
            if !query.exists([&revoke.id])? {
                added += 1;
            }
            if put {
                requeue(live, &permission, &revoke)?;
            }
        } else {
            added += 1;
        }
    }
    Ok(added)
}

fn requeue(conn: &Connection, key: &Permission, revoke: &Revoke) -> Result<()> {
    // A newer removal on this computer must not swallow an older one on all computers.
    conn.execute(
        "DELETE FROM grant_revokes WHERE module=?1 AND grant_id=?2 AND fleet IS ?3 \
         AND confirmed_at_ms IS NULL AND revoke_id!=?4",
        params![key.module, key.row_id, key.fleet, revoke.id],
    )?;
    let wrote = conn.execute(
        "INSERT INTO grant_revokes(revoke_id,module,grant_id,fleet,granted_at_ms,requested_at_ms,renewed_at_ms,device_check) \
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8) ON CONFLICT(revoke_id) DO UPDATE SET \
         granted_at_ms=excluded.granted_at_ms,requested_at_ms=excluded.requested_at_ms, \
         renewed_at_ms=excluded.renewed_at_ms,device_check=excluded.device_check, \
         last_published_at_ms=NULL,confirmed_at_ms=NULL,confirmed_outcome=NULL,applied_at_ms=NULL \
         WHERE module=excluded.module AND grant_id=excluded.grant_id AND fleet IS excluded.fleet",
        params![revoke.id, key.module, key.row_id, key.fleet, revoke.granted, revoke.requested, revoke.renewed, revoke.checked],
    )?;
    if wrote != 1 {
        return Err(rusqlite::Error::InvalidQuery.into());
    }
    // The holder's list is authoritative again. An old progress row would look
    // like a completed removal while its event is waiting to go out again.
    conn.execute(
        "DELETE FROM fleet_revoke_rows WHERE module=?1 AND row_id=?2",
        params![key.module, key.row_id],
    )?;
    Ok(())
}
