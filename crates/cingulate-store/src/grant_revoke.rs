use std::collections::BTreeMap;

use rusqlite::{params, Connection, OptionalExtension, Row};
use serde::{de, Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{ConsentStore, Error, Result, RevokeIdSource};

const CONFIRMED_RETENTION_MS: i64 = 30 * crate::RETENTION_MS;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GrantRevoke {
    pub revoke_id: String,
    pub module: String,
    pub grant_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub granted_at_ms: Option<i64>,
    pub requested_at_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fleet: Option<FleetRevoke>,
    /// Present when the person passed the device check before this revoke was
    /// accepted. Holders remove a standing denial only from an event that
    /// carries it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check: Option<RevokeCheck>,
}

/// The check the person passed before a revoke was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RevokeCheck {
    /// Touch ID, Face ID, the passcode or the computer's own check, asked on
    /// the device the person used, without the trusted-route shortcut.
    #[serde(rename = "device")]
    Device,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FleetScope {
    #[serde(rename = "all_computers")]
    AllComputers,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetRevoke {
    pub grant_id: String,
    pub row_key: String,
    pub scope: FleetScope,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FleetRecordRef {
    pub id: String,
    pub digest: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FleetStatusTarget {
    pub machine_id: String,
    pub state: String,
    pub reason: Option<String>,
    pub result_at_ms: Option<i64>,
    pub revision: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct FleetRevokeCompletion {
    pub at_ms: i64,
    pub targets: Vec<FleetStatusTarget>,
}

#[derive(Clone, Debug)]
pub struct FleetRevokeRow {
    pub module: String,
    pub row_id: String,
    pub grant_id: String,
    pub row_key: String,
    pub row: Value,
    /// Present once the person asked to remove the permission on all computers.
    pub revoke_id: Option<String>,
    /// Whether the guard has answered that removal, with or without a record.
    pub confirmed: bool,
    pub record: Option<FleetRecordRef>,
    pub completion: Option<FleetRevokeCompletion>,
    pub fleet_error_code: Option<String>,
    /// When the person asked for this removal. `None` until the row is saved.
    pub requested_at_ms: Option<i64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PendingRevoke {
    pub event: GrantRevoke,
    pub last_published_at_ms: Option<i64>,
}

/// A removal that its holder hasn't confirmed, as the Permissions page needs it.
#[derive(Debug, PartialEq, Eq)]
pub struct UnconfirmedRevoke {
    pub event: GrantRevoke,
    pub last_published_at_ms: Option<i64>,
    /// When the person last asked for it. A repeated request keeps the event,
    /// and with it the event's own request time.
    pub last_requested_at_ms: i64,
}

#[derive(Debug)]
pub struct RevokeConfirmation {
    pub revoke_id: String,
    pub grant_id: String,
    pub outcome: String,
    pub applied_at_ms: i64,
    pub fleet_revoke: Option<FleetRecordRef>,
    pub fleet_error_code: Option<String>,
}

impl<'de> Deserialize<'de> for RevokeConfirmation {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            revoke_id: String,
            grant_id: String,
            outcome: String,
            applied_at_ms: i64,
            #[serde(default, deserialize_with = "present_member")]
            fleet_revoke: Option<WireMember<FleetRecordRef>>,
            #[serde(default, deserialize_with = "present_member")]
            fleet_error: Option<Value>,
        }

        let wire = Wire::deserialize(deserializer)?;
        let (fleet_revoke, fleet_error_code) = match (wire.fleet_revoke, wire.fleet_error) {
            (Some(WireMember::Parsed(record)), None) => (record, None),
            (Some(WireMember::Malformed(_)), None) => {
                return Err(de::Error::custom("malformed fleet removal reference"));
            }
            (None, Some(error)) => (
                None,
                error
                    .get("code")
                    .and_then(Value::as_str)
                    .filter(|code| valid_fleet_error_code(code))
                    .map(str::to_owned),
            ),
            _ => (None, None),
        };
        Ok(Self {
            revoke_id: wire.revoke_id,
            grant_id: wire.grant_id,
            outcome: wire.outcome,
            applied_at_ms: wire.applied_at_ms,
            fleet_revoke,
            fleet_error_code,
        })
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WireMember<T> {
    Parsed(Option<T>),
    Malformed(de::IgnoredAny),
}

// Even null counts as present when checking whether both members were sent.
fn present_member<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn valid_fleet_error_code(code: &str) -> bool {
    (1..=64).contains(&code.len())
        && code
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Confirmation {
    Recorded,
    /// The confirmation was recorded, but a later request still needs this
    /// replacement to reach the holder.
    ReplacementQueued(PendingRevoke),
    AlreadyConfirmed,
    UnknownRevoke,
    WrongModule,
    WrongGrant,
}

fn read_pending(row: &Row<'_>) -> rusqlite::Result<PendingRevoke> {
    let granted_at_ms: Option<i64> = row.get(3)?;
    let requested_at_ms: i64 = row.get(4)?;
    Ok(PendingRevoke {
        event: GrantRevoke {
            revoke_id: row.get(0)?,
            module: row.get(1)?,
            grant_id: row.get(2)?,
            granted_at_ms,
            // A holder keeps a permission that is newer than the request. The person
            // saw this one, so it is older, even if the clock was ahead when it was given.
            requested_at_ms: requested_at_ms.max(granted_at_ms.unwrap_or(requested_at_ms)),
            fleet: decode_json(row.get::<_, Option<String>>(6)?, 6)?,
            check: row.get::<_, bool>(7)?.then_some(RevokeCheck::Device),
        },
        last_published_at_ms: row.get(5)?,
    })
}

fn decode_json<T: serde::de::DeserializeOwned>(
    text: Option<String>,
    column: usize,
) -> rusqlite::Result<Option<T>> {
    text.map(|text| {
        serde_json::from_str(&text).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                column,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })
    })
    .transpose()
}

fn read_fleet_completion(row: &Row<'_>, at_col: usize) -> rusqlite::Result<FleetRevokeCompletion> {
    Ok(FleetRevokeCompletion {
        at_ms: row.get(at_col)?,
        targets: decode_json(Some(row.get(at_col + 1)?), at_col + 1)?
            .expect("targets are non-null"),
    })
}

impl ConsentStore {
    /// Reuse an unconfirmed request's id, event content and publish schedule.
    /// The newest request time is stored separately so a stale confirmation
    /// cannot settle a removal the holder has not applied.
    pub fn enqueue_grant_revoke(
        &self,
        module: &str,
        grant_id: &str,
        granted_at_ms: Option<i64>,
        requested_at_ms: i64,
    ) -> Result<PendingRevoke> {
        self.enqueue_revoke(module, grant_id, granted_at_ms, requested_at_ms, None, None)
    }

    /// Reuse an unconfirmed revoke while remembering the newest request time.
    /// A request made after the device check also upgrades an unchecked revoke
    /// and clears its publish time so the outbox sends it again with the check.
    /// The original request time stays in the event, and a check is never removed.
    pub fn enqueue_revoke(
        &self,
        module: &str,
        grant_id: &str,
        granted_at_ms: Option<i64>,
        requested_at_ms: i64,
        fleet: Option<(&FleetRevokeRow, bool)>,
        check: Option<RevokeCheck>,
    ) -> Result<PendingRevoke> {
        self.transaction(|tx| {
            enqueue(
                tx,
                &self.revoke_id_source,
                module,
                grant_id,
                granted_at_ms,
                requested_at_ms,
                fleet,
                check,
            )
        })
    }

    /// The person asked again to remove a permission on all computers, for a
    /// kept row that still names `kept_revoke_id`. `check` says whether this
    /// request passed the device check. A guard keeps a denial when the revoke
    /// carries no check and confirms it `check_required`. So:
    ///
    /// - if that revoke is still unconfirmed and unchecked, a checked request
    ///   adds the check and it is due to be sent again under the same id;
    /// - if the guard confirmed it `check_required`, or confirmed it without a
    ///   removal record and without an error, no other computer may ever hear of
    ///   the removal: the kept row is released from it and a new revoke is
    ///   queued for the row;
    /// - otherwise nothing changes and `None` is returned: the earlier removal
    ///   is on its way, or the guard said how it ended.
    pub fn repeat_fleet_revoke(
        &self,
        snapshot: &FleetRevokeRow,
        kept_revoke_id: &str,
        granted_at_ms: Option<i64>,
        requested_at_ms: i64,
        check: Option<RevokeCheck>,
        listed: bool,
    ) -> Result<Option<PendingRevoke>> {
        self.transaction(|tx| {
            // A confirmed revoke's own row is deleted after 30 days.
            let earlier = tx
                .query_row(
                    "SELECT confirmed_at_ms IS NOT NULL,confirmed_outcome,device_check FROM grant_revokes \
                     WHERE revoke_id=?1 AND module=?2 AND grant_id=?3",
                    params![kept_revoke_id, snapshot.module, snapshot.row_id],
                    |row| {
                        Ok((
                            row.get::<_, bool>(0)?,
                            row.get::<_, Option<String>>(1)?,
                            row.get::<_, bool>(2)?,
                        ))
                    },
                )
                .optional()?;
            match earlier {
                Some((false, _, false)) if check.is_some() => {}
                Some((false, ..)) => return Ok(None),
                _ => {
                    let check_required = earlier
                        .is_some_and(|(_, outcome, _)| outcome.as_deref() == Some(CHECK_REQUIRED));
                    let released = tx.execute(
                        "UPDATE fleet_revoke_rows SET revoke_id=NULL,record_id=NULL,record_digest=NULL \
                         WHERE module=?1 AND row_id=?2 AND grant_id=?3 AND row_key=?4 AND revoke_id=?5 \
                         AND (?6 OR (record_id IS NULL AND (fleet_error_code IS NULL OR ?7)))",
                        params![
                            snapshot.module,
                            snapshot.row_id,
                            snapshot.grant_id,
                            snapshot.row_key,
                            kept_revoke_id,
                            check_required,
                            listed
                        ],
                    )?;
                    if released == 0 && !check_required {
                        return Ok(None);
                    }
                }
            }
            enqueue(
                tx,
                &self.revoke_id_source,
                &snapshot.module,
                &snapshot.row_id,
                granted_at_ms,
                requested_at_ms,
                Some((snapshot, true)),
                check,
            )
            .map(Some)
        })
    }

    pub fn grant_revokes_due(&self, cutoff_ms: i64) -> Result<Vec<PendingRevoke>> {
        self.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT revoke_id,module,grant_id,granted_at_ms,requested_at_ms,last_published_at_ms,fleet,device_check \
                 FROM grant_revokes WHERE confirmed_at_ms IS NULL \
                 AND (last_published_at_ms IS NULL OR last_published_at_ms<=?1) \
                 ORDER BY last_published_at_ms,requested_at_ms,revoke_id",
            )?;
            let rows = stmt.query_map([cutoff_ms], read_pending)?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Call only after JetStream acknowledges storing the event.
    /// The receipt counts only for the event as it was sent. A repeated request can
    /// have added a device check to it meanwhile, and that one still has to go out.
    pub fn grant_revoke_published(&self, event: &GrantRevoke, now_ms: i64) -> Result<()> {
        self.transaction(|tx| {
            tx.execute(
                "UPDATE grant_revokes SET last_published_at_ms=?2 WHERE revoke_id=?1 \
                 AND (last_published_at_ms IS NULL OR last_published_at_ms<?2) \
                 AND device_check=?3",
                params![event.revoke_id, now_ms, event.check.is_some()],
            )?;
            Ok(())
        })
    }

    /// The reviewed fleet identity, if the stored revoke targets all computers.
    pub fn grant_revoke_fleet(&self, revoke_id: &str) -> Result<Option<FleetRevoke>> {
        self.read(|conn| {
            conn.query_row(
                "SELECT fleet FROM grant_revokes WHERE revoke_id=?1",
                [revoke_id],
                |row| decode_json(row.get::<_, Option<String>>(0)?, 0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(Into::into)
        })
    }

    /// The guard answered without having applied the removal: send it again as soon as
    /// it can, not only after the usual day. Changes nothing once it is confirmed.
    pub fn send_grant_revoke_again(&self, module: &str, revoke_id: &str) -> Result<()> {
        self.transaction(|tx| {
            let open: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM grant_revokes \
                 WHERE revoke_id=?1 AND module=?2 AND confirmed_at_ms IS NULL)",
                [revoke_id, module],
                |row| row.get(0),
            )?;
            if open {
                ask_anew(tx, &self.revoke_id_source, revoke_id)?;
            }
            Ok(())
        })
    }

    /// The guards still list these permissions, although they confirmed the removals and
    /// named neither a record nor a reason. Such an answer can come from an older version
    /// that didn't understand the removal, so ask again. At most once per hour, in case
    /// the guard has listed the permission just before it removed it, or never does.
    pub fn reopen_grant_revokes(&self, revoke_ids: &[String], now_ms: i64) -> Result<()> {
        const HOUR: i64 = 3_600_000;
        self.transaction(|tx| {
            for revoke_id in revoke_ids {
                let ignored: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM grant_revokes \
                     WHERE revoke_id=?1 AND confirmed_outcome IN ('revoked','not_found') \
                     AND last_published_at_ms<=?2)",
                    params![revoke_id, now_ms.saturating_sub(HOUR)],
                    |row| row.get(0),
                )?;
                if ignored {
                    ask_anew(tx, &self.revoke_id_source, revoke_id)?;
                }
            }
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
                "SELECT module,grant_id,confirmed_at_ms,fleet IS NOT NULL,requested_at_ms,renewed_at_ms,device_check \
                 FROM grant_revokes WHERE revoke_id=?1",
                [&event.revoke_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, bool>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, bool>(6)?,
                    ))
                },
            ).optional()?;
            match row {
                None => Ok(Confirmation::UnknownRevoke),
                Some((expected, ..)) if expected != module => Ok(Confirmation::WrongModule),
                Some((_, grant_id, ..)) if grant_id != event.grant_id => {
                    Ok(Confirmation::WrongGrant)
                }
                Some((
                    _,
                    grant_id,
                    confirmed,
                    all_computers,
                    requested_at_ms,
                    renewed_at_ms,
                    device_check,
                )) => {
                    match (&event.fleet_revoke, &event.fleet_error_code) {
                        (Some(record), None) => {
                            tx.execute(
                                "UPDATE fleet_revoke_rows SET record_id=?2,record_digest=?3,fleet_error_code=NULL \
                                 WHERE revoke_id=?1 AND record_id IS NULL",
                                params![event.revoke_id, record.id, record.digest],
                            )?;
                        }
                        // A failure is only meaningful once the local removal
                        // happened, so it is kept only beside those outcomes.
                        (None, Some(code))
                            if all_computers
                                && valid_fleet_error_code(code)
                                && matches!(event.outcome.as_str(), "revoked" | "not_found") =>
                        {
                            tx.execute(
                                "UPDATE fleet_revoke_rows SET fleet_error_code=?2 \
                                 WHERE revoke_id=?1 AND record_id IS NULL",
                                params![event.revoke_id, code],
                            )?;
                        }
                        _ => {}
                    }
                    if confirmed.is_some() {
                        return Ok(Confirmation::AlreadyConfirmed);
                    }
                    let renewed_at_ms = renewed_at_ms
                        .filter(|renewed| *renewed > requested_at_ms && !all_computers);
                    let needs_replacement = renewed_at_ms.is_some_and(|renewed| {
                        matches!(event.outcome.as_str(), "kept_regranted" | CHECK_REQUIRED)
                            || event.applied_at_ms < renewed
                    });
                    tx.execute(
                        "UPDATE grant_revokes SET confirmed_at_ms=?2,confirmed_outcome=?3,applied_at_ms=?4 WHERE revoke_id=?1",
                        params![event.revoke_id, now_ms, event.outcome, event.applied_at_ms],
                    )?;
                    if let Some(requested_at_ms) = renewed_at_ms.filter(|_| needs_replacement) {
                        // A grant made after the newest request is newer than
                        // this replacement too, so the holder keeps it. Queueing
                        // in this transaction leaves no interval without a
                        // pending revoke, and an ID failure rolls back the
                        // confirmation so its bus delivery can be retried.
                        let replacement = enqueue(
                            tx,
                            &self.revoke_id_source,
                            module,
                            &grant_id,
                            None,
                            requested_at_ms,
                            None,
                            device_check.then_some(RevokeCheck::Device),
                        )?;
                        Ok(Confirmation::ReplacementQueued(replacement))
                    } else {
                        Ok(Confirmation::Recorded)
                    }
                }
            }
        })
    }

    pub fn save_local_fleet_revoke(
        &self,
        row: &FleetRevokeRow,
        requested_at_ms: i64,
    ) -> Result<()> {
        self.transaction(|tx| Ok(save_fleet_row(tx, row, None, requested_at_ms)?))
    }

    pub fn fleet_revoke_rows(&self) -> Result<Vec<FleetRevokeRow>> {
        self.read(|conn| {
            let mut stmt = conn.prepare(
                "SELECT module,row_id,grant_id,row_key,row_json,revoke_id,record_id,record_digest, \
                        completed_at_ms,completed_targets_json,fleet_error_code, \
                        revoke_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM grant_revokes \
                            WHERE revoke_id=fleet_revoke_rows.revoke_id AND confirmed_at_ms IS NULL), \
                        requested_at_ms \
                 FROM fleet_revoke_rows ORDER BY module,row_id,grant_id,row_key",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(FleetRevokeRow {
                    module: row.get(0)?,
                    row_id: row.get(1)?,
                    grant_id: row.get(2)?,
                    row_key: row.get(3)?,
                    row: decode_json(Some(row.get(4)?), 4)?.expect("snapshot is non-null"),
                    revoke_id: row.get(5)?,
                    record: row
                        .get::<_, Option<String>>(6)?
                        .map(|id| {
                            Ok::<_, rusqlite::Error>(FleetRecordRef {
                                id,
                                digest: row.get(7)?,
                            })
                        })
                        .transpose()?,
                    completion: row
                        .get::<_, Option<i64>>(8)?
                        .map(|_| read_fleet_completion(row, 8))
                        .transpose()?,
                    fleet_error_code: row.get(10)?,
                    confirmed: row.get(11)?,
                    requested_at_ms: Some(row.get(12)?),
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Keep the first verified completion and its answers when inventory reads overlap.
    pub fn complete_fleet_revoke_row(
        &self,
        row: &FleetRevokeRow,
        at_ms: i64,
        targets: &[FleetStatusTarget],
    ) -> Result<Option<FleetRevokeCompletion>> {
        let targets = serde_json::to_string(targets)?;
        self.transaction(|tx| {
            Ok(tx
                .query_row(
                    "UPDATE fleet_revoke_rows SET completed_at_ms=coalesce(completed_at_ms,?6), \
                         completed_targets_json=coalesce(completed_targets_json,?7) \
                     WHERE module=?1 AND row_id=?2 AND grant_id=?3 AND row_key=?4 \
                       AND revoke_id=?5 AND record_id IS NOT NULL \
                     RETURNING completed_at_ms,completed_targets_json",
                    params![
                        row.module,
                        row.row_id,
                        row.grant_id,
                        row.row_key,
                        row.revoke_id,
                        at_ms,
                        targets
                    ],
                    |row| read_fleet_completion(row, 0),
                )
                .optional()?)
        })
    }

    pub fn forget_fleet_revoke_rows(&self, rows: &[FleetRevokeRow]) -> Result<()> {
        self.transaction(|tx| {
            for row in rows {
                tx.execute(
                    "DELETE FROM fleet_revoke_rows WHERE module=?1 AND row_id=?2 AND grant_id=?3 \
                     AND row_key=?4 AND revoke_id IS ?5",
                    params![
                        row.module,
                        row.row_id,
                        row.grant_id,
                        row.row_key,
                        row.revoke_id
                    ],
                )?;
            }
            Ok(())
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

    pub fn pending_permission_revokes(&self) -> Result<Vec<UnconfirmedRevoke>> {
        self.unconfirmed_revokes(None)
    }

    pub fn pending_permission_revokes_for(
        &self,
        module: &str,
        id: &str,
    ) -> Result<Vec<UnconfirmedRevoke>> {
        self.unconfirmed_revokes(Some((module, id)))
    }

    fn unconfirmed_revokes(&self, target: Option<(&str, &str)>) -> Result<Vec<UnconfirmedRevoke>> {
        const PENDING: &str = "SELECT revoke_id,module,grant_id,granted_at_ms,requested_at_ms,last_published_at_ms,fleet,device_check, \
            max(coalesce(renewed_at_ms,requested_at_ms),requested_at_ms) \
            FROM grant_revokes WHERE confirmed_at_ms IS NULL";
        self.read(|conn| {
            let read = |row: &Row<'_>| {
                let pending = read_pending(row)?;
                Ok(UnconfirmedRevoke {
                    event: pending.event,
                    last_published_at_ms: pending.last_published_at_ms,
                    last_requested_at_ms: row.get(8)?,
                })
            };
            let mut stmt;
            let rows = if let Some((module, id)) = target {
                stmt = conn.prepare_cached(&format!("{PENDING} AND module=?1 AND grant_id=?2"))?;
                stmt.query_map([module, id], read)?
            } else {
                stmt = conn.prepare_cached(PENDING)?;
                stmt.query_map([], read)?
            };
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }
}

/// The guard's outcome for a revoke without the device check that would have
/// removed a denial: the denial is kept.
const CHECK_REQUIRED: &str = "check_required";

pub(crate) fn random_id_suffix() -> Result<u64> {
    let mut bytes = [0; 8];
    getrandom::getrandom(&mut bytes).map_err(Error::Random)?;
    Ok(u64::from_be_bytes(bytes))
}

#[allow(clippy::too_many_arguments)]
fn enqueue(
    tx: &Connection,
    id_source: &RevokeIdSource,
    module: &str,
    grant_id: &str,
    granted_at_ms: Option<i64>,
    requested_at_ms: i64,
    fleet: Option<(&FleetRevokeRow, bool)>,
    check: Option<RevokeCheck>,
) -> Result<PendingRevoke> {
    let payload = fleet.filter(|(_, all)| *all).map(|(row, _)| {
        serde_json::to_string(&FleetRevoke {
            grant_id: row.grant_id.clone(),
            row_key: row.row_key.clone(),
            scope: FleetScope::AllComputers,
        })
        .expect("fleet revoke serialization")
    });
    if let Some(mut row) = tx.query_row(
        "SELECT revoke_id,module,grant_id,granted_at_ms,requested_at_ms,last_published_at_ms,fleet,device_check \
         FROM grant_revokes WHERE module=?1 AND grant_id=?2 AND confirmed_at_ms IS NULL AND fleet IS ?3",
        params![module, grant_id, payload],
        read_pending,
    ).optional()? {
        tx.execute(
            "UPDATE grant_revokes SET renewed_at_ms=max(coalesce(renewed_at_ms,requested_at_ms),?2) \
             WHERE revoke_id=?1",
            params![row.event.revoke_id, requested_at_ms],
        )?;
        if check.is_some() && row.event.check.is_none() {
            row = tx.query_row(
                "UPDATE grant_revokes SET device_check=1,last_published_at_ms=NULL WHERE revoke_id=?1 \
                 RETURNING revoke_id,module,grant_id,granted_at_ms,requested_at_ms,last_published_at_ms,fleet,device_check",
                [&row.event.revoke_id],
                read_pending,
            )?;
        }
        if let Some((snapshot, all)) = fleet {
            save_fleet_row(
                tx,
                snapshot,
                all.then_some(row.event.revoke_id.as_str()),
                requested_at_ms,
            )?;
        }
        return Ok(row);
    }
    let revoke_id = new_id(tx, id_source)?;
    let row = tx.query_row(
        "INSERT INTO grant_revokes(revoke_id,module,grant_id,granted_at_ms,requested_at_ms,fleet,device_check) \
         VALUES (?1,?2,?3,?4,?5,?6,?7) RETURNING revoke_id,module,grant_id,granted_at_ms,requested_at_ms,last_published_at_ms,fleet,device_check",
        params![revoke_id, module, grant_id, granted_at_ms, requested_at_ms, payload, check.is_some()],
        read_pending,
    )?;
    if let Some((snapshot, all)) = fleet {
        save_fleet_row(
            tx,
            snapshot,
            all.then_some(revoke_id.as_str()),
            requested_at_ms,
        )?;
    }
    Ok(row)
}

fn new_id(tx: &Connection, id_source: &RevokeIdSource) -> Result<String> {
    let seq = crate::numbers::next_id(tx)?;
    // The suffix is sampled outside the database, so that a late confirmation
    // can't match another removal even if the clock and the store both go back.
    let suffix = id_source()?;
    Ok(format!("rvk_{seq}_{suffix:016x}"))
}

/// Make an unfinished removal on all computers due again, under a new id. A holder may
/// repeat its first answer for an id that it knows, and then nothing would change.
fn ask_anew(tx: &Connection, id_source: &RevokeIdSource, revoke_id: &str) -> Result<()> {
    let anew = new_id(tx, id_source)?;
    tx.execute(
        "UPDATE grant_revokes SET revoke_id=?2,confirmed_at_ms=NULL,confirmed_outcome=NULL, \
         applied_at_ms=NULL,last_published_at_ms=NULL WHERE revoke_id=?1",
        [revoke_id, &anew],
    )?;
    tx.execute(
        "UPDATE fleet_revoke_rows SET revoke_id=?2 WHERE revoke_id=?1",
        [revoke_id, &anew],
    )?;
    Ok(())
}

fn save_fleet_row(
    conn: &Connection,
    row: &FleetRevokeRow,
    revoke_id: Option<&str>,
    requested_at_ms: i64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO fleet_revoke_rows(module,row_id,grant_id,row_key,row_json,revoke_id,requested_at_ms) \
         VALUES (?1,?2,?3,?4,?5,?6,?7) \
         ON CONFLICT(module,row_id,grant_id,row_key) DO UPDATE SET \
         row_json=excluded.row_json,revoke_id=excluded.revoke_id,record_id=NULL,record_digest=NULL,fleet_error_code=NULL, \
         requested_at_ms=excluded.requested_at_ms \
         WHERE (excluded.revoke_id IS NOT NULL AND fleet_revoke_rows.revoke_id IS NULL)",
        params![
            row.module,
            row.row_id,
            row.grant_id,
            row.row_key,
            row.row.to_string(),
            revoke_id,
            requested_at_ms
        ],
    )?;
    Ok(())
}

pub(crate) fn prune_confirmed(conn: &Connection, now_ms: i64) -> Result<()> {
    conn.execute(
        "DELETE FROM grant_revokes WHERE confirmed_at_ms<=?1",
        [now_ms.saturating_sub(CONFIRMED_RETENTION_MS)],
    )?;
    conn.execute(
        "DELETE FROM fleet_revoke_rows WHERE completed_at_ms<=?1",
        [now_ms.saturating_sub(crate::RETENTION_MS)],
    )?;
    Ok(())
}
