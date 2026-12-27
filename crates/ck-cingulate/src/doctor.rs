use std::{
    ffi::OsString,
    fs::{self, Metadata, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};

use cingulate_store::{can_use_newer, MIGRATIONS, MIGRATION_NAMESPACE};
use ck_cingulate::{causes, Clock, SystemClock, MODULE_ID};
use cortexkit_causes::Cause;
use cortexkit_doctor::{
    module::{self, CheckError, FixOutcome, PreflightError},
    store::{NotRead, Store, READ_PRAGMAS},
    Evidence, EvidenceValue, Finding, FindingId, Fix, Mode, ModuleId, Severity,
};
use cortexkit_store::{causes::database_newer, StoreError};
use rusqlite::{config::DbConfig, Connection, ErrorCode, OpenFlags};

#[cfg(test)]
mod tests;

// Approvals writes cortexkit-log/v1 segments under logs/ in its module data
// folder; only a fallback to stderr lands in the daemon's capture directory.
// The permissions finding covers Unix only. See the README for generation.
const MANIFEST: &str = include_str!("../doctor-manifest.json");
const STALE_REVOKE_MS: i64 = 6 * 24 * 60 * 60 * 1000;
const MAX_TIMESTAMP_MS: i64 = (1 << 53) - 1;

pub(super) fn run(args: &[OsString]) -> ExitCode {
    module::run(
        args,
        |mode| {
            let home = std::env::var("XDG_DATA_HOME").map_err(|_| CheckError)?;
            check(Path::new(&home), mode, SystemClock.now_ms())
        },
        // All findings have class none, so the helper refuses before preflight.
        |_| Err(PreflightError::Failed),
        |_| FixOutcome::failed("unsupported_fix", vec![]).expect("valid fix code"),
        MANIFEST,
    )
}

fn check(data_home: &Path, mode: Mode, now_ms: i64) -> Result<Vec<Finding>, CheckError> {
    let started = Instant::now();
    let Some(path) = store_path(data_home)? else {
        return Ok(vec![missing()]);
    };
    let mut findings = Vec::new();
    let db = entry(&path, Metadata::is_file)?;
    #[cfg(unix)]
    if let Some(finding) = permissions(
        path.parent().expect("module data directory"),
        db.as_ref().map(|metadata| (path.as_path(), metadata)),
    )? {
        findings.push(finding);
    }
    if db.is_none() {
        findings.push(missing());
        return Ok(findings);
    }
    // Leftover -wal or -shm files do not mean the store is in use: Store::read asks
    // the system before and after, and supplies a URI that changes no file.
    match Store::new(&path).read(|uri| read_store(&path, uri, mode, started, now_ms)) {
        Ok(None) => findings.push(missing()),
        Ok(Some(store_findings)) => findings.extend(store_findings?),
        Err(not_read) => findings.push(not_read.finding()),
    }
    Ok(findings)
}

fn read_store(
    path: &Path,
    uri: &str,
    mode: Mode,
    started: Instant,
    now_ms: i64,
) -> Result<Vec<Finding>, CheckError> {
    let mut store_findings = Vec::new();
    if !has_sqlite_header(path)? {
        return Ok(vec![store_corrupt()]);
    }
    match inspect_store(uri, mode, started, now_ms, &mut store_findings) {
        Ok(()) => {}
        Err(error) if locked(&error) => {
            store_findings = vec![NotRead::InUse.finding()];
        }
        // Approvals can't start on it either. Damage that these reads don't meet is
        // found by the full check only.
        Err(error) if cortexkit_store::sqlite_error_is_damaged(&error) => {
            store_findings.push(store_corrupt());
        }
        Err(_) => return Err(CheckError),
    }
    Ok(store_findings)
}

fn store_path(data_home: &Path) -> Result<Option<PathBuf>, CheckError> {
    if !data_home.is_absolute() {
        return Err(CheckError);
    }
    let home = match data_home.canonicalize() {
        Ok(home) => home,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(CheckError),
    };
    let path = module_store_path(&home).ok_or(CheckError)?;
    let dir = path.parent().expect("module data directory");
    let common = dir.parent().expect("CortexKit data directory");
    if entry(common, Metadata::is_dir)?.is_none() || entry(dir, Metadata::is_dir)?.is_none() {
        return Ok(None);
    }
    Ok(Some(path))
}

pub(super) fn module_store_path(home: &Path) -> Option<PathBuf> {
    // The daemon supplies its module-id path in the storage descriptor. The
    // unsupervised fallback is not the daemon's store and is not searched.
    let path = cortexkit_store_types::sqlite_store_path(home.to_str()?, MODULE_ID);
    #[cfg(windows)]
    let path = path.replace('/', "\\");
    Some(PathBuf::from(path))
}

fn entry(
    path: &Path,
    expected_type: fn(&Metadata) -> bool,
) -> Result<Option<Metadata>, CheckError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if expected_type(&metadata) && !is_link(&metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        _ => Err(CheckError),
    }
}

#[cfg(unix)]
pub(super) fn is_link(metadata: &Metadata) -> bool {
    metadata.is_symlink()
}

#[cfg(windows)]
pub(super) fn is_link(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

pub(super) fn has_sqlite_header(path: &Path) -> Result<bool, CheckError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = options.open(path).map_err(|_| CheckError)?;
    let metadata = file.metadata().map_err(|_| CheckError)?;
    if !metadata.is_file() || is_link(&metadata) {
        return Err(CheckError);
    }
    let mut header = [0; 64];
    match file.read_exact(&mut header) {
        Ok(()) => Ok(header.starts_with(b"SQLite format 3\0")),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(_) => Err(CheckError),
    }
}

fn inspect_store(
    uri: &str,
    mode: Mode,
    started: Instant,
    now_ms: i64,
    findings: &mut Vec<Finding>,
) -> rusqlite::Result<()> {
    let mut conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    // A read-only check must not checkpoint, wait on a lock, or write temporary files.
    conn.execute_batch(READ_PRAGMAS)?;
    let budget = match mode {
        Mode::Quick => Duration::from_secs(9),
        Mode::Full => Duration::from_secs(29 * 60),
    };
    conn.progress_handler(1_000, Some(move || started.elapsed() >= budget))?;

    let mut ahead = false;
    // Approvals never sets the header's user_version. Normal startup uses the
    // shared migration table, so its recorded version also governs this check.
    if has_table(&conn, "cortexkit_schema_version")? {
        let latest = MIGRATIONS
            .iter()
            .map(|migration| migration.version)
            .max()
            .unwrap_or(0);
        let recorded: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM cortexkit_schema_version WHERE namespace = ?1",
            [MIGRATION_NAMESPACE],
            |row| row.get(0),
        )?;
        if recorded > i64::from(latest) && !can_use_newer(&conn, latest) {
            ahead = true;
            findings.push(store_newer(recorded, latest));
        }
    }
    if !ahead {
        if has_table(&conn, "grant_revokes")? {
            findings.extend(stale_revokes(&conn, now_ms)?);
        }
        if has_table(&conn, "grant_card_outbox")? {
            findings.extend(expired_outbox(&conn, now_ms)?);
        }
    }
    if mode == Mode::Full {
        let result: String = conn.query_row("PRAGMA quick_check(1)", [], |row| row.get(0))?;
        if result != "ok" {
            findings.push(store_corrupt());
        }
    }
    // Close before Store::read asks again whether somebody has used the store.
    drop(conn);
    Ok(())
}

fn has_table(conn: &Connection, name: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name = ?1 AND type = 'table')",
        [name],
        |row| row.get(0),
    )
}

fn stale_revokes(conn: &Connection, now_ms: i64) -> rusqlite::Result<Option<Finding>> {
    let mut count = 0;
    let mut oldest = 0;
    let mut holders = Vec::new();
    let mut omitted = 0;
    let mut waiting = Vec::new();
    let mut query = conn.prepare(
        "SELECT module, COUNT(*), MIN(requested_at_ms) FROM grant_revokes
         WHERE confirmed_at_ms IS NULL AND requested_at_ms >= 0 AND requested_at_ms < ?1
         GROUP BY module ORDER BY MIN(requested_at_ms), module",
    )?;
    let cutoff = now_ms
        .saturating_sub(STALE_REVOKE_MS)
        .min(MAX_TIMESTAMP_MS + 1);
    let mut rows = query.query([cutoff])?;
    while let Some(row) = rows.next()? {
        let holder: String = row.get(0)?;
        let n: u64 = row.get(1)?;
        if count == 0 {
            oldest = row.get(2)?;
        }
        count += n;
        // Leave evidence slots for the total, oldest timestamp and omitted count.
        if holders.len() == 13 || ModuleId::new(&holder).is_err() {
            omitted += 1;
            continue;
        }
        waiting.push(causes::removals_waiting(&holder, n));
        holders.push(holder);
    }
    if count == 0 {
        return Ok(None);
    }
    let mut details = vec![
        evidence("count", EvidenceValue::Count(count)),
        evidence("oldest_requested_at_ms", EvidenceValue::TimestampMs(oldest)),
    ];
    for (index, holder) in holders.into_iter().enumerate() {
        details.push(evidence(
            &format!("holder_{}", index + 1),
            EvidenceValue::Code(holder),
        ));
    }
    if omitted != 0 {
        details.push(evidence("holders_omitted", EvidenceValue::Count(omitted)));
    }
    // A finding has at most eight causes, the one that has waited longest first.
    waiting.truncate(8);
    let stale = finding(
        "revokes.stale",
        Severity::Warning,
        "Some permission removals have waited over 6 days for their module. They take effect when it runs again: start each module shown with `ck module start`. If you uninstalled it, there's nothing to do.",
        details,
    );
    Ok(Some(because(stale, waiting)))
}

fn expired_outbox(conn: &Connection, now_ms: i64) -> rusqlite::Result<Option<Finding>> {
    // The deadline belongs to the signed record inside the stored container.
    // Read only that field; don't report attachments, signatures or grant ids.
    // A store that hasn't been opened since the deadline, or that an older
    // version wrote, still calls such a record unpublished.
    let (count, oldest): (u64, Option<u64>) = conn.query_row(
        "WITH deadlines AS (
            SELECT CASE WHEN json_valid(CAST(container AS TEXT))
                THEN json_extract(CAST(container AS TEXT), '$.record.deliver_until_ms')
                END AS deadline
            FROM grant_card_outbox WHERE state IN ('unpublished', 'expired')
         )
         SELECT COUNT(*), MIN(deadline) FROM deadlines
         WHERE typeof(deadline) = 'integer' AND deadline BETWEEN 0 AND ?1 AND deadline < ?2",
        [MAX_TIMESTAMP_MS, now_ms],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok(oldest.map(|oldest| {
        let expired = finding(
            "fleet_outbox.expired",
            Severity::Warning,
            "Some permissions you approved for your other computers expired before they were sent. Make sure those computers are online, then approve again when asked.",
            vec![
                evidence("count", EvidenceValue::Count(count)),
                evidence("oldest_deliver_until_ms", EvidenceValue::TimestampMs(oldest)),
            ],
        );
        because(expired, vec![causes::permissions_expired(count)])
    }))
}

#[cfg(unix)]
fn permissions(dir: &Path, db: Option<(&Path, &Metadata)>) -> Result<Option<Finding>, CheckError> {
    use cortexkit_doctor::PathCategory;
    use std::os::unix::fs::PermissionsExt;

    let dir_meta = entry(dir, Metadata::is_dir)?.ok_or(CheckError)?;
    let mode = |metadata: &Metadata| metadata.permissions().mode() & 0o7777;
    if mode(&dir_meta) & 0o066 == 0 && db.is_none_or(|(_, metadata)| mode(metadata) & 0o066 == 0) {
        return Ok(None);
    }
    let mut details = Vec::new();
    let targets = [("folder_path", "folder_mode", dir, &dir_meta)];
    let file = db.map(|(path, meta)| ("store_path", "store_mode", path, meta));
    for (path_name, mode_name, path, metadata) in targets.into_iter().chain(file) {
        details.push(evidence(
            path_name,
            EvidenceValue::Path {
                category: PathCategory::Data,
                path: path.to_str().ok_or(CheckError)?.to_owned(),
            },
        ));
        details.push(evidence(
            mode_name,
            EvidenceValue::Code(format!("{:04o}", mode(metadata))),
        ));
    }
    let open = finding(
        "permissions.not_owner_only",
        Severity::Warning,
        "Other accounts on this computer can read Approvals' store. Run `chmod -R go-rwx` on the folder shown so only you can read it.",
        details,
    );
    let folder = dir.to_str().ok_or(CheckError)?;
    let named = because(open, vec![causes::database_open_to_others(Some(folder))]);
    if !named.causes().is_empty() {
        return Ok(Some(named));
    }
    // The folder's name looks like a secret. The sentence can do without it.
    Ok(Some(because(
        named,
        vec![causes::database_open_to_others(None)],
    )))
}

fn sqlite_code(error: &rusqlite::Error) -> Option<ErrorCode> {
    match error {
        rusqlite::Error::SqliteFailure(error, _) => Some(error.code),
        _ => None,
    }
}

fn locked(error: &rusqlite::Error) -> bool {
    matches!(
        sqlite_code(error),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn missing() -> Finding {
    let missing = finding(
        "store.missing",
        Severity::Info,
        "Approvals hasn't started on this computer yet, so there's no store to check.",
        vec![],
    );
    because(missing, vec![causes::never_started()])
}

fn store_newer(stored: i64, latest: u32) -> Finding {
    let newer = finding(
        "store.newer_than_program",
        Severity::Error,
        "Approvals' store was upgraded by a newer build, so this build won't start on it. Run `ck upgrade` to install the newest release.",
        vec![
            evidence("stored_version", EvidenceValue::Version(stored.to_string())),
            evidence("newest_known_version", EvidenceValue::Version(latest.to_string())),
        ],
    );
    because(newer, vec![database_newer(MODULE_ID)])
}

fn store_corrupt() -> Finding {
    let corrupt = finding(
        "store.corrupt",
        Severity::Error,
        "Approvals' store failed its integrity check. The Approvals page in CortexKit's guide says how to start with a new one. Your permissions stay.",
        vec![],
    );
    because(
        corrupt,
        vec![StoreError::Damaged(String::new()).cause(MODULE_ID)],
    )
}

fn evidence(name: &str, value: EvidenceValue) -> Evidence {
    Evidence::new(name, value).expect("valid diagnostic evidence")
}

fn finding(id: &str, severity: Severity, summary: &str, evidence: Vec<Evidence>) -> Finding {
    Finding::new(
        FindingId::new(id).expect("valid diagnostic id"),
        severity,
        summary,
        evidence,
        Fix::none(false),
    )
    .expect("valid diagnostic finding")
}

/// The finding with its causes, so that an app can say it in the person's language. The
/// library refuses values that look like a secret; the English summary has to do then.
fn because(finding: Finding, causes: Vec<Cause>) -> Finding {
    finding.clone().with_causes(causes).unwrap_or(finding)
}
