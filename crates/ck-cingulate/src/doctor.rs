use std::{
    ffi::OsString,
    fmt::Write as _,
    fs::{self, Metadata, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{Duration, Instant},
};

use cingulate_store::{MIGRATIONS, MIGRATION_NAMESPACE};
use ck_cingulate::{Clock, SystemClock, MODULE_ID};
use cortexkit_doctor::{
    module::{self, CheckError, FixOutcome, PreflightError},
    Evidence, EvidenceValue, Finding, FindingId, Fix, Mode, ModuleId, Severity,
};
use rusqlite::{Connection, ErrorCode, OpenFlags};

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
    let dir = path.parent().expect("module data directory");
    let db = entry(&path, Metadata::is_file)?;
    #[cfg(unix)]
    if let Some(finding) = permissions(dir, db.as_ref().map(|metadata| (path.as_path(), metadata)))?
    {
        findings.push(finding);
    }
    if sidecar_exists(dir)? {
        findings.push(in_use());
    } else if db.is_none() {
        findings.push(missing());
    } else {
        let valid_header = has_sqlite_header(&path)?;
        if sidecar_exists(dir)? {
            findings.push(in_use());
            return Ok(findings);
        }
        let mut store_findings = Vec::new();
        if valid_header {
            match inspect_store(&path, mode, started, now_ms, &mut store_findings) {
                Ok(()) => {}
                Err(error) if sidecar_exists(dir)? || locked(&error) => {
                    findings.push(in_use());
                    return Ok(findings);
                }
                Err(error) if corrupt(&error) => {
                    if mode == Mode::Full {
                        store_findings.push(store_corrupt());
                    }
                }
                Err(_) => return Err(CheckError),
            }
        } else if mode == Mode::Full {
            store_findings.push(store_corrupt());
        }
        if sidecar_exists(dir)? {
            findings.push(in_use());
        } else {
            findings.extend(store_findings);
        }
    }
    Ok(findings)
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
    // The daemon supplies its module-id path in the storage descriptor. The
    // unsupervised fallback is not the daemon's store and is not searched.
    let home = home.to_str().ok_or(CheckError)?;
    let path = cortexkit_store_types::sqlite_store_path(home, MODULE_ID);
    #[cfg(windows)]
    let path = path.replace('/', "\\");
    let path = PathBuf::from(path);
    let dir = path.parent().expect("module data directory");
    let common = dir.parent().expect("CortexKit data directory");
    if entry(common, Metadata::is_dir)?.is_none() || entry(dir, Metadata::is_dir)?.is_none() {
        return Ok(None);
    }
    Ok(Some(path))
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
fn is_link(metadata: &Metadata) -> bool {
    metadata.is_symlink()
}

#[cfg(windows)]
fn is_link(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

fn sidecar_exists(dir: &Path) -> Result<bool, CheckError> {
    for name in ["store.db-wal", "store.db-shm"] {
        match fs::symlink_metadata(dir.join(name)) {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(CheckError),
        }
    }
    Ok(false)
}

fn has_sqlite_header(path: &Path) -> Result<bool, CheckError> {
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

fn immutable_uri(path: &Path) -> rusqlite::Result<String> {
    let path = path
        .to_str()
        .ok_or(rusqlite::Error::InvalidPath(path.into()))?;
    #[cfg(windows)]
    let path = {
        let path = path.replace('\\', "/");
        if let Some(server) = path.strip_prefix("//?/UNC/") {
            // An empty URI authority followed by the UNC path.
            format!("////{server}")
        } else {
            path.strip_prefix("//?/").unwrap_or(&path).to_owned()
        }
    };
    // A data home containing '?', '#' or '%' must not supply URI options or
    // turn the path into a different filename when SQLite unescapes it.
    let mut uri = String::from("file:");
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~:".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            write!(uri, "%{byte:02X}").expect("writing to String");
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Ok(uri)
}

fn inspect_store(
    path: &Path,
    mode: Mode,
    started: Instant,
    now_ms: i64,
    findings: &mut Vec<Finding>,
) -> rusqlite::Result<()> {
    let mut conn = Connection::open_with_flags(
        immutable_uri(path)?,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let budget = match mode {
        Mode::Quick => Duration::from_secs(9),
        Mode::Full => Duration::from_secs(29 * 60),
    };
    conn.progress_handler(1_000, Some(move || started.elapsed() >= budget))?;
    conn.busy_timeout(Duration::ZERO)?;
    // Immutable prevents database and journal writes, not temporary sort files.
    conn.execute_batch("PRAGMA temp_store = MEMORY; PRAGMA trusted_schema = OFF;")?;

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
        if recorded > i64::from(latest) {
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
    Ok(Some(finding(
        "revokes.stale",
        Severity::Warning,
        "Some permission removals have waited over 6 days for their module. They take effect when it runs again: start each module shown with `ck module start`. If you uninstalled it, there's nothing to do.",
        details,
    )))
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
        finding(
            "fleet_outbox.expired",
            Severity::Warning,
            "Some permissions you approved for your other computers expired before they were sent. Make sure those computers are online, then approve again when asked.",
            vec![
                evidence("count", EvidenceValue::Count(count)),
                evidence("oldest_deliver_until_ms", EvidenceValue::TimestampMs(oldest)),
            ],
        )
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
    Ok(Some(finding(
        "permissions.not_owner_only",
        Severity::Warning,
        "Other accounts on this computer can read Approvals' store. Run `chmod -R go-rwx` on the folder shown so only you can read it.",
        details,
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

fn corrupt(error: &rusqlite::Error) -> bool {
    matches!(
        sqlite_code(error),
        Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
    )
}

fn missing() -> Finding {
    finding(
        "store.missing",
        Severity::Info,
        "Approvals hasn't started on this computer yet, so there's no store to check.",
        vec![],
    )
}

fn in_use() -> Finding {
    finding(
        "store.in_use",
        Severity::Info,
        "Approvals is running, or it stopped without closing its store, so this check skipped it. \
         If Approvals isn't running, start it and check again.",
        vec![],
    )
}

fn store_newer(stored: i64, latest: u32) -> Finding {
    finding(
        "store.newer_than_program",
        Severity::Error,
        "Approvals' store was upgraded by a newer build, so this build won't start on it. Run `ck upgrade` to install the newest release.",
        vec![
            evidence("stored_version", EvidenceValue::Version(stored.to_string())),
            evidence("newest_known_version", EvidenceValue::Version(latest.to_string())),
        ],
    )
}

fn store_corrupt() -> Finding {
    finding(
        "store.corrupt",
        Severity::Error,
        "Approvals' store failed its integrity check. Restore Approvals from Backup & Restore in Alfonso Desktop.",
        vec![],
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
