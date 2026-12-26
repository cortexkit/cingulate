//! Tells a restored CortexKit data folder from an ordinary restart.
//!
//! Approvals' database is inside the data folder and a small mark file lives in
//! a state folder outside it. Both hold a number that goes up every ten minutes
//! and once at each start, written to the database first and then to the file.
//! Putting an older copy of the data folder back leaves the database's number
//! behind the file's, while restoring the whole computer (for example from Time
//! Machine, which skips the folder) leaves the file missing beside a mark in the
//! database. Comparing numbers rather than clocks keeps a changed clock from
//! looking like a restore.

#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(test)]
use std::sync::Arc;
use std::{
    ffi::OsString,
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex as StdMutex,
    time::{SystemTime, UNIX_EPOCH},
};

use cingulate_decode::Refusal;
use cingulate_store::{ConsentStore, WentBackMark, WentBackNotice};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{integer, invalid, Handler, Reply, Stamp};

pub(crate) const SEEN: &str = "permissions.went_back_seen";
pub(crate) const CAPABILITY: &str = "permissions-went-back/v1";
pub(crate) const FEATURE: &str = "permissions-went-back";
pub(crate) const MARK_FILE_NAME: &str = "went-back.json";
/// Ten minutes between marks. The sweep runs every second and checks this.
pub(crate) const MARK_INTERVAL_MS: i64 = 10 * 60 * 1000;
/// How far ahead of the database's mark the file's mark must be to count as a
/// restore. One or two marks can be missing from a store snapshot because the
/// program died between the two writes or a power cut lost the last commit.
const FILE_AHEAD_MARKS: i64 = 3;

/// The one place that decides where the mark file lives, outside the CortexKit
/// data folder. Returns `None` when neither an absolute state directory nor an
/// absolute home directory is set; the module then runs without the mark rather
/// than writing into a guessed folder.
pub fn went_back_state_dir() -> Option<PathBuf> {
    resolve_state_dir(
        cfg!(windows),
        std::env::var_os("XDG_STATE_HOME"),
        std::env::var_os("HOME"),
        std::env::var_os("LOCALAPPDATA"),
        std::env::var_os("USERPROFILE"),
    )
}

fn absolute(value: Option<OsString>) -> Option<PathBuf> {
    value
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && path.components().count() > 0)
}

fn resolve_state_dir(
    windows: bool,
    xdg_state_home: Option<OsString>,
    home: Option<OsString>,
    local_app_data: Option<OsString>,
    user_profile: Option<OsString>,
) -> Option<PathBuf> {
    if windows {
        // On Windows keep it outside `%LOCALAPPDATA%\cortexkit` (the data root),
        // so putting that data folder back from a backup leaves this folder alone.
        let base = absolute(local_app_data)
            .or_else(|| absolute(user_profile).map(|home| home.join("AppData").join("Local")))?;
        return Some(base.join("cortexkit-state").join("cingulate"));
    }
    let state_home = absolute(xdg_state_home)
        .or_else(|| absolute(home).map(|home| home.join(".local").join("state")))?;
    Some(state_home.join("cortexkit").join("cingulate"))
}

/// The file holds only a number and the time.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkFile {
    number: i64,
    marked_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileMarkRead {
    /// No file exists at the path.
    Missing,
    /// A file exists at the path (or reading it failed) but its bytes can't be
    /// parsed as a mark. Counts as current, never as a missing file.
    Unreadable,
    Readable(WentBackMark),
}

fn read_mark_file(dir: &Path) -> FileMarkRead {
    match std::fs::read(dir.join(MARK_FILE_NAME)) {
        Ok(bytes) => match serde_json::from_slice::<MarkFile>(&bytes) {
            Ok(file) if file.number >= 0 => FileMarkRead::Readable(WentBackMark {
                number: file.number,
                marked_at_ms: file.marked_at_ms,
            }),
            _ => FileMarkRead::Unreadable,
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => FileMarkRead::Missing,
        Err(_) => FileMarkRead::Unreadable,
    }
}

/// Atomic replace: owner-only temp file in the same folder, fsync, then rename,
/// so a crash never leaves a half-written file and the mark is never readable
/// by another account.
fn write_mark_file(dir: &Path, mark: WentBackMark) -> io::Result<()> {
    cortexkit_lease::create_private_dir(dir)?;
    let mut bytes = serde_json::to_vec_pretty(&MarkFile {
        number: mark.number,
        marked_at_ms: mark.marked_at_ms,
    })
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    bytes.push(b'\n');
    let path = dir.join(MARK_FILE_NAME);
    let temp = dir.join(temp_name());
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, &path)?;
        sync_folder(dir);
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

fn temp_name() -> String {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!(".{MARK_FILE_NAME}.{}.{stamp}.tmp", std::process::id())
}

#[cfg(unix)]
fn sync_folder(folder: &Path) {
    if let Ok(handle) = std::fs::File::open(folder) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_folder(_folder: &Path) {}

/// The extended attribute `tmutil addexclusion` sets on macOS without root.
#[cfg(unix)]
const TIME_MACHINE_XATTR: &str = "com.apple.metadata:com_apple_backup_excludeItem";
/// Binary property list holding the single string `com.apple.backupd`, the value
/// Time Machine reads from that attribute. Written out in full so setting it
/// starts no program and needs no property-list dependency.
#[cfg(unix)]
const TIME_MACHINE_PLIST: &[u8] = &[
    0x62, 0x70, 0x6c, 0x69, 0x73, 0x74, 0x30, 0x30, 0x5f, 0x10, 0x11, 0x63, 0x6f, 0x6d, 0x2e, 0x61,
    0x70, 0x70, 0x6c, 0x65, 0x2e, 0x62, 0x61, 0x63, 0x6b, 0x75, 0x70, 0x64, 0x08, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c,
];

/// Safe wrapper over `setxattr` from `rustix`, compiled on every Unix target so
/// tests exercise the call itself.
#[cfg(unix)]
fn set_xattr(path: &Path, name: &str, value: &[u8]) -> io::Result<()> {
    rustix::fs::setxattr(path, name, value, rustix::fs::XattrFlags::empty())
        .map_err(io::Error::from)
}

/// Leave the folder out of Time Machine, so that a Mac restored from it has no mark
/// file. Without the attribute, for example on a file system that has none, only that
/// case goes unnoticed.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn exclude_from_time_machine(dir: &Path) {
    if let Err(error) = set_xattr(dir, TIME_MACHINE_XATTR, TIME_MACHINE_PLIST) {
        tracing::warn!(path = %dir.display(), %error, "went-back folder not excluded from Time Machine");
    }
}

#[derive(Debug)]
enum MarkError {
    Store(cingulate_store::Error),
    File(io::Error),
}

impl std::fmt::Display for MarkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => write!(f, "database: {error}"),
            Self::File(error) => write!(f, "file: {error}"),
        }
    }
}

#[derive(Default)]
struct Progress {
    last_write_ms: Option<i64>,
    failing: bool,
}

#[derive(Default)]
pub(crate) struct State {
    progress: StdMutex<Progress>,
    /// Test seam run just before the mark file write, while the database write
    /// must already be committed. Production leaves it unset.
    #[cfg(test)]
    pub before_file_write: StdMutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test seams simulating a stop or a failure right before the file write.
    #[cfg(test)]
    pub stop_before_file_write: AtomicBool,
    #[cfg(test)]
    pub fail_file_writes: AtomicBool,
}

/// Decides whether a start notices a restore. Compares only mark numbers, never
/// clocks; `to_ms` is the database mark's time because permissions live in the
/// database folder and are from when that mark was written.
fn startup_notice(
    open: Option<WentBackNotice>,
    db_mark: Option<WentBackMark>,
    read: FileMarkRead,
    file_written: bool,
    now_ms: i64,
) -> Option<WentBackNotice> {
    let s = db_mark?;
    let noticed = match read {
        // Unreadable file: counts as current, nothing is noticed.
        FileMarkRead::Unreadable => false,
        // Missing file only counts once a file write has succeeded before.
        FileMarkRead::Missing => file_written,
        FileMarkRead::Readable(f) => f.number >= s.number.saturating_add(FILE_AHEAD_MARKS),
    };
    noticed.then(|| WentBackNotice {
        // Two restores before anybody looked: keep the older notice's day.
        to_ms: open.map_or(s.marked_at_ms, |notice| notice.to_ms),
        noticed_at_ms: now_ms,
    })
}

fn next_after(max_number: Option<i64>) -> i64 {
    max_number.map_or(1, |number| number.saturating_add(1))
}

fn log_mark_outcome(progress: &mut Progress, result: Result<(), MarkError>) {
    match result {
        Err(error) => {
            // One line per outage, like the consent sweep: a full disk or a
            // read-only folder must not get a line every sweep.
            if !progress.failing {
                tracing::warn!(error = %error, "went-back mark not written; will try again at the next mark");
                progress.failing = true;
            }
        }
        Ok(()) if progress.failing => {
            tracing::info!("went-back mark writes work again");
            progress.failing = false;
        }
        Ok(()) => {}
    }
}

fn admit_seen(stamp: &Stamp) -> Result<(), Refusal> {
    crate::federated::facts(stamp)?;
    // The apps that may read `list_all`: local desktop, paired phone, and paired
    // computer through Callosum. Plain `direct` processes, simulators, modules and
    // workers read or answer no permission page of their own here.
    let local_desktop = stamp.is_alfonso_desktop();
    let paired_app = stamp.label() == "reserved:callosum"
        && stamp.operator_surface
        && stamp.paired_answering_device().is_some();
    if local_desktop || paired_app {
        return Ok(());
    }
    Err(Refusal::new(
        "permissions_operator_required",
        "permissions operations need the operator: reserved:callosum on an operator surface, or direct",
    ))
}

fn seen_time_ms(params: &Value) -> Result<i64, Refusal> {
    let members = params
        .as_object()
        .ok_or_else(|| invalid("permissions params must be an object").reason("param_type"))?;
    if members.len() != 1 || !members.contains_key("noticed_at_ms") {
        return Err(
            invalid("permissions.went_back_seen takes only noticed_at_ms").reason("param_type"),
        );
    }
    integer(params, "noticed_at_ms")
}

impl Handler {
    /// Startup check, then the first mark of this run. Never fails the open.
    pub(crate) async fn went_back_on_open(&self, store: &ConsentStore) {
        let Some(dir) = self.inner.options.went_back_dir.clone() else {
            return;
        };
        // The folder must exist before it can carry an extended attribute.
        #[cfg(target_os = "macos")]
        {
            let _ = cortexkit_lease::create_private_dir(&dir);
            exclude_from_time_machine(&dir);
        }
        let now = self.inner.options.clock.now_ms();
        let read = read_mark_file(&dir);
        if read == FileMarkRead::Unreadable {
            // Once per start at the check, which only runs once: the mark below
            // replaces the unreadable file.
            tracing::warn!(
                path = %dir.join(MARK_FILE_NAME).display(),
                "went-back mark file could not be read; writing a fresh mark"
            );
        }
        let result = (|| -> Result<(), MarkError> {
            let state = store.went_back_state().map_err(MarkError::Store)?;
            let notice = startup_notice(state.notice, state.mark, read, state.file_written, now)
                .or(state.notice);
            let readable_file_mark = match read {
                FileMarkRead::Readable(mark) => Some(mark),
                FileMarkRead::Missing | FileMarkRead::Unreadable => None,
            };
            let max_number = match (state.mark, readable_file_mark) {
                (Some(s), Some(f)) => Some(s.number.max(f.number)),
                (Some(s), None) => Some(s.number),
                (None, Some(f)) => Some(f.number),
                (None, None) => None,
            };
            let mark = WentBackMark {
                number: next_after(max_number),
                marked_at_ms: now,
            };
            // Notice and new mark commit in one database transaction, before
            // the file write. If the database write fails, leave the file alone.
            store
                .write_went_back(mark, notice, state.file_written)
                .map_err(MarkError::Store)?;
            self.write_file_step(&dir, mark)?;
            if !state.file_written {
                store
                    .mark_went_back_file_written()
                    .map_err(MarkError::Store)?;
            }
            Ok(())
        })();
        let mut progress = self
            .inner
            .went_back
            .progress
            .lock()
            .expect("went-back lock");
        progress.last_write_ms = Some(now);
        log_mark_outcome(&mut progress, result);
    }

    /// Count the mark up from the periodic sweep once ten minutes have passed.
    pub(crate) async fn went_back_on_tick(&self) {
        let Some(dir) = self.inner.options.went_back_dir.clone() else {
            return;
        };
        let now = self.inner.options.clock.now_ms();
        {
            let progress = self
                .inner
                .went_back
                .progress
                .lock()
                .expect("went-back lock");
            if let Some(last) = progress.last_write_ms {
                // In both directions, because the clock can be set back.
                if now.abs_diff(last) < MARK_INTERVAL_MS as u64 {
                    return;
                }
            }
        }
        // Commit in the database under the store lock, release the lock, then
        // write the file.
        let written = {
            let guard = self.inner.store.lock().await;
            let Some(store) = guard.as_ref() else {
                return;
            };
            match store.went_back_state() {
                Ok(state) => {
                    let mark = WentBackMark {
                        number: next_after(state.mark.map(|m| m.number)),
                        marked_at_ms: now,
                    };
                    store
                        .write_went_back(mark, state.notice, state.file_written)
                        .map(|()| (mark, state.file_written))
                        .map_err(MarkError::Store)
                }
                Err(error) => Err(MarkError::Store(error)),
            }
        };
        let result = match written {
            Ok((mark, already_flagged)) => match self.write_file_step(&dir, mark) {
                Err(error) => Err(error),
                Ok(()) if !already_flagged => {
                    let guard = self.inner.store.lock().await;
                    match guard.as_ref() {
                        Some(store) => store
                            .mark_went_back_file_written()
                            .map_err(MarkError::Store),
                        None => Ok(()),
                    }
                }
                Ok(()) => Ok(()),
            },
            Err(error) => Err(error),
        };
        let mut progress = self
            .inner
            .went_back
            .progress
            .lock()
            .expect("went-back lock");
        progress.last_write_ms = Some(now);
        log_mark_outcome(&mut progress, result);
    }

    fn write_file_step(&self, dir: &Path, mark: WentBackMark) -> Result<(), MarkError> {
        self.run_before_file_write_hook();
        #[cfg(test)]
        {
            if self
                .inner
                .went_back
                .stop_before_file_write
                .swap(false, Ordering::Relaxed)
            {
                return Err(MarkError::File(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "simulated stop before file write",
                )));
            }
            if self
                .inner
                .went_back
                .fail_file_writes
                .load(Ordering::Relaxed)
            {
                return Err(MarkError::File(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simulated file write failure",
                )));
            }
        }
        write_mark_file(dir, mark).map_err(MarkError::File)
    }

    #[cfg(test)]
    fn run_before_file_write_hook(&self) {
        let hook = self
            .inner
            .went_back
            .before_file_write
            .lock()
            .expect("went-back hook lock")
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(not(test))]
    fn run_before_file_write_hook(&self) {}

    pub(crate) async fn went_back_seen(&self, stamp: &Stamp, params: &Value) -> Reply {
        admit_seen(stamp)?;
        let noticed_at_ms = seen_time_ms(params)?;
        let guard = self.inner.store.lock().await;
        let Some(store) = guard.as_ref() else {
            return Err(Refusal::new(
                "permissions_unavailable",
                "consent store is not open",
            ));
        };
        store.mark_went_back_seen(noticed_at_ms).map_err(|error| {
            tracing::warn!(%error, "could not end the went-back notice");
            Refusal::new(
                "permissions_unavailable",
                "went-back notice could not be updated",
            )
        })?;
        Ok(json!({}))
    }
}

#[cfg(test)]
mod tests;
